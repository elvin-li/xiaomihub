"""WHC MQTT 3.1.1 TLS client (CAP :8883). stdlib only; no paho.

Live CAP (192.168.1.202) speaks MQTT over TLS 8883 (cert CN=xiaoqiang).
RE firmware: client id `xq_re_<wanmac nocolon>`, subscribe `RE/ALL` and
`RE/<identity.ip>`, publish `{"method","payload"}` with payload a JSON
*string* to `CAP/<production.host>` and `CAP/ALL`. Methods are
`quire_response`, `description` (not `des`), and `topo_info_response`.
Optional `CAP/<cap_mac>` is extra. Incoming `topo_info_request` on
`RE/ALL` (and `RE/<ip>`) is answered with `topo_info_response`. Incoming
`whc_sync` / `access` / `smartcontroller` / `wifictl_sync` on `RE/<ip>`
are ignored (wifi keys are not applied).
Username form is `XQ%s_%s_%s`; the secret is not derived in this repo.

Credentials come only from env `XH_MQTT_USER` / `XH_MQTT_SECRET` or the
owner-only handshake profile keys `mqtt_username` / `mqtt_secret` (same
file as `hmac_seed`). Missing creds: idle, exit 2, no socket. Never
hardcode a password. Never log username, password, hmac, tokens, sn.

TLS defaults to `ssl.CERT_REQUIRED` with `check_hostname = True` (system CA
bundle or optional custom CA via `XH_MQTT_CA_FILE` / `--ca-file`). Self-signed
/ insecure mode (`CERT_NONE`, `check_hostname = False`, `@SECLEVEL=0`) requires
explicit opt-in (`XH_MQTT_TLS_INSECURE=1` / `--insecure`) and emits a prominent
warning. Port is 8883, not `production.cab_meshd_port` and not 18883
(central-hub MQTT; do not bind a second LAN 18883 while 202 is up).

Xiaomi-patched mosquitto 2.0.13 on :8883 returns CONNACK 6 after a
successful `auth_check` (MQTT 3.1.1; stock 3.1.1 only defines 0–5). This
client treats 0 and 6 as accepted; 1–5 stay fatal (`ConnackError`, exit 3).
CONNACK 6 is not MQTT 5 reason 6; this module only speaks 8883.

Non-loopback connect to production.host:8883 requires
`lan_plane.cab_meshd_join` and is refused while `XH_OFFLINE` /
`XH_MESH_OFFLINE`. Timeout 0/None is refused via `safe_timeout`.
"""
from __future__ import annotations

import argparse
import base64
import functools
import hashlib
import ipaddress
import json
import math
import os
import re
import secrets
import selectors
import socket
import ssl
import struct
import sys
import threading
import time
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
for _p in (str(_ROOT), str(_ROOT / "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from wire import mqtt as mqtt_wire
import safeio
from net import tcp_splice, wake_loop

_WAKE_TLS = threading.local()

from mesh.backends.xiaomi_cab import (
    JOIN_GATE,
    CabHandshakeProfile,
    _needs_lookup,
    canonicalize_mac,
    handshake_profile_path,
    offline_mode,
    offline_reason,
    resolve_host_bounded,
    safe_host,
    safe_port,
    safe_timeout,
    shown_host,
    shown_port,
)
from hubconf import get as _hub_get
from identity_store import is_production_did
from loglimit import write_line
import lanplane

from mesh.tbus_netapi import (
    NetapiIdentity,
    _close_quietly,
    _install_signal_handlers as install_signal_handlers,
    is_loopback_bind,
    load_identity,
)

WHC_MQTT_PORT = 8883
DEFAULT_HOST = "192.168.1.202"
KEEPALIVE_S = 60
PING_INTERVAL_S = 45.0
DESCRIPTION_INTERVAL_S = 15.0
DEFAULT_RECONNECT_S = 5.0
MIN_RECONNECT_S = 0.0
MAX_RECONNECT_S = 60.0
_RECONNECT_ENV = "XH_MQTT_RECONNECT_S"
CLIENT_ID_PREFIX = "xq_re_"
SUBSCRIBE_TOPIC = "RE/ALL"
SUBSCRIBE_RE_PACKET_ID = 2
PUBLISH_TOPICS = ("CAP/ALL",)
HARDWARE = "RD08"
CHANNEL = "release"
VERSION = "1.0.81"
CHAN_2G = 7
CHAN_5G = 36
DEFAULT_TIMEOUT = 90.0
MAX_PACKET = 64 * 1024
POLL_S = 1.0
_DINFO_PATH = _ROOT / "identity" / "current" / "dinfo.json"
_DEFAULT_DINFO_PATH = _DINFO_PATH
_DINFO_MAX_BYTES = 1 << 20
_DINFO_CACHE_LOCK = threading.Lock()
_DINFO_CACHE: tuple[str, bytes, dict] | None = None
_U16 = struct.Struct("!H")
_SN_MAX = 256
_DID_MAX_DIGITS = 20
_ROUTER_NAME_MAX = 64
_QUIRE_METHODS = frozenset({"whc_quire", "quire_request"})
_IGNORE_RE_METHODS = frozenset(
    {"whc_sync", "access", "smartcontroller", "wifictl_sync"}
)

CRED_ENV_USER = "XH_MQTT_USER"
CRED_ENV_SECRET = "XH_MQTT_SECRET"
CRED_PROFILE_USER = "mqtt_username"
CRED_PROFILE_SECRET = "mqtt_secret"
MQTT_CA_FILE_ENV = "XH_MQTT_CA_FILE"
MQTT_TLS_INSECURE_ENV = "XH_MQTT_TLS_INSECURE"
CAP_LAN_MAC_ENV = "XH_CAP_LAN_MAC"
_TOPO_INFO_REQUEST = "topo_info_request"
_ROUTER_NAME_PLAIN = "rd08_minet_0206"
_SSID_PLAIN = "Wireless"
_DEFAULT_ETH_LINK_RATE = "10000"
# sysfs speed reports st_size 0 while yielding digits, so bound the read directly.
_ETH_SPEED_MAX = 32

CONNECT = 0x10
CONNACK = 0x20
PUBLISH = 0x30
PUBACK = mqtt_wire.PUBACK
SUBSCRIBE = 0x82
SUBACK = 0x90
PINGREQ = 0xC0
PINGRESP = 0xD0
DISCONNECT = 0xE0

_CREDS_HELP = (
    "mqtt: missing credentials; set "
    f"{CRED_ENV_USER} / {CRED_ENV_SECRET} "
    "or handshake profile keys "
    f"{CRED_PROFILE_USER} / {CRED_PROFILE_SECRET}"
)


class MissingCreds(RuntimeError):
    def __init__(self) -> None:
        super().__init__(_CREDS_HELP)


class ConnackError(RuntimeError):
    def __init__(self, code: int) -> None:
        self.code = int(code) & 0xFF
        super().__init__(f"MQTT CONNACK return code {self.code}")


def log(msg: str) -> None:
    write_line(sys.stderr, f"[mqtt-whc] {msg}\n")


def mqtt_timeout(value: object = None) -> float:
    return safe_timeout(DEFAULT_TIMEOUT if value is None else value)


def _clamped_float_env(
    value: object,
    env_name: str,
    default: float,
    low: float,
    high: float,
) -> float:
    raw = os.environ.get(env_name, default) if value is None else value
    try:
        seconds = float(raw)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(seconds):
        return default
    return min(high, max(low, seconds))


def mqtt_reconnect_s(value: object = None) -> float:
    """Backoff before a dropped WHC MQTT session redials (0-60s, default 5)."""
    return _clamped_float_env(
        value, _RECONNECT_ENV, DEFAULT_RECONNECT_S, MIN_RECONNECT_S, MAX_RECONNECT_S
    )


def format_connect_host(host: object) -> str:
    """Bare hostname or canonical IPv4/IPv6 literal (no brackets) for connect/SNI."""
    return safe_host(host)


def format_url_host(host: object) -> str:
    """URL-formatted host: brackets IPv6 literals."""
    bare = safe_host(host)
    if not bare:
        text = str("" if host is None else host).strip()
        if text.startswith("[") and text.endswith("]"):
            return text
        return f"[{text}]" if ":" in text else text
    return f"[{bare}]" if ":" in bare else bare


def format_topic_host(host: object) -> str:
    """Canonical unbracketed host for MQTT topic segments (`CAP/<host>`, `RE/<host>`)."""
    text = str("" if host is None else host).strip()
    if len(text) > 2 and text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    if ":" in text:
        try:
            return str(ipaddress.IPv6Address(text))
        except ValueError:
            pass
    return text


def client_id_from_mac(mac: str) -> str:
    """`xq_re_` + lowercase wanmac with colons stripped, or unique random ID if absent."""
    key = canonicalize_mac(mac)
    if not key:
        return f"{CLIENT_ID_PREFIX}rnd_{secrets.token_hex(6)}"
    return CLIENT_ID_PREFIX + key.replace(":", "")


def _cap_host(cap_host: str = "") -> str:
    host = format_topic_host(cap_host)
    if host:
        return host
    raw = _hub_get("production.host", DEFAULT_HOST)
    host = format_topic_host(raw or DEFAULT_HOST)
    return host or DEFAULT_HOST


def publish_topics(*, cap_host: str = "", cap_mac: str = "") -> tuple[str, ...]:
    """`CAP/<production.host>` then `CAP/ALL`; optional `CAP/<nocolon mac>`."""
    topics: list[str] = []

    def _add(topic: str) -> None:
        if topic and topic not in topics:
            topics.append(topic)

    _add(f"CAP/{_cap_host(cap_host)}")
    for extra in PUBLISH_TOPICS:
        _add(extra)
    compact = canonicalize_mac(cap_mac).replace(":", "") if cap_mac else ""
    if compact:
        _add(f"CAP/{compact}")
    return tuple(topics)


def re_identity_topic(identity: NetapiIdentity) -> str:
    """Per-RE topic `RE/<identity.ip>` (in addition to `RE/ALL`)."""
    return f"RE/{format_topic_host(identity.ip)}"


def _dumps_inner(obj: dict) -> str:
    return json.dumps(obj, separators=(", ", ": "), ensure_ascii=True)


def quire_response_message(identity: NetapiIdentity) -> dict:
    return {
        "method": "quire_response",
        "payload": _dumps_inner(identity.quire_table()),
    }


def _dinfo_dict(path: Path | None = None) -> dict:
    """dinfo.json object, or {}. Never logs field values."""
    global _DINFO_CACHE
    if path is not None:
        target = path
    elif _DINFO_PATH != _DEFAULT_DINFO_PATH:
        target = _DINFO_PATH
    else:
        env_id = (os.environ.get("IDENTITY_DIR") or "").strip()
        target = (Path(env_id) / "dinfo.json") if env_id else (safeio.repo_root(_ROOT) / "identity" / "current" / "dinfo.json")
    raw = safeio.read_bytes_capped(target, _DINFO_MAX_BYTES)
    if not raw:
        return {}
    tkey = str(target)
    digest = hashlib.blake2b(raw, digest_size=16).digest()
    with _DINFO_CACHE_LOCK:
        cached = _DINFO_CACHE
        if cached is not None and cached[0] == tkey and cached[1] == digest:
            return dict(cached[2])
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return {}
    if not isinstance(data, dict):
        return {}
    with _DINFO_CACHE_LOCK:
        _DINFO_CACHE = (tkey, digest, data)
    return dict(data)


def _sn_from_dinfo(doc: dict) -> str:
    sn = doc.get("sn")
    if not isinstance(sn, str):
        return ""
    sn = sn.strip()
    if not sn or len(sn) > _SN_MAX:
        return ""
    if any(ord(c) < 32 for c in sn):
        return ""
    return sn


def load_optional_sn(path: Path | None = None) -> str:
    """String `sn` from dinfo.json, or "". Never logs the value."""
    return _sn_from_dinfo(_dinfo_dict(path))


def load_optional_bound(path: Path | None = None) -> bool:
    """True when dinfo.json `bound` is JSON true. Never logs."""
    return _dinfo_dict(path).get("bound") is True


def report_did(value: object = None) -> str:
    """Spare decimal DID digits, or "". Never the production DID. Never logs."""
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, int):
        text = str(value)
    elif isinstance(value, str):
        text = value.strip()
    else:
        return ""
    if not text or not text.isascii() or not text.isdigit():
        return ""
    if len(text) > _DID_MAX_DIGITS:
        return ""
    if is_production_did(text):
        return ""
    n = int(text)
    if n <= 0:
        return ""
    canonical = str(n)
    if is_production_did(canonical):
        return ""
    return canonical


def load_optional_did(path: Path | None = None) -> str:
    """Spare decimal DID from dinfo.json, or "". Never logs the value."""
    return report_did(_dinfo_dict(path).get("did"))


def _router_name_from_dinfo(doc: dict) -> str:
    name = doc.get("routername")
    if not isinstance(name, str):
        return ""
    name = name.strip()
    if not name or len(name) > _ROUTER_NAME_MAX or not name.isascii():
        return ""
    if any(ord(c) < 32 or ord(c) == 127 for c in name):
        return ""
    return name


def load_optional_dinfo(path: Path | None = None) -> tuple[str, bool, str]:
    """Read `(sn, bound, did)` in one capped `dinfo.json` read. Never logs."""
    doc = _dinfo_dict(path)
    return _sn_from_dinfo(doc), (doc.get("bound") is True), report_did(doc.get("did"))


@functools.lru_cache(maxsize=64)
def _local_hex_parts(wanmac: str, ip: str, tag: str, n: int) -> str:
    material = f"{wanmac}{ip}{tag}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:n]


def _local_hex(identity: NetapiIdentity, tag: str, n: int) -> str:
    return _local_hex_parts(identity.wanmac, identity.ip, tag, n)


def description_payload(
    identity: NetapiIdentity,
    *,
    sn: str = "",
    bound: bool = False,
    did: object = "",
) -> dict:
    body: dict = {
        "bind_status": 1,
        "bind_record": 2 if bound else 1,
        "color": 100,
        "local": identity.locale,
        "channel": CHANNEL,
        "hardware": HARDWARE,
        "version": VERSION,
        "backhauls": 8,
        "backhauls_qa": 8,
        "mesh_version": 4,
        "topo_version": 0,
        "chan_2g": CHAN_2G,
        "chan_5g": CHAN_5G,
        "wifi_md5": _local_hex(identity, "wifi", 31),
        "access_md5": _local_hex(identity, "access", 31),
        "backhaul_md5": _local_hex(identity, "backhaul", 31),
        "wifictl_md5": _local_hex(identity, "wifictl", 32),
        "smart_md5": _local_hex(identity, "smart", 32),
        "uplink_signal": 0,
        "onlines": 0,
        "wifiaccess": 1,
        "supportWifi": 1,
        "ip": identity.ip,
    }
    if sn:
        body["sn"] = sn
    # Spare identity DID for CAP/App Mesh-to-MiHome association (never production DID).
    reported = report_did(did)
    if reported:
        body["did"] = int(reported)
    return body


def description_message(
    identity: NetapiIdentity,
    *,
    sn: str = "",
    bound: bool = False,
    did: object = "",
) -> dict:
    return {
        "method": "description",
        "payload": _dumps_inner(
            description_payload(identity, sn=sn, bound=bound, did=did)
        ),
    }


def _cap_uplink_mac() -> str:
    """CAP br-lan MAC. Env wins; else hub.yaml production.lan_mac."""
    mac = canonicalize_mac(os.environ.get(CAP_LAN_MAC_ENV))
    if not mac:
        mac = canonicalize_mac(_hub_get("production.lan_mac", "") or "")
    return mac.upper() if mac else ""


def _b64_ascii(text: str) -> str:
    return base64.b64encode(text.encode("ascii")).decode("ascii")


_SSID_B64 = _b64_ascii(_SSID_PLAIN)


_SYSFS_NET_DIR = Path("/sys/class/net")
_IFACE_RE = re.compile(r"^[A-Za-z0-9._-]{1,15}$")
_ETH_SPEED_CACHE: tuple[str, float, str] = ("", -999.0, "")


def _read_eth_speed() -> str:
    """Read LAN port speed in Mbps from sysfs (cached 60s), or fall back to 10G."""
    global _ETH_SPEED_CACHE
    iface = os.environ.get("XH_ETH_SPEED_IFACE", "eth0")
    if not iface or iface in (".", "..") or not _IFACE_RE.fullmatch(iface):
        return _DEFAULT_ETH_LINK_RATE
    sysfs = _SYSFS_NET_DIR / iface / "speed"
    cache_key = str(sysfs)
    now = time.monotonic()
    if _ETH_SPEED_CACHE[0] == cache_key and (now - _ETH_SPEED_CACHE[1]) < 60.0:
        return _ETH_SPEED_CACHE[2]
    res = _DEFAULT_ETH_LINK_RATE
    try:
        with sysfs.open(encoding="utf-8") as fh:
            raw = fh.readline(_ETH_SPEED_MAX + 1).strip()
        mbps = int(raw)
        if mbps > 0:
            res = str(mbps)
    except (OSError, ValueError):
        pass
    _ETH_SPEED_CACHE = (cache_key, now, res)
    return res


def topo_info_payload(
    identity: NetapiIdentity,
    *,
    magic: int | None = None,
    router_name: str = "",
) -> dict | None:
    """Inner `topo_info_response` object, or None when uplink MAC is unusable."""
    uplink_mac = _cap_uplink_mac()
    if not uplink_mac:
        return None
    lan_mac = canonicalize_mac(identity.wanmac).upper()
    rname = router_name.strip() if router_name and router_name.isascii() else _ROUTER_NAME_PLAIN
    empty = ""
    info = {
        "lan_mac": lan_mac,
        "link_type": "wired",
        "backhaul_ap_bssid_5g": lan_mac,
        "uplink_mac": uplink_mac,
        "snr": 0,
        "router_name": _b64_ascii(rname),
        "supp_new_topo": 1,
        "eth_link_rate": _read_eth_speed(),
        "bssid_2g": lan_mac,
        "ssid_2g": _SSID_B64,
        "width_2g": empty,
        "channel_2g": CHAN_2G,
        "nss_2g": 0,
        "phymode_2g": empty,
        "bssid_5g": lan_mac,
        "ssid_5g": _SSID_B64,
        "width_5g": empty,
        "channel_5g": CHAN_5G,
        "nss_5g": 0,
        "phymode_5g": empty,
    }
    body: dict = {"ip": identity.ip}
    if magic is not None:
        body["magic"] = magic
    body["topo_info"] = _dumps_inner(info)
    return body


def topo_info_response_message(
    identity: NetapiIdentity,
    *,
    magic: int | None = None,
    router_name: str = "",
) -> dict | None:
    inner = topo_info_payload(identity, magic=magic, router_name=router_name)
    if inner is None:
        return None
    return {
        "method": "topo_info_response",
        "payload": _dumps_inner(inner),
    }


def encode_remaining_length(length: int) -> bytes:
    return mqtt_wire.encode_remaining_length(length)


def decode_remaining_length(packet: bytes, start: int = 1) -> tuple[int, int]:
    """``(remaining, header_len)`` — header_len includes the type byte."""
    try:
        res = mqtt_wire.decode_remaining_length(packet, start, max_packet=MAX_PACKET, raise_truncated=True)
    except ValueError as exc:
        if "malformed" in str(exc):
            raise ValueError("MQTT remaining length too long") from exc
        raise
    assert res is not None
    return res


def encode_utf8(text: str) -> bytes:
    try:
        return mqtt_wire.encode_utf8(text)
    except ValueError as exc:
        raise ValueError("MQTT string too long") from exc


def encode_connect(
    client_id: str,
    username: str,
    password: str,
    *,
    keepalive: int = KEEPALIVE_S,
) -> bytes:
    """MQTT 3.1.1 CONNECT, clean session, optional user/pass. Never logs."""
    return mqtt_wire.build_connect(client_id, username=username, password=password, keepalive=keepalive)


def encode_subscribe(packet_id: int, topic: str, qos: int = 0) -> bytes:
    return mqtt_wire.build_subscribe(packet_id, topic, qos=qos)


def encode_publish(topic: str, payload: bytes) -> bytes:
    return mqtt_wire.build_publish(topic, payload)


def parse_publish(packet: bytes) -> tuple[str, bytes]:
    """``(topic, payload)`` for a PUBLISH packet (QoS 0/1/2)."""
    return mqtt_wire.parse_publish(packet, max_packet=MAX_PACKET)


encode_puback = mqtt_wire.build_puback
encode_pingreq = mqtt_wire.encode_pingreq
encode_disconnect = mqtt_wire.encode_disconnect


def parse_connack(packet: bytes) -> int:
    if not packet:
        raise RuntimeError("mqtt: empty CONNACK")
    if packet[0] != CONNACK:
        raise RuntimeError(f"mqtt: expected CONNACK, got {packet[0]:#04x}")
    remaining, hlen = decode_remaining_length(packet)
    if remaining < 2 or len(packet) < hlen + 2:
        raise RuntimeError("mqtt: short CONNACK")
    return packet[hlen + 1]


def parse_suback(packet: bytes) -> int:
    if not packet or packet[0] != SUBACK:
        got = packet[0] if packet else 0
        raise RuntimeError(f"mqtt: expected SUBACK, got {got:#04x}")
    remaining, hlen = decode_remaining_length(packet)
    if remaining < 3 or len(packet) < hlen + remaining:
        raise RuntimeError("mqtt: short SUBACK")
    for rc in packet[hlen + 2 : hlen + remaining]:
        if rc >= 0x80:
            raise RuntimeError(f"mqtt: SUBACK failure code {rc:#04x}")
    return _U16.unpack_from(packet, hlen)[0]


def read_packet(
    sock,
    *,
    idle: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
    buf: bytearray | None = None,
) -> bytes | None:
    """One MQTT packet. `idle=True` returns None on a timeout before byte 1."""
    if buf is not None:
        return mqtt_wire.read_packet_buffered(
            sock,
            buf,
            idle=idle,
            timeout=timeout,
            max_packet=MAX_PACKET,
        )
    return mqtt_wire.read_packet_unbuffered(
        sock,
        idle=idle,
        timeout=timeout,
        max_packet=MAX_PACKET,
    )


def validate_connect_target(
    host: object,
    port: object,
    *,
    default_host: str,
    default_port: int,
    prefix: str,
    non_loopback_label: str,
    offline_fn=None,
    gate_open_fn=None,
    gate_why_fn=None,
) -> tuple[str, int]:
    """Resolve and gate-check a `(host, port)` target before opening a socket."""
    if host is None:
        raw_host = _hub_get("production.host", default_host)
        if raw_host is None or str(raw_host).strip() == "":
            raw_host = default_host
    else:
        raw_host = host
    parsed_host = safe_host(raw_host)
    if not parsed_host:
        raise RuntimeError(
            f"{prefix}: {shown_host(raw_host)} is not a bare hostname or IP"
        )

    if port is None:
        parsed_port = default_port
    else:
        parsed_port = safe_port(port)
        if not parsed_port:
            raise RuntimeError(
                f"{prefix}: {shown_port(port)} is not a TCP port in 1-65535"
            )

    if not is_loopback_bind(parsed_host):
        is_off = offline_mode if offline_fn is None else offline_fn
        if is_off():
            why = offline_reason() or "offline mode is pinned"
            raise RuntimeError(f"{prefix}: {why}; refusing non-loopback {non_loopback_label}")
        gate_open = lanplane.open_gate if gate_open_fn is None else gate_open_fn
        if not gate_open(JOIN_GATE):
            gate_why = lanplane.why_closed if gate_why_fn is None else gate_why_fn
            why = gate_why(JOIN_GATE) or (
                f"lan_plane.{JOIN_GATE} is false in hub.yaml"
            )
            raise RuntimeError(f"{prefix}: {why}; refusing non-loopback {non_loopback_label}")
    return parsed_host, parsed_port


def connect_target(host: object = None, port: object = None) -> tuple[str, int]:
    """`(host, port)` this process may dial, or raise without opening a socket.

    Default production.host:8883. Non-loopback is refused unless the
    cab_meshd_join gate is open and the offline floor is off.
    """
    return validate_connect_target(
        host,
        port,
        default_host=DEFAULT_HOST,
        default_port=WHC_MQTT_PORT,
        prefix="mqtt",
        non_loopback_label="MQTT",
    )


def load_creds() -> tuple[str, str] | None:
    """`(username, password)` from env or handshake profile, else None.

    Env wins only when *both* `XH_MQTT_USER` and `XH_MQTT_SECRET` are
    non-empty; a half-set env is not mixed with the profile. Never logs.
    """
    env_user = os.environ.get(CRED_ENV_USER)
    env_secret = os.environ.get(CRED_ENV_SECRET)
    user = "" if env_user is None else str(env_user).strip()
    secret = "" if env_secret is None else str(env_secret).strip()
    env_user_set = bool(user)
    env_secret_set = bool(secret)
    if env_user_set or env_secret_set:
        if env_user_set and env_secret_set:
            return user, secret
        return None
    try:
        profile = CabHandshakeProfile.load(handshake_profile_path())
    except Exception:
        return None
    user = (profile.mqtt_username or "").strip()
    secret = (profile.mqtt_secret or "").strip()
    if user and secret:
        return user, secret
    return None


def _shutdown_close_quietly(sock) -> None:
    if sock is None:
        return
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    _close_quietly(sock)


class _SocketSlot:
    """Thread-safe active socket slot so `stop` aborts blocking I/O immediately."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sock = None
        self._closed = False

    def set(self, sock) -> bool:
        close_now = False
        with self._lock:
            if self._closed:
                close_now = True
            else:
                self._sock = sock
        if close_now:
            _shutdown_close_quietly(sock)
            return False
        return True

    def clear(self, sock=None) -> None:
        with self._lock:
            if sock is None or self._sock is sock:
                self._sock = None

    def close_now(self) -> None:
        with self._lock:
            self._closed = True
            sock = self._sock
            self._sock = None
        _shutdown_close_quietly(sock)


def mqtt_tls_insecure_enabled(explicit: bool | None = None) -> bool:
    if explicit is not None:
        return bool(explicit)
    return safeio.env_flag(MQTT_TLS_INSECURE_ENV)


def mqtt_tls_context(
    *,
    ca_file: str | Path | None = None,
    insecure: bool | None = None,
) -> ssl.SSLContext:
    """Build MQTT TLS context.

    Defaults to `ssl.CERT_REQUIRED` with `check_hostname = True`. Supply
    `ca_file` (or `XH_MQTT_CA_FILE`) for a private CA bundle. Only disables
    verification when `insecure=True` (or `XH_MQTT_TLS_INSECURE=1`), logging
    a prominent warning.
    """
    if mqtt_tls_insecure_enabled(insecure):
        log(
            "WARNING: MQTT TLS certificate and hostname verification are DISABLED "
            f"(explicit insecure mode; unset {MQTT_TLS_INSECURE_ENV} / omit --insecure for production)"
        )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        return ctx
    raw_ca = ca_file if ca_file is not None else os.environ.get(MQTT_CA_FILE_ENV, "")
    ca_text = str(raw_ca or "").strip()
    if ca_text:
        ca_path = Path(ca_text).expanduser()
        if not ca_path.is_file():
            raise RuntimeError(f"mqtt: CA file not found: {ca_path}")
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_path))
    else:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _mqtt_handshake(
    raw,
    host: str,
    timeout: float,
    *,
    ca_file: str | Path | None = None,
    insecure: bool | None = None,
    stop: threading.Event | None = None,
):
    if stop is not None and stop.is_set():
        raise ConnectionAbortedError("mqtt: cancelled before TLS handshake")
    sni_host = format_connect_host(host) or host
    raw.settimeout(timeout)
    try:
        return mqtt_tls_context(ca_file=ca_file, insecure=insecure).wrap_socket(
            raw, server_hostname=sni_host
        )
    except (socket.timeout, TimeoutError) as exc:
        raise TimeoutError(
            f"mqtt: TLS handshake with {format_url_host(sni_host)} did not finish within {timeout:g}s"
        ) from exc


def open_connection(
    *,
    creds: tuple[str, str] | None,
    host: object = None,
    port: object = None,
    timeout: object = None,
    tls: bool = True,
    sock=None,
    ca_file: str | Path | None = None,
    insecure: bool | None = None,
    stop: threading.Event | None = None,
    on_socket=None,
):
    """Connected socket, or raise before create_connection when creds/gate fail."""
    if creds is None:
        raise MissingCreds()
    if stop is not None and stop.is_set():
        raise ConnectionAbortedError("mqtt: cancelled before connect")
    budget = mqtt_timeout(timeout)
    if sock is not None:
        sock.settimeout(budget)
        if on_socket is not None:
            on_socket(sock)
        return sock, False
    target = connect_target(host, port)
    connect_host = format_connect_host(target[0])
    dial_t = min(budget, 15.0)
    dial_addr = (connect_host, target[1])
    if _needs_lookup(connect_host):
        infos, left = resolve_host_bounded(
            connect_host,
            target[1],
            dial_t,
            stop=stop,
            prefix="mqtt",
            shown=f"{format_url_host(connect_host)}:{target[1]}",
        )
        sockaddr = infos[0][4]
        dial_addr = (sockaddr[0], sockaddr[1])
        dial_t = left
    if stop is not None and stop.is_set():
        raise ConnectionAbortedError("mqtt: cancelled before connect")
    raw = socket.create_connection(dial_addr, dial_t)
    if on_socket is not None and not on_socket(raw):
        _close_quietly(raw)
        raise ConnectionAbortedError("mqtt: cancelled during connect")
    try:
        tcp_splice.tune_socket(raw, keepalive=True, nodelay=True)
        if not tls:
            raw.settimeout(budget)
            return raw, True
        ss = _mqtt_handshake(
            raw,
            connect_host,
            dial_t,
            ca_file=ca_file,
            insecure=insecure,
            stop=stop,
        )
        if on_socket is not None and not on_socket(ss):
            _close_quietly(ss)
            raise ConnectionAbortedError("mqtt: cancelled during TLS handshake")
        ss.settimeout(budget)
        return ss, True
    except BaseException:
        _close_quietly(raw)
        raise


def _json_bytes(obj: dict) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _encode_topic_frames(topics: tuple[str, ...], msg: dict) -> bytes:
    raw = _json_bytes(msg)
    if len(topics) == 1:
        return encode_publish(topics[0], raw)
    return b"".join(encode_publish(topic, raw) for topic in topics)


def _publish_messages(sock, topics: tuple[str, ...], messages: tuple[dict, ...]) -> None:
    if not topics or not messages:
        return
    if len(messages) == 1:
        sock.sendall(_encode_topic_frames(topics, messages[0]))
        return
    sock.sendall(b"".join(_encode_topic_frames(topics, msg) for msg in messages))


def _parse_incoming_method_magic(payload: bytes) -> tuple[str, int | None]:
    """Extract `(method, magic)` from incoming MQTT RPC JSON payload."""
    try:
        obj = json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return "", None
    if not isinstance(obj, dict):
        return "", None
    method = obj.get("method")
    method_s = method if isinstance(method, str) and method else ""
    if method_s and method_s != _TOPO_INFO_REQUEST:
        return method_s, None
    inner = obj.get("payload")
    inner_obj: dict | None = None
    if isinstance(inner, str):
        try:
            dec = json.loads(inner)
        except (ValueError, RecursionError):
            dec = None
        if isinstance(dec, dict):
            inner_obj = dec
    elif isinstance(inner, dict):
        inner_obj = inner
    if inner_obj is not None:
        if not method_s and isinstance(inner_obj.get("method"), str):
            method_s = inner_obj["method"]
        magic = inner_obj.get("magic")
        magic_i = None if (isinstance(magic, bool) or not isinstance(magic, int)) else magic
        return method_s, magic_i
    return method_s, None


def _publish_topo_info_response(
    sock,
    topics: tuple[str, ...],
    identity: NetapiIdentity,
    *,
    router_name: str = "",
    magic: int | None = None,
) -> None:
    msg = topo_info_response_message(
        identity, magic=magic, router_name=router_name
    )
    if msg is None:
        log(
            "topo_info_request skipped: "
            f"{CAP_LAN_MAC_ENV} missing or invalid"
        )
        return
    _publish_messages(sock, topics, (msg,))


def _on_incoming_publish(
    sock,
    packet: bytes,
    topics: tuple[str, ...],
    identity: NetapiIdentity,
    *,
    router_name: str = "",
    re_topic: str = "",
    quire_frame: bytes | None = None,
) -> None:
    try:
        topic, payload = parse_publish(packet)
    except (ValueError, UnicodeDecodeError, struct.error):
        return
    if ((packet[0] >> 1) & 0x03) == 1:
        # Payload starts immediately after the 2-byte QoS-1 packet id; slice end back by len(payload)+2.
        pid_off = len(packet) - len(payload) - 2
        if pid_off >= 4:
            sock.sendall(encode_puback(_U16.unpack_from(packet, pid_off)[0]))
    target_re = re_topic or re_identity_topic(identity)
    if topic != SUBSCRIBE_TOPIC and topic != target_re:
        return
    method, magic = _parse_incoming_method_magic(payload)
    if topic == SUBSCRIBE_TOPIC:
        if method in _QUIRE_METHODS:
            if quire_frame is not None:
                sock.sendall(quire_frame)
            else:
                _publish_messages(sock, topics, (quire_response_message(identity),))
        elif method == _TOPO_INFO_REQUEST:
            _publish_topo_info_response(
                sock, topics, identity, router_name=router_name, magic=magic
            )
        return
    # Parse method only; never log payload or apply wifi/config bodies.
    if method in _IGNORE_RE_METHODS:
        return
    if method == _TOPO_INFO_REQUEST:
        _publish_topo_info_response(
            sock, topics, identity, router_name=router_name, magic=magic
        )


def _recv_available(sock, rbuf: bytearray, *, max_bytes: int = MAX_PACKET * 2) -> None:
    """Drain ready socket bytes into `rbuf` without blocking for incomplete packets."""
    setblocking = getattr(sock, "setblocking", None)
    settimeout = getattr(sock, "settimeout", None)
    if callable(setblocking):
        setblocking(False)
    try:
        while len(rbuf) < max_bytes:
            try:
                chunk = sock.recv(8192)
            except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
                return
            if not chunk:
                raise ConnectionError("EOF" if not rbuf else "mqtt: truncated packet")
            rbuf.extend(chunk)
    finally:
        if callable(settimeout):
            try:
                settimeout(POLL_S)
            except OSError:
                pass


def run_session(
    sock,
    creds: tuple[str, str],
    identity: NetapiIdentity,
    stop: threading.Event,
    *,
    once: bool = False,
    cap_mac: str = "",
    cap_host: str = "",
    sn: str | None = None,
    bound: bool | None = None,
    did: object | None = None,
    router_name: str | None = None,
) -> int:
    """CONNECT / SUBSCRIBE / PUBLISH, then idle until `stop` unless `once`."""
    if stop.is_set():
        return 0
    username, password = creds
    client_id = client_id_from_mac(identity.wanmac)
    rbuf = bytearray()
    hs_deadline = time.monotonic() + min(DEFAULT_TIMEOUT, 30.0)
    hs_unbind = wake_loop.bind_stop_wake(
        stop, lambda: _shutdown_close_quietly(sock), name="mqtt-handshake-abort"
    )

    def _hs_timeout() -> float:
        rem = hs_deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("mqtt: handshake deadline exceeded")
        return rem

    deferred_publishes: list[bytes] = []

    def _read_suback(expected_id: int) -> None:
        while not stop.is_set():
            pkt = read_packet(sock, buf=rbuf, timeout=_hs_timeout())
            if pkt is None:
                raise RuntimeError("mqtt: no SUBACK")
            if (pkt[0] & 0xF0) == PUBLISH:
                if len(deferred_publishes) < 64:
                    deferred_publishes.append(pkt)
                continue
            if parse_suback(pkt) == expected_id:
                return

    re_topic = re_identity_topic(identity)
    try:
        sock.sendall(encode_connect(client_id, username, password))
        if stop.is_set():
            return 0
        connack = read_packet(sock, buf=rbuf, timeout=_hs_timeout())
        if stop.is_set():
            return 0
        if connack is None:
            raise RuntimeError("mqtt: no CONNACK")
        code = parse_connack(connack)
        # 0 = MQTT 3.1.1 accepted; 6 = Xiaomi WHC :8883 accepted after auth_check. 1-5 stay fatal.
        if code not in (0, 6):
            raise ConnackError(code)
        sock.sendall(encode_subscribe(1, SUBSCRIBE_TOPIC))
        _read_suback(1)
        if stop.is_set():
            return 0
        sock.sendall(encode_subscribe(SUBSCRIBE_RE_PACKET_ID, re_topic))
        _read_suback(SUBSCRIBE_RE_PACKET_ID)
    except OSError:
        if stop.is_set():
            return 0
        raise
    finally:
        hs_unbind()
    if stop.is_set():
        return 0
    topics = publish_topics(cap_host=cap_host, cap_mac=cap_mac)
    if sn is None:
        disk_doc = _dinfo_dict()
        sn = _sn_from_dinfo(disk_doc)
        if bound is None:
            bound = disk_doc.get("bound") is True
        if did is None:
            did = report_did(disk_doc.get("did"))
        if router_name is None:
            router_name = _router_name_from_dinfo(disk_doc)
    else:
        if bound is None:
            bound = False
        if did is None:
            did = ""
        if router_name is None:
            router_name = ""
    quire_frame = _encode_topic_frames(topics, quire_response_message(identity))
    desc_frame = _encode_topic_frames(
        topics, description_message(identity, sn=sn, bound=bound, did=did)
    )
    ping_frame = encode_pingreq()
    if topics:
        sock.sendall(quire_frame + desc_frame)
    for dpkt in deferred_publishes:
        _on_incoming_publish(
            sock,
            dpkt,
            topics,
            identity,
            router_name=router_name,
            re_topic=re_topic,
            quire_frame=quire_frame,
        )
    if not once:
        log(f"connected client_id={client_id} topics={','.join(topics)}")
    if once or stop.is_set():
        _try_disconnect(sock)
        return 0
    sock.settimeout(POLL_S)
    last_ping = time.monotonic()
    last_desc = last_ping
    ping_sent_at: float | None = None
    sel = None
    wake = getattr(_WAKE_TLS, "wake", None)
    own_wake = None
    own_unbind = None
    wr = wake.r if wake is not None else None
    if tcp_splice.usable_fileno(sock):
        cand = selectors.DefaultSelector()
        try:
            cand.register(sock, selectors.EVENT_READ)
        except (OSError, ValueError):
            try:
                cand.close()
            except (OSError, ValueError):
                pass
        else:
            sel = cand
            if wake is None:
                own_wake = wake_loop.WakePipe()
                own_unbind = wake_loop.bind_stop_wake(stop, own_wake.poke, name="mqtt-session-stop")
                wake = own_wake
                wr = own_wake.r
            if wr is not None:
                try:
                    sel.register(wr, selectors.EVENT_READ)
                except (OSError, ValueError):
                    wr = None
    pending_fn = getattr(sock, "pending", None)

    def _dispatch_packet(pkt: bytes) -> bool:
        """Handle one packet; return True on socket send error."""
        nonlocal ping_sent_at
        ping_sent_at = None
        if (pkt[0] & 0xF0) == PUBLISH:
            try:
                _on_incoming_publish(
                    sock,
                    pkt,
                    topics,
                    identity,
                    router_name=router_name,
                    re_topic=re_topic,
                    quire_frame=quire_frame,
                )
            except OSError:
                return True
        return False

    def _drain_rbuf() -> bool:
        """Parse all complete packets in `rbuf`; return True on error."""
        while not stop.is_set():
            try:
                pkt = mqtt_wire.pop_buffered_packet(rbuf, max_packet=MAX_PACKET)
            except (OSError, ValueError) as exc:
                log(f"mqtt recv {type(exc).__name__}: {exc}")
                return True
            if pkt is None:
                return False
            if _dispatch_packet(pkt):
                return True
        return False

    try:
        while not stop.is_set():
            if rbuf and (_drain_rbuf() or stop.is_set()):
                break
            sock_ready = True
            if sel is not None:
                ssl_pending = pending_fn() if callable(pending_fn) else 0
                if not ssl_pending:
                    now_sel = time.monotonic()
                    next_due = min(
                        last_desc + DESCRIPTION_INTERVAL_S,
                        last_ping + PING_INTERVAL_S,
                        (ping_sent_at + 15.0) if ping_sent_at is not None else float("inf"),
                    )
                    wait_for = max(0.05, next_due - now_sel)
                    if wr is None:
                        wait_for = min(POLL_S, wait_for)
                    sock_ready = False
                    try:
                        events = sel.select(timeout=wait_for)
                    except (OSError, ValueError):
                        break
                    for key, _mask in events:
                        if wr is not None and key.fileobj is wr:
                            if wake is not None:
                                wake.drain()
                        else:
                            sock_ready = True
                    if stop.is_set():
                        break
            if sock_ready:
                sock_err = False
                if sel is not None:
                    try:
                        _recv_available(sock, rbuf)
                    except (OSError, ValueError, TimeoutError) as exc:
                        log(f"mqtt recv {type(exc).__name__}: {exc}")
                        break
                    sock_err = _drain_rbuf()
                else:
                    try:
                        pkt = read_packet(sock, idle=True, buf=rbuf)
                    except (OSError, ValueError, TimeoutError) as exc:
                        log(f"mqtt recv {type(exc).__name__}: {exc}")
                        break
                    if pkt is not None:
                        sock_err = _dispatch_packet(pkt) or _drain_rbuf()
                if sock_err or stop.is_set():
                    break
            now = time.monotonic()
            if ping_sent_at is not None and (now - ping_sent_at) >= 15.0:
                log("mqtt PINGRESP timeout; reconnecting")
                break
            if now - last_desc >= DESCRIPTION_INTERVAL_S:
                try:
                    if desc_frame:
                        sock.sendall(desc_frame)
                except OSError:
                    break
                last_desc = now
            if now - last_ping >= PING_INTERVAL_S:
                try:
                    sock.sendall(ping_frame)
                except OSError:
                    break
                last_ping = now
                if ping_sent_at is None:
                    ping_sent_at = now
    finally:
        if own_unbind is not None:
            own_unbind()
        if sel is not None:
            for obj in (sock, wr):
                if obj is not None:
                    try:
                        sel.unregister(obj)
                    except (OSError, ValueError, KeyError):
                        pass
            try:
                sel.close()
            except (OSError, ValueError):
                pass
        if own_wake is not None:
            own_wake.close()
    _try_disconnect(sock)
    return 0


def _try_disconnect(sock) -> None:
    try:
        sock.settimeout(1.0)
        sock.sendall(encode_disconnect())
    except OSError:
        pass


def serve_in_thread(
    stop: threading.Event,
    creds: tuple[str, str],
    *,
    host: object = None,
    port: object = None,
    ca_file: str | Path | None = None,
    insecure: bool | None = None,
) -> None:
    """Background MQTT; redial until `stop`. Never logs the password.

    Redials automatically across dropped sessions until `stop` so CAP:8883
    retains this RE in topo_graph. Missing creds exit once. `stop` wakes the
    backoff wait and aborts any active socket/handshake immediately.
    """
    failures = 0
    wake = wake_loop.WakePipe()
    slot = _SocketSlot()

    def _on_stop() -> None:
        slot.close_now()
        wake.poke()

    unbind_stop = wake_loop.bind_stop_wake(stop, _on_stop, name="mqtt-whc-stop")
    _WAKE_TLS.wake = wake
    cap_host = format_topic_host(host) if host is not None else ""
    try:
        while not stop.is_set():
            sock = None
            owned = False
            started_at = time.monotonic()
            slot = _SocketSlot()
            try:
                open_kw: dict = {
                    "creds": creds,
                    "host": host,
                    "port": port,
                    "ca_file": ca_file,
                    "insecure": insecure,
                    "stop": stop,
                    "on_socket": slot.set,
                }
                sock, owned = open_connection(**open_kw)
                run_session(sock, creds, load_identity(), stop, cap_host=cap_host)
                if (time.monotonic() - started_at) >= 15.0:
                    failures = 0
                else:
                    failures += 1
            except MissingCreds:
                log(_CREDS_HELP)
                return
            except ConnackError as exc:
                failures += 1
                log(f"CONNACK return code {exc.code}")
            except Exception as exc:
                if stop.is_set():
                    return
                if (time.monotonic() - started_at) >= 15.0:
                    failures = 1
                else:
                    failures += 1
                log(f"{type(exc).__name__}: {exc}")
            finally:
                slot.clear(sock)
                if owned:
                    _close_quietly(sock)
            if stop.is_set():
                return
            base_backoff = mqtt_reconnect_s()
            if base_backoff <= 0.0:
                backoff = 1.0 if failures > 1 else 0.0
            else:
                backoff = min(MAX_RECONNECT_S, base_backoff * (2 ** min(4, max(0, failures - 1))))
            log(f"session ended; redial in {backoff:.0f}s")
            if stop.wait(backoff):
                return
    finally:
        slot.close_now()
        unbind_stop()
        _WAKE_TLS.wake = None
        wake.close()


def start_mqtt_thread(
    stop: threading.Event,
    *,
    host: object = None,
    port: object = None,
    ca_file: str | Path | None = None,
    insecure: bool | None = None,
) -> threading.Thread | None:
    """Daemon thread if creds exist; otherwise log tbus-only and return None."""
    creds = load_creds()
    if creds is None:
        log(
            "no MQTT creds ("
            f"{CRED_ENV_USER}/{CRED_ENV_SECRET} or handshake "
            f"{CRED_PROFILE_USER}/{CRED_PROFILE_SECRET}); "
            "tbus-only mode, CAP topo may omit this box"
        )
        return None
    t = threading.Thread(
        target=serve_in_thread,
        args=(stop, creds),
        kwargs={
            "host": host,
            "port": port,
            "ca_file": ca_file,
            "insecure": insecure,
        },
        daemon=True,
        name="mqtt-whc",
    )
    t.start()
    return t


def _mqtt_port_arg(value: str) -> int:
    parsed = safe_port(value)
    if not parsed:
        text = str("" if value is None else value).strip()
        shown = ascii(text[:64]) + ("..." if len(text) > 64 else "")
        raise argparse.ArgumentTypeError(f"invalid port {shown} (expected 1-65535)")
    return parsed


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="mqtt_whc",
        description=(
            "WHC MQTT 3.1.1 TLS client to production.host:8883 "
            "(not 18883). Creds from "
            f"{CRED_ENV_USER}/{CRED_ENV_SECRET} or handshake "
            f"{CRED_PROFILE_USER}/{CRED_PROFILE_SECRET}. "
            "Gated by lan_plane.cab_meshd_join. TLS verifies certificate and "
            f"hostname by default (override CA with --ca-file/{MQTT_CA_FILE_ENV}; "
            f"insecure opt-in via --insecure/{MQTT_TLS_INSECURE_ENV}=1)."
        ),
    )
    p.add_argument(
        "--host",
        default=None,
        help="CAP MQTT host: bare hostname, IPv4, or IPv6 literal (default: production.host)",
    )
    p.add_argument(
        "--port",
        type=_mqtt_port_arg,
        default=None,
        help=f"CAP MQTT TCP port 1-65535 (default: {WHC_MQTT_PORT})",
    )
    p.add_argument(
        "--ca-file",
        default=None,
        help=f"custom CA certificate bundle path (default: env {MQTT_CA_FILE_ENV} or system trust store)",
    )
    p.add_argument(
        "--insecure",
        action="store_true",
        default=None,
        help=f"disable TLS cert and hostname verification (insecure; logs warning; or {MQTT_TLS_INSECURE_ENV}=1)",
    )
    try:
        # None uses sys.argv; callers like meshctl pass [] to avoid re-parsing parent args.
        parsed = p.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        return int(code) if isinstance(code, int) else 1

    creds = load_creds()
    if creds is None:
        log(_CREDS_HELP)
        return 2

    stop = wake_loop.WakeableEvent()
    install_signal_handlers(stop)
    slot = _SocketSlot()
    unbind_stop = wake_loop.bind_stop_wake(stop, slot.close_now, name="mqtt-main-stop")
    # Share stop with MQTT session; lazy import avoids circular import with tbus_apinfo.
    from mesh.tbus_apinfo import start_apinfo_thread

    apinfo_thread = start_apinfo_thread(stop, host=parsed.host)
    sock = None
    owned = False
    open_kw: dict = {"creds": creds, "stop": stop, "on_socket": slot.set}
    if parsed.host is not None:
        open_kw["host"] = parsed.host
    if parsed.port is not None:
        open_kw["port"] = parsed.port
    if parsed.ca_file is not None:
        open_kw["ca_file"] = parsed.ca_file
    if parsed.insecure:
        open_kw["insecure"] = True
    try:
        sock, owned = open_connection(**open_kw)
        session_kw: dict = {}
        if parsed.host is not None:
            session_kw["cap_host"] = format_topic_host(parsed.host)
        return run_session(sock, creds, load_identity(), stop, **session_kw)
    except MissingCreds:
        log(_CREDS_HELP)
        return 2
    except ConnackError as exc:
        log(f"CONNACK return code {exc.code}")
        return 3
    except (RuntimeError, OSError, TimeoutError, ValueError) as exc:
        if stop.is_set():
            return 0
        log(f"{type(exc).__name__}: {exc}")
        return 2
    except KeyboardInterrupt:
        stop.set()
        return 0
    finally:
        stop.set()
        slot.close_now()
        unbind_stop()
        if owned:
            _close_quietly(sock)
        if apinfo_thread is not None and apinfo_thread is not threading.current_thread():
            join_fn = getattr(apinfo_thread, "join", None)
            if callable(join_fn):
                join_fn(timeout=2.0)


if __name__ == "__main__":
    raise SystemExit(main())
