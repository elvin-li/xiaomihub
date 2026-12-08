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

TLS is the same unauthenticated `CERT_NONE` / `@SECLEVEL=0` context as
cab_meshd (`mesh.backends.xiaomi_cab.tls_context`): encrypted, peer not
verified. Port is 8883, not `production.cab_meshd_port` and not 18883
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
import hashlib
import json
import math
import os
import re
import selectors
import signal
import socket
import struct
import sys
import threading
import time
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
for _p in (str(_ROOT), str(_ROOT / "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from wire import mqtt as mqtt_wire  # noqa: E402
import safeio  # noqa: E402
from net import tcp_splice, wake_loop  # noqa: E402

_WAKE_TLS = threading.local()

from mesh.backends.xiaomi_cab import (  # noqa: E402
    JOIN_GATE,
    CabHandshakeProfile,
    canonicalize_mac,
    handshake_profile_path,
    offline_mode,
    offline_reason,
    safe_host,
    safe_port,
    safe_timeout,
    shown_host,
    shown_port,
    tls_context,
)
from hubconf import get as _hub_get  # noqa: E402
from identity_store import is_production_did  # noqa: E402
from loglimit import write_line  # noqa: E402
import lanplane  # noqa: E402

from mesh.tbus_netapi import (  # noqa: E402
    FALLBACK_MAC,
    NetapiIdentity,
    is_loopback_bind,
    load_identity,
)

WHC_MQTT_PORT = 8883
DEFAULT_HOST = "192.168.1.202"
KEEPALIVE_S = 60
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
_DINFO_PATH = Path(__file__).resolve().parents[1] / "identity" / "current" / "dinfo.json"
_DEFAULT_DINFO_PATH = _DINFO_PATH
_DINFO_MAX_BYTES = 1 << 20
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
CAP_LAN_MAC_ENV = "XH_CAP_LAN_MAC"
_TOPO_INFO_REQUEST = "topo_info_request"
_ROUTER_NAME_PLAIN = "rd08_minet_0206"
_SSID_PLAIN = "Wireless"
_DEFAULT_ETH_LINK_RATE = "10000"
# A sysfs `speed` is an integer in Mbps, so a handful of digits. The bound is on
# the read and not on stat(): a sysfs entry is S_ISREG, reports st_size 0 and
# still yields content, which is the case that makes a stat-then-read wrong.
_ETH_SPEED_MAX = 32

CONNECT = 0x10
CONNACK = 0x20
PUBLISH = 0x30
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


def mqtt_reconnect_s(value: object = None) -> float:
    """Backoff before a dropped WHC MQTT session is redialled.

    Official REs stay on CAP:8883 for the life of the node, so dropped sessions
    redial after this backoff. Env `XH_MQTT_RECONNECT_S` (0–60, default 5).
    """
    if value is None:
        raw = os.environ.get(_RECONNECT_ENV, DEFAULT_RECONNECT_S)
    else:
        raw = value
    try:
        seconds = float(raw)
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_RECONNECT_S
    if not math.isfinite(seconds):
        return DEFAULT_RECONNECT_S
    if seconds < MIN_RECONNECT_S:
        return MIN_RECONNECT_S
    if seconds > MAX_RECONNECT_S:
        return MAX_RECONNECT_S
    return seconds


def client_id_from_mac(mac: str) -> str:
    """`xq_re_` + lowercase wanmac with colons stripped."""
    key = canonicalize_mac(mac) or FALLBACK_MAC
    return CLIENT_ID_PREFIX + key.replace(":", "")


def _cap_host(cap_host: str = "") -> str:
    host = (cap_host or "").strip()
    if host:
        return host
    raw = _hub_get("production.host", DEFAULT_HOST)
    host = str(raw or DEFAULT_HOST).strip()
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
    return f"RE/{identity.ip}"


def _dumps_inner(obj: dict) -> str:
    return json.dumps(obj, separators=(", ", ": "), ensure_ascii=True)


def quire_response_message(identity: NetapiIdentity) -> dict:
    return {
        "method": "quire_response",
        "payload": _dumps_inner(identity.quire_table()),
    }


def _dinfo_dict(path: Path | None = None) -> dict:
    """dinfo.json object, or {}. Never logs field values."""
    if path is not None:
        target = path
    elif _DINFO_PATH != _DEFAULT_DINFO_PATH:
        target = _DINFO_PATH
    else:
        env_id = (os.environ.get("IDENTITY_DIR") or "").strip()
        target = (Path(env_id) / "dinfo.json") if env_id else _DINFO_PATH
    data = safeio.read_json_capped(target, max_bytes=_DINFO_MAX_BYTES)
    return data if isinstance(data, dict) else {}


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


def load_optional_router_name(path: Path | None = None) -> str:
    """ASCII `routername` from dinfo.json, or "". Never logs."""
    return _router_name_from_dinfo(_dinfo_dict(path))


def load_optional_dinfo(path: Path | None = None) -> tuple[str, bool, str]:
    """Read `(sn, bound, did)` in one capped `dinfo.json` read. Never logs."""
    doc = _dinfo_dict(path)
    return _sn_from_dinfo(doc), (doc.get("bound") is True), report_did(doc.get("did"))


def _local_hex(identity: NetapiIdentity, tag: str, n: int) -> str:
    material = f"{identity.wanmac}{identity.ip}{tag}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:n]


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


_IFACE_RE = re.compile(r"^[A-Za-z0-9._-]{1,15}$")
_ETH_SPEED_CACHE: tuple[str, float, str] = ("", -999.0, "")


def _read_eth_speed() -> str:
    """Read LAN port speed in Mbps from sysfs (cached 60s), or fall back to 10G."""
    global _ETH_SPEED_CACHE
    iface = os.environ.get("XH_ETH_SPEED_IFACE", "eth0")
    if not iface or iface in (".", "..") or not _IFACE_RE.fullmatch(iface):
        return _DEFAULT_ETH_LINK_RATE
    sysfs = Path(f"/sys/class/net/{iface}/speed")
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
    ssid_b64 = _b64_ascii(_SSID_PLAIN)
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
        "ssid_2g": ssid_b64,
        "width_2g": empty,
        "channel_2g": CHAN_2G,
        "nss_2g": 0,
        "phymode_2g": empty,
        "bssid_5g": lan_mac,
        "ssid_5g": ssid_b64,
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
    return mqtt_wire.encode_remaining_length(length, max_len=268435455)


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
    return mqtt_wire.build_publish(topic, payload, retain=False)


def parse_publish(packet: bytes) -> tuple[str, bytes]:
    """``(topic, payload)`` for a PUBLISH packet (QoS 0/1/2)."""
    return mqtt_wire.parse_publish(packet, max_packet=MAX_PACKET)


def encode_pingreq() -> bytes:
    return mqtt_wire.encode_pingreq()


def encode_disconnect() -> bytes:
    return mqtt_wire.encode_disconnect()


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
    if remaining < 3 or len(packet) < hlen + 3:
        raise RuntimeError("mqtt: short SUBACK")
    return struct.unpack("!H", packet[hlen : hlen + 2])[0]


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


def _mqtt_handshake(raw, host: str, timeout: float):
    raw.settimeout(timeout)
    try:
        return tls_context().wrap_socket(raw, server_hostname=host)
    except (socket.timeout, TimeoutError) as exc:
        raise TimeoutError(
            f"mqtt: TLS handshake with {host} did not finish within {timeout:g}s"
        ) from exc


def open_connection(
    *,
    creds: tuple[str, str] | None,
    host: object = None,
    port: object = None,
    timeout: object = None,
    tls: bool = True,
    sock=None,
):
    """Connected socket, or raise before create_connection when creds/gate fail."""
    if creds is None:
        raise MissingCreds()
    budget = mqtt_timeout(timeout)
    if sock is not None:
        sock.settimeout(budget)
        return sock, False
    target = connect_target(host, port)
    dial_t = min(budget, 15.0)
    raw = socket.create_connection(target, dial_t)
    tcp_splice.tune_socket(raw, keepalive=True, nodelay=True)
    if not tls:
        raw.settimeout(budget)
        return raw, True
    try:
        ss = _mqtt_handshake(raw, target[0], dial_t)
    except Exception:
        try:
            raw.close()
        except OSError:
            pass
        raise
    ss.settimeout(budget)
    return ss, True


def _json_bytes(obj: dict) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _publish_messages(sock, topics: tuple[str, ...], messages: tuple[dict, ...]) -> None:
    frames: list[bytes] = []
    for msg in messages:
        raw = _json_bytes(msg)
        for topic in topics:
            frames.append(encode_publish(topic, raw))
    if frames:
        sock.sendall(b"".join(frames))


def _parse_incoming_method_magic(payload: bytes) -> tuple[str, int | None]:
    """Single JSON parse extracting `(method, magic)` from incoming MQTT RPC payload."""
    try:
        obj = json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return "", None
    if not isinstance(obj, dict):
        return "", None
    method = obj.get("method")
    method_s = method if isinstance(method, str) and method else ""
    inner_obj: dict | None = None
    inner = obj.get("payload")
    if isinstance(inner, str):
        try:
            dec = json.loads(inner)
        except ValueError:
            dec = None
        if isinstance(dec, dict):
            inner_obj = dec
            if not method_s and isinstance(dec.get("method"), str):
                method_s = dec["method"]
    elif isinstance(inner, dict):
        inner_obj = inner
        if not method_s and isinstance(inner.get("method"), str):
            method_s = inner["method"]
    magic = inner_obj.get("magic") if inner_obj is not None else None
    magic_i = None if (isinstance(magic, bool) or not isinstance(magic, int)) else magic
    return method_s, magic_i


def _message_method(payload: bytes) -> str:
    """Top-level (or inner payload-string) `method`. Never logs the bytes."""
    return _parse_incoming_method_magic(payload)[0]


def _request_magic(payload: bytes) -> int | None:
    """`magic` int from request `payload` (object or JSON string). Else None."""
    return _parse_incoming_method_magic(payload)[1]


def _publish_topo_info_response(
    sock,
    topics: tuple[str, ...],
    identity: NetapiIdentity,
    payload: bytes,
    *,
    router_name: str = "",
    magic: int | None = None,
) -> None:
    eff_magic = magic if magic is not None else _request_magic(payload)
    msg = topo_info_response_message(
        identity, magic=eff_magic, router_name=router_name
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
) -> None:
    try:
        topic, payload = parse_publish(packet)
    except (ValueError, UnicodeDecodeError, struct.error):
        return
    method, magic = _parse_incoming_method_magic(payload)
    if topic == SUBSCRIBE_TOPIC:
        if method in _QUIRE_METHODS:
            _publish_messages(sock, topics, (quire_response_message(identity),))
            return
        if method == _TOPO_INFO_REQUEST:
            _publish_topo_info_response(
                sock, topics, identity, payload, router_name=router_name, magic=magic
            )
            return
        return
    if topic == re_identity_topic(identity):
        # Parse method; do not log the payload. Wifi/config bodies are not applied.
        if method in _IGNORE_RE_METHODS:
            return
        if method == _TOPO_INFO_REQUEST:
            _publish_topo_info_response(
                sock, topics, identity, payload, router_name=router_name
            )
            return
        return


def _usable_fileno(sock: object) -> bool:
    try:
        fd = sock.fileno()  # type: ignore[attr-defined]
        return isinstance(fd, int) and fd >= 0
    except (AttributeError, TypeError, ValueError, OSError):
        return False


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
    username, password = creds
    client_id = client_id_from_mac(identity.wanmac)
    rbuf = bytearray()
    sock.sendall(encode_connect(client_id, username, password))
    connack = read_packet(sock, buf=rbuf)
    if connack is None:
        raise RuntimeError("mqtt: no CONNACK")
    code = parse_connack(connack)
    # 0 = MQTT 3.1.1 accepted. 6 = Xiaomi WHC :8883 accepted
    # (`send__connack(..., 6, ...)` after auth_check). 1–5 stay fatal.
    if code not in (0, 6):
        raise ConnackError(code)
    deferred_publishes: list[bytes] = []

    def _read_suback(expected_id: int) -> None:
        while True:
            pkt = read_packet(sock, buf=rbuf)
            if pkt is None:
                raise RuntimeError("mqtt: no SUBACK")
            if (pkt[0] & 0xF0) == PUBLISH:
                if len(deferred_publishes) < 64:
                    deferred_publishes.append(pkt)
                continue
            got_id = parse_suback(pkt)
            if got_id == expected_id:
                return

    sock.sendall(encode_subscribe(1, SUBSCRIBE_TOPIC))
    _read_suback(1)
    sock.sendall(encode_subscribe(SUBSCRIBE_RE_PACKET_ID, re_identity_topic(identity)))
    _read_suback(SUBSCRIBE_RE_PACKET_ID)
    topics = publish_topics(cap_host=cap_host, cap_mac=cap_mac)
    if sn is None or (bound is None and sn is not None):
        disk_doc = _dinfo_dict() if (sn is None or bound is None or did is None or router_name is None) else {}
    else:
        disk_doc = {}
    if sn is None:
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
    desc_msg = description_message(identity, sn=sn, bound=bound, did=did)
    messages = (
        quire_response_message(identity),
        desc_msg,
    )
    _publish_messages(sock, topics, messages)
    for dpkt in deferred_publishes:
        _on_incoming_publish(sock, dpkt, topics, identity, router_name=router_name)
    if not once:
        log(f"connected client_id={client_id} topics={','.join(topics)}")
    if once or stop.is_set():
        _try_disconnect(sock)
        return 0
    sock.settimeout(POLL_S)
    last_ping = time.monotonic()
    last_desc = time.monotonic()
    ping_sent_at: float | None = None
    sel = None
    wake = getattr(_WAKE_TLS, "wake", None)
    wr = wake.r if wake is not None else None
    if _usable_fileno(sock):
        sel = selectors.DefaultSelector()
        sel.register(sock, selectors.EVENT_READ)
        if wr is not None:
            sel.register(wr, selectors.EVENT_READ)
    pending_fn = getattr(sock, "pending", None)
    try:
        while not stop.is_set():
            sock_ready = True
            if sel is not None and not rbuf:
                ssl_pending = pending_fn() if callable(pending_fn) else 0
                if not ssl_pending:
                    now_sel = time.monotonic()
                    next_due = min(
                        last_desc + DESCRIPTION_INTERVAL_S,
                        last_ping + KEEPALIVE_S,
                        (ping_sent_at + 15.0) if ping_sent_at is not None else float("inf"),
                    )
                    wait_for = max(0.05, next_due - now_sel)
                    if wr is None:
                        wait_for = min(POLL_S, wait_for)
                    events = sel.select(timeout=wait_for)
                    sock_ready = False
                    for key, _mask in events:
                        if wr is not None and key.fileobj is wr:
                            if wake is not None:
                                wake.drain()
                        else:
                            sock_ready = True
                    if stop.is_set():
                        break
            pkt = None
            if sock_ready or rbuf:
                try:
                    pkt = read_packet(sock, idle=True, buf=rbuf)
                except (OSError, ValueError, TimeoutError) as exc:
                    log(f"mqtt recv {type(exc).__name__}: {exc}")
                    break
            now = time.monotonic()
            if pkt is not None:
                ping_sent_at = None
                if (pkt[0] & 0xF0) == PUBLISH:
                    try:
                        _on_incoming_publish(
                            sock, pkt, topics, identity, router_name=router_name
                        )
                    except OSError:
                        break
            if ping_sent_at is not None and (now - ping_sent_at) >= 15.0:
                log("mqtt PINGRESP timeout; reconnecting")
                break
            if now - last_desc >= DESCRIPTION_INTERVAL_S:
                try:
                    _publish_messages(
                        sock,
                        topics,
                        (desc_msg,),
                    )
                except OSError:
                    break
                last_desc = now
            if now - last_ping >= KEEPALIVE_S:
                try:
                    sock.sendall(encode_pingreq())
                except OSError:
                    break
                last_ping = now
                if ping_sent_at is None:
                    ping_sent_at = now
    finally:
        if sel is not None:
            try:
                sel.close()
            except Exception:
                pass
    _try_disconnect(sock)
    return 0


def _try_disconnect(sock) -> None:
    try:
        sock.settimeout(1.0)
        sock.sendall(encode_disconnect())
    except OSError:
        pass


def install_signal_handlers(stop: threading.Event) -> None:
    def _escalate(signum: int) -> None:
        try:
            signal.signal(signum, signal.SIG_DFL)
        except (ValueError, OSError):
            pass
        os.kill(os.getpid(), signum)

    def _handler(signum, _frame):
        if stop.is_set():
            _escalate(signum)
            return
        stop.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _handler)
        except (ValueError, OSError):
            pass


def serve_in_thread(stop: threading.Event, creds: tuple[str, str]) -> None:
    """Background MQTT; redial until `stop`. Never logs the password.

    Redials automatically across dropped sessions until `stop` so CAP:8883
    retains this RE in topo_graph. Missing creds exit once. `stop` wakes the
    backoff wait immediately.
    """
    failures = 0
    wake = wake_loop.WakePipe()
    unbind_stop = wake_loop.bind_stop_wake(stop, wake.poke, name="mqtt-whc-stop")
    _WAKE_TLS.wake = wake
    try:
        while not stop.is_set():
            sock = None
            owned = False
            started_at = time.monotonic()
            try:
                sock, owned = open_connection(creds=creds)
                run_session(sock, creds, load_identity(), stop)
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
                if (time.monotonic() - started_at) >= 15.0:
                    failures = 1
                else:
                    failures += 1
                log(f"{type(exc).__name__}: {exc}")
            finally:
                if sock is not None and owned:
                    try:
                        sock.close()
                    except OSError:
                        pass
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
        unbind_stop()
        _WAKE_TLS.wake = None
        wake.close()


def start_mqtt_thread(stop: threading.Event) -> threading.Thread | None:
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
        daemon=True,
        name="mqtt-whc",
    )
    t.start()
    return t


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="mqtt_whc",
        description=(
            "WHC MQTT 3.1.1 TLS client to production.host:8883 "
            "(not 18883). Creds from "
            f"{CRED_ENV_USER}/{CRED_ENV_SECRET} or handshake "
            f"{CRED_PROFILE_USER}/{CRED_PROFILE_SECRET}. "
            "Gated by lan_plane.cab_meshd_join. TLS is CERT_NONE/@SECLEVEL=0 "
            "like cab_meshd."
        ),
    )
    try:
        # None → sys.argv (`python3 -m mesh.mqtt_whc --help`). Callers that
        # already consumed argv (meshctl mqtt) pass [] so we do not re-parse
        # the parent command line.
        p.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        return int(code) if isinstance(code, int) else 1

    creds = load_creds()
    if creds is None:
        log(_CREDS_HELP)
        return 2

    stop = threading.Event()
    install_signal_handlers(stop)
    # Same stop as the MQTT session. Import here so help / missing creds
    # never load tbus_apinfo (circular with this module at import time).
    from mesh.tbus_apinfo import start_apinfo_thread

    start_apinfo_thread(stop)
    sock = None
    owned = False
    try:
        sock, owned = open_connection(creds=creds)
        return run_session(sock, creds, load_identity(), stop)
    except MissingCreds:
        log(_CREDS_HELP)
        return 2
    except ConnackError as exc:
        log(f"CONNACK return code {exc.code}")
        return 3
    except (RuntimeError, OSError, TimeoutError, ValueError) as exc:
        log(f"{type(exc).__name__}: {exc}")
        return 2
    except KeyboardInterrupt:
        stop.set()
        return 0
    finally:
        stop.set()
        if sock is not None and owned:
            try:
                sock.close()
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
