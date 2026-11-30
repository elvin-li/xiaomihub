"""CAP `trafficd` AP report over tbus tcp/784.

Live CAP marks a mesh AP when an RE does
`tbus -h <cap> send trafficd '<blob>'` (ubus INVOKE method `send`,
OBJID 1, peer 1). ATTR_DATA is blobmsg `{id:"trafficd", data:{hw,
description, router_name, hostname, ip, version, device_id,
ap_flags:8, ...}}`.
`router_info_ageing` is ~10s on live CAP, so the report repeats every 3s.

stdlib only. Never logs sn, wifi passwords, mqtt secrets, or hmac.
Non-loopback CAP:784 requires `lan_plane.cab_meshd_join` like mqtt_whc.
"""
from __future__ import annotations

import json
import math
import os
import socket
import sys
import threading
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
for _p in (str(_ROOT), str(_ROOT / "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from mesh.backends.tbus_ubus import (  # noqa: E402
    MSG_HELLO,
    MSG_INVOKE,
    UBUS_ATTR_DATA,
    UBUS_ATTR_METHOD,
    UBUS_ATTR_OBJID,
    encode_blob_attr,
    encode_blob_string,
    encode_blob_u32,
    encode_blobmsg_string,
    encode_blobmsg_table,
    encode_blobmsg_u32,
    encode_msg,
    read_message,
)
from mesh.backends.xiaomi_cab import (  # noqa: E402
    JOIN_GATE,
    offline_mode,
    offline_reason,
    safe_host,
    safe_port,
    safe_timeout,
    shown_host,
    shown_port,
)
from hubconf import get as _hub_get  # noqa: E402
from identity_store import is_production_did  # noqa: E402
import lanplane  # noqa: E402

from mesh.mqtt_whc import (  # noqa: E402
    CHANNEL,
    HARDWARE,
    VERSION,
    _ROUTER_NAME_PLAIN,
    _dinfo_dict,
    load_optional_bound,
    load_optional_sn,
)
from mesh.tbus_netapi import (  # noqa: E402
    DEFAULT_PORT,
    NetapiIdentity,
    is_loopback_bind,
    load_identity,
)

TBUS_PORT = DEFAULT_PORT
DEFAULT_HOST = "192.168.1.202"
DEFAULT_TIMEOUT = 10.0
DEFAULT_PERIOD_S = 3.0
MIN_PERIOD_S = 1.0
MAX_PERIOD_S = 60.0
_PERIOD_ENV = "XH_TBUS_APINFO_S"

AP_FLAGS = 8
TRAFFICD_ID = "trafficd"
SEND_METHOD = "send"
TRAFFICD_OBJID = 1
TRAFFICD_PEER = 1
TRAFFICD_SEQ = 1
SSID = "Wireless"
COLOR = 100
BIND_STATUS = 1
ROUTER_NAME = _ROUTER_NAME_PLAIN
# luci list `name` (RP03 is MiWiFi-RP03-AF42). Suffix matches ROUTER_NAME.
HOSTNAME = "MiWiFi-RD08-0206"


def log(msg: str) -> None:
    sys.stderr.write(f"[tbus-apinfo] {msg}\n")
    sys.stderr.flush()


def apinfo_timeout(value: object = None) -> float:
    return safe_timeout(DEFAULT_TIMEOUT if value is None else value)


def apinfo_period(value: object = None) -> float:
    """Repeat interval in [1, 60] seconds. Default 3. Env `XH_TBUS_APINFO_S`."""
    if value is None:
        raw = os.environ.get(_PERIOD_ENV, DEFAULT_PERIOD_S)
    else:
        raw = value
    try:
        seconds = float(raw)
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_PERIOD_S
    if not math.isfinite(seconds):
        return DEFAULT_PERIOD_S
    if seconds < MIN_PERIOD_S:
        return MIN_PERIOD_S
    if seconds > MAX_PERIOD_S:
        return MAX_PERIOD_S
    return seconds


def hw_mac(identity: NetapiIdentity) -> str:
    return (identity.wanmac or "").upper()


_DID_MAX_DIGITS = 20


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


def description_json(
    identity: NetapiIdentity,
    *,
    sn: str = "",
    bound: bool = False,
    did: object = "",
) -> str:
    """JSON *string* for blobmsg `description`. Never logs `sn` or `did`."""
    hw = hw_mac(identity)
    body: dict = {
        "bind_status": BIND_STATUS,
        "ssid": SSID,
        "color": COLOR,
        "bssid1": hw,
        "bssid2": hw,
        "locale": identity.locale,
        "bind_record": 2 if bound else 1,
        "channel": CHANNEL,
        "hardware": HARDWARE,
    }
    if sn:
        body["sn"] = sn
    body["ip"] = identity.ip
    # Spare identity DID for App association. Production DID is never added.
    reported = report_did(did)
    if reported:
        body["did"] = int(reported)
    return json.dumps(body, separators=(",", ":"), ensure_ascii=True)


def encode_trafficd_invoke(
    identity: NetapiIdentity,
    *,
    sn: str = "",
    bound: bool = False,
    did: object = "",
) -> bytes:
    """MSG_INVOKE seq 1 peer 1: method `send`, id `trafficd`, ap_flags 8."""
    hw = hw_mac(identity)
    data_inner = (
        encode_blobmsg_string("hw", hw)
        + encode_blobmsg_string(
            "description",
            description_json(identity, sn=sn, bound=bound, did=did),
        )
        + encode_blobmsg_string("router_name", ROUTER_NAME)
        + encode_blobmsg_string("hostname", HOSTNAME)
        + encode_blobmsg_string("ip", identity.ip)
        + encode_blobmsg_string("version", VERSION)
        + encode_blobmsg_string("device_id", identity.devid)
        + encode_blobmsg_u32("ap_flags", AP_FLAGS)
    )
    attrs = encode_blobmsg_string("id", TRAFFICD_ID) + encode_blobmsg_table(
        "data", data_inner
    )
    inner = (
        encode_blob_u32(UBUS_ATTR_OBJID, TRAFFICD_OBJID)
        + encode_blob_string(UBUS_ATTR_METHOD, SEND_METHOD)
        + encode_blob_attr(UBUS_ATTR_DATA, attrs)
    )
    return encode_msg(MSG_INVOKE, TRAFFICD_SEQ, TRAFFICD_PEER, inner)


def connect_target(host: object = None, port: object = None) -> tuple[str, int]:
    """`(host, port)` this process may dial, or raise without opening a socket.

    Default production.host:784. Non-loopback is refused unless the
    cab_meshd_join gate is open and the offline floor is off.
    """
    if host is None:
        raw_host = _hub_get("production.host", DEFAULT_HOST)
        if raw_host is None or str(raw_host).strip() == "":
            raw_host = DEFAULT_HOST
    else:
        raw_host = host
    parsed_host = safe_host(raw_host)
    if not parsed_host:
        raise RuntimeError(
            f"tbus apinfo: {shown_host(raw_host)} is not a bare hostname or IP"
        )

    if port is None:
        parsed_port = TBUS_PORT
    else:
        parsed_port = safe_port(port)
        if not parsed_port:
            raise RuntimeError(
                f"tbus apinfo: {shown_port(port)} is not a TCP port in 1-65535"
            )

    if not is_loopback_bind(parsed_host):
        if offline_mode():
            why = offline_reason() or "offline mode is pinned"
            raise RuntimeError(f"tbus apinfo: {why}; refusing non-loopback CAP:784")
        if not lanplane.open_gate(JOIN_GATE):
            why = lanplane.why_closed(JOIN_GATE) or (
                f"lan_plane.{JOIN_GATE} is false in hub.yaml"
            )
            raise RuntimeError(f"tbus apinfo: {why}; refusing non-loopback CAP:784")
    return parsed_host, parsed_port


def open_connection(
    *,
    host: object = None,
    port: object = None,
    timeout: object = None,
    sock=None,
):
    """Connected socket, or raise before create_connection when the gate fails."""
    budget = apinfo_timeout(timeout)
    if sock is not None:
        sock.settimeout(budget)
        return sock, False
    target = connect_target(host, port)
    raw = socket.create_connection(target, budget)
    raw.settimeout(budget)
    return raw, True


def send_once(
    identity: NetapiIdentity,
    *,
    sock=None,
    host: object = None,
    port: object = None,
    timeout: object = None,
    sn: str = "",
    bound: bool = False,
    did: object = "",
) -> None:
    """Wait for the server HELLO, then send one trafficd INVOKE."""
    conn, owned = open_connection(host=host, port=port, timeout=timeout, sock=sock)
    try:
        hello = read_message(conn)
        if hello is None:
            raise RuntimeError("tbus apinfo: no HELLO")
        if hello.type != MSG_HELLO:
            raise RuntimeError("tbus apinfo: expected HELLO")
        conn.sendall(encode_trafficd_invoke(identity, sn=sn, bound=bound, did=did))
    finally:
        if owned:
            try:
                conn.close()
            except OSError:
                pass


def run_loop(
    stop: threading.Event,
    identity: NetapiIdentity,
    *,
    once: bool = False,
    sock=None,
    host: object = None,
    port: object = None,
    timeout: object = None,
    sn: str | None = None,
    period: object = None,
    bound: bool | None = None,
    did: object | None = None,
) -> int:
    """Send trafficd apinfo, then repeat until `stop` unless `once`."""
    if sn is None:
        sn = load_optional_sn()
    if bound is None:
        bound = load_optional_bound()
    if did is None:
        did = load_optional_did()
    interval = apinfo_period(period)
    injected = sock
    while not stop.is_set():
        try:
            send_once(
                identity,
                sock=injected,
                host=host,
                port=port,
                timeout=timeout,
                sn=sn,
                bound=bound,
                did=did,
            )
        except Exception as exc:
            log(f"{type(exc).__name__}: {exc}")
            if once:
                raise
        injected = None
        if once or stop.is_set():
            return 0
        if stop.wait(interval):
            return 0
    return 0


def serve_in_thread(stop: threading.Event) -> None:
    """Background trafficd apinfo; never logs sn or payloads."""
    try:
        run_loop(stop, load_identity())
    except Exception as exc:
        log(f"{type(exc).__name__}: {exc}")


def start_apinfo_thread(stop: threading.Event) -> threading.Thread:
    """Daemon thread that repeats the CAP:784 trafficd report."""
    t = threading.Thread(
        target=serve_in_thread,
        args=(stop,),
        daemon=True,
        name="tbus-apinfo",
    )
    t.start()
    return t
