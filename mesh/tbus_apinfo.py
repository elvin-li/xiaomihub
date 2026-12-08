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
import time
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
    offline_mode,
    safe_timeout,
)
from loglimit import RateLimitedLog, flush_all, write_line  # noqa: E402
from net import tcp_splice  # noqa: E402
import lanplane  # noqa: E402

from mesh.mqtt_whc import (  # noqa: E402
    CHANNEL,
    HARDWARE,
    VERSION,
    _ROUTER_NAME_PLAIN,
    load_optional_did as load_optional_did,
    load_optional_dinfo,
    report_did,
    validate_connect_target,
)
from mesh.tbus_netapi import (  # noqa: E402
    DEFAULT_PORT,
    NetapiIdentity,
    load_identity,
)

TBUS_PORT = DEFAULT_PORT
DEFAULT_HOST = "192.168.1.202"
DEFAULT_TIMEOUT = 4.0
DEFAULT_PERIOD_S = 3.0
_TARGET_CACHE_TTL_S = 15.0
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
# luci list `name` (e.g. MiWiFi-RP03-0004). Suffix matches ROUTER_NAME.
HOSTNAME = "MiWiFi-RD08-0206"


def log(msg: str) -> None:
    write_line(sys.stderr, f"[tbus-apinfo] {msg}\n")


_err_log = RateLimitedLog(log, burst=1, window=600.0)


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
    return validate_connect_target(
        host,
        port,
        default_host=DEFAULT_HOST,
        default_port=TBUS_PORT,
        prefix="tbus apinfo",
        non_loopback_label="CAP:784",
        offline_fn=offline_mode,
        gate_open_fn=lanplane.open_gate,
        gate_why_fn=lanplane.why_closed,
    )


def open_connection(
    *,
    host: object = None,
    port: object = None,
    timeout: object = None,
    sock=None,
    resolved_target: tuple[str, int] | None = None,
):
    """Connected socket, or raise before create_connection when the gate fails."""
    budget = apinfo_timeout(timeout)
    if sock is not None:
        sock.settimeout(budget)
        return sock, False
    target = resolved_target if resolved_target is not None else connect_target(host, port)
    raw = socket.create_connection(target, budget)
    tcp_splice.tune_socket(raw, keepalive=False, nodelay=True)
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
    frame: bytes | None = None,
    resolved_target: tuple[str, int] | None = None,
) -> None:
    """Wait for the server HELLO, then send one trafficd INVOKE."""
    payload = frame if frame is not None else encode_trafficd_invoke(identity, sn=sn, bound=bound, did=did)
    conn, owned = open_connection(
        host=host, port=port, timeout=timeout, sock=sock, resolved_target=resolved_target
    )
    try:
        hello = read_message(conn)
        if hello is None:
            raise RuntimeError("tbus apinfo: no HELLO")
        if hello.type != MSG_HELLO:
            raise RuntimeError("tbus apinfo: expected HELLO")
        conn.sendall(payload)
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
    if sn is None or bound is None or did is None:
        d_sn, d_bound, d_did = load_optional_dinfo()
        if sn is None:
            sn = d_sn
        if bound is None:
            bound = d_bound
        if did is None:
            did = d_did
    interval = apinfo_period(period)
    frame = encode_trafficd_invoke(identity, sn=sn, bound=bound, did=did)
    injected = sock
    failures = 0
    cached_target: tuple[str, int] | None = None
    next_target_at = 0.0
    live_conn = None
    live_target: tuple[str, int] | None = None

    def _close_live() -> None:
        nonlocal live_conn, live_target
        c, live_conn, live_target = live_conn, None, None
        if c is not None:
            try:
                c.close()
            except OSError:
                pass

    try:
        while not stop.is_set():
            wait_s = interval
            try:
                if once or injected is not None:
                    send_once(
                        identity,
                        sock=injected,
                        host=host,
                        port=port,
                        timeout=timeout,
                        sn=sn,
                        bound=bound,
                        did=did,
                        frame=frame,
                    )
                else:
                    now_m = time.monotonic()
                    if cached_target is None or now_m >= next_target_at:
                        cached_target = connect_target(host, port)
                        next_target_at = now_m + _TARGET_CACHE_TTL_S
                    if live_conn is not None and live_target != cached_target:
                        _close_live()
                    if live_conn is None:
                        conn, _owned = open_connection(
                            host=host, port=port, timeout=timeout, resolved_target=cached_target
                        )
                        try:
                            hello = read_message(conn)
                            if hello is None:
                                raise RuntimeError("tbus apinfo: no HELLO")
                            if hello.type != MSG_HELLO:
                                raise RuntimeError("tbus apinfo: expected HELLO")
                            conn.sendall(frame)
                        except BaseException:
                            try:
                                conn.close()
                            except OSError:
                                pass
                            raise
                        live_conn = conn
                        live_target = cached_target
                    else:
                        try:
                            live_conn.setblocking(False)
                            while True:
                                drained = live_conn.recv(4096)
                                if not drained:
                                    raise ConnectionResetError("CAP closed tbus apinfo session")
                        except BlockingIOError:
                            pass
                        finally:
                            if live_conn is not None:
                                live_conn.settimeout(float(timeout) if isinstance(timeout, (int, float)) and timeout > 0 else 5.0)
                        live_conn.sendall(frame)
                if failures >= 3:
                    log(f"CAP:784 succeeds again after {failures} failure(s)")
                failures = 0
            except Exception as exc:
                _close_live()
                failures += 1
                cached_target = None
                if once or not isinstance(exc, (TimeoutError, OSError)) or failures >= 3:
                    _err_log(f"{type(exc).__name__}: {exc}")
                if once:
                    raise
                wait_s = min(60.0, interval * (2 ** min(max(0, failures - 1), 5)))
            injected = None
            if once or stop.is_set():
                return 0
            if stop.wait(wait_s):
                return 0
        return 0
    finally:
        _close_live()
        flush_all()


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
