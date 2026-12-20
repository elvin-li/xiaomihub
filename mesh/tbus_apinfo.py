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
import socket
import sys
import threading
import time
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
for _p in (str(_ROOT), str(_ROOT / "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from mesh.backends.tbus_ubus import (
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
from mesh.backends.xiaomi_cab import (
    _needs_lookup,
    offline_mode,
    resolve_host_bounded,
    safe_timeout,
)
from loglimit import RateLimitedLog, flush_all, write_line
from net import tcp_splice
import lanplane

from mesh.mqtt_whc import (
    CHANNEL,
    HARDWARE,
    VERSION,
    _ROUTER_NAME_PLAIN,
    _clamped_float_env,
    load_optional_did as load_optional_did,
    load_optional_dinfo,
    report_did,
    validate_connect_target,
)
from mesh.tbus_netapi import (
    DEFAULT_PORT,
    NetapiIdentity,
    _close_quietly,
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

_BLOB_ROUTER_NAME = encode_blobmsg_string("router_name", ROUTER_NAME)
_BLOB_HOSTNAME = encode_blobmsg_string("hostname", HOSTNAME)
_BLOB_VERSION = encode_blobmsg_string("version", VERSION)
_BLOB_AP_FLAGS = encode_blobmsg_u32("ap_flags", AP_FLAGS)
_BLOB_TRAFFICD_ID = encode_blobmsg_string("id", TRAFFICD_ID)
_BLOB_OBJID = encode_blob_u32(UBUS_ATTR_OBJID, TRAFFICD_OBJID)
_BLOB_SEND_METHOD = encode_blob_string(UBUS_ATTR_METHOD, SEND_METHOD)


def log(msg: str) -> None:
    write_line(sys.stderr, f"[tbus-apinfo] {msg}\n")


_err_log = RateLimitedLog(log, burst=1, window=600.0)


def apinfo_timeout(value: object = None) -> float:
    return safe_timeout(DEFAULT_TIMEOUT if value is None else value)


def apinfo_period(value: object = None) -> float:
    """Repeat interval in [1, 60] seconds. Default 3. Env `XH_TBUS_APINFO_S`."""
    return _clamped_float_env(value, _PERIOD_ENV, DEFAULT_PERIOD_S, MIN_PERIOD_S, MAX_PERIOD_S)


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
        + _BLOB_ROUTER_NAME
        + _BLOB_HOSTNAME
        + encode_blobmsg_string("ip", identity.ip)
        + _BLOB_VERSION
        + encode_blobmsg_string("device_id", identity.devid)
        + _BLOB_AP_FLAGS
    )
    attrs = _BLOB_TRAFFICD_ID + encode_blobmsg_table("data", data_inner)
    inner = _BLOB_OBJID + _BLOB_SEND_METHOD + encode_blob_attr(UBUS_ATTR_DATA, attrs)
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
    stop: threading.Event | None = None,
):
    """Connected socket, or raise before create_connection when the gate fails."""
    budget = apinfo_timeout(timeout)
    if sock is not None:
        sock.settimeout(budget)
        return sock, False
    target = resolved_target if resolved_target is not None else connect_target(host, port)
    dial_addr = target
    dial_t = budget
    if _needs_lookup(target[0]):
        infos, left = resolve_host_bounded(
            target[0],
            target[1],
            budget,
            stop=stop,
            prefix="tbus apinfo",
        )
        sockaddr = infos[0][4]
        dial_addr = (sockaddr[0], sockaddr[1])
        dial_t = left
    if stop is not None and stop.is_set():
        raise TimeoutError("tbus apinfo: cancelled before connect")
    raw = socket.create_connection(dial_addr, dial_t)
    try:
        tcp_splice.tune_socket(raw, keepalive=False, nodelay=True)
        raw.settimeout(budget)
    except BaseException:
        _close_quietly(raw)
        raise
    return raw, True


def _send_after_hello(conn, payload: bytes) -> None:
    hello = read_message(conn)
    if hello is None:
        raise RuntimeError("tbus apinfo: no HELLO")
    if hello.type != MSG_HELLO:
        raise RuntimeError("tbus apinfo: expected HELLO")
    conn.sendall(payload)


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
        _send_after_hello(conn, payload)
    finally:
        if owned:
            _close_quietly(conn)


def _drain(conn, max_frames: int = 32, *, timeout: float | None = None) -> None:
    """Drain up to `max_frames` non-blocking chunks from `conn`; raise on EOF."""
    setblocking = getattr(conn, "setblocking", None)
    settimeout = getattr(conn, "settimeout", None)
    if callable(setblocking):
        setblocking(False)
    try:
        for _ in range(max_frames):
            try:
                drained = conn.recv(4096)
            except BlockingIOError:
                return
            if not drained:
                raise ConnectionResetError("CAP closed tbus apinfo session")
    finally:
        if timeout is not None and callable(settimeout):
            try:
                settimeout(timeout)
            except OSError:
                pass


def run_loop(
    stop: threading.Event,
    identity: NetapiIdentity,
    *,
    once: bool = False,
    sock=None,
    sock_factory=None,
    host: object = None,
    port: object = None,
    timeout: object = None,
    sn: str | None = None,
    period: object = None,
    bound: bool | None = None,
    did: object | None = None,
) -> int:
    """Send trafficd apinfo, then repeat until `stop` unless `once`.

    When `sock` or `sock_factory` is supplied, every iteration stays on that
    injected transport and never falls back to dialing the real network.
    """
    if sn is None or bound is None or did is None:
        d_sn, d_bound, d_did = load_optional_dinfo()
        if sn is None:
            sn = d_sn
        if bound is None:
            bound = d_bound
        if did is None:
            did = d_did
    interval = apinfo_period(period)
    budget = apinfo_timeout(timeout)
    frame = encode_trafficd_invoke(identity, sn=sn, bound=bound, did=did)
    injected_mode = sock is not None or sock_factory is not None
    failures = 0
    cached_target: tuple[str, int] | None = None
    next_target_at = 0.0
    live_conn = sock
    live_owned = False
    live_hello_done = False
    live_target: tuple[str, int] | None = None

    def _close_live() -> None:
        nonlocal live_conn, live_owned, live_hello_done, live_target
        c, owned = live_conn, live_owned
        live_conn = None
        live_owned = False
        live_hello_done = False
        live_target = None
        if owned:
            _close_quietly(c)

    try:
        while not stop.is_set():
            wait_s = interval
            try:
                if once:
                    cur_sock = sock_factory() if (sock is None and sock_factory is not None) else sock
                    send_once(
                        identity,
                        sock=cur_sock,
                        host=host,
                        port=port,
                        timeout=timeout,
                        sn=sn,
                        bound=bound,
                        did=did,
                        frame=frame,
                    )
                elif injected_mode:
                    if live_conn is not None and live_hello_done:
                        try:
                            _drain(live_conn, max_frames=32, timeout=budget)
                            live_conn.sendall(frame)
                        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, EOFError, OSError):
                            _close_live()
                            if sock_factory is None:
                                raise
                    if live_conn is None:
                        if sock_factory is not None:
                            conn = sock_factory()
                            conn, owned = open_connection(
                                host=host, port=port, timeout=timeout, sock=conn, stop=stop
                            )
                            try:
                                _send_after_hello(conn, frame)
                            except BaseException:
                                if owned:
                                    _close_quietly(conn)
                                raise
                            live_conn = conn
                            live_owned = owned
                            live_hello_done = True
                        else:
                            raise ConnectionError("tbus apinfo: injected socket closed")
                    elif not live_hello_done:
                        open_connection(
                            host=host, port=port, timeout=timeout, sock=live_conn, stop=stop
                        )
                        _send_after_hello(live_conn, frame)
                        live_hello_done = True
                else:
                    now_m = time.monotonic()
                    if cached_target is None or now_m >= next_target_at:
                        cached_target = connect_target(host, port)
                        next_target_at = now_m + _TARGET_CACHE_TTL_S
                    if live_conn is not None and live_target != cached_target:
                        _close_live()
                    if live_conn is not None:
                        try:
                            _drain(live_conn, max_frames=32, timeout=budget)
                            live_conn.sendall(frame)
                        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, EOFError, OSError):
                            _close_live()
                    if live_conn is None:
                        conn, _owned = open_connection(
                            host=host,
                            port=port,
                            timeout=timeout,
                            resolved_target=cached_target,
                            stop=stop,
                        )
                        try:
                            _send_after_hello(conn, frame)
                        except BaseException:
                            _close_quietly(conn)
                            raise
                        live_conn = conn
                        live_owned = _owned
                        live_hello_done = True
                        live_target = cached_target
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
                if injected_mode and sock_factory is None:
                    return 0
                wait_s = min(60.0, interval * (2 ** min(max(0, failures - 1), 5)))
            if once or stop.is_set():
                return 0
            if stop.wait(wait_s):
                return 0
        return 0
    finally:
        _close_live()
        flush_all()


def serve_in_thread(
    stop: threading.Event,
    *,
    host: object = None,
    port: object = None,
) -> None:
    """Background trafficd apinfo; never logs sn or payloads."""
    try:
        run_loop(stop, load_identity(), host=host, port=port)
    except Exception as exc:
        log(f"{type(exc).__name__}: {exc}")


def start_apinfo_thread(
    stop: threading.Event,
    *,
    host: object = None,
    port: object = None,
) -> threading.Thread:
    """Daemon thread that repeats the CAP:784 trafficd report."""
    t = threading.Thread(
        target=serve_in_thread,
        args=(stop,),
        kwargs={"host": host, "port": port},
        daemon=True,
        name="tbus-apinfo",
    )
    t.start()
    return t
