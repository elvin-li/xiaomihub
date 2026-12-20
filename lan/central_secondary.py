#!/usr/bin/env python3
"""Passive mTLS MQTT v3.1.1 backup-hub client for xiaomihub (备中枢).

Connects outbound over mutual TLS to the live primary hub's `:18883` broker
using the spare DID's `ca.crt` + `device.crt` + `device.key` so the primary
registers this DID as secondary in `POST /hub/topology`.

Safety invariants:
- Never connects using the production DID (100000001).
- Never connects to self (`local.host`) or loopback (`127.0.0.0/8`).
- Strictly passive: CONNECT + PINGREQ keepalive + QoS-1 PUBACK only (plus optional
  local BT/app relay); never publishes `master/central/challenge`,
  `master/fileSync/#`, `master/hotDataSync/#`, or `/masterhub`.
- Respects `XH_OFFLINE` and `XH_CENTRAL_SECONDARY_OFFLINE`.
"""
from __future__ import annotations

import contextlib
import errno
import ipaddress
import json
import os
import selectors
import signal
import socket
import ssl
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_LIB = ROOT / "lib"
if str(_LIB) not in sys.path:
    sys.path.insert(0, str(_LIB))

import central_certs
import hubconf
import identity_store
import lanplane
from loglimit import write_line
from net import tcp_splice, wake_loop
import safeio
from wire import mips as mips_wire
from wire import mqtt as mqtt_wire

USAGE = """usage: central_secondary.py   (takes no arguments)
Passive mTLS backup-hub client connecting the spare DID to the live primary :18883."""
_HELP_WORDS = ("-h", "--help", "help")
_OFFLINE_ENVS = ("XH_OFFLINE", "XH_CENTRAL_SECONDARY_OFFLINE")

_DEFAULT_PORT = 18883
_KEEPALIVE_S = 30
_PING_INTERVAL_S = 20.0
_RECONNECT_S = 5.0
_MAX_RECONNECT_S = 60.0
_CONNECT_TIMEOUT_S = 8.0
_POLL_TIMEOUT_S = 1.0
_MAX_STATE_BYTES = 4096
_MAX_CERT_BYTES = 16 * 1024
_MAX_PACKET_BYTES = 64 * 1024

_RELAY_LOCK = threading.Lock()
_ACTIVE_RELAY: "_MipsSessionRelay | None" = None
_MIPS_FWD_PREFIXES = ("local/bt/", "local/btGw/", "local/app", "local/central/")
_STOP = wake_loop.WakeableEvent()


class _MipsSessionRelay:
    """In-process MQTT <-> Primary `:18883` relay for native BT secondary mode."""

    def __init__(self, did: str, wake: wake_loop.WakePipe | None) -> None:
        self.did = did
        self._wake = wake
        self._lock = threading.Lock()
        self.sock: socket.socket | None = None
        self._sel_sock: socket.socket | None = None
        self.rx_buf = bytearray()

    def attach_pair(self) -> socket.socket:
        s_local, s_relay = socket.socketpair()
        s_relay.setblocking(False)
        with self._lock:
            old = self.sock
            self.sock = s_relay
            self.rx_buf.clear()
        tcp_splice.close_sock(old)
        if self._wake is not None:
            self._wake.poke()
        return s_local

    def close_sock(self, sel: selectors.BaseSelector | None = None) -> None:
        with self._lock:
            s = self.sock
            self.sock = None
            self.rx_buf.clear()
        if s is not None:
            if sel is not None and self._sel_sock is s:
                with contextlib.suppress(Exception):
                    sel.unregister(s)
                self._sel_sock = None
            tcp_splice.close_sock(s)

    def sync_sel(self, sel: selectors.BaseSelector) -> None:
        with self._lock:
            cur = self.sock
        if cur is self._sel_sock:
            return
        if self._sel_sock is not None:
            with contextlib.suppress(Exception):
                sel.unregister(self._sel_sock)
            self._sel_sock = None
        if cur is not None:
            try:
                sel.register(cur, selectors.EVENT_READ, data="mips_relay")
                self._sel_sock = cur
            except Exception:
                self.close_sock(sel)

    def send_local(self, pkt: bytes, sel: selectors.BaseSelector | None = None) -> None:
        with self._lock:
            s = self.sock
        if s is None:
            return
        try:
            tcp_splice.send_all_nb(s, pkt)
        except OSError:
            self.close_sock(sel)


def open_mips_relay_sock() -> socket.socket | None:
    """Attach a local socketpair to the active Primary `:18883` session, if online."""
    with _RELAY_LOCK:
        relay = _ACTIVE_RELAY
    if relay is None:
        return None
    try:
        return relay.attach_pair()
    except OSError:
        return None


def _handle_mips_relay_readable(
    relay: _MipsSessionRelay,
    primary_sock: socket.socket,
    sel: selectors.BaseSelector,
) -> None:
    with relay._lock:
        rs = relay.sock
    if rs is None:
        return
    try:
        chunk = rs.recv(8192)
    except OSError as exc:
        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
            return
        chunk = b""
    if not chunk:
        relay.close_sock(sel)
        return
    relay.rx_buf.extend(chunk)
    if len(relay.rx_buf) > _MAX_PACKET_BYTES * 2:
        relay.rx_buf.clear()
        return
    for ptype, flags, body in mqtt_wire.drain_packets(relay.rx_buf, max_packet=_MAX_PACKET_BYTES):
        if ptype == 1:  # CONNECT
            relay.send_local(b"\x20\x02\x00\x00", sel)
        elif ptype == 12:  # PINGREQ
            relay.send_local(b"\xd0\x00", sel)
        elif ptype == 8:  # SUBSCRIBE
            if len(body) >= 2:
                relay.send_local(b"\x90\x03" + body[:2] + b"\x00", sel)
        elif ptype == 3:  # PUBLISH
            parsed = mqtt_wire.parse_publish_body(flags | 0x30, body)
            if parsed is None:
                continue
            topic, _pid, payload = parsed
            msg = mips_wire.unpack_mips_message(payload)
            if msg is None:
                continue
            if topic in ("local/baseGw/getGwInfo", "local/central/getRole"):
                if msg.reply_topic:
                    res = {"did": relay.did} if topic == "local/baseGw/getGwInfo" else 2
                    rep = json.dumps({"result": res}, separators=(",", ":")).encode("utf-8")
                    wire = mips_wire.pack_mips_message(msg.msg_id, rep, version="local")
                    relay.send_local(mqtt_wire.build_publish(msg.reply_topic, wire), sel)
                continue
            if topic == "master/bt/rpcReq":
                rt = msg.reply_topic
                rt_out = f"{relay.did}/{rt[6:]}" if isinstance(rt, str) and rt.startswith("local/") and len(rt) > 6 else None
                wire = mips_wire.pack_mips_message(msg.msg_id, msg.payload, reply_topic=rt_out, version=relay.did)
                _ssl_send_all(primary_sock, mqtt_wire.build_publish("local/bt/rpcReq", wire))
            elif topic.startswith(("local/bt/", "local/btGw/", "local/app")):
                wire = mips_wire.pack_mips_message(
                    msg.msg_id, msg.payload, reply_topic=msg.reply_topic, version=relay.did
                )
                _ssl_send_all(primary_sock, mqtt_wire.build_publish(topic, wire))


def log(msg: str) -> None:
    write_line(sys.stderr, f"[central-secondary] {msg}\n")


def _offline_env() -> str | None:
    return safeio.first_env_flag(_OFFLINE_ENVS)


def _repo_root() -> Path:
    return safeio.repo_root(ROOT).resolve()


def _read_bytes_capped(path: Path, max_bytes: int = _MAX_STATE_BYTES) -> bytes:
    return safeio.read_bytes_capped(path, max_bytes, truncate=True) or b""


def _read_first_line_capped(path: Path, max_bytes: int = _MAX_STATE_BYTES) -> str:
    data = _read_bytes_capped(path, max_bytes)
    text = data.decode("utf-8", "replace").strip()
    return text.splitlines()[0].strip() if text else ""


def _valid_target_ip(raw: str, self_ip: str) -> str:
    text = (raw or "").strip()
    if not text:
        return ""
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        return ""
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return ""
    if self_ip and text == self_ip:
        return ""
    return text


def resolve_primary_endpoint(root: Path | None = None) -> tuple[str, int]:
    """Resolve negotiated `(ip, port)`: live-primary.json -> live-primary.ip -> env -> hub.yaml."""
    base = root if root is not None else _repo_root()
    self_ip = str(hubconf.get("local.host", "") or "").strip()

    live_json = base / "data" / "local" / "live-primary.json"
    obj = safeio.read_json_capped(live_json, _MAX_STATE_BYTES)
    if isinstance(obj, dict):
        ip = _valid_target_ip(str(obj.get("ip") or ""), self_ip)
        raw_port = obj.get("port", _DEFAULT_PORT)
        port = raw_port if isinstance(raw_port, int) and not isinstance(raw_port, bool) and 1 <= raw_port <= 65535 else _DEFAULT_PORT
        if ip:
            return ip, port

    live_file = base / "data" / "local" / "live-primary.ip"
    raw_live_ip = _read_first_line_capped(live_file)
    if not raw_live_ip and live_file.is_file():
        return "", _DEFAULT_PORT
    ip = _valid_target_ip(raw_live_ip, self_ip)
    if ip:
        return ip, _DEFAULT_PORT

    env_host = (os.environ.get("XH_CENTRAL_HOST") or "").strip()
    ip = _valid_target_ip(env_host, self_ip)
    if ip:
        return ip, _DEFAULT_PORT

    prod_host = str(hubconf.get("production.host", "192.168.1.202") or "").strip()
    return _valid_target_ip(prod_host, self_ip), _DEFAULT_PORT


def resolve_primary_host(root: Path | None = None) -> str:
    """Resolve live primary IP."""
    return resolve_primary_endpoint(root)[0]


def _extract_cn_uid(cn: str) -> str:
    """Extract Xiaomi UID from cert CN `mips.<uid>.<sha1>.<type>`."""
    parts = (cn or "").strip().split(".")
    if len(parts) == 4 and parts[0] == "mips" and parts[1].isascii() and parts[1].isdigit():
        return parts[1]
    return ""


def _own_cert_uid(device_crt: Path) -> str:
    """Extract Xiaomi home UID from local X.509 certificate CN using ASN.1/X.509 parsing."""
    raw = _read_bytes_capped(device_crt, _MAX_CERT_BYTES)
    if not raw:
        return ""
    info = central_certs._decode_cert_stdlib(device_crt)
    if info is not None:
        return _extract_cn_uid(central_certs.extract_peer_cn(info))
    try:
        from cryptography import x509  # type: ignore[import-not-found]
        from cryptography.x509.oid import NameOID  # type: ignore[import-not-found]

        cert = x509.load_pem_x509_certificate(raw) if b"-----BEGIN" in raw else x509.load_der_x509_certificate(raw)
        attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not attrs:
            return ""
        return _extract_cn_uid(str(attrs[0].value))
    except Exception:
        return ""


def _peer_cert_cn(sock) -> str:
    getpeercert = getattr(sock, "getpeercert", None)
    if not callable(getpeercert):
        return ""
    try:
        cert = getpeercert()
    except Exception:
        return ""
    if not isinstance(cert, dict):
        return ""
    for rdn in cert.get("subject", ()):
        for k, v in rdn:
            if k == "commonName":
                return str(v)
    return ""


def _stat_path(path: Path) -> tuple[int, int, int] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _endpoint_stat(root: Path | None) -> tuple[str, int, int, int] | None:
    if root is None:
        return None
    local_dir = root / "data" / "local"
    for name in ("live-primary.json", "live-primary.ip"):
        st = _stat_path(local_dir / name)
        if st is not None:
            return (name, *st)
    return None


def resolve_did(root: Path | None = None) -> str:
    """Return spare DID string, or '' if missing or equal to production DID."""
    base = root if root is not None else _repo_root()
    id_dir_env = (os.environ.get("IDENTITY_DIR") or "").strip()
    id_dir = Path(id_dir_env) if id_dir_env else (base / "identity" / "current")
    info = identity_store.IdentityStore(id_dir).dinfo()
    raw_did = info.get("did") if isinstance(info, dict) else None
    did = str(raw_did).strip() if raw_did is not None else ""
    if not did or not did.isascii() or not did.isdigit():
        return ""
    if did == identity_store.production_did():
        return ""
    return did


def cert_paths(root: Path | None = None) -> tuple[Path, Path, Path]:
    base = root if root is not None else _repo_root()
    override = (os.environ.get("XH_CENTRAL_CERT_DIR") or "").strip()
    cdir = Path(override) if override else (base / "data" / "local" / "central_service")
    return cdir / "ca.crt", cdir / "device.crt", cdir / "device.key"


def encode_remaining_length(length: int) -> bytes:
    return mqtt_wire.encode_remaining_length(length, max_len=None)


def build_connect_packet(client_id: str, keepalive: int = _KEEPALIVE_S) -> bytes:
    """Build MQTT 3.1.1 CONNECT packet (clean_session=1, no username/password)."""
    if not client_id:
        raise ValueError("invalid MQTT client_id")
    return mqtt_wire.build_connect(client_id, keepalive=keepalive)


def build_puback_packet(packet_id: int) -> bytes:
    return mqtt_wire.build_puback(packet_id)


def build_subscribe_packet(packet_id: int, topic_filter: str, qos: int = 1) -> bytes:
    """Build MQTT 3.1.1 SUBSCRIBE packet for one topic filter."""
    if not topic_filter:
        raise ValueError("invalid MQTT topic filter")
    return mqtt_wire.build_subscribe(packet_id, topic_filter, qos=qos)


def read_mqtt_packet(
    sock: socket.socket,
    *,
    stream_timeout: float = _CONNECT_TIMEOUT_S,
    buf: bytearray | None = None,
    idle: bool = False,
) -> tuple[int, bytes]:
    """Read one MQTT control packet; returns (header_byte, remaining_bytes)."""
    if buf is not None:
        try:
            raw = mqtt_wire.read_packet_buffered(
                sock,
                buf,
                idle=idle,
                stream_timeout=stream_timeout,
                max_packet=_MAX_PACKET_BYTES,
            )
        except socket.timeout as exc:
            if idle:
                raise
            raise ConnectionError("incomplete MQTT packet timeout") from exc
        if raw is None:
            raise socket.timeout("idle")
        res = mqtt_wire.decode_remaining_length(raw, 1, max_packet=_MAX_PACKET_BYTES, raise_truncated=True)
        assert res is not None
        _rem, hdr_end = res
        return raw[0], raw[hdr_end:]
    return mqtt_wire.read_packet_parts_unbuffered(
        sock,
        idle=idle,
        timeout=stream_timeout,
        stream_timeout=stream_timeout,
        max_packet=_MAX_PACKET_BYTES,
    )


def _parse_publish_packet_id(header: int, body: bytes) -> int | None:
    return mqtt_wire.parse_publish_packet_id(header, body)


def _ssl_send_all(sock, data: bytes, timeout: float = _CONNECT_TIMEOUT_S) -> None:
    """Send all bytes on blocking or non-blocking (TLS) sockets without spinning."""
    send_fn = getattr(sock, "send", None)
    if not callable(send_fn):
        sock.sendall(data)
        return
    view = memoryview(data)
    sent = 0
    deadline = time.monotonic() + timeout
    while sent < len(view):
        try:
            n = send_fn(view[sent:])
            if n <= 0:
                raise ConnectionError("socket closed during send")
            sent += n
        except (ssl.SSLWantWriteError, BlockingIOError):
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("TLS write timed out")
            with selectors.DefaultSelector() as wsel:
                wsel.register(sock, selectors.EVENT_WRITE)
                if not wsel.select(timeout=min(0.5, rem)):
                    continue
        except ssl.SSLWantReadError:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("TLS write timed out")
            with selectors.DefaultSelector() as rsel:
                rsel.register(sock, selectors.EVENT_READ)
                if not rsel.select(timeout=min(0.5, rem)):
                    continue


def _recv_nonblocking(sock, buf: bytearray) -> bool:
    """Drain non-blocking socket/SSLSocket into ``buf``; return False on clean EOF."""
    pending_fn = getattr(sock, "pending", None)
    while True:
        try:
            chunk = sock.recv(8192)
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
            return True
        except (socket.timeout, TimeoutError):
            return True
        if not chunk:
            return False
        buf.extend(chunk)
        if len(buf) > _MAX_PACKET_BYTES * 2:
            raise ConnectionError("MQTT rx buffer overflow")
        if callable(pending_fn) and pending_fn() > 0:
            continue
        if getattr(sock, "gettimeout", lambda: 1.0)() != 0.0:
            return True


def _pop_mqtt_packet(buf: bytearray) -> tuple[int, bytes] | None:
    raw = mqtt_wire.pop_buffered_packet(buf, max_packet=_MAX_PACKET_BYTES)
    if raw is None:
        return None
    res = mqtt_wire.decode_remaining_length(raw, 1, max_packet=_MAX_PACKET_BYTES, raise_truncated=True)
    assert res is not None
    _rem, hdr_end = res
    if not buf and sys.getsizeof(buf) > 65536:
        buf.clear()
    return raw[0], raw[hdr_end:]


def _read_until_suback(
    sock,
    buf: bytearray,
    *,
    expected_packet_id: int = 1,
    stream_timeout: float = _CONNECT_TIMEOUT_S,
    max_packets: int = 32,
) -> tuple[int, list[tuple[int, bytes]]]:
    """Read packets until SUBACK, acknowledging any QoS-1 PUBLISH delivered first.

    Returns ``(-1, early_publishes)`` on truncated/malformed/wrong-packet-ID SUBACK.
    """
    early_publishes: list[tuple[int, bytes]] = []
    for _ in range(max_packets):
        hdr, body = read_mqtt_packet(sock, stream_timeout=stream_timeout, buf=buf)
        ptype = hdr & 0xF0
        if ptype == 0x90:
            if len(body) != 3:
                return -1, early_publishes
            pkt_id = (body[0] << 8) | body[1]
            if pkt_id != expected_packet_id:
                return -1, early_publishes
            return body[2], early_publishes
        if ptype == 0x30:
            pid = _parse_publish_packet_id(hdr, body)
            if pid is not None:
                _ssl_send_all(sock, build_puback_packet(pid))
            if len(early_publishes) < 32:
                early_publishes.append((hdr, body))
        elif ptype == 0xD0:
            continue
    return -1, early_publishes


def make_ssl_context(ca_crt: Path, device_crt: Path, device_key: Path):
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=str(ca_crt))
    ctx.load_cert_chain(certfile=str(device_crt), keyfile=str(device_key))
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def run_session(
    host: str,
    port: int,
    did: str,
    ssl_ctx: ssl.SSLContext,
    stop: threading.Event,
    *,
    root: Path | None = None,
    expected_uid: str = "",
    ping_interval: float = _PING_INTERVAL_S,
) -> bool:
    """Run one mTLS MQTT backup session until peer closes, primary moves, or stop."""
    raw = socket.create_connection((host, port), timeout=_CONNECT_TIMEOUT_S)
    tcp_splice.tune_socket(raw, keepalive=True, nodelay=True)
    try:
        sock = ssl_ctx.wrap_socket(raw, server_hostname=host)
    except BaseException:
        with contextlib.suppress(OSError):
            raw.close()
        raise
    primary_moved = False
    try:
        if not expected_uid:
            raise ConnectionError("local certificate home UID missing")
        peer_uid = _extract_cn_uid(_peer_cert_cn(sock))
        if not peer_uid:
            raise ConnectionError("peer certificate home UID missing")
        if peer_uid != expected_uid:
            raise ConnectionError(f"peer home UID mismatch ({peer_uid} != {expected_uid})")

        rbuf = bytearray()
        sock.settimeout(_CONNECT_TIMEOUT_S)
        sock.sendall(build_connect_packet(did, keepalive=_KEEPALIVE_S))
        hdr, body = read_mqtt_packet(sock, buf=rbuf)
        if (hdr & 0xF0) != 0x20 or len(body) != 2:
            raise ConnectionError(f"unexpected MQTT response 0x{hdr:02x}")
        if body[1] != 0:
            raise ConnectionError(f"MQTT CONNACK refused rc={body[1]}")
        sub_topic = f"{did}/#"
        _ssl_send_all(sock, build_subscribe_packet(1, sub_topic, qos=1))
        sub_rc, early_publishes = _read_until_suback(sock, rbuf, expected_packet_id=1)
        if sub_rc not in (0x00, 0x01):
            raise ConnectionError(f"MQTT SUBACK invalid or refused rc={sub_rc}")
        log(f"connected primary={host}:{port} did={did} tls={sock.version()} sub={sub_topic} rc={sub_rc}")

        last_tx = time.monotonic()
        last_rx = last_tx
        last_stat_check = last_tx
        last_stat = _endpoint_stat(root)
        sel = None
        wake: wake_loop.WakePipe | None = None
        relay: _MipsSessionRelay | None = None
        unbind_stop = None
        if tcp_splice.usable_fileno(sock):
            with contextlib.suppress(OSError, AttributeError):
                sock.setblocking(False)
            wake = wake_loop.WakePipe()
            if stop is not _STOP or threading.current_thread() is threading.main_thread():
                unbind_stop = wake_loop.bind_stop_wake(stop, wake.poke, name="central-sec-wake")
            sel = selectors.DefaultSelector()
            sel.register(sock, selectors.EVENT_READ, data="sock")
            if wake.r is not None:
                sel.register(wake.r, selectors.EVENT_READ, data="wake")
            relay = _MipsSessionRelay(did=did, wake=wake)
            with _RELAY_LOCK:
                global _ACTIVE_RELAY
                _ACTIVE_RELAY = relay
        else:
            sock.settimeout(_POLL_TIMEOUT_S)
        pending_fn = getattr(sock, "pending", None)
        did_prefix = f"{did}/"

        def _handle_inbound_packet(pkt_hdr: int, pkt_body: bytes, now_rx: float, *, ack_qos1: bool = True) -> None:
            nonlocal last_tx
            ptype = pkt_hdr & 0xF0
            if ptype == 0x30:
                if relay is not None:
                    parsed = mqtt_wire.parse_publish_body(pkt_hdr, pkt_body)
                    pid = parsed[1] if parsed is not None else None
                else:
                    parsed = None
                    pid = _parse_publish_packet_id(pkt_hdr, pkt_body)
                if ack_qos1 and pid is not None:
                    _ssl_send_all(sock, build_puback_packet(pid))
                    last_tx = now_rx
                if parsed is not None and relay is not None:
                    in_topic, _ip, in_payload = parsed
                    if in_topic.startswith(did_prefix) and len(in_topic) > len(did_prefix):
                        fwd_topic = "local/" + in_topic[len(did_prefix) :]
                        if fwd_topic.startswith(_MIPS_FWD_PREFIXES):
                            relay.send_local(mqtt_wire.build_publish(fwd_topic, in_payload), sel)

        for e_hdr, e_body in early_publishes:
            _handle_inbound_packet(e_hdr, e_body, last_rx, ack_qos1=False)
        early_publishes.clear()

        try:
            while not stop.is_set():
                now = time.monotonic()
                if sel is not None and relay is not None:
                    relay.sync_sel(sel)
                if (now - last_stat_check) >= 5.0:
                    last_stat_check = now
                    cur_stat = _endpoint_stat(root)
                    if cur_stat != last_stat:
                        last_stat = cur_stat
                        new_host, new_port = resolve_primary_endpoint(root)
                        if not new_host or (last_stat is None):
                            log(f"primary cleared ({host}:{port}); disconnecting")
                            break
                        if new_host != host or new_port != port:
                            log(f"primary moved {host}:{port} -> {new_host}:{new_port}; reconnecting")
                            primary_moved = True
                            break
                if now - last_tx >= ping_interval:
                    _ssl_send_all(sock, mqtt_wire.encode_pingreq())
                    last_tx = now
                if now - last_rx >= _KEEPALIVE_S * 2.5:
                    raise TimeoutError("MQTT keepalive expired")

                sock_ready = True
                if sel is not None and not rbuf:
                    ssl_pending = pending_fn() if callable(pending_fn) else 0
                    if not ssl_pending:
                        next_due = min(
                            last_tx + ping_interval,
                            last_stat_check + 5.0,
                            last_rx + _KEEPALIVE_S * 2.5,
                        )
                        events = sel.select(timeout=max(0.05, next_due - time.monotonic()))
                        sock_ready = False
                        for key, _mask in events:
                            if key.data == "wake" and wake is not None:
                                wake.drain()
                            elif key.data == "mips_relay" and relay is not None:
                                _handle_mips_relay_readable(relay, sock, sel)
                            elif key.data == "sock":
                                sock_ready = True
                        if stop.is_set():
                            break
                        if relay is not None:
                            relay.sync_sel(sel)
                        if not sock_ready:
                            continue

                if sock_ready or rbuf:
                    if sel is not None:
                        if sock_ready and not _recv_nonblocking(sock, rbuf):
                            break
                        while True:
                            pkt = _pop_mqtt_packet(rbuf)
                            if pkt is None:
                                break
                            last_rx = time.monotonic()
                            _handle_inbound_packet(pkt[0], pkt[1], last_rx, ack_qos1=True)
                    else:
                        try:
                            pkt_hdr, pkt_body = read_mqtt_packet(sock, buf=rbuf, idle=True)
                        except socket.timeout:
                            continue
                        last_rx = time.monotonic()
                        _handle_inbound_packet(pkt_hdr, pkt_body, last_rx, ack_qos1=True)
        finally:
            if unbind_stop is not None:
                unbind_stop()
            if relay is not None:
                with _RELAY_LOCK:
                    if _ACTIVE_RELAY is relay:
                        _ACTIVE_RELAY = None
                relay.close_sock(sel)
            if sel is not None:
                with contextlib.suppress(Exception):
                    sel.close()
            if wake is not None:
                wake.close()
        with contextlib.suppress(OSError):
            sock.settimeout(1.0)
            _ssl_send_all(sock, mqtt_wire.encode_disconnect(), timeout=1.0)
    finally:
        with contextlib.suppress(OSError):
            sock.close()
    return primary_moved


def serve_forever(stop: threading.Event, root: Path | None = None) -> int:
    """Persistent backup-hub reconnect loop (safe to run in a worker thread)."""
    offline = _offline_env()
    if offline:
        log(f"offline mode is pinned ({offline}); exiting")
        return 0
    if lanplane.open_gate("allow_primary") or lanplane.flag("mosquitto_18883"):
        log("allow_primary or mosquitto_18883 is open; passive backup client disabled")
        return 0

    base = root if root is not None else _repo_root()
    backoff_s = _RECONNECT_S
    last_target: tuple[str, int] | None = None
    cert_cache_sig: tuple | None = None
    cert_cache_ctx = None
    cert_cache_uid: str = ""
    wait_reason = ""

    def _wait_step(reason: str, msg: str) -> None:
        nonlocal wait_reason, backoff_s
        if wait_reason != reason:
            log(msg)
            wait_reason = reason
        stop.wait(backoff_s)
        backoff_s = min(_MAX_RECONNECT_S, backoff_s * 2.0)

    while not stop.is_set():
        if lanplane.open_gate("allow_primary") or lanplane.flag("mosquitto_18883"):
            log("allow_primary or mosquitto_18883 opened; stopping passive backup client")
            return 0
        did = resolve_did(base)
        if not did:
            _wait_step("did", "no non-production spare DID ready; waiting")
            continue
        host, port = resolve_primary_endpoint(base)
        if not host:
            _wait_step("host", "no primary host resolved; waiting")
            continue
        if (host, port) != last_target:
            last_target = (host, port)
            backoff_s = _RECONNECT_S
        ca_crt, dev_crt, dev_key = cert_paths(base)
        if not (ca_crt.is_file() and dev_crt.is_file() and dev_key.is_file()):
            _wait_step("certs", f"central_service certs missing in {ca_crt.parent}; waiting")
            continue
        wait_reason = ""
        started_at = time.monotonic()
        moved = False
        try:
            sig = tuple((p.stat().st_mtime_ns, p.stat().st_size, p.stat().st_ino) for p in (ca_crt, dev_crt, dev_key))
            if sig == cert_cache_sig and cert_cache_ctx is not None:
                ctx = cert_cache_ctx
                own_uid = cert_cache_uid
            else:
                ctx = make_ssl_context(ca_crt, dev_crt, dev_key)
                own_uid = _own_cert_uid(dev_crt)
                cert_cache_sig = sig
                cert_cache_ctx = ctx
                cert_cache_uid = own_uid
            if not own_uid:
                _wait_step("uid", "local certificate missing valid mips.<uid> CN; refusing to connect")
                continue
            moved = bool(run_session(host, port, did, ctx, stop, root=base, expected_uid=own_uid))
            if (time.monotonic() - started_at) >= 10.0:
                backoff_s = _RECONNECT_S
        except Exception as exc:
            log(f"session to {host}:{port} ended ({type(exc).__name__}: {exc})")
            if (time.monotonic() - started_at) >= 30.0:
                backoff_s = _RECONNECT_S
        if moved:
            backoff_s = _RECONNECT_S
            continue
        if not stop.is_set():
            if not resolve_primary_endpoint(base)[0]:
                continue
            stop.wait(backoff_s)
            backoff_s = min(_MAX_RECONNECT_S, backoff_s * 2.0)
    log("stopped")
    return 0


def _handle_signal(_signum, _frame) -> None:
    _STOP.set()


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args:
        if len(args) == 1 and args[0] in _HELP_WORDS:
            write_line(sys.stdout, USAGE + "\n")
            return 0
        write_line(sys.stderr, f"central_secondary.py: unexpected argument '{args[0]}'\n")
        write_line(sys.stderr, USAGE + "\n")
        return 2

    try:
        signal.signal(signal.SIGTERM, _handle_signal)
        signal.signal(signal.SIGINT, _handle_signal)
    except ValueError:
        pass

    return serve_forever(_STOP, _repo_root())


if __name__ == "__main__":
    raise SystemExit(main())
