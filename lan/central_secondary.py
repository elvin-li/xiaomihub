#!/usr/bin/env python3
"""Passive mTLS MQTT v3.1.1 backup-hub client for xiaomihub (备中枢).

A real Xiaomi secondary central hub (`central_service` in secondary role)
unregisters its own `_miot-central._tcp` mDNS service and connects outbound
over mutual TLS to the live primary hub's `:18883` broker using its own
cloud-signed `ca.crt` + `device.crt` + `device.key` with `client_id = <did>`.

When the primary's `libmosq_central_plugin.so` accepts this mTLS connection,
it emits `local/mqttServer/clientJoin`, looks up the device model
(`xiaomi.router.rd08` -> role 2 in `acl.json`), and includes this DID in its
`POST /hub/topology` report to Xiaomi Cloud so Mi Home displays it under
`中枢 -> 备` instead of `盲网关`.

Safety invariants:
- Never connects using the production DID (100000001).
- Never connects to self (`local.host`) or loopback (`127.0.0.0/8`).
- Strictly passive: CONNECT + PINGREQ keepalive + QoS-1 PUBACK only. Never
  publishes `master/central/challenge`, `master/fileSync/#`,
  `master/hotDataSync/#`, or `/masterhub`.
- Respects `XH_OFFLINE` and `XH_CENTRAL_SECONDARY_OFFLINE`.
"""
from __future__ import annotations

import errno
import ipaddress
import json
import os
import re
import selectors
import signal
import socket
import sys
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import ssl

ROOT = Path(__file__).resolve().parents[1]
_LIB = ROOT / "lib"
if str(_LIB) not in sys.path:
    sys.path.insert(0, str(_LIB))

import hubconf  # noqa: E402
import identity_store  # noqa: E402
import lanplane  # noqa: E402
from loglimit import write_line  # noqa: E402
from wire import mips as mips_wire  # noqa: E402
from wire import mqtt as mqtt_wire  # noqa: E402
import safeio  # noqa: E402
from net import tcp_splice, wake_loop  # noqa: E402

USAGE = """usage: central_secondary.py   (takes no arguments)
Passive mTLS backup-hub client connecting the spare DID to the live primary :18883."""
_HELP_WORDS = ("-h", "--help", "help")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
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
_CERT_UID_RE = re.compile(rb"mips\.(\d+)\.[0-9a-fA-F]{40}\.\d+")

_RELAY_LOCK = threading.Lock()
_ACTIVE_RELAY: "_MipsSessionRelay | None" = None
_MIPS_FWD_PREFIXES = ("local/bt/", "local/btGw/", "local/app", "local/central/")
_STOP = wake_loop.WakeableEvent()


class _MipsSessionRelay:
    """Optional in-process MQTT <-> Primary `:18883` relay for pure-native BT secondary mode."""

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
        old: socket.socket | None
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
                try:
                    sel.unregister(s)
                except Exception:
                    pass
                self._sel_sock = None
            tcp_splice.close_sock(s)

    def sync_sel(self, sel: selectors.BaseSelector) -> None:
        with self._lock:
            cur = self.sock
        if cur is self._sel_sock:
            return
        if self._sel_sock is not None:
            try:
                sel.unregister(self._sel_sock)
            except Exception:
                pass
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
            if topic == "local/baseGw/getGwInfo":
                if msg.reply_topic:
                    rep = json.dumps({"result": {"did": relay.did}}, separators=(",", ":")).encode("utf-8")
                    wire = mips_wire.pack_mips_message(msg.msg_id, rep, version="local")
                    relay.send_local(mqtt_wire.build_publish(msg.reply_topic, wire), sel)
                continue
            if topic == "local/central/getRole":
                if msg.reply_topic:
                    rep = json.dumps({"result": 2}, separators=(",", ":")).encode("utf-8")
                    wire = mips_wire.pack_mips_message(msg.msg_id, rep, version="local")
                    relay.send_local(mqtt_wire.build_publish(msg.reply_topic, wire), sel)
                continue
            if topic == "master/bt/rpcReq":
                rt = msg.reply_topic
                if isinstance(rt, str) and rt.startswith("local/") and len(rt) > 6:
                    rt_out: str | None = f"{relay.did}/{rt[6:]}"
                else:
                    rt_out = None
                wire = mips_wire.pack_mips_message(msg.msg_id, msg.payload, reply_topic=rt_out, version=relay.did)
                primary_sock.sendall(mqtt_wire.build_publish("local/bt/rpcReq", wire))
            elif topic.startswith(("local/bt/", "local/btGw/", "local/app")):
                # Replies / local BT updates to Primary downlinks: enforce version=did
                wire = mips_wire.pack_mips_message(
                    msg.msg_id, msg.payload, reply_topic=msg.reply_topic, version=relay.did
                )
                primary_sock.sendall(mqtt_wire.build_publish(topic, wire))


def log(msg: str) -> None:
    write_line(sys.stderr, f"[central-secondary] {msg}\n")


def _offline_env() -> str | None:
    for name in _OFFLINE_ENVS:
        val = (os.environ.get(name) or "").strip().lower()
        if val in _TRUE_FLAGS:
            return name
    return None


def _repo_root() -> Path:
    raw = (os.environ.get("XIAOMIHUB_ROOT") or "").strip()
    if raw:
        return Path(raw).resolve()
    return ROOT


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
    raw = _read_bytes_capped(live_json, _MAX_STATE_BYTES)
    if raw:
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            obj = None
        if isinstance(obj, dict):
            ip = _valid_target_ip(str(obj.get("ip") or ""), self_ip)
            raw_port = obj.get("port", _DEFAULT_PORT)
            port = raw_port if isinstance(raw_port, int) and not isinstance(raw_port, bool) and 1 <= raw_port <= 65535 else _DEFAULT_PORT
            if ip:
                return ip, port

    live_file = base / "data" / "local" / "live-primary.ip"
    ip = _valid_target_ip(_read_first_line_capped(live_file), self_ip)
    if ip:
        return ip, _DEFAULT_PORT

    env_host = (os.environ.get("XH_CENTRAL_HOST") or "").strip()
    ip = _valid_target_ip(env_host, self_ip)
    if ip:
        return ip, _DEFAULT_PORT

    prod_host = str(hubconf.get("production.host", "192.168.1.202") or "").strip()
    return _valid_target_ip(prod_host, self_ip), _DEFAULT_PORT


def resolve_primary_host(root: Path | None = None) -> str:
    """Resolve live primary IP (compat helper)."""
    return resolve_primary_endpoint(root)[0]


def _extract_cn_uid(cn: str) -> str:
    """Extract Xiaomi UID from cert CN `mips.<uid>.<sha1>.<type>`."""
    parts = (cn or "").strip().split(".")
    if len(parts) == 4 and parts[0] == "mips" and parts[1].isascii() and parts[1].isdigit():
        return parts[1]
    return ""


def _own_cert_uid(device_crt: Path) -> str:
    raw = _read_bytes_capped(device_crt, _MAX_CERT_BYTES)
    if not raw:
        return ""
    try:
        import ssl
        der = ssl.PEM_cert_to_DER_cert(raw.decode("ascii", "ignore"))
        m = _CERT_UID_RE.search(der)
        if m:
            return m.group(1).decode("ascii")
    except Exception:
        pass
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


def _endpoint_stat(root: Path | None) -> tuple[str, int, int, int] | None:
    if root is None:
        return None
    for name in ("live-primary.json", "live-primary.ip"):
        try:
            st = (root / "data" / "local" / name).stat()
            return (name, st.st_mtime_ns, st.st_size, st.st_ino)
        except OSError:
            continue
    return None


def resolve_did(root: Path | None = None) -> str:
    """Return spare DID string, or '' if missing / equals production DID."""
    base = root if root is not None else _repo_root()
    id_dir_env = (os.environ.get("IDENTITY_DIR") or "").strip()
    id_dir = Path(id_dir_env) if id_dir_env else (base / "identity" / "current")
    store = identity_store.IdentityStore(id_dir)
    info = store.dinfo()
    raw_did = info.get("did") if isinstance(info, dict) else None
    did = str(raw_did).strip() if raw_did is not None else ""
    if not did or not did.isascii() or not did.isdigit():
        return ""
    prod = identity_store.production_did()
    if did == prod:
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
        try:
            raw.close()
        except OSError:
            pass
        raise
    primary_moved = False
    try:
        peer_cn = _peer_cert_cn(sock)
        peer_uid = _extract_cn_uid(peer_cn)
        if expected_uid and peer_uid != expected_uid:
            raise ConnectionError(f"peer home UID mismatch ({peer_uid} != {expected_uid})")

        rbuf = bytearray()
        sock.settimeout(_CONNECT_TIMEOUT_S)
        sock.sendall(build_connect_packet(did, keepalive=_KEEPALIVE_S))
        hdr, body = read_mqtt_packet(sock, buf=rbuf)
        if (hdr & 0xF0) != 0x20 or len(body) != 2:
            raise ConnectionError(f"unexpected MQTT response 0x{hdr:02x}")
        rc = body[1]
        if rc != 0:
            raise ConnectionError(f"MQTT CONNACK refused rc={rc}")
        # Match vendor central_service secondary_init: subscribe to "<did>/#"
        # so the primary broker's plugin emits local/mqttServer/clientJoin and
        # central_service adds this DID to getGwList and POST /hub/topology.
        sub_topic = f"{did}/#"
        sock.sendall(build_subscribe_packet(1, sub_topic, qos=1))
        shdr, sbody = read_mqtt_packet(sock, buf=rbuf)
        sub_rc = sbody[2] if (shdr & 0xF0) == 0x90 and len(sbody) >= 3 else -1
        log(f"connected primary={host}:{port} did={did} tls={sock.version()} sub={sub_topic} rc={sub_rc}")

        last_tx = time.monotonic()
        last_rx = last_tx
        last_stat_check = last_tx
        last_stat = _endpoint_stat(root)
        use_sel = tcp_splice.usable_fileno(sock)
        sel = None
        wake: wake_loop.WakePipe | None = None
        relay: _MipsSessionRelay | None = None
        unbind_stop = lambda: None  # noqa: E731
        if use_sel:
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
                        if new_host and (new_host != host or new_port != port):
                            log(f"primary moved {host}:{port} -> {new_host}:{new_port}; reconnecting")
                            primary_moved = True
                            break
                if now - last_tx >= ping_interval:
                    sock.sendall(b"\xc0\x00")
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
                            elif key.data == "mips_relay" and relay is not None and sel is not None:
                                _handle_mips_relay_readable(relay, sock, sel)
                            elif key.data == "sock":
                                sock_ready = True
                        if stop.is_set():
                            break
                        if relay is not None and sel is not None:
                            relay.sync_sel(sel)
                        if not sock_ready:
                            continue

                if sock_ready or rbuf:
                    try:
                        pkt_hdr, pkt_body = read_mqtt_packet(sock, buf=rbuf, idle=True)
                    except socket.timeout:
                        continue
                    last_rx = time.monotonic()
                    ptype = pkt_hdr & 0xF0
                    if ptype == 0x30:
                        if relay is not None:
                            parsed = mqtt_wire.parse_publish_body(pkt_hdr, pkt_body)
                            pid = parsed[1] if parsed is not None else None
                            if pid is not None:
                                sock.sendall(build_puback_packet(pid))
                                last_tx = last_rx
                            if parsed is not None:
                                in_topic, _ip, in_payload = parsed
                                prefix = f"{did}/"
                                if in_topic.startswith(prefix) and len(in_topic) > len(prefix):
                                    fwd_topic = "local/" + in_topic[len(prefix) :]
                                    if fwd_topic.startswith(_MIPS_FWD_PREFIXES):
                                        relay.send_local(mqtt_wire.build_publish(fwd_topic, in_payload), sel)
                        else:
                            pid = _parse_publish_packet_id(pkt_hdr, pkt_body)
                            if pid is not None:
                                sock.sendall(build_puback_packet(pid))
                                last_tx = last_rx
                    elif ptype == 0xD0:
                        continue
        finally:
            unbind_stop()
            if relay is not None:
                with _RELAY_LOCK:
                    if _ACTIVE_RELAY is relay:
                        _ACTIVE_RELAY = None
                relay.close_sock(sel)
            if sel is not None:
                try:
                    sel.close()
                except Exception:
                    pass
            if wake is not None:
                wake.close()
        try:
            sock.settimeout(1.0)
            sock.sendall(b"\xe0\x00")
        except OSError:
            pass
    finally:
        try:
            sock.close()
        except OSError:
            pass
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
    while not stop.is_set():
        if lanplane.open_gate("allow_primary") or lanplane.flag("mosquitto_18883"):
            log("allow_primary or mosquitto_18883 opened; stopping passive backup client")
            return 0
        did = resolve_did(base)
        if not did:
            if wait_reason != "did":
                log("no non-production spare DID ready; waiting")
                wait_reason = "did"
            stop.wait(backoff_s)
            backoff_s = min(_MAX_RECONNECT_S, backoff_s * 2.0)
            continue
        host, port = resolve_primary_endpoint(base)
        if not host:
            if wait_reason != "host":
                log("no primary host resolved; waiting")
                wait_reason = "host"
            stop.wait(backoff_s)
            backoff_s = min(_MAX_RECONNECT_S, backoff_s * 2.0)
            continue
        if (host, port) != last_target:
            last_target = (host, port)
            backoff_s = _RECONNECT_S
        ca_crt, dev_crt, dev_key = cert_paths(base)
        if not (ca_crt.is_file() and dev_crt.is_file() and dev_key.is_file()):
            if wait_reason != "certs":
                log(f"central_service certs missing in {ca_crt.parent}; waiting")
                wait_reason = "certs"
            stop.wait(backoff_s)
            backoff_s = min(_MAX_RECONNECT_S, backoff_s * 2.0)
            continue
        wait_reason = ""
        started_at = time.monotonic()
        moved = False
        try:
            sig = tuple((p.stat().st_mtime_ns, p.stat().st_size) for p in (ca_crt, dev_crt, dev_key))
            if sig == cert_cache_sig and cert_cache_ctx is not None:
                ctx = cert_cache_ctx
                own_uid = cert_cache_uid
            else:
                ctx = make_ssl_context(ca_crt, dev_crt, dev_key)
                own_uid = _own_cert_uid(dev_crt)
                cert_cache_sig = sig
                cert_cache_ctx = ctx
                cert_cache_uid = own_uid
            moved = bool(run_session(host, port, did, ctx, stop, root=base, expected_uid=own_uid))
            if (time.monotonic() - started_at) >= 10.0:
                backoff_s = _RECONNECT_S
        except Exception as exc:  # noqa: BLE001
            log(f"session to {host}:{port} ended ({type(exc).__name__}: {exc})")
            if (time.monotonic() - started_at) >= 30.0:
                backoff_s = _RECONNECT_S
        if moved:
            backoff_s = _RECONNECT_S
            continue
        if not stop.is_set():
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
