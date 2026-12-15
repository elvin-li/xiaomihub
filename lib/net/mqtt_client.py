"""Shared non-blocking selector-driven MQTT v3.1.1 client (plain Unix/TCP and mTLS).

All socket I/O and TLS stepping run exclusively on the owner selector thread;
``queue_send()`` is thread-safe and wakes the selector via ``on_wake()``.
"""
from __future__ import annotations

import contextlib
import errno
from pathlib import Path
import selectors
import socket
import ssl
import threading
import time
from typing import Callable

from central_certs import extract_peer_cn
from net import tcp_splice
from wire import mips as mips_wire
from wire import mqtt as mqtt_wire

DEFAULT_MAX_PACKET_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_OUT_BUF = 512 * 1024


class MqttConn:
    """Non-blocking single-socket MQTT v3.1.1 state machine (plain or mTLS)."""

    def __init__(
        self,
        name: str,
        *,
        client_id: str,
        keepalive_s: int,
        ping_interval_s: float,
        rx_timeout_s: float,
        on_ready: Callable[["MqttConn"], None],
        on_publish: Callable[[str, bytes], None],
        on_close: Callable[["MqttConn", str], None],
        on_wake: Callable[[], None] | None = None,
        on_log_error: Callable[[str, str], None] | None = None,
        expected_peer_cn: str = "",
        max_packet_bytes: int = DEFAULT_MAX_PACKET_BYTES,
        max_out_buf: int = DEFAULT_MAX_OUT_BUF,
    ) -> None:
        self.name = name
        self.client_id = client_id
        self.keepalive_s = keepalive_s
        self.ping_interval_s = ping_interval_s
        self.rx_timeout_s = rx_timeout_s
        self.on_ready = on_ready
        self.on_publish = on_publish
        self.on_close = on_close
        self.on_wake = on_wake
        self.on_log_error = on_log_error
        self.expected_peer_cn = expected_peer_cn
        self.max_packet_bytes = max_packet_bytes
        self.max_out_buf = max_out_buf

        self._io_lock = threading.Lock()
        self.sock: socket.socket | None = None
        self.state = "closed"  # closed | tcp | tls | mqtt | ready
        self.is_tls = False
        self._ssl_ctx: ssl.SSLContext | None = None
        self.subs: set[str] = set()
        self._next_pkt_id = 1
        self._rx = bytearray()
        self._out = bytearray()
        self._tls_want_write = False
        self._sel_mask = 0
        self.connected_at = 0.0
        self.last_rx = 0.0
        self.last_ping = 0.0
        self._connect_deadline = 0.0

    @property
    def is_ready(self) -> bool:
        with self._io_lock:
            return self.state == "ready" and self.sock is not None

    def desired_events(self) -> int:
        with self._io_lock:
            if self.sock is None or self.state == "closed":
                return 0
            if self.state == "tcp":
                return selectors.EVENT_WRITE
            if self.state == "tls":
                return selectors.EVENT_READ | (selectors.EVENT_WRITE if self._tls_want_write else 0)
            mask = selectors.EVENT_READ
            if self._out or self._tls_want_write:
                mask |= selectors.EVENT_WRITE
            return mask

    def sync_selector(self, sel: selectors.BaseSelector) -> None:
        with self._io_lock:
            sock = self.sock
        if sock is None:
            return
        want = self.desired_events()
        if want == self._sel_mask:
            return
        if want == 0:
            if self._sel_mask:
                with contextlib.suppress(Exception):
                    sel.unregister(sock)
                self._sel_mask = 0
            return
        if self._sel_mask == 0:
            sel.register(sock, want, data=self)
        else:
            sel.modify(sock, want, data=self)
        self._sel_mask = want

    def open_unix_or_tcp(self, unix_sock: Path | None, tcp_endpoint: tuple[str, int] | None) -> bool:
        self.close(silent=True)
        now = time.monotonic()
        sock: socket.socket | None = None
        if unix_sock is not None and unix_sock.exists():
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.setblocking(False)
                sock.connect(str(unix_sock))
                with self._io_lock:
                    self.sock = sock
                    self.is_tls = False
                    self.state = "mqtt"
                    self.last_rx = now
                    self.last_ping = now
                    self._connect_deadline = now + 8.0
                    self._out.extend(mqtt_wire.build_connect(self.client_id, keepalive=self.keepalive_s))
                return True
            except OSError:
                tcp_splice.close_sock(sock)
                sock = None

        if tcp_endpoint is not None:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.setblocking(False)
                tcp_splice.tune_socket(sock, keepalive=False, nodelay=True)
                err = sock.connect_ex(tcp_endpoint)
                if err not in (0, errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK):
                    tcp_splice.close_sock(sock)
                    return False
                with self._io_lock:
                    self.sock = sock
                    self.is_tls = False
                    self.last_rx = now
                    self.last_ping = now
                    self._connect_deadline = now + 8.0
                    if err == 0:
                        self.state = "mqtt"
                        self._out.extend(mqtt_wire.build_connect(self.client_id, keepalive=self.keepalive_s))
                    else:
                        self.state = "tcp"
                return True
            except OSError:
                tcp_splice.close_sock(sock)
        return False

    def open_mtls(
        self,
        host: str,
        port: int,
        cafile: Path,
        crtfile: Path,
        keyfile: Path,
        *,
        expected_cn: str = "",
    ) -> bool:
        self.close(silent=True)
        self.expected_peer_cn = expected_cn
        raw: socket.socket | None = None
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(cafile=str(cafile))
            ctx.load_cert_chain(certfile=str(crtfile), keyfile=str(keyfile))

            raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw.setblocking(False)
            tcp_splice.tune_socket(raw, keepalive=True, nodelay=True)
            err = raw.connect_ex((host, int(port)))
            if err not in (0, errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK):
                tcp_splice.close_sock(raw)
                return False

            now = time.monotonic()
            with self._io_lock:
                self.is_tls = True
                self._ssl_ctx = ctx
                self.last_rx = now
                self.last_ping = now
                self._connect_deadline = now + 10.0
                if err == 0:
                    ssock = ctx.wrap_socket(raw, do_handshake_on_connect=False)
                    self.sock = ssock
                    self.state = "tls"
                    self._tls_want_write = True
                else:
                    self.sock = raw
                    self.state = "tcp"
            return True
        except Exception as exc:
            if self.on_log_error is not None:
                self.on_log_error(f"mtls-open:{self.name}", f"{self.name} mTLS setup failed: {exc}")
            tcp_splice.close_sock(raw)
            return False

    def close(self, sel: selectors.BaseSelector | None = None, *, reason: str = "", silent: bool = False) -> None:
        with self._io_lock:
            sock = self.sock
            self.sock = None
            self.state = "closed"
            self.is_tls = False
            self._ssl_ctx = None
            self.subs.clear()
            self._rx.clear()
            self._out.clear()
            self._tls_want_write = False
            prev_mask = self._sel_mask
            self._sel_mask = 0
        if sel is not None and sock is not None and prev_mask:
            with contextlib.suppress(Exception):
                sel.unregister(sock)
        tcp_splice.close_sock(sock)
        if not silent and reason:
            self.on_close(self, reason)

    def _alloc_pkt_id(self) -> int:
        with self._io_lock:
            pid = self._next_pkt_id
            self._next_pkt_id = (pid % 0xFFFF) + 1
            return pid

    def queue_send(self, raw: bytes) -> bool:
        with self._io_lock:
            if self.sock is None or self.state not in ("mqtt", "ready"):
                return False
            if len(self._out) + len(raw) > self.max_out_buf:
                return False
            self._out.extend(raw)
        if self.on_wake is not None:
            self.on_wake()
        return True

    def subscribe(self, topics: tuple[str, ...] | list[str]) -> bool:
        with self._io_lock:
            req = [t for t in topics if t and t not in self.subs]
            ready = self.state == "ready" and self.sock is not None
        if not req:
            return True
        if not ready:
            return False
        if not self.queue_send(mqtt_wire.build_subscribe(self._alloc_pkt_id(), req)):
            return False
        with self._io_lock:
            self.subs.update(req)
        return True

    def unsubscribe(self, topics: tuple[str, ...] | list[str]) -> bool:
        with self._io_lock:
            req = [t for t in topics if t and t in self.subs]
            ready = self.state == "ready" and self.sock is not None
        if not req:
            return True
        if not ready:
            with self._io_lock:
                self.subs.difference_update(req)
            return True
        if not self.queue_send(mqtt_wire.build_unsubscribe(self._alloc_pkt_id(), req)):
            return False
        with self._io_lock:
            self.subs.difference_update(req)
        return True

    def publish_mips(
        self,
        topic: str,
        payload: bytes | str,
        *,
        msg_id: int,
        reply_topic: str | None = None,
        version: str = "local",
    ) -> bool:
        packed = mips_wire.pack_mips_message(msg_id, payload, reply_topic=reply_topic, version=version)
        return self.queue_send(mqtt_wire.build_publish(topic, packed))

    def _step_tls(self, sel: selectors.BaseSelector | None) -> bool:
        sock = self.sock
        if sock is None:
            return False
        try:
            sock.do_handshake()  # type: ignore[attr-defined]
        except ssl.SSLWantReadError:
            self._tls_want_write = False
            return True
        except ssl.SSLWantWriteError:
            self._tls_want_write = True
            return True
        except (OSError, ssl.SSLError) as exc:
            self.close(sel, reason=f"tls handshake failed: {exc}")
            return False

        self._tls_want_write = False
        if self.expected_peer_cn:
            cn = extract_peer_cn(sock.getpeercert())  # type: ignore[attr-defined]
            if cn != self.expected_peer_cn:
                self.close(sel, reason=f"peer cert CN mismatch: got={cn!r} expected={self.expected_peer_cn!r}")
                return False

        with self._io_lock:
            self.state = "mqtt"
            self.last_rx = time.monotonic()
            self.last_ping = self.last_rx
            self._out.extend(mqtt_wire.build_connect(self.client_id, keepalive=self.keepalive_s))
        return True

    def _flush_out(self, sel: selectors.BaseSelector | None) -> bool:
        with self._io_lock:
            sock = self.sock
            if sock is None:
                return False
            self._tls_want_write = False
            while self._out:
                try:
                    sent = sock.send(self._out)
                except ssl.SSLWantWriteError:
                    self._tls_want_write = True
                    return True
                except ssl.SSLWantReadError:
                    return True
                except BlockingIOError:
                    return True
                except (OSError, ssl.SSLError) as exc:
                    err_reason = f"write error: {exc}"
                    break
                if sent <= 0:
                    return True
                del self._out[:sent]
            else:
                return True
        self.close(sel, reason=err_reason)
        return False

    def handle_events(self, sel: selectors.BaseSelector, mask: int, now: float) -> None:
        sock = self.sock
        if sock is None:
            return
        if self.state == "tcp":
            err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if err != 0:
                self.close(sel, reason=f"tcp connect failed errno={err}")
                return
            if self.is_tls:
                ssl_ctx = self._ssl_ctx
                if ssl_ctx is None:
                    self.close(sel, reason="missing tls context")
                    return
                try:
                    ssock = ssl_ctx.wrap_socket(sock, do_handshake_on_connect=False)
                except (OSError, ssl.SSLError) as exc:
                    self.close(sel, reason=f"tls wrap failed: {exc}")
                    return
                with self._io_lock:
                    if self.sock is sock:
                        prev_mask = self._sel_mask
                        if prev_mask:
                            with contextlib.suppress(Exception):
                                sel.unregister(sock)
                        self.sock = ssock
                        self.state = "tls"
                        if prev_mask:
                            sel.register(ssock, prev_mask, data=self)
                if not self._step_tls(sel):
                    return
                if self.state == "mqtt":
                    self._flush_out(sel)
            else:
                with self._io_lock:
                    self.state = "mqtt"
                    self._out.extend(mqtt_wire.build_connect(self.client_id, keepalive=self.keepalive_s))
                self._flush_out(sel)
            return

        if self.state == "tls":
            if not self._step_tls(sel):
                return
            if self.state == "mqtt":
                self._flush_out(sel)
            return

        if mask & selectors.EVENT_WRITE:
            if not self._flush_out(sel):
                return
        elif self._tls_want_write and (mask & selectors.EVENT_READ):
            if not self._flush_out(sel):
                return

        if mask & selectors.EVENT_READ:
            while True:
                try:
                    chunk = sock.recv(65536)
                except (ssl.SSLWantReadError, BlockingIOError):
                    break
                except ssl.SSLWantWriteError:
                    self._tls_want_write = True
                    break
                except (OSError, ssl.SSLError) as exc:
                    self.close(sel, reason=f"read error: {exc}")
                    return
                if not chunk:
                    self.close(sel, reason="eof")
                    return
                self.last_rx = now
                self._rx.extend(chunk)
                if len(self._rx) > self.max_packet_bytes * 2:
                    self.close(sel, reason="rx buffer overflow")
                    return
                if not self._drain_rx(sel, now):
                    return
                if not self.is_tls:
                    break
                with self._io_lock:
                    if not self.sock:
                        break

    def _drain_rx(self, sel: selectors.BaseSelector, now: float) -> bool:
        try:
            frames = mqtt_wire.drain_packets(self._rx, max_packet=self.max_packet_bytes)
        except Exception as exc:
            self.close(sel, reason=f"malformed mqtt frame: {exc}")
            return False
        for ptype, flags, body in frames:
            hdr_type = (ptype & 0x0F) << 4
            if hdr_type == mqtt_wire.CONNACK:
                if len(body) < 2 or body[1] != 0:
                    self.close(sel, reason=f"connack rejected rc={body[1] if len(body) >= 2 else -1}")
                    return False
                if self.state == "mqtt":
                    self.state = "ready"
                    self.connected_at = now
                    self.on_ready(self)
            elif hdr_type == mqtt_wire.PUBLISH:
                parsed = mqtt_wire.parse_publish_body(hdr_type | flags, body)
                if parsed is not None:
                    topic, pkt_id, payload = parsed
                    if pkt_id is not None:
                        self.queue_send(mqtt_wire.build_puback(pkt_id))
                    self.on_publish(topic, payload)
        return True

    def tick(self, sel: selectors.BaseSelector, now: float) -> None:
        if self.sock is None or self.state == "closed":
            return
        if self.state != "ready":
            if now >= self._connect_deadline:
                self.close(sel, reason="connect timeout")
            return
        if now - self.last_rx > self.rx_timeout_s:
            self.close(sel, reason="keepalive timeout")
            return
        if now - self.last_ping >= self.ping_interval_s:
            if self.queue_send(mqtt_wire.encode_pingreq()):
                self.last_ping = now
