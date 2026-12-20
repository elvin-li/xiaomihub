#!/usr/bin/env python3
"""Shared single-connection MQTT v3.1.1 + MIPS TLV transport client.

Lets multiple native services share one socket, one `selectors.DefaultSelector`
loop, and one `WakePipe` inside PID 1 without duplicate framing or ping loops.
"""
from __future__ import annotations

import contextlib
import json
import os
import selectors
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Callable

ROOT = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or Path(__file__).resolve().parents[2])
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from loglimit import flush_all, write_line
from net import tcp_splice, wake_loop
import runtime  # noqa: F401
from wire import mips as mips_wire
from wire import mqtt as mqtt_wire

_DEFAULT_PORT = 8884
_MQTT_KEEPALIVE_S = 120
_DEFAULT_PING_S = 30.0
_PACKET_LIMIT_BYTES = 2 * 1024 * 1024
_MAX_SUB_RETRIES = 3
_SUB_RETRY_BASE_S = 1.0


def _default_log(msg: str) -> None:
    write_line(sys.stderr, f"[mips-bus] {msg}\n")


class MipsBusClient:
    """Single-connection MQTT v3.1.1 + MIPS TLV bus shared across handlers."""

    def __init__(
        self,
        *,
        client_id: str,
        unix_sock: Path | str,
        tcp_endpoint: tuple[str, int] | None = ("127.0.0.1", _DEFAULT_PORT),
        keepalive_s: int = _MQTT_KEEPALIVE_S,
        ping_interval_fn: Callable[[], float] | None = None,
        decode_len_fn: Callable[[bytes | bytearray, int], tuple[int, int] | None] | None = None,
        selector_factory: Callable[[], selectors.BaseSelector] | None = None,
        packet_limit: int = _PACKET_LIMIT_BYTES,
        log_fn: Callable[[str], None] | None = None,
    ) -> None:
        self.client_id = client_id
        self.unix_sock = Path(unix_sock)
        self.tcp_endpoint = tcp_endpoint
        self.keepalive_s = int(keepalive_s)
        self._ping_interval_fn = ping_interval_fn or (lambda: _DEFAULT_PING_S)
        self._decode_len_fn = decode_len_fn or mqtt_wire.decode_remaining_length
        self._selector_factory = selector_factory or selectors.DefaultSelector
        self._packet_limit = int(packet_limit)
        self._log = log_fn or _default_log

        self._lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._wake: wake_loop.WakePipe | None = None

        seed = int.from_bytes(os.urandom(4), "little") & 0x7FFFFFFF
        self._next_msg_id = seed or 1
        self._next_pkt_id = 1

        self._subscribe_topics: list[str] = []
        self._dynamic_subs: set[str] = set()
        self._wire_subs: set[str] = set()
        self._pending_subs: dict[int, list[str]] = {}
        self._rejected_subs: set[str] = set()
        self._sub_retries: dict[str, int] = {}
        self._sub_retry_due: dict[str, float] = {}
        self._on_sub_reject_cbs: list[Callable[[str, int], None]] = []

        self._topic_handlers: dict[str, list[Callable[[str, mips_wire.MipsMessage], None]]] = {}
        self._prefix_handlers: list[tuple[str, Callable[[str, mips_wire.MipsMessage], None]]] = []
        self._on_connect_cbs: list[Callable[[threading.Event], None]] = []
        self._on_disconnect_cbs: list[Callable[[], None]] = []
        self._on_ping_cbs: list[Callable[[], None]] = []
        self._periodic_cbs: list[tuple[Callable[[], float], Callable[[float], None]]] = []
        self._extra_fd_providers: list[Callable[[], tuple[socket.socket | None, Callable[[], None]]]] = []
        self._pending_calls: dict[int, tuple[threading.Event, list[bytes | None]]] = {}

    def alloc_msg_id(self) -> int:
        with self._lock:
            mid = (self._next_msg_id + 1) & 0xFFFFFFFF
            if mid == 0:
                mid = 1
            self._next_msg_id = mid
            return mid

    def _alloc_pkt_id_locked(self) -> int:
        pid = self._next_pkt_id
        self._next_pkt_id = (pid % 0xFFFF) + 1
        return pid

    def is_connected(self) -> bool:
        with self._send_lock:
            return self._sock is not None

    def poke(self) -> None:
        wake = self._wake
        if wake is not None:
            wake.poke()

    def close(self) -> None:
        self.poke()

    def _add_static_sub(self, topic: str) -> None:
        if topic and topic not in self._subscribe_topics:
            self._subscribe_topics.append(topic)

    def register_topic(
        self,
        topic: str,
        fn: Callable[[str, mips_wire.MipsMessage], None],
        *,
        subscribe: bool = True,
    ) -> None:
        with self._lock:
            self._topic_handlers.setdefault(topic, []).append(fn)
            if subscribe:
                self._add_static_sub(topic)

    def register_prefix(
        self,
        prefix: str,
        fn: Callable[[str, mips_wire.MipsMessage], None],
        *,
        subscribe_filter: str | None = None,
    ) -> None:
        with self._lock:
            self._prefix_handlers.append((prefix, fn))
            if subscribe_filter:
                self._add_static_sub(subscribe_filter)

    def register_on_connect(self, fn: Callable[[threading.Event], None]) -> None:
        with self._lock:
            self._on_connect_cbs.append(fn)

    def register_on_disconnect(self, fn: Callable[[], None]) -> None:
        with self._lock:
            self._on_disconnect_cbs.append(fn)

    def register_on_sub_reject(self, fn: Callable[[str, int], None]) -> None:
        with self._lock:
            self._on_sub_reject_cbs.append(fn)

    @property
    def rejected_subs(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._rejected_subs)

    @property
    def wire_subs(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._wire_subs)

    def register_on_ping(self, fn: Callable[[], None]) -> None:
        with self._lock:
            self._on_ping_cbs.append(fn)

    def register_periodic(
        self,
        interval_fn: Callable[[], float],
        fn: Callable[[float], None],
    ) -> None:
        with self._lock:
            self._periodic_cbs.append((interval_fn, fn))

    def register_extra_fd(
        self,
        provider: Callable[[], tuple[socket.socket | None, Callable[[], None]]],
    ) -> None:
        with self._lock:
            self._extra_fd_providers.append(provider)

    def resolve_reply(self, msg: mips_wire.MipsMessage) -> bool:
        """Resolve an in-flight `call_mips_api` waiter by `msg.msg_id`."""
        with self._lock:
            waiter = self._pending_calls.get(msg.msg_id)
        if waiter is None:
            return False
        waiter[1][0] = msg.payload
        waiter[0].set()
        return True

    def send_raw(self, pkt: bytes) -> bool:
        with self._send_lock:
            sock = self._sock
            if sock is None:
                return False
            try:
                tcp_splice.send_all_nb(sock, pkt, stall_s=5.0)
                return True
            except (OSError, TimeoutError, ValueError):
                if self._sock is sock:
                    self._sock = None
                with contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)
                self.poke()
                return False

    def publish_mips(
        self,
        topic: str,
        payload: bytes | str,
        *,
        msg_id: int | None = None,
        reply_topic: str | None = None,
        version: str = "local",
    ) -> bool:
        mid = self.alloc_msg_id() if msg_id is None else msg_id
        packed = mips_wire.pack_mips_message(mid, payload, reply_topic=reply_topic, version=version)
        return self.send_raw(mqtt_wire.build_publish(topic, packed))

    def reply(
        self,
        req_msg: mips_wire.MipsMessage,
        payload: bytes | str,
        *,
        version: str = "local",
    ) -> bool:
        if not req_msg.reply_topic:
            return False
        return self.publish_mips(req_msg.reply_topic, payload, msg_id=req_msg.msg_id, version=version)

    def reply_error(self, req_msg: mips_wire.MipsMessage, code: int, message: str) -> bool:
        return self.reply(req_msg, mips_wire.format_mips_error(code, message))

    def call_mips_api(
        self,
        topic: str,
        payload: str | bytes,
        *,
        reply_topic: str,
        timeout_s: float = 5.0,
        msg_id: int | None = None,
    ) -> dict | None:
        mid = self.alloc_msg_id() if msg_id is None else msg_id
        done = threading.Event()
        box: list[bytes | None] = [None]
        need_dyn_sub = False
        with self._lock:
            if reply_topic not in self._topic_handlers:
                self._topic_handlers[reply_topic] = [lambda _t, m: self.resolve_reply(m)]
                self._add_static_sub(reply_topic)
                need_dyn_sub = True
            self._pending_calls[mid] = (done, box)
        if need_dyn_sub and self.is_connected():
            self.subscribe_dynamic((reply_topic,))
        try:
            ok = self.publish_mips(topic, payload, msg_id=mid, reply_topic=reply_topic)
            if not ok or not done.wait(timeout_s):
                return None
            raw = box[0]
            if not raw:
                return None
            obj = json.loads(raw.decode("utf-8", "replace"))
            if isinstance(obj, dict) and "error" not in obj:
                return obj
            return None
        except Exception:
            return None
        finally:
            with self._lock:
                self._pending_calls.pop(mid, None)

    def subscribe_dynamic(self, topics: tuple[str, ...] | list[str]) -> bool:
        req = list(dict.fromkeys(t for t in topics if t))
        if not req:
            return True
        with self._lock:
            self._dynamic_subs.update(req)
            inflight = {t for ts in self._pending_subs.values() for t in ts}
            missing = [t for t in req if t not in self._wire_subs and t not in inflight]
            if not missing:
                return True
            pkt_id = self._alloc_pkt_id_locked()
            self._pending_subs[pkt_id] = list(missing)
        with self._send_lock:
            if self._sock is None:
                with self._lock:
                    self._pending_subs.pop(pkt_id, None)
                self.poke()
                return False
        if not self.send_raw(mqtt_wire.build_subscribe(pkt_id, missing)):
            with self._lock:
                self._pending_subs.pop(pkt_id, None)
            return False
        return True

    def unsubscribe_dynamic(self, topics: tuple[str, ...] | list[str]) -> bool:
        req = [t for t in topics if t]
        if not req:
            return True
        with self._lock:
            self._dynamic_subs.difference_update(req)
            self._rejected_subs.difference_update(req)
            for t in req:
                self._sub_retries.pop(t, None)
                self._sub_retry_due.pop(t, None)
            active = [t for t in req if t in self._wire_subs]
            if not active:
                return True
            pkt_id = self._alloc_pkt_id_locked()
        with self._send_lock:
            if self._sock is None:
                return True
        if not self.send_raw(mqtt_wire.build_unsubscribe(pkt_id, active)):
            return False
        with self._lock:
            self._wire_subs.difference_update(active)
        return True

    def _handle_suback(self, body: bytes) -> None:
        if len(body) < 2:
            self._log("malformed SUBACK (short body)")
            return
        pkt_id = int.from_bytes(body[:2], "big")
        rcs = body[2:]
        rejected_events: list[tuple[str, int]] = []
        now_mono = time.monotonic()
        with self._lock:
            topics = self._pending_subs.pop(pkt_id, None)
            if topics is None:
                return
            if len(rcs) != len(topics):
                self._log(f"SUBACK length mismatch pkt_id={pkt_id}: got {len(rcs)}, expected {len(topics)}")
            wanted = set(self._subscribe_topics) | self._dynamic_subs
            cbs = list(self._on_sub_reject_cbs)
            for idx, topic in enumerate(topics):
                rc = rcs[idx] if idx < len(rcs) else 0x80
                if rc in (0, 1, 2):
                    self._wire_subs.add(topic)
                    self._rejected_subs.discard(topic)
                    self._sub_retries.pop(topic, None)
                    self._sub_retry_due.pop(topic, None)
                else:
                    self._wire_subs.discard(topic)
                    self._rejected_subs.add(topic)
                    rejected_events.append((topic, rc))
                    self._log(f"SUBACK rejected topic={topic!r} rc=0x{rc:02x}")
                    attempts = self._sub_retries.get(topic, 0)
                    if topic in wanted and attempts < _MAX_SUB_RETRIES:
                        self._sub_retries[topic] = attempts + 1
                        self._sub_retry_due[topic] = now_mono + (_SUB_RETRY_BASE_S * (2 ** attempts))
        for topic, rc in rejected_events:
            for cb in cbs:
                cb(topic, rc)

    def _flush_due_sub_retries(self, now_mono: float) -> None:
        with self._lock:
            due = [t for t, ts in self._sub_retry_due.items() if now_mono >= ts]
            for t in due:
                self._sub_retry_due.pop(t, None)
            if not due:
                return
            wanted = set(self._subscribe_topics) | self._dynamic_subs
            inflight = {t for ts in self._pending_subs.values() for t in ts}
            retry = [t for t in due if t in wanted and t not in self._wire_subs and t not in inflight]
            if not retry:
                return
            pkt_id = self._alloc_pkt_id_locked()
            self._pending_subs[pkt_id] = list(retry)
        if not self.send_raw(mqtt_wire.build_subscribe(pkt_id, retry)):
            with self._lock:
                self._pending_subs.pop(pkt_id, None)

    def dispatch_publish(self, topic: str, raw_payload: bytes) -> None:
        msg = mips_wire.unpack_mips_message(raw_payload)
        if msg is None:
            return
        with self._lock:
            exact = list(self._topic_handlers.get(topic, ()))
            prefixed = [fn for pfx, fn in self._prefix_handlers if topic.startswith(pfx)]
        for fn in exact:
            fn(topic, msg)
        for fn in prefixed:
            fn(topic, msg)

    def _open_broker_socket(self) -> socket.socket | None:
        if self.unix_sock.exists():
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                s.settimeout(3.0)
                s.connect(str(self.unix_sock))
                return s
            except OSError:
                with contextlib.suppress(OSError):
                    s.close()
        if self.tcp_endpoint is not None:
            try:
                s = socket.create_connection(self.tcp_endpoint, timeout=3.0)
                tcp_splice.tune_socket(s, keepalive=False, nodelay=True)
                return s
            except OSError:
                pass
        return None

    def serve_forever(self, stop: threading.Event | None = None, *, wake_via_close: bool = False) -> int:
        evt = stop if stop is not None else threading.Event()
        wake = wake_loop.WakePipe()
        self._wake = wake
        unbind_stop = None
        if not wake_via_close:
            unbind_stop = wake_loop.bind_stop_wake(evt, wake.poke, name=f"{self.client_id}-stop")
        wr = wake.r
        try:
            retry_s = 0.5
            while not evt.is_set():
                sock = self._open_broker_socket()
                if sock is None:
                    if evt.wait(retry_s):
                        break
                    retry_s = min(15.0, retry_s * 2.0)
                    continue

                sel = self._selector_factory()
                conn_stop = threading.Event()
                bad_connack = False
                registered_extra: dict[int, tuple[socket.socket, Callable[[], None]]] = {}
                try:
                    sock.sendall(mqtt_wire.build_connect(self.client_id, keepalive=self.keepalive_s))
                    connack = bytearray()
                    while len(connack) < 4:
                        chunk = sock.recv(4 - len(connack))
                        if not chunk:
                            break
                        connack.extend(chunk)
                    if len(connack) < 4 or (connack[0] & 0xF0) != mqtt_wire.CONNACK or connack[3] != 0:
                        bad_connack = True
                    else:
                        retry_s = 0.5
                        sock.setblocking(False)
                        with self._lock:
                            with self._send_lock:
                                pkt_id = self._alloc_pkt_id_locked()
                                all_topics = list(dict.fromkeys([*self._subscribe_topics, *sorted(self._dynamic_subs)]))
                                self._wire_subs.clear()
                                self._pending_subs.clear()
                                self._rejected_subs.clear()
                                self._sub_retries.clear()
                                self._sub_retry_due.clear()
                                if all_topics:
                                    self._pending_subs[pkt_id] = list(all_topics)
                                    tcp_splice.send_all_nb(sock, mqtt_wire.build_subscribe(pkt_id, all_topics), stall_s=5.0)
                                self._sock = sock
                            on_connects = list(self._on_connect_cbs)

                        sel.register(sock, selectors.EVENT_READ)
                        if wr is not None:
                            sel.register(wr, selectors.EVENT_READ)

                        for cb in on_connects:
                            cb(conn_stop)

                        buf = bytearray()
                        skip = 0
                        last_ping = time.monotonic()
                        last_rx = last_ping
                        periodic_last: list[float] = [last_ping] * len(self._periodic_cbs)
                        while not evt.is_set():
                            # Sync dynamic extra sockets (e.g. non-blocking ot 54322 stream) into this selector.
                            with self._lock:
                                providers = list(self._extra_fd_providers)
                                periodic_snapshot = list(self._periodic_cbs)
                            for p_idx, prov in enumerate(providers):
                                extra_sock, extra_cb = prov()
                                prev = registered_extra.get(p_idx)
                                if prev is not None and prev[0] is not extra_sock:
                                    with contextlib.suppress(Exception):
                                        sel.unregister(prev[0])
                                    registered_extra.pop(p_idx, None)
                                    prev = None
                                if extra_sock is not None and prev is None:
                                    try:
                                        sel.register(extra_sock, selectors.EVENT_READ)
                                        registered_extra[p_idx] = (extra_sock, extra_cb)
                                    except (ValueError, KeyError, OSError):
                                        pass
                            while len(periodic_last) < len(periodic_snapshot):
                                periodic_last.append(time.monotonic())

                            now_sel = time.monotonic()
                            ping_int = max(0.05, float(self._ping_interval_fn()))
                            next_due = last_ping + ping_int
                            for p_idx, (int_fn, _fn) in enumerate(periodic_snapshot):
                                iv = max(0.0, float(int_fn()))
                                due = periodic_last[p_idx] + iv
                                if due < next_due:
                                    next_due = due
                            with self._lock:
                                if self._sub_retry_due:
                                    retry_due = min(self._sub_retry_due.values())
                                    if retry_due < next_due:
                                        next_due = retry_due
                            events = sel.select(timeout=max(0.01, next_due - now_sel))
                            now_mono = time.monotonic()
                            wake_hit = False
                            sock_hit = False
                            extra_hits: list[Callable[[], None]] = []
                            for key, _mask in events:
                                fobj = key.fileobj
                                if wr is not None and fobj is wr:
                                    wake_hit = True
                                elif fobj is sock:
                                    sock_hit = True
                                else:
                                    for esock, ecb in registered_extra.values():
                                        if fobj is esock:
                                            extra_hits.append(ecb)
                                            break
                            if wake_hit:
                                wake.drain()
                            for ecb in extra_hits:
                                ecb()
                            if sock_hit:
                                try:
                                    chunk = sock.recv(65536)
                                except BlockingIOError:
                                    chunk = None
                                except OSError:
                                    break
                                if chunk == b"":
                                    break
                                if chunk:
                                    last_rx = now_mono
                                if chunk and skip:
                                    dropped = min(skip, len(chunk))
                                    skip -= dropped
                                    chunk = chunk[dropped:]
                                if chunk:
                                    buf.extend(chunk)
                                    if len(buf) > self._packet_limit * 2:
                                        break
                                    pos = 0
                                    end = len(buf)
                                    while end - pos >= 2:
                                        decoded = self._decode_len_fn(buf, pos + 1)
                                        if decoded is None:
                                            break
                                        rem_len, hdr_end = decoded
                                        pkt_end = hdr_end + rem_len
                                        pkt_len = pkt_end - pos
                                        if pkt_len > self._packet_limit + 16:
                                            step_drop = min(pkt_end, end)
                                            skip = pkt_end - step_drop
                                            pos = step_drop
                                            self._log(f"dropped oversize MQTT packet ({pkt_len} bytes)")
                                            continue
                                        if end < pkt_end:
                                            break
                                        first_byte = buf[pos]
                                        body = bytes(buf[hdr_end:pkt_end])
                                        pos = pkt_end
                                        if (first_byte & 0xF0) == mqtt_wire.PUBLISH:
                                            parsed = mqtt_wire.parse_publish_body(first_byte, body)
                                            if parsed is not None:
                                                self.dispatch_publish(parsed[0], parsed[2])
                                        elif (first_byte & 0xF0) == mqtt_wire.SUBACK:
                                            self._handle_suback(body)
                                    if pos:
                                        del buf[:pos]

                            if self._sock is not sock:
                                break
                            if now_mono - last_rx > (ping_int * 3.5):
                                self._log("broker keepalive idle timeout; reconnecting")
                                break
                            if now_mono - last_ping >= ping_int:
                                if not self.send_raw(mqtt_wire.encode_pingreq()):
                                    break
                                last_ping = now_mono
                                with self._lock:
                                    ping_cbs = list(self._on_ping_cbs)
                                for pcb in ping_cbs:
                                    pcb()

                            for p_idx, (int_fn, fn) in enumerate(periodic_snapshot):
                                iv = max(0.0, float(int_fn()))
                                if now_mono - periodic_last[p_idx] >= iv:
                                    periodic_last[p_idx] = now_mono
                                    fn(now_mono)
                            self._flush_due_sub_retries(now_mono)
                except (OSError, TimeoutError) as exc:
                    if not bad_connack:
                        self._log(f"broker loop error: {type(exc).__name__}")
                except Exception as exc:
                    self._log(f"broker loop error: {type(exc).__name__}")
                finally:
                    conn_stop.set()
                    for prev_sock, _cb in registered_extra.values():
                        with contextlib.suppress(Exception):
                            sel.unregister(prev_sock)
                    registered_extra.clear()
                    with contextlib.suppress(Exception):
                        sel.close()
                    with self._lock:
                        with self._send_lock:
                            self._wire_subs.clear()
                            self._pending_subs.clear()
                            self._sub_retry_due.clear()
                            if self._sock is sock:
                                self._sock = None
                        for wait_evt, _box in self._pending_calls.values():
                            wait_evt.set()
                        on_disconnects = list(self._on_disconnect_cbs)
                    for dcb in on_disconnects:
                        dcb()
                    tcp_splice.close_sock(sock)
                if not evt.is_set():
                    wait_s = min(15.0, max(1.0, retry_s)) if bad_connack else retry_s
                    evt.wait(wait_s)
                    retry_s = min(15.0, retry_s * 2.0)
        finally:
            if unbind_stop is not None:
                unbind_stop()
            evt.set()
            self._wake = None
            wake.close()
            flush_all()
        return 0
