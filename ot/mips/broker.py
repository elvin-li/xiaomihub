"""In-process stdlib MQTT v3.1.1 local MIPS message broker for PID 1.

Replaces the external ``/usr/sbin/mosquitto`` child process (~2.28 MiB PSS) on
``/opt/miot_rootfs/tmp/mosquitto.sock`` and ``127.0.0.1:8884`` inside a single
``selectors.DefaultSelector`` loop, while preserving ``XH_NATIVE_MIPS_BROKER=0``
subprocess fallback.
"""
from __future__ import annotations

import contextlib
from dataclasses import dataclass, field
import errno
import os
from pathlib import Path
import selectors
import socket
import struct
import sys
import threading
import time

ROOT = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or Path(__file__).resolve().parents[2])
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from loglimit import write_line
from net import tcp_splice, wake_loop
import runtime
from wire import mqtt as mqtt_wire

_DC_SLOTS = runtime.DC_SLOTS
_U16 = struct.Struct("!H")

DEFAULT_MIPS_PORT = 8884
_DEFAULT_MAX_CLIENTS = 64
_DEFAULT_MAX_PACKET = 2 * 1024 * 1024
_DEFAULT_MAX_OUT_BUF = 1024 * 1024
_DEFAULT_MAX_SUBS = 512
_DEFAULT_MAX_RETAINED = 256


def log(msg: str) -> None:
    write_line(sys.stderr, f"[mips-broker] {msg}\n")


def _read_u16_str(buf: bytes, pos: int) -> tuple[str, int] | None:
    if pos + 2 > len(buf):
        return None
    n = _U16.unpack_from(buf, pos)[0]
    pos += 2
    if pos + n > len(buf):
        return None
    return buf[pos : pos + n].decode("utf-8", "replace"), pos + n


def _read_u16_bytes(buf: bytes, pos: int) -> tuple[bytes, int] | None:
    if pos + 2 > len(buf):
        return None
    n = _U16.unpack_from(buf, pos)[0]
    pos += 2
    if pos + n > len(buf):
        return None
    return buf[pos : pos + n], pos + n


def _is_wildcard(topic_filter: str) -> bool:
    return ("+" in topic_filter) or ("#" in topic_filter)


@dataclass(eq=False, **_DC_SLOTS)
class _BrokerClient:
    sock: socket.socket
    fd: int
    client_id: str = ""
    connected: bool = False
    clean_disconnect: bool = False
    keepalive_s: int = 60
    last_rx: float = 0.0
    next_pkt_id: int = 1
    will_topic: str = ""
    will_payload: bytes = b""
    will_qos: int = 0
    will_retain: bool = False
    rx: bytearray = field(default_factory=bytearray)
    out: bytearray = field(default_factory=bytearray)
    subs: dict[str, int] = field(default_factory=dict)
    sel_mask: int = 0

    def alloc_pkt_id(self) -> int:
        pid = self.next_pkt_id
        self.next_pkt_id = (pid % 0xFFFF) + 1
        return pid


class LocalMipsBroker:
    """Single-selector non-blocking local MQTT v3.1.1 broker."""

    def __init__(
        self,
        *,
        unix_sock: Path | None = None,
        tcp_host: str = "127.0.0.1",
        tcp_port: int | None = DEFAULT_MIPS_PORT,
        max_clients: int = _DEFAULT_MAX_CLIENTS,
        max_packet_bytes: int = _DEFAULT_MAX_PACKET,
        max_out_buf: int = _DEFAULT_MAX_OUT_BUF,
        max_subs_per_client: int = _DEFAULT_MAX_SUBS,
        max_retained: int = _DEFAULT_MAX_RETAINED,
    ) -> None:
        self.unix_sock = unix_sock
        self.tcp_host = tcp_host
        self.tcp_port = tcp_port
        self.bound_tcp_port: int | None = None
        self.max_clients = max_clients
        self.max_packet_bytes = max_packet_bytes
        self.max_out_buf = max_out_buf
        self.max_subs_per_client = max_subs_per_client
        self.max_retained = max_retained

        self._lock = threading.Lock()
        self._closed = False
        self._started = False
        self._sel: selectors.BaseSelector | None = None
        self._wake: wake_loop.WakePipe | None = None
        self._unix_srv: socket.socket | None = None
        self._tcp_srv: socket.socket | None = None
        self._clients: dict[int, _BrokerClient] = {}
        self._by_client_id: dict[str, _BrokerClient] = {}
        self._exact_subs: dict[str, set[_BrokerClient]] = {}
        self._wild_subs: dict[str, set[_BrokerClient]] = {}
        self._retained: dict[str, tuple[int, bytes]] = {}

    def start(self) -> None:
        """Bind Unix and TCP listening sockets synchronously before entering ``serve_forever``."""
        with self._lock:
            if self._started or self._closed:
                return
            sel = selectors.DefaultSelector()
            wake = wake_loop.WakePipe()
            unix_srv: socket.socket | None = None
            tcp_srv: socket.socket | None = None
            try:
                sel.register(wake.r, selectors.EVENT_READ, data=("wake", None))
                if self.unix_sock is not None:
                    self.unix_sock.parent.mkdir(parents=True, exist_ok=True)
                    with contextlib.suppress(OSError):
                        self.unix_sock.unlink(missing_ok=True)
                    unix_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    unix_srv.setblocking(False)
                    unix_srv.bind(str(self.unix_sock))
                    with contextlib.suppress(OSError):
                        os.chmod(self.unix_sock, 0o777)
                    unix_srv.listen(64)
                    sel.register(unix_srv, selectors.EVENT_READ, data=("accept", "unix"))

                if self.tcp_port is not None:
                    tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    tcp_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    tcp_srv.setblocking(False)
                    tcp_srv.bind((self.tcp_host, int(self.tcp_port)))
                    self.bound_tcp_port = int(tcp_srv.getsockname()[1])
                    tcp_srv.listen(64)
                    sel.register(tcp_srv, selectors.EVENT_READ, data=("accept", "tcp"))

                self._sel = sel
                self._wake = wake
                self._unix_srv = unix_srv
                self._tcp_srv = tcp_srv
                self._started = True
            except BaseException:
                tcp_splice.close_sock(unix_srv)
                tcp_splice.close_sock(tcp_srv)
                if self.unix_sock is not None:
                    with contextlib.suppress(OSError):
                        self.unix_sock.unlink(missing_ok=True)
                with contextlib.suppress(Exception):
                    sel.close()
                wake.close()
                raise

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            wake = self._wake
        if wake is not None:
            wake.poke()

    def _sync_client(self, sel: selectors.BaseSelector, cli: _BrokerClient) -> None:
        want = selectors.EVENT_READ | (selectors.EVENT_WRITE if cli.out else 0)
        if want == cli.sel_mask:
            return
        try:
            if cli.sel_mask == 0:
                sel.register(cli.sock, want, data=("client", cli))
            else:
                sel.modify(cli.sock, want, data=("client", cli))
            cli.sel_mask = want
        except (OSError, ValueError, KeyError):
            self._drop_client(sel, cli, reason="selector error")

    def _queue_send(self, sel: selectors.BaseSelector, cli: _BrokerClient, data: bytes) -> bool:
        if len(cli.out) + len(data) > self.max_out_buf:
            self._drop_client(sel, cli, reason="send buffer full")
            return False
        cli.out.extend(data)
        self._sync_client(sel, cli)
        return True

    def _drop_client(
        self,
        sel: selectors.BaseSelector,
        cli: _BrokerClient,
        *,
        reason: str = "",
        publish_will: bool = True,
    ) -> None:
        if cli.fd not in self._clients:
            return
        self._clients.pop(cli.fd, None)
        if cli.client_id and self._by_client_id.get(cli.client_id) is cli:
            self._by_client_id.pop(cli.client_id, None)
        for flt in list(cli.subs.keys()):
            table = self._wild_subs if _is_wildcard(flt) else self._exact_subs
            subs_set = table.get(flt)
            if subs_set is not None:
                subs_set.discard(cli)
                if not subs_set:
                    table.pop(flt, None)
        cli.subs.clear()
        with contextlib.suppress(Exception):
            sel.unregister(cli.sock)
        cli.sel_mask = 0
        tcp_splice.close_sock(cli.sock)
        if publish_will and cli.connected and not cli.clean_disconnect and cli.will_topic:
            self._dispatch_publish(
                sel,
                cli.will_topic,
                cli.will_payload,
                pub_qos=cli.will_qos,
                retain=cli.will_retain,
            )

    def _dispatch_publish(
        self,
        sel: selectors.BaseSelector,
        topic: str,
        payload: bytes,
        *,
        pub_qos: int = 0,
        retain: bool = False,
    ) -> None:
        if retain:
            if not payload:
                self._retained.pop(topic, None)
            else:
                if topic not in self._retained and len(self._retained) >= self.max_retained:
                    self._retained.pop(next(iter(self._retained)), None)
                self._retained[topic] = (min(pub_qos, 1), payload)

        recipients: dict[int, tuple[_BrokerClient, int]] = {}
        exact = self._exact_subs.get(topic)
        if exact:
            for c in tuple(exact):
                gqos = c.subs.get(topic, 0)
                cur = recipients.get(c.fd)
                if cur is None or gqos > cur[1]:
                    recipients[c.fd] = (c, gqos)

        for flt, subs_set in list(self._wild_subs.items()):
            if not mqtt_wire.topic_matches(flt, topic):
                continue
            for c in tuple(subs_set):
                gqos = c.subs.get(flt, 0)
                cur = recipients.get(c.fd)
                if cur is None or gqos > cur[1]:
                    recipients[c.fd] = (c, gqos)

        if not recipients:
            return

        pkt_qos0: bytes | None = None
        for c, granted_qos in recipients.values():
            eff_qos = 1 if (pub_qos > 0 and granted_qos > 0) else 0
            if eff_qos == 0:
                if pkt_qos0 is None:
                    pkt_qos0 = mqtt_wire.build_publish(topic, payload)
                self._queue_send(sel, c, pkt_qos0)
            else:
                self._queue_send(
                    sel,
                    c,
                    mqtt_wire.build_publish_qos1(topic, c.alloc_pkt_id(), payload),
                )

    def _handle_connect(self, sel: selectors.BaseSelector, cli: _BrokerClient, body: bytes) -> bool:
        if cli.connected:
            self._drop_client(sel, cli, reason="duplicate CONNECT")
            return False
        parsed = _read_u16_str(body, 0)
        if parsed is None:
            self._drop_client(sel, cli, reason="short CONNECT")
            return False
        proto, pos = parsed
        if proto not in ("MQTT", "MQIsdp") or pos + 4 > len(body):
            self._queue_send(sel, cli, mqtt_wire.build_connack(1))
            self._drop_client(sel, cli, reason="unsupported protocol", publish_will=False)
            return False
        pos += 1  # protocol level
        flags = body[pos]
        keepalive = _U16.unpack_from(body, pos + 1)[0]
        pos += 3

        cid_res = _read_u16_str(body, pos)
        if cid_res is None:
            self._drop_client(sel, cli, reason="missing client_id", publish_will=False)
            return False
        client_id, pos = cid_res
        if not client_id:
            client_id = f"xh-anon-{cli.fd}"

        will_topic = ""
        will_payload = b""
        will_qos = 0
        will_retain = False
        if flags & 0x04:
            wt = _read_u16_str(body, pos)
            if wt is None:
                self._drop_client(sel, cli, reason="malformed LWT topic", publish_will=False)
                return False
            will_topic, pos = wt
            wp = _read_u16_bytes(body, pos)
            if wp is None:
                self._drop_client(sel, cli, reason="malformed LWT payload", publish_will=False)
                return False
            will_payload, pos = wp
            will_qos = (flags >> 3) & 0x03
            will_retain = bool(flags & 0x20)

        prev = self._by_client_id.get(client_id)
        if prev is not None and prev is not cli:
            self._drop_client(sel, prev, reason="client_id takeover", publish_will=False)

        cli.client_id = client_id
        cli.connected = True
        cli.keepalive_s = keepalive
        cli.will_topic = will_topic
        cli.will_payload = will_payload
        cli.will_qos = will_qos
        cli.will_retain = will_retain
        self._by_client_id[client_id] = cli
        return self._queue_send(sel, cli, mqtt_wire.build_connack(0))

    def _handle_subscribe(self, sel: selectors.BaseSelector, cli: _BrokerClient, body: bytes) -> bool:
        if len(body) < 2:
            self._drop_client(sel, cli, reason="short SUBSCRIBE")
            return False
        pkt_id = _U16.unpack_from(body, 0)[0]
        pos = 2
        grants: list[int] = []
        new_filters: list[tuple[str, int]] = []
        while pos < len(body):
            res = _read_u16_str(body, pos)
            if res is None or res[1] >= len(body):
                self._drop_client(sel, cli, reason="malformed SUBSCRIBE")
                return False
            flt, pos = res
            req_qos = body[pos] & 0x03
            pos += 1
            if not flt or (flt not in cli.subs and len(cli.subs) >= self.max_subs_per_client):
                grants.append(0x80)
                continue
            grant = min(req_qos, 1)
            grants.append(grant)
            new_filters.append((flt, grant))

        if not self._queue_send(sel, cli, mqtt_wire.build_suback(pkt_id, grants)):
            return False

        for flt, grant in new_filters:
            cli.subs[flt] = grant
            table = self._wild_subs if _is_wildcard(flt) else self._exact_subs
            table.setdefault(flt, set()).add(cli)
            if not _is_wildcard(flt):
                ret = self._retained.get(flt)
                if ret is not None:
                    self._deliver_retained(sel, cli, flt, ret[0], ret[1], grant)
            else:
                for rtopic, (rqos, rpayload) in list(self._retained.items()):
                    if mqtt_wire.topic_matches(flt, rtopic):
                        self._deliver_retained(sel, cli, rtopic, rqos, rpayload, grant)
        return True

    def _deliver_retained(
        self,
        sel: selectors.BaseSelector,
        cli: _BrokerClient,
        topic: str,
        pub_qos: int,
        payload: bytes,
        grant: int,
    ) -> None:
        if pub_qos > 0 and grant > 0:
            pkt = mqtt_wire.build_publish_qos1(topic, cli.alloc_pkt_id(), payload, retain=True)
        else:
            pkt = mqtt_wire.build_publish(topic, payload, retain=True)
        self._queue_send(sel, cli, pkt)

    def _handle_unsubscribe(self, sel: selectors.BaseSelector, cli: _BrokerClient, body: bytes) -> bool:
        if len(body) < 2:
            self._drop_client(sel, cli, reason="short UNSUBSCRIBE")
            return False
        pkt_id = _U16.unpack_from(body, 0)[0]
        pos = 2
        while pos < len(body):
            res = _read_u16_str(body, pos)
            if res is None:
                self._drop_client(sel, cli, reason="malformed UNSUBSCRIBE")
                return False
            flt, pos = res
            if flt in cli.subs:
                cli.subs.pop(flt, None)
                table = self._wild_subs if _is_wildcard(flt) else self._exact_subs
                subs_set = table.get(flt)
                if subs_set is not None:
                    subs_set.discard(cli)
                    if not subs_set:
                        table.pop(flt, None)
        return self._queue_send(sel, cli, mqtt_wire.build_unsuback(pkt_id))

    def _accept_pending(self, sel: selectors.BaseSelector, srv: socket.socket, kind: str, now: float) -> None:
        for _ in range(16):
            try:
                conn, _addr = srv.accept()
            except BlockingIOError:
                return
            except OSError:
                return
            if len(self._clients) >= self.max_clients:
                tcp_splice.close_sock(conn)
                continue
            try:
                conn.setblocking(False)
                if kind == "tcp":
                    tcp_splice.tune_socket(conn, keepalive=False, nodelay=True)
                fd = conn.fileno()
            except OSError:
                tcp_splice.close_sock(conn)
                continue
            cli = _BrokerClient(sock=conn, fd=fd, last_rx=now)
            self._clients[fd] = cli
            self._sync_client(sel, cli)

    def _service_client(self, sel: selectors.BaseSelector, cli: _BrokerClient, mask: int, now: float) -> None:
        if mask & selectors.EVENT_WRITE:
            while cli.out:
                try:
                    sent = cli.sock.send(cli.out)
                except BlockingIOError:
                    break
                except OSError as exc:
                    self._drop_client(sel, cli, reason=f"write error: {exc}")
                    return
                if sent <= 0:
                    break
                del cli.out[:sent]
            self._sync_client(sel, cli)

        if mask & selectors.EVENT_READ:
            while True:
                try:
                    chunk = cli.sock.recv(65536)
                except BlockingIOError:
                    break
                except OSError as exc:
                    self._drop_client(sel, cli, reason=f"read error: {exc}")
                    return
                if not chunk:
                    self._drop_client(sel, cli, reason="eof")
                    return
                cli.last_rx = now
                cli.rx.extend(chunk)
                if len(cli.rx) > self.max_packet_bytes * 2:
                    self._drop_client(sel, cli, reason="rx buffer overflow")
                    return
                try:
                    frames = mqtt_wire.drain_packets(cli.rx, max_packet=self.max_packet_bytes)
                except Exception:
                    self._drop_client(sel, cli, reason="malformed frame")
                    return
                for ptype, flags, body in frames:
                    hdr_type = (ptype & 0x0F) << 4
                    if hdr_type == mqtt_wire.CONNECT:
                        if not self._handle_connect(sel, cli, body):
                            return
                    elif not cli.connected:
                        self._drop_client(sel, cli, reason="packet before CONNECT", publish_will=False)
                        return
                    elif hdr_type == mqtt_wire.PUBLISH:
                        qos = (flags >> 1) & 0x03
                        retain = bool(flags & 0x01)
                        parsed = mqtt_wire.parse_publish_body(hdr_type | flags, body)
                        if parsed is None:
                            self._drop_client(sel, cli, reason="malformed PUBLISH")
                            return
                        topic, pkt_id, payload = parsed
                        if qos == 1 and pkt_id is not None:
                            if not self._queue_send(sel, cli, mqtt_wire.build_puback(pkt_id)):
                                return
                        self._dispatch_publish(sel, topic, payload, pub_qos=qos, retain=retain)
                    elif hdr_type == (mqtt_wire.SUBSCRIBE & 0xF0):
                        if not self._handle_subscribe(sel, cli, body):
                            return
                    elif hdr_type == (mqtt_wire.UNSUBSCRIBE & 0xF0):
                        if not self._handle_unsubscribe(sel, cli, body):
                            return
                    elif hdr_type == mqtt_wire.PINGREQ:
                        if not self._queue_send(sel, cli, mqtt_wire.encode_pingresp()):
                            return
                    elif hdr_type == mqtt_wire.PUBACK:
                        pass
                    elif hdr_type == mqtt_wire.DISCONNECT:
                        cli.clean_disconnect = True
                        self._drop_client(sel, cli, reason="disconnect", publish_will=False)
                        return

    def serve_forever(self, stop: threading.Event | None = None) -> int:
        if not self._started:
            self.start()
        sel = self._sel
        wake = self._wake
        assert sel is not None and wake is not None
        unbind = wake_loop.bind_stop_wake(stop, self.close, name="xh-mips-broker-stop")
        last_sweep = time.monotonic()
        try:
            while not self._closed and (stop is None or not stop.is_set()):
                events = sel.select(timeout=2.0)
                now = time.monotonic()
                for key, mask in events:
                    kind, payload = key.data
                    if kind == "wake":
                        wake.drain()
                    elif kind == "accept":
                        srv = self._unix_srv if payload == "unix" else self._tcp_srv
                        if srv is not None:
                            self._accept_pending(sel, srv, payload, now)
                    elif kind == "client":
                        self._service_client(sel, payload, mask, now)
                if now - last_sweep >= 2.0:
                    last_sweep = now
                    for cli in list(self._clients.values()):
                        if cli.keepalive_s > 0:
                            deadline_s = max(cli.keepalive_s * 1.5 + 5.0, 30.0)
                            if now - cli.last_rx > deadline_s:
                                self._drop_client(sel, cli, reason="keepalive timeout")
        finally:
            unbind()
            for cli in list(self._clients.values()):
                self._drop_client(sel, cli, reason="shutdown", publish_will=False)
            for srv in (self._unix_srv, self._tcp_srv):
                if srv is not None:
                    with contextlib.suppress(Exception):
                        sel.unregister(srv)
                    tcp_splice.close_sock(srv)
            self._unix_srv = None
            self._tcp_srv = None
            if self.unix_sock is not None:
                with contextlib.suppress(OSError):
                    self.unix_sock.unlink(missing_ok=True)
            with contextlib.suppress(Exception):
                sel.close()
            self._sel = None
            self._wake = None
            wake.close()
        return 0


class LocalMipsBrokerHandle:
    """Subprocess-compatible lifecycle handle wrapping ``LocalMipsBroker``."""

    backend = "in-process"

    def __init__(self, broker: LocalMipsBroker, stop_evt: threading.Event, thread: threading.Thread) -> None:
        self.broker = broker
        self._stop = stop_evt
        self._thread = thread

    def poll(self) -> int | None:
        return None if self._thread.is_alive() else 0

    def terminate(self) -> None:
        self._stop.set()
        self.broker.close()

    def kill(self) -> None:
        self.terminate()

    def wait(self, timeout: float | None = None) -> int:
        self._thread.join(timeout=timeout)
        return 0


def start_inprocess_mips_broker(rootfs: Path, tcp_port: int = DEFAULT_MIPS_PORT) -> LocalMipsBrokerHandle:
    """Bind `/tmp/mosquitto.sock` + `127.0.0.1:tcp_port` synchronously and start the broker thread."""
    sock_path = rootfs / "tmp" / "mosquitto.sock"
    broker = LocalMipsBroker(unix_sock=sock_path, tcp_host="127.0.0.1", tcp_port=tcp_port)
    broker.start()
    stop_evt = threading.Event()
    thread = threading.Thread(
        target=broker.serve_forever,
        args=(stop_evt,),
        name="xh-mips-broker",
        daemon=True,
    )
    thread.start()
    return LocalMipsBrokerHandle(broker, stop_evt, thread)
