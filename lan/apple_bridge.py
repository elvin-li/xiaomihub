#!/usr/bin/env python3
"""Host-side LAN bridge for Apple ``container`` (192.168.1.206 <-> 127.0.0.1).

Binds configured ``local.host`` IPv4 (never 0.0.0.0 or the production CAP)
so Apple ``container`` port forwarding receives external traffic and UDP
replies keep source IP ``local.host`` on multi-homed macOS interfaces:
  - UDP local.host:54321 <-> 127.0.0.1:15432 (when lan_plane.miio_udp_54321)
  - TCP local.host:18883 <-> 127.0.0.1:18884 (when not lan_plane.mosquitto_18883)
Never logs payloads or secrets.
"""
from __future__ import annotations

import contextlib
import errno
import os
import selectors
import signal
import socket
import sys
import threading
import time
from pathlib import Path

_BASE_ROOT = Path(__file__).resolve().parents[1]
_INIT_ROOT = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or _BASE_ROOT)
for _p in (_INIT_ROOT / "lib", _INIT_ROOT / "lan", _INIT_ROOT):
    s = str(_p)
    if s not in sys.path:
        sys.path.insert(0, s)

import lanplane
import safeio
from hubconf import get
from identity_store import is_production_host
from loglimit import RateLimitedLog, flush_all, write_line
from net import tcp_splice, wake_loop

ROOT = safeio.repo_root(_BASE_ROOT)

LOOPBACK = "127.0.0.1"
DEFAULT_LAN_IP = "192.168.1.206"
MIIO_PORT = 54321
MIIO_TARGET_PORT = 15432
MQTT_PORT = 18883
MQTT_TARGET_PORT = 18884
COPY_BUF = 65536
MAX_TCP_WORKERS = 16
MAX_TCP_PER_PEER = 4
TCP_IDLE_TIMEOUT_S = 180.0
MAX_UDP_UPSTREAMS = 128
UDP_IDLE_S = 120.0
ACCEPT_POLL_S = 0.5
DIAL_TIMEOUT_S = 5.0
_HELP_WORDS = ("-h", "--help", "help")
USAGE = """usage: apple_bridge.py   (takes no arguments)
Host-side TCP/UDP bridge from local.host:{54321/udp,18883/tcp} to Apple container 127.0.0.1."""


def log(msg: str) -> None:
    write_line(sys.stderr, f"[apple-bridge] {msg}\n")


_err_log = RateLimitedLog(log, burst=8, window=30.0)


def _valid_lan_ip(raw: object) -> str:
    ip = lanplane.unicast_ipv4(raw if isinstance(raw, str) else str(raw or ""))
    if not ip or is_production_host(ip):
        return ""
    return ip


def resolve_bind_ip(override: object = None) -> str:
    raw = override if override is not None else (
        (os.environ.get("XH_APPLE_BRIDGE_BIND") or "").strip() or get("local.host", DEFAULT_LAN_IP)
    )
    ip = _valid_lan_ip(raw)
    if not ip:
        raise ValueError(f"invalid or refused bind IP: {raw!r}")
    return ip


_close_sock = tcp_splice.close_sock


class TcpBridge:
    """Splice bind_ip:listen_port -> 127.0.0.1:target_port (or dynamic target_resolver)."""

    def __init__(
        self,
        bind_ip: str,
        listen_port: int,
        target_port: int = 0,
        target_resolver=None,
        *,
        idle_timeout: float | None = TCP_IDLE_TIMEOUT_S,
        max_per_peer: int = MAX_TCP_PER_PEER,
    ) -> None:
        self.bind_ip = bind_ip
        self.target_port = target_port
        self._target_resolver = target_resolver
        self.idle_timeout = idle_timeout
        self.max_per_peer = max(1, int(max_per_peer))
        self._active = 0
        self._by_peer: dict[str, int] = {}
        self._lock = threading.Lock()
        self._state = threading.Lock()
        self._serving = False
        self._closing = False
        self._stop = wake_loop.WakeableEvent()
        self._conns: set[socket.socket] = set()
        self._wake = wake_loop.WakePipe()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind((bind_ip, listen_port))
            self._sock.listen(MAX_TCP_WORKERS)
            self._sock.setblocking(False)
        except OSError:
            _close_sock(self._sock)
            self._wake.close()
            raise
        self.port = int(self._sock.getsockname()[1])

    def _release(self) -> None:
        with self._lock:
            conns = list(self._conns)
            self._conns.clear()
        for conn in conns:
            _close_sock(conn)
        _close_sock(self._sock)
        self._wake.close()

    def close(self) -> None:
        with self._state:
            self._closing = True
            serving = self._serving
        self._stop.set()
        self._wake.poke()
        with self._lock:
            conns = list(self._conns)
            self._conns.clear()
        for conn in conns:
            _close_sock(conn)
        if not serving:
            self._release()

    def _resolve_upstream(self) -> tuple[str, int] | None:
        if self._target_resolver is None:
            return (LOOPBACK, self.target_port)
        try:
            host, port = self._target_resolver()
        except Exception:
            return None
        host_str = str(host or "").strip()
        if not host_str or not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
            return None
        if host_str == self.bind_ip and port == self.port:
            return None
        return (host_str, port)

    def _handle(self, client: socket.socket, stop: threading.Event, peer_ip: str = "") -> None:
        upstream = None
        try:
            with self._state:
                closing = self._closing
            if closing:
                return
            with self._lock:
                self._conns.add(client)
            tcp_splice.tune_socket(client, keepalive=True, nodelay=True)
            target = self._resolve_upstream()
            if target is None:
                return
            dst_host, dst_port = target
            try:
                upstream = socket.create_connection(
                    (dst_host, dst_port), timeout=DIAL_TIMEOUT_S
                )
                upstream.settimeout(None)
                tcp_splice.tune_socket(upstream, keepalive=True, nodelay=True)
            except OSError as exc:
                _err_log(f"tcp dial {dst_host}:{dst_port} failed: {type(exc).__name__}")
                return
            with self._state:
                closing = self._closing
            if closing or self._stop.is_set() or stop.is_set():
                return
            with self._lock:
                self._conns.add(upstream)
            if stop.is_set():
                self._stop.set()
            tcp_splice.splice(
                client,
                upstream,
                self._stop,
                thread_name="apple-bridge-tcp-up",
                keepalive=False,
                nodelay=False,
                abort_on_eof=False,
                join_timeout=30.0,
                half_close_timeout=15.0,
                buf_size=COPY_BUF if dst_port == 28873 else 16384,
                close_sockets=False,
                idle_timeout=self.idle_timeout,
            )
        finally:
            with self._lock:
                self._conns.discard(client)
                if upstream is not None:
                    self._conns.discard(upstream)
            _close_sock(client)
            _close_sock(upstream)
            with self._lock:
                self._active = max(0, self._active - 1)
                if peer_ip:
                    left = self._by_peer.get(peer_ip, 1) - 1
                    if left <= 0:
                        self._by_peer.pop(peer_ip, None)
                    else:
                        self._by_peer[peer_ip] = left

    def serve(self, stop: threading.Event) -> None:
        with self._state:
            if self._closing:
                return
            self._serving = True
        sel = selectors.DefaultSelector()
        unbind_stop = wake_loop.bind_stop_wake(stop, self.close, name="apple-bridge-stop")
        try:
            sel.register(self._sock, selectors.EVENT_READ, data="accept")
            if self._wake.r is not None:
                sel.register(self._wake.r, selectors.EVENT_READ, data="wake")
            while not stop.is_set():
                with self._state:
                    if self._closing:
                        break
                try:
                    events = sel.select(timeout=None)
                except (OSError, ValueError):
                    break
                for key, _ in events:
                    if key.data == "wake":
                        self._wake.drain()
                        return
                    try:
                        conn, addr = self._sock.accept()
                    except BlockingIOError:
                        continue
                    except OSError as exc:
                        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ECONNABORTED, errno.EINTR):
                            continue
                        if exc.errno in (errno.EMFILE, errno.ENFILE):
                            stop.wait(0.05)
                            continue
                        return
                    conn.setblocking(True)
                    peer_ip = str(addr[0]) if addr else ""
                    with self._state:
                        closing = self._closing
                    with self._lock:
                        peer_n = self._by_peer.get(peer_ip, 0) if peer_ip else 0
                        if closing or self._active >= MAX_TCP_WORKERS or (bool(peer_ip) and peer_n >= self.max_per_peer):
                            _close_sock(conn)
                            continue
                        self._active += 1
                        if peer_ip:
                            self._by_peer[peer_ip] = peer_n + 1
                    try:
                        threading.Thread(
                            target=self._handle,
                            args=(conn, stop, peer_ip),
                            daemon=True,
                            name="apple-bridge-tcp",
                        ).start()
                    except BaseException:
                        with self._lock:
                            self._active = max(0, self._active - 1)
                            if peer_ip:
                                left = self._by_peer.get(peer_ip, 1) - 1
                                if left <= 0:
                                    self._by_peer.pop(peer_ip, None)
                                else:
                                    self._by_peer[peer_ip] = left
                        _close_sock(conn)
                        raise
        finally:
            unbind_stop()
            with self._state:
                self._serving = False
                self._closing = True
            self._stop.set()
            try:
                sel.close()
            except Exception:
                pass
            self._release()


class UdpBridge:
    """Relay UDP datagrams bind_ip:listen_port <-> 127.0.0.1:target_port."""

    def __init__(self, bind_ip: str, listen_port: int, target_port: int) -> None:
        self.bind_ip = bind_ip
        self.target_port = target_port
        self._state = threading.Lock()
        self._serving = False
        self._closing = False
        self._wake = wake_loop.WakePipe()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind((bind_ip, listen_port))
            self._sock.setblocking(False)
        except OSError:
            _close_sock(self._sock)
            self._wake.close()
            raise
        self.port = int(self._sock.getsockname()[1])
        self._clients: dict[tuple[str, int], list] = {}
        self._sel = selectors.DefaultSelector()
        try:
            self._sel.register(self._sock, selectors.EVENT_READ, data=None)
            if self._wake.r is not None:
                self._sel.register(self._wake.r, selectors.EVENT_READ, data="wake")
        except BaseException:
            self._release()
            raise

    def _drop_client(self, peer: tuple[str, int]) -> None:
        entry = self._clients.pop(peer, None)
        if entry is None:
            return
        usock, _ = entry
        with contextlib.suppress(Exception):
            self._sel.unregister(usock)
        _close_sock(usock)

    def _prune(self, now: float) -> None:
        stale = [p for p, (_, ts) in self._clients.items() if now - ts > UDP_IDLE_S]
        for peer in stale:
            self._drop_client(peer)
        while len(self._clients) >= MAX_UDP_UPSTREAMS:
            oldest = next(iter(self._clients))
            self._drop_client(oldest)

    def _get_upstream(self, peer: tuple[str, int], now: float) -> socket.socket | None:
        entry = self._clients.pop(peer, None)
        if entry is not None:
            entry[1] = now
            self._clients[peer] = entry
            return entry[0]
        self._prune(now)
        usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            usock.bind((LOOPBACK, 0))
            usock.setblocking(False)
            self._sel.register(usock, selectors.EVENT_READ, data=peer)
        except OSError:
            _close_sock(usock)
            return None
        self._clients[peer] = [usock, now]
        return usock

    def _release(self) -> None:
        for peer in list(self._clients):
            self._drop_client(peer)
        for reg in (self._sock, self._wake.r):
            if reg is not None:
                with contextlib.suppress(Exception):
                    self._sel.unregister(reg)
        with contextlib.suppress(Exception):
            self._sel.close()
        _close_sock(self._sock)
        self._wake.close()

    def close(self) -> None:
        with self._state:
            self._closing = True
            serving = self._serving
        self._wake.poke()
        if not serving:
            self._release()

    def serve(self, stop: threading.Event) -> None:
        with self._state:
            if self._closing:
                return
            self._serving = True
        last_prune = time.monotonic()
        buf = bytearray(COPY_BUF)
        view = memoryview(buf)
        target_addr = (LOOPBACK, self.target_port)
        try:
            while not stop.is_set():
                with self._state:
                    if self._closing:
                        break
                wait_s = 30.0 if self._clients else None
                try:
                    events = self._sel.select(timeout=wait_s)
                except (OSError, ValueError):
                    break
                now = time.monotonic()
                for key, _ in events:
                    if key.data == "wake":
                        self._wake.drain()
                        return
                    if key.data is None:
                        for _ in range(32):
                            try:
                                n, peer = self._sock.recvfrom_into(buf)
                            except BlockingIOError:
                                break
                            except OSError:
                                break
                            usock = self._get_upstream(peer, now)
                            if usock is None:
                                continue
                            try:
                                usock.sendto(view[:n], target_addr)
                            except OSError as exc:
                                _err_log(f"udp send to {LOOPBACK}:{self.target_port} failed: {type(exc).__name__}")
                    else:
                        peer = key.data
                        for _ in range(32):
                            try:
                                n, _ = key.fileobj.recvfrom_into(buf)
                            except BlockingIOError:
                                break
                            except OSError:
                                self._drop_client(peer)
                                break
                            entry = self._clients.pop(peer, None)
                            if entry is not None:
                                entry[1] = now
                                self._clients[peer] = entry
                            try:
                                self._sock.sendto(view[:n], peer)
                            except OSError as exc:
                                _err_log(f"udp reply failed: {type(exc).__name__}")
                if now - last_prune >= 30.0:
                    self._prune(now)
                    last_prune = now
        finally:
            with self._state:
                self._serving = False
                self._closing = True
            self._release()


def _target_port(env_name: str, default: int) -> int:
    raw = (os.environ.get(env_name) or "").strip()
    if raw and raw.isascii() and raw.isdigit() and 1 <= int(raw) <= 65535:
        return int(raw)
    return default


def main(argv: list[str] | None = None) -> int:
    if argv:
        if len(argv) == 1 and argv[0] in _HELP_WORDS:
            write_line(sys.stdout, USAGE + "\n")
            return 0
        write_line(sys.stderr, f"apple_bridge.py: unexpected argument {argv[0]!r}\n{USAGE}\n")
        return 2
    try:
        bind_ip = resolve_bind_ip()
    except ValueError as exc:
        log(str(exc))
        return 2

    want_udp = lanplane.open_gate("miio_udp_54321")
    want_tcp = (not lanplane.flag("mosquitto_18883")) and safeio.env_flag("XH_APPLE_BRIDGE_TCP", default=True)
    if not want_udp and not want_tcp:
        log("both bridges disabled by hub.yaml gates; exiting")
        return 0

    udp_target = _target_port("XH_APPLE_UDP_TARGET", MIIO_TARGET_PORT)
    tcp_target = _target_port("XH_APPLE_TCP_TARGET", MQTT_TARGET_PORT)

    stop = wake_loop.WakeableEvent()

    def _on_sig(signum, _frame):
        log(f"signal {signum}; shutting down")
        stop.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(ValueError, OSError):
            signal.signal(sig, _on_sig)

    failed = threading.Event()

    def _run_bridge(obj) -> None:
        try:
            obj.serve(stop)
        finally:
            if not stop.is_set():
                failed.set()
                stop.set()

    workers: list[tuple[object, threading.Thread]] = []
    try:
        if want_udp:
            ub = UdpBridge(bind_ip, MIIO_PORT, udp_target)
            log(f"udp {bind_ip}:{ub.port} <-> {LOOPBACK}:{udp_target}")
            t = threading.Thread(target=_run_bridge, args=(ub,), daemon=True, name="apple-bridge-udp")
            workers.append((ub, t))
        if want_tcp:
            tb = TcpBridge(bind_ip, MQTT_PORT, tcp_target)
            log(f"tcp {bind_ip}:{tb.port} <-> {LOOPBACK}:{tcp_target}")
            t = threading.Thread(target=_run_bridge, args=(tb,), daemon=True, name="apple-bridge-tcp")
            workers.append((tb, t))
    except OSError as exc:
        log(f"bind failed: {type(exc).__name__}: {exc}")
        for obj, _ in workers:
            obj.close()
        return 1

    for _, t in workers:
        t.start()
    try:
        stop.wait()
        if failed.is_set():
            log("a bridge worker exited; stopping")
            return 1
    except KeyboardInterrupt:
        stop.set()
    finally:
        stop.set()
        for obj, _ in workers:
            obj.close()
        for _, t in workers:
            t.join(timeout=3.0)
        flush_all()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
