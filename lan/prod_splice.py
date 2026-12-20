#!/usr/bin/env python3
"""TCP splice: bind OrbStack Mac 192.168.139.3:{18883,873} → 中枢.

Opposite of central_pass.py (that one is 206:18883 → central for the App and
stays off while mosquitto_18883 is false). The OrbStack VM cannot SYN the
LAN 中枢; Mac can. lan-nat DNATs VM OUTPUT to this listener; this process
dials the resolved central (lib/central_host.resolve(): production.host, or
XH_CENTRAL_HOST when the operator sets it).

stdlib only. No TLS terminate, no payload logs.
Never binds 0.0.0.0, 192.168.1.206, 192.168.139.2, or the CAP
192.168.1.202 (that would contest 主). Never clones DID 100000001.
Never publishes _miot-central.
"""
from __future__ import annotations

import contextlib
import os
import selectors
import signal
import socket
import sys
import threading
from pathlib import Path


def _env_dir(name: str) -> str:
    return (os.environ.get(name) or "").strip()


ROOT = Path(_env_dir("XIAOMIHUB_ROOT") or Path(__file__).resolve().parents[1])
for _lib in (ROOT / "lib", _env_dir("XIAOMIHUB_LIB")):
    if _lib and str(_lib) not in sys.path:
        sys.path.insert(0, str(_lib))
from central_host import (
    CentralRefused,
    is_self,
    resolve as resolve_central,
)
from loglimit import write_line
import lanplane
from net import tcp_splice, wake_loop
import runtime

MQTT_PORT = 18883
RSYNC_PORT = 873
# 873 is privileged on macOS; listen unprivileged 10873 and DNAT 202:873 here.
RSYNC_LISTEN_PORT = 10873
DEFAULT_PORTS = (MQTT_PORT, RSYNC_LISTEN_PORT)
DEFAULT_DIAL_PORTS = (MQTT_PORT, RSYNC_PORT)
DEFAULT_LISTEN_HOST = "192.168.139.3"
DEFAULT_DIAL_HOST = "192.168.1.202"
REFUSED_BIND = frozenset({"0.0.0.0", "192.168.1.204", "192.168.1.206", "192.168.139.2"})
# Listen-only: 202 is the live CAP. Dialing it is the splice; binding it
# would contest 主. REFUSED_BIND stays the self/loop set used on the dial
# side, where 202 must remain allowed.
REFUSED_LISTEN = REFUSED_BIND | frozenset({DEFAULT_DIAL_HOST})
MAX_WORKERS = 16
MAX_PER_PEER = 4
IDLE_TIMEOUT_S = 180.0
DIAL_TIMEOUT_S = 8.0
ACCEPT_POLL_S = 0.5
COPY_BUF = 65536
MAX_PORT_DIGITS = 5
MAX_SHOWN = 64


class Refused(RuntimeError):
    """Do not bind. Message is safe to log (no payload)."""


def log(msg: str) -> None:
    write_line(sys.stderr, f"[prod-splice] {msg}\n")


def _shown(value: object) -> str:
    return lanplane.shown_text(value, MAX_SHOWN)


def _ipv4(value: object) -> str:
    return lanplane.ipv4(value)


def is_loopback(host: str) -> bool:
    return lanplane.is_loopback(host)


def _port(value: object, *, allow_ephemeral: bool = False) -> int | None:
    return lanplane.parse_port(value, allow_ephemeral=allow_ephemeral, max_digits=MAX_PORT_DIGITS)


def listen_host(override: object = None) -> str:
    """IPv4 this process may bind. Never 0.0.0.0 / 206 / 139.2 / 202."""
    if override is not None:
        raw = override
    else:
        raw = _env_dir("MDNS_REFLECT_BIND") or DEFAULT_LISTEN_HOST
    ip = _ipv4(raw if isinstance(raw, str) else str(raw or ""))
    if not ip or ip in REFUSED_LISTEN:
        raise Refused(f"listen host is not allowed: {_shown(raw)}")
    first = int(ip.split(".", 1)[0])
    if first == 0 or first >= 224:
        raise Refused(f"listen host is not a unicast IPv4: {_shown(raw)}")
    return ip


def dial_target(override: object = None) -> tuple[str, str]:
    """(IPv4 to dial, why it is chosen). Override skips the resolver.

    The 中枢 is resolve_central() (production.host unless XH_CENTRAL_HOST
    overrides it); self-addresses are rejected to prevent splice loops.
    """
    if override is not None:
        raw = override
        ip = _ipv4(raw if isinstance(raw, str) else str(raw or ""))
        if not ip:
            raise Refused(f"dial host is not an IPv4: {_shown(raw)}")
        first = int(ip.split(".", 1)[0])
        if first == 0 or first >= 224:
            raise Refused(f"dial host is not a unicast IPv4: {_shown(raw)}")
        if ip in REFUSED_BIND or ip == DEFAULT_LISTEN_HOST:
            raise Refused(f"dial host is not allowed: {_shown(raw)}")
        return ip, "override"
    try:
        got = resolve_central()
    except CentralRefused as exc:
        raise Refused(str(exc)) from exc
    ip = _ipv4(got.host)
    if not ip:
        raise Refused(f"dial host is not an IPv4: {_shown(got.host)}")
    if ip in REFUSED_BIND or ip == DEFAULT_LISTEN_HOST or is_self(ip):
        raise Refused(f"dial host is not allowed: {_shown(got.host)}")
    return ip, got.source


def dial_host(override: object = None) -> str:
    return dial_target(override)[0]


def listen_ports(override: object = None) -> tuple[int, ...]:
    if override is None:
        raw = _env_dir("XH_PROD_SPLICE_PORTS") or ",".join(str(p) for p in DEFAULT_PORTS)
        parts = [p.strip() for p in raw.split(",") if p.strip()]
    elif isinstance(override, (list, tuple)):
        parts = list(override)
    else:
        parts = [override]
    out: list[int] = []
    for part in parts:
        port = _port(part, allow_ephemeral=True)
        if port is None:
            raise Refused(f"listen port is not a TCP port: {_shown(part)}")
        if port == 8086:
            raise Refused("refusing port 8086")
        out.append(port)
    if not out:
        raise Refused("no listen ports")
    return tuple(out)


def splice(
    left: socket.socket,
    right: socket.socket,
    stop: threading.Event | None = None,
    *,
    idle_timeout: float | None = IDLE_TIMEOUT_S,
) -> None:
    """Bidirectional byte copy. Closes both sockets. Never logs payloads."""
    tcp_splice.splice(
        left,
        right,
        stop,
        thread_name="prod-splice-up",
        keepalive=True,
        nodelay=True,
        abort_on_eof=True,
        join_timeout=2.0,
        buf_size=max(COPY_BUF, 65536),
        idle_timeout=idle_timeout,
    )


class ProdSplice:
    """Listen on bind:ports, splice each accept to dial:matching port."""

    def __init__(
        self,
        bind: object,
        ports: object,
        dial: object,
        dial_ports: object = None,
        *,
        dial_timeout: float = DIAL_TIMEOUT_S,
        idle_timeout: float | None = IDLE_TIMEOUT_S,
        max_per_peer: int = MAX_PER_PEER,
    ) -> None:
        host = listen_host(bind)
        if host in REFUSED_LISTEN or host in ("", "::"):
            raise Refused("refusing wildcard / sidecar / VM / CAP bind")
        dest, _why = dial_target(dial)
        wanted = listen_ports(ports)
        if any(p == 0 for p in wanted) and not is_loopback(host):
            raise Refused("ephemeral port is loopback-only")
        if dial_ports is None:
            if any(p == 0 for p in wanted):
                raise Refused("ephemeral listen needs an explicit dial port")
            dest_ports = wanted
        else:
            dest_ports = listen_ports(dial_ports)
        if len(dest_ports) != len(wanted):
            raise Refused("listen and dial port counts differ")
        if any(p == 0 for p in dest_ports):
            raise Refused("dial port must not be ephemeral")
        self.bind_host = host
        self.dial_host = dest
        self.dial_timeout = dial_timeout
        self.idle_timeout = idle_timeout
        self.max_per_peer = max(1, int(max_per_peer))
        self._stop = wake_loop.WakeableEvent()
        self._active = 0
        self._by_peer: dict[str, int] = {}
        self._lock = threading.Lock()
        listeners: list[socket.socket] = []
        bound: list[int] = []
        try:
            for port, _dport in zip(wanted, dest_ports, strict=True):
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    sock.bind((host, port))
                    sock.listen(MAX_WORKERS)
                    sock.setblocking(False)
                    live = int(sock.getsockname()[1])
                    if live == 8086:
                        raise Refused("refusing port 8086")
                except Exception:
                    tcp_splice.close_sock(sock)
                    raise
                listeners.append(sock)
                bound.append(live)
        except Exception:
            for sock in listeners:
                tcp_splice.close_sock(sock)
            raise
        self._listen = listeners
        self.ports = tuple(bound)
        self._dial_for = dict(zip(listeners, dest_ports, strict=True))
        self._serving = False
        try:
            self._wake = wake_loop.WakePipe()
        except Exception:
            for sock in listeners:
                tcp_splice.close_sock(sock)
            raise

    def close(self) -> None:
        self._stop.set()
        self._wake.poke()
        for sock in self._listen:
            tcp_splice.close_sock(sock)
        if not self._serving:
            self._wake.close()

    def _handle(self, client: socket.socket, dial_port: int, peer_ip: str = "") -> None:
        upstream = None
        try:
            try:
                upstream = socket.create_connection(
                    (self.dial_host, dial_port), timeout=self.dial_timeout
                )
                upstream.settimeout(None)
            except OSError:
                tcp_splice.close_sock(client)
                return
            splice(client, upstream, self._stop, idle_timeout=self.idle_timeout)
            client = None
            upstream = None
        finally:
            tcp_splice.close_sock(client)
            tcp_splice.close_sock(upstream)
            with self._lock:
                self._active = max(0, self._active - 1)
                if peer_ip:
                    left = self._by_peer.get(peer_ip, 1) - 1
                    if left <= 0:
                        self._by_peer.pop(peer_ip, None)
                    else:
                        self._by_peer[peer_ip] = left

    def serve_forever(self, stop: threading.Event | None = None) -> None:
        if stop is None:
            stop = self._stop
        sel = selectors.DefaultSelector()
        wake_r = self._wake.r
        timeout = None if stop is self._stop else ACCEPT_POLL_S
        self._serving = True
        try:
            for listener in self._listen:
                sel.register(listener, selectors.EVENT_READ, data=listener)
            if wake_r is not None:
                sel.register(wake_r, selectors.EVENT_READ, data="wake")
            while not stop.is_set() and not self._stop.is_set():
                try:
                    events = sel.select(timeout=timeout)
                except (OSError, ValueError):
                    break
                if not events:
                    continue
                for key, _mask in events:
                    if key.data == "wake":
                        self._wake.drain()
                        if stop.is_set() or self._stop.is_set():
                            return
                        continue
                    if stop.is_set() or self._stop.is_set():
                        return
                    listener = key.data
                    try:
                        conn, addr = listener.accept()
                    except BlockingIOError:
                        continue
                    except OSError:
                        continue
                    conn.setblocking(True)
                    dial_port = self._dial_for.get(listener)
                    if dial_port is None:
                        tcp_splice.close_sock(conn)
                        continue
                    peer_ip = str(addr[0]) if addr else ""
                    with self._lock:
                        peer_n = self._by_peer.get(peer_ip, 0) if peer_ip else 0
                        busy = self._active >= MAX_WORKERS or (bool(peer_ip) and peer_n >= self.max_per_peer)
                        if not busy:
                            self._active += 1
                            if peer_ip:
                                self._by_peer[peer_ip] = peer_n + 1
                    if busy:
                        tcp_splice.close_sock(conn)
                        continue
                    try:
                        threading.Thread(
                            target=self._handle,
                            args=(conn, dial_port, peer_ip),
                            name="prod-splice-conn",
                            daemon=True,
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
                        tcp_splice.close_sock(conn)
                        raise
        finally:
            with contextlib.suppress(Exception):
                sel.close()
            self._serving = False
            self.close()


def _escalate(signum: int) -> None:
    with contextlib.suppress(ValueError, OSError):
        signal.signal(signum, signal.SIG_DFL)
    os.kill(os.getpid(), signum)


USAGE = """usage: prod_splice.py   (takes no arguments)
Splice 192.168.139.3:{18883,10873} to the production central. Refuses to run
while XH_OFFLINE / XH_MESH_OFFLINE is set."""
_HELP_WORDS = ("-h", "--help", "help")
_OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MESH_OFFLINE")


def offline_reason() -> str:
    return lanplane.offline_reason(_OFFLINE_ENV_VARS)


def _install_signal(sig: int, handler) -> None:
    with contextlib.suppress(ValueError, OSError):
        signal.signal(sig, handler)


def main(argv: list[str] | None = None) -> int:
    # Help and typos answer before anything is bound or dialed.
    rc = runtime.argless(argv if argv is not None else [], "prod_splice.py", USAGE)
    if rc is not None:
        return rc
    why_offline = offline_reason()
    if why_offline:
        log(f"refusing to listen: {why_offline}")
        return 2
    try:
        bind = listen_host()
        dial, why = dial_target()
        ports = listen_ports()
        raw_dial = _env_dir("XH_PROD_SPLICE_DIAL_PORTS")
        dial_ports = listen_ports(raw_dial.split(",") if raw_dial else DEFAULT_DIAL_PORTS)
        server = ProdSplice(bind, ports, dial, dial_ports)
        log(f"resolved central {dial} ({why})")
    except Refused as exc:
        log(str(exc))
        return 2
    except OSError as exc:
        try:
            host = listen_host()
        except Refused:
            host = DEFAULT_LISTEN_HOST
        log(f"bind {host} failed: {type(exc).__name__}: {exc}")
        return 1
    for port, dial_port in zip(server.ports, (server._dial_for[s] for s in server._listen), strict=True):
        log(f"listen {server.bind_host}:{port} -> {server.dial_host}:{dial_port}")
    stop = server._stop

    def _handler(signum, _frame) -> None:
        if stop.is_set():
            _escalate(signum)
            return
        log(f"signal {signum}; shutting down")
        stop.set()
        server.close()

    _install_signal(signal.SIGTERM, _handler)
    _install_signal(signal.SIGINT, _handler)
    try:
        if stop.is_set():
            server.close()
            return 0
        server.serve_forever(stop)
    except KeyboardInterrupt:
        stop.set()
        server.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
