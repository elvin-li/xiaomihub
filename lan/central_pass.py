#!/usr/bin/env python3
"""TCP splice: bind local.host:18883 → resolved 中枢:18883.

The App opens DID 200000002's 中枢 plugin against this box's localIp
(192.168.1.206:18883). That port is ConnectionRefused while
lan_plane.mosquitto_18883 stays false. This process is a Mac-side byte
splice so 206:18883 is OPEN and TLS completes the same as the live 中枢.

the dial target is whatever lib/central_host.resolve() returns
(production.host unless XH_CENTRAL_HOST overrides it).

stdlib only. No TLS terminate, no MQTT parse, never logs payloads.
Never publishes _miot-central. Never clones DID 100000001.

Refuses to listen when lan_plane.mosquitto_18883 is true (local broker
would own :18883). Refuses when XH_OFFLINE / XH_MESH_OFFLINE.
Never binds 0.0.0.0:18883 — bind the advertise IP, not a wildcard.
Never binds the production CAP 192.168.1.202 (that would contest 主).
Not a docker child: OrbStack VM TCP to 192.168.1.202 times out.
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
from hubconf import get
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
DEFAULT_LISTEN_HOST = "192.168.1.206"
DEFAULT_DIAL_HOST = "192.168.1.202"
BROKER_GATE = "mosquitto_18883"
OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MESH_OFFLINE")
_HELP_WORDS = ("-h", "--help", "help")
USAGE = """usage: central_pass.py   (takes no arguments)
TCP splice from local.host:18883 to the production central:18883.
Refuses to listen while lan_plane.mosquitto_18883 is true or offline mode is pinned."""
# OrbStack Linux VM / Mac vnet — not a LAN address the App can use.
ORBSTACK_IPS = frozenset({"192.168.139.2", "192.168.139.3"})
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
    write_line(sys.stderr, f"[central-pass] {msg}\n")


def _shown(value: object) -> str:
    return lanplane.shown_text(value, MAX_SHOWN)


def unicast_ipv4(value: object) -> str:
    """Bindable/dialable unicast IPv4, or "".

    Rejects 0.0.0.0/8 (wildcard/unspecified), multicast and up, and the
    OrbStack vnet addresses. Loopback is allowed (tests).
    """
    return lanplane.unicast_ipv4(value, exclude=ORBSTACK_IPS)


def is_loopback(host: str) -> bool:
    return lanplane.is_loopback(host)


def _port(value: object, *, allow_ephemeral: bool = False) -> int | None:
    return lanplane.parse_port(value, allow_ephemeral=allow_ephemeral, max_digits=MAX_PORT_DIGITS)


def offline_reason() -> str:
    return lanplane.offline_reason(OFFLINE_ENV_VARS)


def refuse_reason() -> str:
    """Non-empty when this process must not listen."""
    why = offline_reason()
    if why:
        return why
    try:
        broker = lanplane.flag(BROKER_GATE)
    except Exception:
        return "lan_plane unreadable; refusing to listen"
    if broker:
        return (
            f"lan_plane.{BROKER_GATE} is true; local broker would own :{MQTT_PORT}"
        )
    return ""


def _configured_ipv4(key: str, default: str, override: object = None) -> str:
    if override is not None:
        raw = override
    else:
        raw = get(key, default)
        if not str(raw or "").strip():
            raise Refused(f"{key} in hub.yaml is empty")
    ip = unicast_ipv4(raw)
    if not ip:
        raise Refused(f"{key} is not a unicast IPv4: {_shown(raw)}")
    return ip


def listen_host(override: object = None) -> str:
    """IPv4 this process may bind. Never 0.0.0.0 or the production CAP."""
    ip = _configured_ipv4("local.host", DEFAULT_LISTEN_HOST, override)
    cap = unicast_ipv4(get("production.host", DEFAULT_DIAL_HOST)) or DEFAULT_DIAL_HOST
    if ip == cap or ip == DEFAULT_DIAL_HOST:
        raise Refused(f"listen host is the production CAP: {_shown(ip)}")
    return ip


def dial_target(override: object = None) -> tuple[str, str]:
    """(IPv4 to dial, why). Override skips the resolver.

    The 中枢 is resolve_central() (production.host unless XH_CENTRAL_HOST
    overrides it); self-addresses are rejected to prevent splice loops.
    """
    if override is not None:
        return _configured_ipv4("production.central_host", DEFAULT_DIAL_HOST, override), "override"
    try:
        got = resolve_central()
    except CentralRefused as exc:
        raise Refused(str(exc)) from exc
    ip = unicast_ipv4(got.host)
    if not ip:
        raise Refused(f"central host is not a unicast IPv4: {_shown(got.host)}")
    if is_self(ip):
        raise Refused(f"central host is this box: {_shown(got.host)}")
    return ip, got.source


def dial_host(override: object = None) -> str:
    """IPv4 this process may dial (resolved 中枢, not the WHC CAP)."""
    return dial_target(override)[0]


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
        thread_name="central-pass-up",
        keepalive=True,
        nodelay=True,
        abort_on_eof=True,
        join_timeout=2.0,
        buf_size=max(COPY_BUF, 65536),
        idle_timeout=idle_timeout,
    )


class CentralPass:
    """Listen on bind:bind_port, splice each accept to dial:dial_port."""

    def __init__(
        self,
        bind: object,
        bind_port: object,
        dial: object,
        dial_port: object,
        *,
        dial_timeout: float = DIAL_TIMEOUT_S,
        idle_timeout: float | None = IDLE_TIMEOUT_S,
        max_per_peer: int = MAX_PER_PEER,
    ) -> None:
        why = refuse_reason()
        if why:
            raise Refused(why)
        host = listen_host(bind)
        if host in ("0.0.0.0", "", "::") or host == DEFAULT_DIAL_HOST:
            raise Refused("refusing wildcard / CAP bind")
        dest, _why = dial_target(dial)
        bport = _port(bind_port, allow_ephemeral=True)
        if bport is None:
            raise Refused(f"listen port is not a TCP port: {_shown(bind_port)}")
        dport = _port(dial_port, allow_ephemeral=False)
        if dport is None:
            raise Refused(f"dial port is not a TCP port: {_shown(dial_port)}")
        if bport == 0 and not is_loopback(host):
            raise Refused("ephemeral port is loopback-only")
        if bport != 0 and host == dest and bport == dport:
            raise Refused("listen and dial are the same address")
        self.bind_host = host
        self.dial_host = dest
        self.dial_port = dport
        self.dial_timeout = dial_timeout
        self.idle_timeout = idle_timeout
        self.max_per_peer = max(1, int(max_per_peer))
        self._stop = wake_loop.WakeableEvent()
        self._active = 0
        self._by_peer: dict[str, int] = {}
        self._lock = threading.Lock()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((host, bport))
            sock.listen(MAX_WORKERS)
            sock.setblocking(False)
        except OSError:
            tcp_splice.close_sock(sock)
            raise
        self._listen = sock
        self.port = int(sock.getsockname()[1])
        self._serving = False
        try:
            self._wake = wake_loop.WakePipe()
        except Exception:
            tcp_splice.close_sock(sock)
            raise

    def close(self) -> None:
        self._stop.set()
        self._wake.poke()
        tcp_splice.close_sock(self._listen)
        if not self._serving:
            self._wake.close()

    def _handle(self, client: socket.socket, peer_ip: str = "") -> None:
        upstream = None
        try:
            try:
                upstream = socket.create_connection(
                    (self.dial_host, self.dial_port), timeout=self.dial_timeout
                )
                upstream.settimeout(None)
            except OSError:
                tcp_splice.close_sock(client)
                return
            # Shared WakeableEvent wakes active splices on server.close(); EOF never sets it.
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
            sel.register(self._listen, selectors.EVENT_READ, data="accept")
            if wake_r is not None:
                sel.register(wake_r, selectors.EVENT_READ, data="wake")
            while not stop.is_set() and not self._stop.is_set():
                try:
                    events = sel.select(timeout=timeout)
                except (OSError, ValueError):
                    break
                if not events:
                    continue
                if any(key.data == "wake" for key, _ in events):
                    self._wake.drain()
                    if stop.is_set() or self._stop.is_set():
                        break
                if not any(key.data == "accept" for key, _ in events):
                    continue
                try:
                    conn, addr = self._listen.accept()
                except BlockingIOError:
                    continue
                except OSError:
                    if stop.is_set() or self._stop.is_set():
                        break
                    continue
                conn.setblocking(True)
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
                        args=(conn, peer_ip),
                        name="central-pass-conn",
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
            try:
                sel.close()
            except Exception:
                pass
            self._serving = False
            self.close()


def _escalate(signum: int) -> None:
    try:
        signal.signal(signum, signal.SIG_DFL)
    except (ValueError, OSError):
        pass
    os.kill(os.getpid(), signum)


def _install_signal(sig: int, handler) -> None:
    with contextlib.suppress(ValueError, OSError):
        signal.signal(sig, handler)


def main(argv: list[str] | None = None) -> int:
    rc = runtime.argless(argv if argv is not None else [], "central_pass.py", USAGE)
    if rc is not None:
        return rc
    why = refuse_reason()
    if why:
        log(why)
        return 2
    bind = DEFAULT_LISTEN_HOST
    try:
        bind = listen_host(_env_dir("XH_CENTRAL_PASS_BIND") or None)
        dial, why = dial_target()
        server = CentralPass(bind, MQTT_PORT, dial, MQTT_PORT)
        log(f"resolved central {dial} ({why})")
    except Refused as exc:
        log(str(exc))
        return 2
    except OSError as exc:
        log(f"bind {bind}:{MQTT_PORT} failed: {type(exc).__name__}: {exc}")
        return 1
    log(f"listen {server.bind_host}:{server.port} -> {server.dial_host}:{server.dial_port}")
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
