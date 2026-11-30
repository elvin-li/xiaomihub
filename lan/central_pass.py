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

import os
import select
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
from hubconf import get  # noqa: E402
from central_host import (  # noqa: E402
    CentralRefused,
    is_self,
    resolve as resolve_central,
)
from loglimit import write_line  # noqa: E402
import lanplane  # noqa: E402

MQTT_PORT = 18883
DEFAULT_LISTEN_HOST = "192.168.1.206"
DEFAULT_DIAL_HOST = "192.168.1.202"
BROKER_GATE = "mosquitto_18883"
OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MESH_OFFLINE")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_HELP_WORDS = ("-h", "--help", "help")
USAGE = """usage: central_pass.py   (takes no arguments)
TCP splice from local.host:18883 to the production central:18883.
Refuses to listen while lan_plane.mosquitto_18883 is true or offline mode is pinned."""
# OrbStack Linux VM / Mac vnet — not a LAN address the App can use.
ORBSTACK_IPS = frozenset({"192.168.139.2", "192.168.139.3"})
MAX_WORKERS = 16
DIAL_TIMEOUT_S = 8.0
ACCEPT_POLL_S = 0.5
COPY_BUF = 65536
MAX_PORT_DIGITS = 5
MAX_SHOWN = 64


class Refused(RuntimeError):
    """Do not bind. Message is safe to log (no payload)."""


def log(msg: str) -> None:
    write_line(sys.stderr, f"[central-pass] {msg}\n")


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_FLAGS


def _shown(value: object) -> str:
    text = "" if value is None else str(value)
    if not text.isascii():
        clipped = text[:MAX_SHOWN]
        return ascii(clipped) + ("..." if len(text) > MAX_SHOWN else "")
    if len(text) > MAX_SHOWN:
        return text[:MAX_SHOWN] + "..."
    return text


def _ipv4(value: object) -> str:
    """Canonical dotted-quad, or ""."""
    if not isinstance(value, str):
        return ""
    parts = value.strip().split(".")
    if len(parts) != 4:
        return ""
    octets: list[int] = []
    for part in parts:
        if not (1 <= len(part) <= 3) or not part.isascii() or not part.isdigit():
            return ""
        num = int(part)
        if num > 255:
            return ""
        octets.append(num)
    return ".".join(str(num) for num in octets)


def unicast_ipv4(value: object) -> str:
    """Bindable/dialable unicast IPv4, or "".

    Rejects 0.0.0.0/8 (wildcard/unspecified), multicast and up, and the
    OrbStack vnet addresses. Loopback is allowed (tests).
    """
    ip = _ipv4(value)
    if not ip or ip in ORBSTACK_IPS:
        return ""
    first = int(ip.split(".", 1)[0])
    if first == 0 or first >= 224:
        return ""
    return ip


def is_loopback(host: str) -> bool:
    ip = _ipv4(host)
    return bool(ip) and ip.startswith("127.")


def _port(value: object, *, allow_ephemeral: bool = False) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        num = value
    else:
        text = str(value if value is not None else "").strip()
        if not text or not (text.isascii() and text.isdigit()) or len(text) > MAX_PORT_DIGITS:
            return None
        num = int(text)
    if num == 0 and allow_ephemeral:
        return 0
    if 1 <= num <= 65535:
        return num
    return None


def offline_reason() -> str:
    pinned = [name for name in OFFLINE_ENV_VARS if _env_flag(name)]
    if not pinned:
        return ""
    return f"offline mode is pinned ({' / '.join(pinned)})"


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
    overrides it). A self-address is the splice loop that left Address already in use in
    central-pass.log.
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


def _close_sock(sock: socket.socket | None) -> None:
    if sock is None:
        return
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def _copy(src: socket.socket, dst: socket.socket, stop: threading.Event) -> None:
    """Copy until EOF or error. Never logs the bytes."""
    try:
        while not stop.is_set():
            try:
                data = src.recv(COPY_BUF)
            except OSError:
                break
            if not data:
                break
            view = memoryview(data)
            while view and not stop.is_set():
                try:
                    sent = dst.send(view)
                except OSError:
                    return
                if sent == 0:
                    return
                view = view[sent:]
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def splice(
    left: socket.socket, right: socket.socket, stop: threading.Event | None = None
) -> None:
    """Bidirectional byte copy. Closes both sockets. Never logs payloads."""
    if stop is None:
        stop = threading.Event()
    peer = threading.Thread(
        target=_copy, args=(right, left, stop), name="central-pass-up", daemon=True
    )
    peer.start()
    try:
        _copy(left, right, stop)
    finally:
        stop.set()
        peer.join(timeout=2.0)
        _close_sock(left)
        _close_sock(right)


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
        self._stop = threading.Event()
        self._active = 0
        self._lock = threading.Lock()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((host, bport))
            sock.listen(MAX_WORKERS)
        except OSError:
            _close_sock(sock)
            raise
        self._listen = sock
        self.port = int(sock.getsockname()[1])

    def close(self) -> None:
        self._stop.set()
        _close_sock(self._listen)

    def _handle(self, client: socket.socket) -> None:
        upstream = None
        try:
            try:
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            try:
                upstream = socket.create_connection(
                    (self.dial_host, self.dial_port), timeout=self.dial_timeout
                )
                upstream.settimeout(None)
            except OSError:
                _close_sock(client)
                return
            try:
                upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            # Per-connection Event: splice() sets it when one side EOFs so
            # the peer copy thread stops. Must not be self._stop — that
            # ended serve_forever after the first TLS session (exit 0,
            # 206:18883 ConnectionRefused until mesh up ran again).
            splice(client, upstream, threading.Event())
            client = None
            upstream = None
        finally:
            _close_sock(client)
            _close_sock(upstream)
            with self._lock:
                self._active = max(0, self._active - 1)

    def serve_forever(self, stop: threading.Event | None = None) -> None:
        if stop is None:
            stop = self._stop
        try:
            while not stop.is_set() and not self._stop.is_set():
                try:
                    readable, _, _ = select.select(
                        [self._listen], [], [], ACCEPT_POLL_S
                    )
                except (OSError, ValueError):
                    break
                if not readable:
                    continue
                try:
                    conn, _addr = self._listen.accept()
                except OSError:
                    break
                with self._lock:
                    busy = self._active >= MAX_WORKERS
                    if not busy:
                        self._active += 1
                if busy:
                    _close_sock(conn)
                    continue
                try:
                    threading.Thread(
                        target=self._handle,
                        args=(conn,),
                        name="central-pass-conn",
                        daemon=True,
                    ).start()
                except BaseException:
                    with self._lock:
                        self._active = max(0, self._active - 1)
                    _close_sock(conn)
                    raise
        finally:
            self.close()


def _escalate(signum: int) -> None:
    try:
        signal.signal(signum, signal.SIG_DFL)
    except (ValueError, OSError):
        pass
    os.kill(os.getpid(), signum)


def main(argv: list[str] | None = None) -> int:
    if argv:
        if len(argv) == 1 and argv[0] in _HELP_WORDS:
            write_line(sys.stdout, USAGE + "\n")
            return 0
        write_line(
            sys.stderr,
            f"central_pass.py: unexpected argument {str(argv[0])!r} (this takes none)\n{USAGE}\n",
        )
        return 2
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
    stop = threading.Event()

    def _handler(signum, _frame) -> None:
        if stop.is_set():
            _escalate(signum)
            return
        log(f"signal {signum}; shutting down")
        stop.set()
        server.close()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _handler)
        except (ValueError, OSError):
            pass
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
