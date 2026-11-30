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
from central_host import (  # noqa: E402
    CentralRefused,
    is_self,
    resolve as resolve_central,
)
from loglimit import write_line  # noqa: E402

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
    text = "" if value is None else str(value)
    if not text.isascii():
        clipped = text[:MAX_SHOWN]
        return ascii(clipped) + ("..." if len(text) > MAX_SHOWN else "")
    if len(text) > MAX_SHOWN:
        return text[:MAX_SHOWN] + "..."
    return text


def _ipv4(value: object) -> str:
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
    """(IPv4 to dial, why it was chosen). Override skips the resolver.

    The 中枢 is whatever resolve_central() returns (production.host unless
    XH_CENTRAL_HOST overrides it). A self-address is the splice loop
    that left Address already in use in central-pass.log.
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
        target=_copy, args=(right, left, stop), name="prod-splice-up", daemon=True
    )
    peer.start()
    try:
        _copy(left, right, stop)
    finally:
        stop.set()
        peer.join(timeout=2.0)
        _close_sock(left)
        _close_sock(right)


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
        self._stop = threading.Event()
        self._active = 0
        self._lock = threading.Lock()
        listeners: list[socket.socket] = []
        bound: list[int] = []
        try:
            for port, _dport in zip(wanted, dest_ports):
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    sock.bind((host, port))
                    sock.listen(MAX_WORKERS)
                    live = int(sock.getsockname()[1])
                    if live == 8086:
                        raise Refused("refusing port 8086")
                except Exception:
                    _close_sock(sock)
                    raise
                listeners.append(sock)
                bound.append(live)
        except Exception:
            for sock in listeners:
                _close_sock(sock)
            raise
        self._listen = listeners
        self.ports = tuple(bound)
        self._dial_for = {sock: dport for sock, dport in zip(listeners, dest_ports)}

    def close(self) -> None:
        self._stop.set()
        for sock in self._listen:
            _close_sock(sock)

    def _handle(self, client: socket.socket, dial_port: int) -> None:
        upstream = None
        try:
            try:
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            try:
                upstream = socket.create_connection(
                    (self.dial_host, dial_port), timeout=self.dial_timeout
                )
                upstream.settimeout(None)
            except OSError:
                _close_sock(client)
                return
            try:
                upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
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
                    readable, _, _ = select.select(self._listen, [], [], ACCEPT_POLL_S)
                except (OSError, ValueError):
                    break
                if not readable:
                    continue
                for listener in readable:
                    try:
                        conn, _addr = listener.accept()
                    except OSError:
                        continue
                    dial_port = self._dial_for.get(listener)
                    if dial_port is None:
                        _close_sock(conn)
                        continue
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
                            args=(conn, dial_port),
                            name="prod-splice-conn",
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


USAGE = """usage: prod_splice.py   (takes no arguments)
Splice 192.168.139.3:{18883,10873} to the production central. Refuses to run
while XH_OFFLINE / XH_MESH_OFFLINE is set."""
_HELP_WORDS = ("-h", "--help", "help")
_OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MESH_OFFLINE")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})


def offline_reason() -> str:
    pinned = [n for n in _OFFLINE_ENV_VARS if _env_dir(n).lower() in _TRUE_FLAGS]
    if not pinned:
        return ""
    return f"offline mode is pinned ({' / '.join(pinned)})"


def main(argv: list[str] | None = None) -> int:
    # Help and typos answer before anything is bound or dialed. argv is None for
    # callers that pass nothing; only __main__ hands over sys.argv[1:].
    if argv:
        if len(argv) == 1 and argv[0] in _HELP_WORDS:
            write_line(sys.stdout, USAGE + "\n")
            return 0
        write_line(
            sys.stderr,
            f"prod_splice.py: unexpected argument {str(argv[0])!r} (this takes none)\n{USAGE}\n",
        )
        return 2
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
    for port, dial_port in zip(server.ports, (server._dial_for[s] for s in server._listen)):
        log(f"listen {server.bind_host}:{port} -> {server.dial_host}:{dial_port}")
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
