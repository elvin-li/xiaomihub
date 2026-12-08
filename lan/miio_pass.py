"""UDP relay: bind local.host:54321 -> OrbStack VM :54321 (miio hello path).

Forwards App miio UDP :54321 traffic from the Mac en7 alias to the OrbStack
VM (where lan-nat DNATs it to miio_lan), preserving reply source addresses.
Binds only local.host (never 0.0.0.0, OrbStack vnet IPs, or the production CAP).
Refuses to run when lan_plane.miio_udp_54321 is false or offline mode is set.
"""
from __future__ import annotations

import contextlib
import os
import selectors
import signal
import socket
import sys
import time
from pathlib import Path


def _env_dir(name: str) -> str:
    return (os.environ.get(name) or "").strip()


ROOT = Path(_env_dir("XIAOMIHUB_ROOT") or Path(__file__).resolve().parents[1])
for _lib in (ROOT / "lib", _env_dir("XIAOMIHUB_LIB")):
    if _lib and str(_lib) not in sys.path:
        sys.path.insert(0, str(_lib))

from hubconf import get
import lanplane
from loglimit import RateLimitedLog, flush_all, write_line
from net import wake_loop

MIIO_PORT = 54321
DEFAULT_LISTEN_HOST = "192.168.1.206"
DEFAULT_DIAL_HOST = "192.168.139.2"  # OrbStack VM eth0; DNAT -> 206:54321
DEFAULT_CAP_HOST = "192.168.1.202"
MIIO_GATE = "miio_udp_54321"
OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MESH_OFFLINE")
_HELP_WORDS = ("-h", "--help", "help")
USAGE = """usage: miio_pass.py   (takes no arguments)
UDP relay from local.host:54321 to OrbStack VM:54321 (miio hello path).
Refuses to run while lan_plane.miio_udp_54321 is false or offline mode is pinned."""
ORBSTACK_IPS = frozenset({"192.168.139.2", "192.168.139.3"})
COPY_BUF = 65536
MAX_PORT_DIGITS = 5
MAX_SHOWN = 64
MAX_UPSTREAMS = 128
UPSTREAM_IDLE_S = 120.0
PRUNE_EVERY_S = 30.0


class Refused(RuntimeError):
    """Startup refusal with a payload-free diagnostic message."""


def log(msg: str) -> None:
    write_line(sys.stderr, f"[miio-pass] {msg}\n")


_send_err_log = RateLimitedLog(log, burst=5, window=30.0)


def _shown(value: object) -> str:
    return lanplane.shown_text(value, MAX_SHOWN)


def unicast_ipv4(value: object, *, allow_orbstack: bool = False) -> str:
    """Return bindable/dialable unicast IPv4 string, or ""."""
    return lanplane.unicast_ipv4(value, exclude=frozenset() if allow_orbstack else ORBSTACK_IPS)


def _port(value: object) -> int | None:
    return lanplane.parse_port(value, max_digits=MAX_PORT_DIGITS)


def offline_reason() -> str:
    return lanplane.offline_reason(OFFLINE_ENV_VARS)


def refuse_reason() -> str:
    """Return non-empty reason when this process must not listen."""
    why = offline_reason()
    if why:
        return why
    try:
        enabled = lanplane.flag(MIIO_GATE)
    except Exception:
        return "lan_plane unreadable; refusing to relay"
    if not enabled:
        return f"lan_plane.{MIIO_GATE} is false; VM-side miio_lan is off"
    return ""


def _production_cap() -> str:
    return unicast_ipv4(get("production.host", DEFAULT_CAP_HOST)) or DEFAULT_CAP_HOST


def listen_host() -> str:
    """Return IPv4 to bind on the Mac (never 0.0.0.0, vnet, or production CAP)."""
    ip = unicast_ipv4(get("local.host", DEFAULT_LISTEN_HOST))
    if not ip:
        raise Refused(
            f"local.host is not a unicast IPv4: "
            f"{_shown(get('local.host', DEFAULT_LISTEN_HOST))}"
        )
    cap = _production_cap()
    if ip == cap or ip == DEFAULT_CAP_HOST:
        raise Refused(f"listen host is the production CAP: {_shown(ip)}")
    return ip


def dial_host() -> str:
    """Return OrbStack VM address carrying DNAT to 206:54321."""
    raw = os.environ.get("MIIO_PASS_DIAL", "").strip() or DEFAULT_DIAL_HOST
    ip = unicast_ipv4(raw, allow_orbstack=True)
    if not ip:
        raise Refused(f"MIIO_PASS_DIAL is not an IPv4: {_shown(raw)}")
    return ip


def dial_port() -> int:
    raw = os.environ.get("MIIO_PASS_PORT", "").strip()
    if raw:
        num = _port(raw)
        if num is None:
            raise Refused(f"MIIO_PASS_PORT is not a port: {_shown(raw)}")
        return num
    return MIIO_PORT


def _recv_dgram(sock: socket.socket, rx_buf: bytearray) -> tuple[bytes | memoryview, tuple[str, int]] | None:
    try:
        recv_into = getattr(sock, "recvfrom_into", None)
        if callable(recv_into):
            n, peer = recv_into(rx_buf)
            data: bytes | memoryview = memoryview(rx_buf)[:n]
        else:
            data, peer = sock.recvfrom(COPY_BUF)
    except OSError:
        return None
    if not data:
        return None
    return data, peer


class Relay:
    """Downstream UDP socket on local.host:54321 with a bounded upstream socket pool."""

    def __init__(self, listen: str, target: tuple[str, int]) -> None:
        ip = unicast_ipv4(listen)
        if not ip:
            raise Refused(f"listen host is not a unicast IPv4: {_shown(listen)}")
        cap = _production_cap()
        if ip == cap or ip == DEFAULT_CAP_HOST:
            raise Refused(f"listen host is the production CAP: {_shown(ip)}")
        if ip == target[0] and target[1] == MIIO_PORT:
            raise Refused("listen and dial are the same address")
        self._target = target
        self._up: dict[tuple[str, int], list[object]] = {}
        self._sock_to_client: dict[socket.socket, tuple[str, int]] = {}
        self._sel = selectors.DefaultSelector()
        self._wake = wake_loop.WakePipe()
        self._rx_buf = bytearray(COPY_BUF)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setblocking(False)
            sock.bind((ip, MIIO_PORT))
            self._sel.register(sock, selectors.EVENT_READ, data=None)
            if self._wake.r is not None:
                self._sel.register(self._wake.r, selectors.EVENT_READ, data="wake")
        except Exception:
            with contextlib.suppress(OSError):
                sock.close()
            self._wake.close()
            self._sel.close()
            raise
        self._down = sock
        self._running = True
        self._last_prune = time.monotonic()
        self._relayed = 0

    def request_stop(self) -> None:
        """Signal-safe stop trigger: wake the selector and exit run()."""
        self._running = False
        self._wake.poke()

    def _drop_client(self, client: tuple[str, int]) -> None:
        entry = self._up.pop(client, None)
        if entry is None:
            return
        sock: socket.socket = entry[0]  # type: ignore[assignment]
        self._sock_to_client.pop(sock, None)
        with contextlib.suppress(KeyError, ValueError, OSError):
            self._sel.unregister(sock)
        with contextlib.suppress(OSError):
            sock.close()

    def close(self) -> None:
        self._running = False
        self._wake.poke()
        for client in list(self._up):
            self._drop_client(client)
        for sock in (self._down, self._wake.r):
            if sock is not None:
                with contextlib.suppress(KeyError, ValueError, OSError):
                    self._sel.unregister(sock)
        with contextlib.suppress(OSError):
            self._down.close()
        self._wake.close()
        with contextlib.suppress(OSError):
            self._sel.close()

    def _prune(self) -> None:
        now = time.monotonic()
        if now - self._last_prune < PRUNE_EVERY_S:
            return
        self._last_prune = now
        stale = [c for c, e in self._up.items() if now - float(e[1]) > UPSTREAM_IDLE_S]
        for c in stale:
            self._drop_client(c)
        if stale:
            log(f"pruned {len(stale)} idle upstream(s); live={len(self._up)}")

    def _upstream(self, client: tuple[str, int]) -> socket.socket:
        now = time.monotonic()
        entry = self._up.get(client)
        if entry is not None:
            entry[1] = now
            return entry[0]  # type: ignore[return-value]
        if len(self._up) >= MAX_UPSTREAMS:
            oldest = min(self._up.items(), key=lambda kv: float(kv[1][1]))[0]
            self._drop_client(oldest)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setblocking(False)
            self._sel.register(sock, selectors.EVENT_READ, data=client)
        except Exception:
            with contextlib.suppress(OSError):
                sock.close()
            raise
        self._up[client] = [sock, now]
        self._sock_to_client[sock] = client
        return sock

    def run(self) -> None:
        log(f"relaying {self._down.getsockname()} -> {self._target[0]}:{self._target[1]}")
        while self._running:
            self._prune()
            wait_s = PRUNE_EVERY_S if self._up else None
            try:
                events = self._sel.select(timeout=wait_s)
            except (OSError, ValueError):
                if not self._running:
                    break
                raise
            for key, _mask in events:
                if key.data == "wake":
                    self._wake.drain()
                    continue
                sock = key.fileobj
                try:
                    if sock is self._down:
                        self._from_client()
                    else:
                        self._from_upstream(sock)  # type: ignore[arg-type]
                except OSError:
                    if not self._running:
                        return

    def _from_client(self) -> None:
        got = _recv_dgram(self._down, self._rx_buf)
        if got is None:
            return
        data, client = got
        try:
            sock = self._upstream(client)
        except OSError as exc:
            _send_err_log(f"upstream socket open failed for {client[0]}: {exc}")
            return
        try:
            sock.sendto(data, self._target)
        except OSError as exc:
            _send_err_log(f"upstream sendto failed for {client[0]}: {exc}")
            return
        self._relayed += 1
        if self._relayed <= 8 or self._relayed % 100 == 0:
            log(f"hello #{self._relayed} from {client[0]}:{client[1]}")

    def _from_upstream(self, sock: socket.socket) -> None:
        got = _recv_dgram(sock, self._rx_buf)
        if got is None:
            return
        data, src = got
        if src != self._target:
            return
        client = self._sock_to_client.get(sock)
        if client is None:
            return
        entry = self._up.get(client)
        if entry is not None:
            entry[1] = time.monotonic()
        with contextlib.suppress(OSError):
            self._down.sendto(data, client)


def main(argv: list[str] | None = None) -> int:
    if argv:
        if len(argv) == 1 and argv[0] in _HELP_WORDS:
            write_line(sys.stdout, USAGE + "\n")
            return 0
        write_line(
            sys.stderr,
            f"miio_pass.py: unexpected argument {str(argv[0])!r} (this takes none)\n{USAGE}\n",
        )
        return 2
    why = refuse_reason()
    if why:
        log(f"refused: {why}")
        return 1
    listen = DEFAULT_LISTEN_HOST
    try:
        listen = listen_host()
        host = dial_host()
        port = dial_port()
        relay = Relay(listen, (host, port))
    except Refused as exc:
        log(f"refused: {exc}")
        return 1
    except OSError as exc:
        log(f"cannot bind {listen}:{MIIO_PORT}: {exc}")
        return 1

    def _stop(_signum: int, _frame: object) -> None:
        relay.request_stop()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        relay.run()
    except KeyboardInterrupt:
        relay.request_stop()
    finally:
        relay.close()
        flush_all()
    log("exited")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
