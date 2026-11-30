"""UDP relay: bind local.host:54321 → OrbStack VM :54321 (miio hello path).

The App sends the miio hello (21 31 ...) to DID 0002's localIp on UDP
54321. Inside the VM, luci's miio_lan answers on 192.168.1.206:54321,
but OrbStack publishes only 127.0.0.1:54321 on the Mac, so a LAN hello
to 192.168.1.206:54321 times out. This Mac-side relay fixes that:

  App -> Mac 192.168.1.206:54321 (this relay, en7 alias)
      -> VM  192.168.139.2:54321 (lan-nat DNAT -> 192.168.1.206:54321)
      <- miio_lan reply, conntrack re-sources to 139.2:54321
      <- relay returns it to the App from 206:54321

stdlib only. No packet parse, never logs payloads. Never binds
0.0.0.0:54321 — bind the advertise IP, not a wildcard (a wildcard here
would clash with whatever else the Mac publishes on :54321).
Never binds the production CAP 192.168.1.202 (that would contest 主).

Refuses to relay when lan_plane.miio_udp_54321 is false (the VM-side
miio_lan listener is gated by the same flag; relaying to nothing is
pointless). Refuses when XH_OFFLINE / XH_MESH_OFFLINE.
"""
from __future__ import annotations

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
from hubconf import get  # noqa: E402
from loglimit import RateLimitedLog, flush_all, write_line  # noqa: E402
import lanplane  # noqa: E402

MIIO_PORT = 54321
DEFAULT_LISTEN_HOST = "192.168.1.206"
DEFAULT_DIAL_HOST = "192.168.139.2"  # OrbStack VM eth0; DNAT -> 206:54321
DEFAULT_CAP_HOST = "192.168.1.202"
MIIO_GATE = "miio_udp_54321"
OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MESH_OFFLINE")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_HELP_WORDS = ("-h", "--help", "help")
USAGE = """usage: miio_pass.py   (takes no arguments)
UDP relay from local.host:54321 to OrbStack VM:54321 (miio hello path).
Refuses to run while lan_plane.miio_udp_54321 is false or offline mode is pinned."""
# OrbStack Linux VM / Mac vnet — the listen host must never be one of these.
ORBSTACK_IPS = frozenset({"192.168.139.2", "192.168.139.3"})
COPY_BUF = 65536
MAX_PORT_DIGITS = 5
MAX_SHOWN = 64
MAX_UPSTREAMS = 128
UPSTREAM_IDLE_S = 120.0
PRUNE_EVERY_S = 30.0


class Refused(RuntimeError):
    """Do not bind. Message is safe to log (no payload)."""


def log(msg: str) -> None:
    write_line(sys.stderr, f"[miio-pass] {msg}\n")


_send_err_log = RateLimitedLog(log, burst=5, window=30.0)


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


def unicast_ipv4(value: object, *, allow_orbstack: bool = False) -> str:
    """Bindable/dialable unicast IPv4, or ""."""
    ip = _ipv4(value)
    if not ip:
        return ""
    if not allow_orbstack and ip in ORBSTACK_IPS:
        return ""
    first = int(ip.split(".", 1)[0])
    if first == 0 or first >= 224:
        return ""
    return ip


def _port(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        num = value
    else:
        text = str(value if value is not None else "").strip()
        if not text or not (text.isascii() and text.isdigit()) or len(text) > MAX_PORT_DIGITS:
            return None
        num = int(text)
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
        enabled = lanplane.flag(MIIO_GATE)
    except Exception:
        return "lan_plane unreadable; refusing to relay"
    if not enabled:
        return f"lan_plane.{MIIO_GATE} is false; VM-side miio_lan is off"
    return ""


def _production_cap() -> str:
    return unicast_ipv4(get("production.host", DEFAULT_CAP_HOST)) or DEFAULT_CAP_HOST


def listen_host() -> str:
    """IPv4 this process binds on the Mac. Never 0.0.0.0, never vnet, never the CAP."""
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
    """OrbStack VM address carrying the DNAT to 206:54321."""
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


class Relay:
    """One downstream socket on 206:54321, a bounded pool of upstream sockets."""

    def __init__(self, listen: str, target: tuple[str, int]) -> None:
        ip = unicast_ipv4(listen)
        if not ip:
            raise Refused(f"listen host is not a unicast IPv4: {_shown(listen)}")
        cap = _production_cap()
        if ip == cap or ip == DEFAULT_CAP_HOST:
            raise Refused(f"listen host is the production CAP: {_shown(ip)}")
        self._target = target
        # client addr -> [upstream socket, last-active]
        self._up: dict[tuple[str, int], list[object]] = {}
        self._sock_to_client: dict[socket.socket, tuple[str, int]] = {}
        self._sel = selectors.DefaultSelector()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((ip, MIIO_PORT))
            self._sel.register(sock, selectors.EVENT_READ, data=None)
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            self._sel.close()
            raise
        self._down = sock
        self._running = True
        self._last_prune = time.monotonic()
        self._relayed = 0

    # -- plumbing ---------------------------------------------------------
    def request_stop(self) -> None:
        """Signal-safe stop trigger: lets run() exit and close() cleanly."""
        self._running = False

    def _drop_client(self, client: tuple[str, int]) -> None:
        entry = self._up.pop(client, None)
        if entry is None:
            return
        sock: socket.socket = entry[0]  # type: ignore[assignment]
        self._sock_to_client.pop(sock, None)
        try:
            self._sel.unregister(sock)
        except (KeyError, ValueError, OSError):
            pass
        try:
            sock.close()
        except OSError:
            pass

    def close(self) -> None:
        self._running = False
        for client in list(self._up):
            self._drop_client(client)
        try:
            self._sel.unregister(self._down)
        except (KeyError, ValueError, OSError):
            pass
        try:
            self._down.close()
        except OSError:
            pass
        try:
            self._sel.close()
        except OSError:
            pass

    def _prune(self) -> None:
        now = time.monotonic()
        if now - self._last_prune < PRUNE_EVERY_S:
            return
        self._last_prune = now
        stale = [c for c, e in self._up.items()
                 if now - float(e[1]) > UPSTREAM_IDLE_S]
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
            try:
                sock.close()
            except OSError:
                pass
            raise
        self._up[client] = [sock, now]
        self._sock_to_client[sock] = client
        return sock

    # -- main loop --------------------------------------------------------
    def run(self) -> None:
        log(f"relaying {self._down.getsockname()} -> "
            f"{self._target[0]}:{self._target[1]}")
        while self._running:
            self._prune()
            try:
                events = self._sel.select(timeout=1.0)
            except (OSError, ValueError):
                if not self._running:
                    break
                raise
            for key, _mask in events:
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
        try:
            data, client = self._down.recvfrom(COPY_BUF)
        except OSError:
            return
        if not data:
            return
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
        try:
            data, _src = sock.recvfrom(COPY_BUF)
        except OSError:
            return
        if not data:
            return
        client = self._sock_to_client.get(sock)
        if client is None:
            return
        entry = self._up.get(client)
        if entry is not None:
            entry[1] = time.monotonic()
        try:
            self._down.sendto(data, client)
        except OSError:
            pass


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

    def _stop(signum: int, _frame: object) -> None:
        log(f"signal {signum}; closing")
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
