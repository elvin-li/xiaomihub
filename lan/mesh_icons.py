#!/usr/bin/env python3
"""Allowlist HTTP GET of CAP luci mesh-topo satellite icons.

CAP `/usr/lib/lua/luci/view/web/topograph.htm` loads each child's picture from
the child itself:

  http://<re-ip>/xiaoqiang/web/img/icons/router_<hardware>_<color>.png

This box is the WHC RE. Mesh-facing hardware is RP02 and color 100, so the
names the CAP asks for are `router_rp02_100.png` and `router_rp02_100_on.png`.
The rd08 names stay allowlisted so a stale CAP request still 200s. The files
behind those names are a MacBook Pro product icon (this RE is a Mac), not a
dump of a Xiaomi PNG — the filename is what CAP JS requests. 米家 / the App
also hit the same :80 for luci
(`GET /cgi-bin/luci/api/xqsystem/init_info`, `POST .../login`). Those
paths are a byte pipe to loopback luci_shim (`127.0.0.1`, `LUCI_PORT` /
`MESH_ICON_LUCI_PORT`, default 18088) — never to 192.168.1.202. Icon GET
is still an exact allowlist; extra path segments, `..`, percent-encoding,
a query string on an icon, or any method other than GET (icons) / GET,
HEAD, POST (luci) is 404. Luci down is 404 or 502, not a traceback.
`onerror` on the CAP then falls back to its own `common.png` (the generic
router) — that is the failure mode this unit exists to avoid, not a path we
want to invent other files for.

Gated by hub.yaml `lan_plane.cab_meshd_join` (this only matters as a WHC RE).
While the gate is closed, or `XH_OFFLINE` is set, the process answers nothing
and opens no socket: it prints why and idles, the same shape as
lan/mdns_advertise.py. Bind is `0.0.0.0:80` when armed. Tests pin
`MESH_ICON_HOST` / `MESH_ICON_PORT` to loopback and an ephemeral port so they
never take host :80.

A bind failure (port in use, EACCES on :80) is logged and this worker idles.
It must not raise, must not SystemExit, and must not take down miio_lan or
mdns — lan/run.py treats a dead worker as the whole LAN plane exiting 1.

stdlib only. Never log file bytes.
"""
from __future__ import annotations

import ipaddress
import os
import posixpath
import re
import stat
import sys
import threading
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse


def _env_dir(name: str) -> str:
    """One path-valued environment variable, or "" when it names nothing.

    `.get(name, default)` does not fall back for a set-but-blank value, and
    Path("") is Path("."), so `XIAOMIHUB_ROOT=` made ROOT/lib a relative
    "lib" and this worker unimportable from any directory but the checkout.
    lan/run.py imports the LAN workers in one try block, so that was the
    whole LAN plane exiting 1. Same reading as lan/mdns_advertise.py.
    """
    return (os.environ.get(name) or "").strip()


def emit(write, stream=None):
    """Stand-in for loglimit.emit(), replaced by the real one below.

    log() has to work before the sys.path block underneath this has run, and
    loglimit lives on the path that block is still assembling -- so the name is
    bound to a passthrough first and rebound by the `from loglimit import`.
    Same shape and the same absorption as lan/mdns_advertise.py's, which is the
    sibling worker this one was copied from in every other respect.
    """
    if stream is not None and not hasattr(stream, "write"):
        return False
    try:
        write()
    except (OSError, ValueError):
        return False
    return True


def log(msg: str) -> None:
    # Through emit(), not a bare write. This worker is a daemon thread inside
    # lan/run.py, and _supervise() reads a thread that stopped as the whole LAN
    # plane exiting 1 -- so a log line here is not a note about the run, it can
    # end it. Two ways the bare write did: fd 2 closed before exec leaves
    # sys.stderr as None, which made the first line an AttributeError (measured:
    # `xh lan start` with a discarded stderr took miio_lan and mdns down with
    # it), and a log reader that goes away makes the next one a BrokenPipeError.
    # sys.stderr is passed so a failed write can take it out of the
    # interpreter's final flush, which is a SIGABRT rather than an exit status
    # on a daemon thread. See loglimit.emit().
    def _write() -> None:
        sys.stderr.write(f"[mesh-icons] {msg}\n")
        sys.stderr.flush()

    emit(_write, sys.stderr)


ROOT = Path(_env_dir("XIAOMIHUB_ROOT") or Path(__file__).resolve().parents[1])
# XIAOMIHUB_LIB wins when set, with ROOT/lib behind it, so a stale value in the
# environment is not a bare ImportError. The other workers in this directory
# already read it this way; lan/run.py imports all of them in one try.
for _lib in (ROOT / "lib", _env_dir("XIAOMIHUB_LIB")):
    if _lib and str(_lib) not in sys.path:
        sys.path.insert(0, str(_lib))
import lanplane  # noqa: E402
from identity_store import is_production_host  # noqa: E402
# F811 as well as E402: emit() rebinds the passthrough defined above, and the
# docstring there is why this module carries one at all.
from loglimit import (  # noqa: E402,F811
    RateLimitedLog,
    emit,
    flush_all,
    write_line,
)
import safeio  # noqa: E402
from net.wake_loop import WakeableHTTPServerMixin  # noqa: E402

GATE = "cab_meshd_join"
PREFIX = "/xiaoqiang/web/img/icons/"
ALLOWED = frozenset({
    "router_rd08_100.png",
    "router_rd08_100_on.png",
    "router_rp02_100.png",
    "router_rp02_100_on.png",
})
ICONS_DIR = Path(__file__).resolve().parent / "static" / "icons"
DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 80
LUCI_PREFIX = "/cgi-bin/luci"
# Loopback only. The host is never taken from the environment.
LUCI_PROXY_HOST = "127.0.0.1"
DEFAULT_LUCI_PORT = 18088
# Exact CAP paths are ~50 bytes; anything much longer is not one of them.
_MAX_PATH = 256
# luci `/;stok=<32 hex>/api/...` is still short; a 64 KiB request-target is not.
_MAX_LUCI_PATH = 2048
_MAX_LOG_LINE = 160
# Same order as luci/luci_shim.py MAX_BODY_BYTES: a login POST is tiny.
_MAX_PROXY_BODY = 64 * 1024
_MAX_PROXY_REPLY = 1 << 20
# The four allowlisted PNGs are 3.6 and 5.9 KiB. Same order as the proxy body
# above, and the bound is on the read: icon_file() has already refused a name
# outside ALLOWED and a resolve() that walked out of ICONS_DIR, but what sits at
# the path it returned is whatever is on disk, and read_bytes() takes all of it.
_MAX_ICON_BYTES = 64 * 1024
_PROXY_TIMEOUT = 5
# Same control class the other LAN workers strip before a line reaches stderr.
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
# stok sits in the request-target (`/;stok=` or `%3Bstok=`). Never log it.
_STOK_RE = re.compile(r"(?i)(?:;|%3b)stok=[^\s/&\"]+")

OFFLINE_ENV_VARS = ("XH_OFFLINE",)
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})

# Only for lines a received request can trigger. Startup, shutdown and gate
# messages keep the plain log().
request_log = RateLimitedLog(log)

# Shutdown plumbing for run.py: close() flips _CLOSED (wakes the gated idle
# loops) and closes the live listening socket registered by main().
_CLOSED = threading.Event()
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_HTTP: ThreadingHTTPServer | None = None


def _register(httpd: ThreadingHTTPServer | None) -> None:
    global _ACTIVE_HTTP
    with _ACTIVE_LOCK:
        _ACTIVE_HTTP = httpd


def _take() -> ThreadingHTTPServer | None:
    """Hand out the registered server exactly once (close() is idempotent)."""
    global _ACTIVE_HTTP
    with _ACTIVE_LOCK:
        httpd, _ACTIVE_HTTP = _ACTIVE_HTTP, None
    return httpd


def close() -> None:
    """Shut down the icon server from another thread (run.py stop path)."""
    _CLOSED.set()
    httpd = _take()
    if httpd is None:
        return
    sock = getattr(httpd, "socket", None)
    try:
        if sock is not None:
            sock.close()
    except OSError:
        pass


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_FLAGS


def offline_mode() -> bool:
    """True when this process must not bind :80, whatever hub.yaml says.

    `XH_OFFLINE=1` (the repo-wide switch) sets it. It is a floor, not a
    default: it can only silence the listener, never arm it.
    """
    return any(_env_flag(name) for name in OFFLINE_ENV_VARS)


def _bindable(value) -> str:
    """Canonical IPv4 `value` denotes and this process may bind, or "".

    0.0.0.0 stays allowed — that is the production bind — but the
    octal-ambiguous shape ipaddress rejects and everything from 224.0.0.0 up
    does not name an interface on this box. Same rule as lan/miio_lan.py.
    192.168.1.202 is the live CAP: binding :80 there contests 主.
    """
    if not isinstance(value, str):
        return ""
    try:
        addr = ipaddress.IPv4Address(value.strip())
    except ValueError:
        return ""
    if addr.packed[0] >= 224 or (addr.packed[0] == 0 and str(addr) != DEFAULT_HOST):
        return ""
    text = str(addr)
    if is_production_host(text):
        return ""
    return text


def _port(value, default: int) -> int | None:
    """TCP port in 0..65535, `default` when unset, or None when junk.

    0 is ephemeral, for tests. A junk MESH_ICON_PORT must not fall back to 80:
    that is the production port, and falling back to it inside the test suite
    would take host :80. None means do not bind.
    """
    text = value.strip() if isinstance(value, str) else ""
    if not text:
        return default
    numeric = text.isascii() and text.isdigit() and 1 <= len(text) <= 5
    if not numeric:
        return None
    num = int(text)
    return num if 0 <= num <= 65535 else None


def should_listen() -> bool:
    """True only when the join gate is open and the offline floor is off."""
    return lanplane.open_gate(GATE) and not offline_mode()


def listen_addr() -> tuple[str, int] | None:
    """(host, port) to bind, or None when MESH_ICON_* is unusable.

    Unset → 0.0.0.0:80. Tests set MESH_ICON_HOST=127.0.0.1 and MESH_ICON_PORT=0.
    """
    raw_host = os.environ.get("MESH_ICON_HOST")
    host = _bindable(raw_host if (isinstance(raw_host, str) and raw_host.strip())
                     else DEFAULT_HOST)
    if not host:
        shown = ascii((raw_host or "")[:64])
        log(f"MESH_ICON_HOST {shown} is not a bindable IPv4; not listening")
        return None
    raw_port = os.environ.get("MESH_ICON_PORT")
    port = _port(raw_port, DEFAULT_PORT)
    if port is None:
        shown = ascii((raw_port or "")[:64])
        log(f"MESH_ICON_PORT {shown} is not a port in 0..65535; not listening")
        return None
    return host, port


def icon_name(raw_path: str) -> str | None:
    """Allowlisted basename for this request, or None (404).

    Exact match only: PREFIX + one of ALLOWED. Query strings, fragments, extra
    segments, `..`, percent-encoding and absolute-form request targets are
    tricks, not aliases of the two names the CAP asks for.
    """
    if not isinstance(raw_path, str) or not raw_path or len(raw_path) > _MAX_PATH:
        return None
    try:
        parsed = urlparse(raw_path)
    except ValueError:
        return None
    if parsed.scheme or parsed.netloc or parsed.query or parsed.params or parsed.fragment:
        return None
    path = parsed.path
    if "%" in path or "\\" in path or "\x00" in path:
        return None
    if path != unquote(path):
        return None
    if posixpath.normpath(path) != path:
        return None
    if not path.startswith(PREFIX):
        return None
    rest = path[len(PREFIX):]
    if rest in ALLOWED:
        return rest
    return None


def icon_file(name: str) -> Path | None:
    """On-disk PNG for an allowlisted basename, or None.

    `name` is joined only after the allowlist; resolve() + relative_to() still
    refuses a symlink that walked out of ICONS_DIR.
    """
    if name not in ALLOWED:
        return None
    try:
        base = ICONS_DIR.resolve()
        path = (ICONS_DIR / name).resolve()
        path.relative_to(base)
    except (OSError, ValueError):
        return None
    if not path.is_file():
        return None
    return path


def luci_target(raw_path: str) -> bool:
    """True when this request-target is a loopback luci_shim path.

    Same grammar luci/luci_shim.py Handler._split accepts: unquote the URL
    path, refuse control characters, posixpath.normpath, refuse a remaining
    `..`. After that the path must be `/cgi-bin/luci` or `/cgi-bin/luci/...`.
    Query strings stay on the wire (login); they are not part of the match.
    Anything else — icons, `/`, `luci.ubus`, a walk out of the prefix — is
    not proxied.
    """
    if not isinstance(raw_path, str) or not raw_path or len(raw_path) > _MAX_LUCI_PATH:
        return False
    try:
        path = unquote(urlparse(raw_path).path)
    except ValueError:
        return False
    if _CTRL_RE.search(path):
        return False
    path = posixpath.normpath("/" + path.lstrip("/"))
    if ".." in path.split("/"):
        return False
    return path == LUCI_PREFIX or path.startswith(LUCI_PREFIX + "/")


def luci_loopback_port() -> int | None:
    """TCP port of loopback luci_shim, or None when the env is unusable.

    MESH_ICON_LUCI_PORT wins so tests can pin a stub. Else LUCI_PORT, else
    18088. 0 is not a destination. The host is always LUCI_PROXY_HOST.
    """
    for name in ("MESH_ICON_LUCI_PORT", "LUCI_PORT"):
        raw = os.environ.get(name)
        if isinstance(raw, str) and raw.strip():
            port = _port(raw, DEFAULT_LUCI_PORT)
            if port is None or port == 0:
                shown = ascii((raw or "")[:64])
                request_log(
                    f"{name} {shown} is not a luci port in 1..65535; not proxying"
                )
                return None
            return port
    return DEFAULT_LUCI_PORT


def _redact(text: str) -> str:
    return _STOK_RE.sub(";stok=<redacted>", text)


def _safe_line(text: str) -> str:
    return _CTRL_RE.sub("", _redact(text))[:_MAX_LOG_LINE]


class _ProxyRefuse(Exception):
    """Do not proxy this request (404). Distinct from luci being down (502)."""


MAX_CONNECTIONS = 32


class IconServer(WakeableHTTPServerMixin, ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128
    max_connections = MAX_CONNECTIONS

    def __init__(self, *args, **kwargs):
        self._live_lock = threading.Lock()
        self._live = 0
        self._init_wake()
        try:
            super().__init__(*args, **kwargs)
        except BaseException:
            self._close_wake()
            raise

    def process_request(self, request, client_address):
        with self._live_lock:
            over = self._live >= self.max_connections
            if not over:
                self._live += 1
        if over:
            try:
                request.close()
            except OSError:
                pass
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            with self._live_lock:
                self._live = max(0, self._live - 1)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._live_lock:
                self._live = max(0, self._live - 1)


_PNG_CACHE_LOCK = threading.Lock()
_PNG_CACHE: dict[str, tuple[tuple[int, int, int], bytes, str]] = {}


def _cached_icon(name: str, path: Path) -> tuple[bytes, str] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_ICON_BYTES:
        return None
    sig = (st.st_ino, int(st.st_mtime_ns), st.st_size)
    with _PNG_CACHE_LOCK:
        hit = _PNG_CACHE.get(name)
        if hit is not None and hit[0] == sig:
            return hit[1], hit[2]
    body = safeio.read_bytes_capped(path, _MAX_ICON_BYTES, follow_symlinks=True, nonblock=True)
    if body is None:
        return None
    etag = f'"{int(st.st_mtime_ns):x}-{st.st_size:x}"'
    with _PNG_CACHE_LOCK:
        _PNG_CACHE[name] = (sig, body, etag)
    return body, etag


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 5
    sys_version = ""

    def log_message(self, fmt: str, *args) -> None:
        request_log(_safe_line(fmt % args))

    def log_error(self, fmt: str, *args) -> None:
        # Stock send_error traces to stderr; keep it on the bounded logger.
        request_log(_safe_line(fmt % args))

    def _send(
        self,
        code: int,
        body: bytes = b"",
        content_type: str | None = None,
        *,
        headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        try:
            self.send_response(code)
            if content_type:
                self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Connection", "close")
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            pass
        self.close_connection = True

    def _not_found(self) -> None:
        self._send(404)

    def _gateway_error(self) -> None:
        self._send(502)

    def __getattr__(self, name: str):
        # BaseHTTPRequestHandler dispatches do_<METHOD>; GET/HEAD/POST are
        # real methods. Everything else (PUT, DELETE, OPTIONS, PATCH) is 404.
        if name.startswith("do_"):
            return self._not_found
        raise AttributeError(name)

    def _proxy_request_body(self) -> bytes:
        if self.command in ("GET", "HEAD"):
            return b""
        if self.headers.get("Transfer-Encoding"):
            raise _ProxyRefuse()
        values = self.headers.get_all("Content-Length") or []
        if not values:
            return b""
        text = str(values[0]).strip()
        if any(str(other).strip() != text for other in values[1:]):
            raise _ProxyRefuse()
        if not text:
            return b""
        if not (text.isascii() and text.isdigit()) or len(text) > 12:
            raise _ProxyRefuse()
        n = int(text)
        if n > _MAX_PROXY_BODY:
            raise _ProxyRefuse()
        if n == 0:
            return b""
        try:
            raw = self.rfile.read(n)
        except (TimeoutError, OSError):
            raise _ProxyRefuse() from None
        if len(raw) < n:
            raise _ProxyRefuse()
        return raw

    def _proxy_luci(self) -> None:
        port = luci_loopback_port()
        if port is None:
            self._gateway_error()
            return
        try:
            body = self._proxy_request_body()
        except _ProxyRefuse:
            self._not_found()
            return
        headers: dict[str, str] = {}
        ctype = self.headers.get("Content-Type")
        if ctype:
            headers["Content-Type"] = ctype
        conn = None
        sent = False
        try:
            conn = HTTPConnection(LUCI_PROXY_HOST, port, timeout=_PROXY_TIMEOUT)
            conn.request(
                self.command, self.path,
                body=body if body else None,
                headers=headers,
            )
            resp = conn.getresponse()
            raw = resp.read(_MAX_PROXY_REPLY + 1)
            if len(raw) > _MAX_PROXY_REPLY:
                self._gateway_error()
                sent = True
                return
            upstream_type = resp.getheader("Content-Type")
            self._send(resp.status, raw, upstream_type)
            sent = True
        except Exception:
            request_log("luci proxy failed")
            if not sent:
                self._gateway_error()
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass

    def do_GET(self) -> None:
        name = icon_name(self.path)
        if name is not None:
            path = icon_file(name)
            if path is None:
                request_log(f"icon file missing: {name}")
                self._not_found()
                return
            cached = _cached_icon(name, path)
            if cached is None:
                request_log(f"icon file unreadable or over {_MAX_ICON_BYTES} bytes: {name}")
                self._not_found()
                return
            body, etag = cached
            hdrs = (("ETag", etag), ("Cache-Control", "public, max-age=3600"))
            inm = (self.headers.get("If-None-Match") or "").strip()
            if inm == etag:
                self._send(304, headers=hdrs)
                return
            self._send(200, body, "image/png", headers=hdrs)
            request_log(f"served {name}")
            return
        if luci_target(self.path):
            self._proxy_luci()
            return
        self._not_found()

    def do_HEAD(self) -> None:
        if luci_target(self.path):
            self._proxy_luci()
            return
        self._not_found()

    def do_POST(self) -> None:
        if luci_target(self.path):
            self._proxy_luci()
            return
        self._not_found()


def _idle_why() -> str:
    if offline_mode():
        pinned = "/".join(name for name in OFFLINE_ENV_VARS if _env_flag(name))
        return f"{pinned} is set"
    return lanplane.why_closed(GATE) or "gate closed"


def _park() -> None:
    """Idle until close(): no socket, no answers."""
    while not _CLOSED.wait(3600):
        pass


def idle_closed() -> None:
    log(f"not serving mesh icons: {_idle_why()}")
    _park()


_HELP_WORDS = ("-h", "--help", "help")

USAGE = """usage: mesh_icons.py   (takes no arguments)
  Allowlist HTTP GET of the CAP mesh-topo satellite icons on tcp/80, plus a
  byte pipe of /cgi-bin/luci to loopback luci_shim. Never serves a file the
  allowlist does not name, never proxies to 192.168.1.202.
  Gated by lan_plane.cab_meshd_join in hub.yaml, and never edits that file.
  With the gate closed, or XH_OFFLINE set, it opens no socket and idles.
  Normally started by lan/run.py as a worker inside the sidecar."""


def argless(argv, prog: str, usage: str):
    """None to go on running, or the exit status for an argv we will not run.

    This worker took no arguments and read none either, so every word on the
    command line was dropped and main() ran anyway -- and what "ran anyway"
    means here is a socket: `python3 lan/mesh_icons.py --help` bound tcp/80,
    which on a box where something else holds it is a logged bind failure and
    an idle process that never returns. Same case lan/miio_lan.py's argless()
    states, and the same reason: scripts/xh's help comment refuses outright
    ("Help must never dispatch or leave the host"), and this file is an
    operator-facing entry point as well as a run.py worker.

    argv is None for the caller that legitimately passes nothing -- the thread
    target in lan/run.py, and the tests. Only the `__main__` block hands over
    sys.argv, so a test runner's own flags are never read as ours.

    Repeated here rather than shared, for the reason lan/miio_lan.py gives:
    these are sibling workers run.py imports independently, and coupling one's
    argument check to the other's importability would make a broken env var
    read by one module's body into a usage error from the other.
    """
    if argv is None:
        return None
    try:
        args = [str(word) for word in argv]
    except TypeError:
        args = []
    if not args:
        return None
    # write_line(), not a bare write: these are the last thing this process
    # does before returning a status it documents, and a sink that has gone
    # replaced that status with a traceback and a 1. See loglimit.write_line().
    if len(args) == 1 and args[0] in _HELP_WORDS:
        write_line(sys.stdout, usage + "\n")
        return 0
    write_line(
        sys.stderr,
        f"{prog}: unexpected argument {args[0]!r} (this takes none)\n{usage}\n"
    )
    return 2


def main(argv: list[str] | None = None) -> int:
    status = argless(argv, "mesh_icons.py", USAGE)
    if status is not None:
        return status
    if not should_listen():
        idle_closed()
        return 0
    addr = listen_addr()
    if addr is None:
        _park()
        return 0
    host, port = addr
    if _CLOSED.is_set():
        log("stop requested before bind; no socket opened")
        return 0
    try:
        httpd = IconServer((host, port), Handler)
    except (OSError, OverflowError) as exc:
        # Port in use, EACCES on :80, a host this box has no address for.
        # Parking here keeps miio_lan and mdns alive in the same process.
        log(f"bind {host}:{port} failed: {exc}; not serving icons")
        _park()
        return 0
    _register(httpd)
    try:
        if _CLOSED.is_set():
            log("stop requested during bind; releasing the socket")
            return 0
        bound_host, bound_port = httpd.server_address[:2]
        names = ", ".join(sorted(ALLOWED))
        luci_port = luci_loopback_port()
        luci_bit = (
            f"luci proxy {LUCI_PROXY_HOST}:{luci_port}"
            if luci_port is not None else "luci proxy off"
        )
        log(f"tcp {bound_host}:{bound_port} serving {PREFIX}{{{names}}}; {luci_bit}")
        while not _CLOSED.is_set():
            try:
                httpd.handle_request()
            except (OSError, ValueError) as exc:
                if _CLOSED.is_set():
                    log("socket closed; exiting")
                    break
                try:
                    fd = httpd.fileno()
                except OSError:
                    fd = -1
                if fd < 0:
                    log("socket closed; exiting")
                    break
                log(f"accept failed: {exc}")
                if _CLOSED.wait(0.2):
                    break
    except KeyboardInterrupt:
        log("interrupted; shutting down")
    finally:
        _register(None)
        try:
            httpd.server_close()
        except OSError:
            pass
        # After the socket is down so the count is final: request_log logs a line
        # per request, whose volume is decided by whatever the CAP and the App
        # ask for, and the last window's suppressed count is the only record of
        # how loud that got. run.py stops this worker by closing the socket from
        # another thread, so the path that most needs the number is the one that
        # did not finish tidily.
        flush_all()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
