#!/usr/bin/env python3
"""Native role-aware Xiaomi Geek UI + `/centrallinkws/` server (replaces nginx).

Matches official `central_software_pack` `autowebconfig_nginx` (Primary) AND
`autowebconfig_nginx_secondary` (Secondary) in a single lightweight Python
server (~0 MB extra process overhead, zero external nginx):

  1. When `gw_role != "primary"` (`secondary` / `bind` / `unbind`):
     Serves Xiaomi's exact `/etc/autowebconfig/helppage/index.html` backup-hub
     notice (`当前中枢为备中枢，请前往主中枢使用家庭自动化功能`), matching real
     Xiaomi secondary hubs (`:8086`) so operators never interact with a
     disconnected frontend shell.
  2. When `gw_role == "primary"`:
     - Reverse-proxies `GET`/`HEAD` to Xiaomi FDS Geek UI v5 CDN
       (`https://cnbj1.fds.api.xiaomi.com/mijia-tob/prod/ai-config/ai-config-v5`,
       or `/pv/` when `<data_dir>/share/custom/autoWebConfig/.pv` exists) with
       bounded 4 MiB RAM asset cache and `x-mijia-geek-version: 2.0.0`.
     - Proxies `/centrallinkws/` (HTTP & full-duplex RFC 6455 WebSocket) directly
       onto `autoWebConfig_service`'s UNIX socket (`/tmp/central_link_server.sock`
       inside `/opt/miot_rootfs`), falling back to an in-process keep-open stub
       when running standalone/offline.
  3. Honours `XH_OFFLINE` (never opens outbound WAN sockets when pinned).
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import selectors
import socket
import ssl
import sys
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or Path(__file__).resolve().parents[1])
for _p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ble_config  # noqa: E402
import central_link  # noqa: E402
import hubconf  # noqa: E402
from loglimit import RateLimitedLog, flush_all, write_line  # noqa: E402
from offline import geek_passcode  # noqa: E402
import safeio  # noqa: E402
import stat
from net import tcp_splice, wake_loop  # noqa: E402

USAGE = """usage: geek_ui.py   (takes no arguments)
Native role-aware Xiaomi Geek UI + /centrallinkws/ HTTP server (replaces nginx)."""
_HELP_WORDS = ("-h", "--help", "help")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 18086
UPSTREAM_HOST = "cnbj1.fds.api.xiaomi.com"
UPSTREAM_PREFIX = "/mijia-tob/prod/ai-config/ai-config-v5"
UPSTREAM_PV_PREFIX = "/mijia-tob/pv/ai-config/ai-config-v5"
GEEK_VERSION = "2.0.0"

# Byte-identical body to /etc/autowebconfig/helppage/index.html in central_software_pack
SECONDARY_HELP_HTML = (
    "<!DOCTYPE html>\n"
    '<html lang="en">\n'
    "<head>\n"
    '    <meta charset="UTF-8">\n'
    '    <meta http-equiv="X-UA-Compatible" content="IE=edge">\n'
    '    <meta name="viewport" content="width=device-width, initial-scale=1.0">\n'
    "    <title>提示界面</title>\n"
    "</head>\n"
    "<body>\n"
    "    <h2>当前中枢为备中枢，请前往主中枢使用家庭自动化功能</h2>\n"
    "</body>\n"
    "</html>\n"
).encode("utf-8")

MAX_CONNECTIONS = 16
UPSTREAM_TIMEOUT_S = 8.0
HOLD_TIMEOUT_S = 86400.0
# Idle /centrallinkws/ WebSockets close after WS_IDLE_TIMEOUT_S, and per-peer connections are capped so idle sockets cannot exhaust the server.
WS_IDLE_TIMEOUT_S = 3600.0
MAX_WS_PER_PEER = 8
_MAX_ASSET_BYTES = 2 * 1024 * 1024
_MAX_CACHE_BYTES = 512 * 1024
_MAX_CACHE_ITEMS = 64
_MAX_DISK_CACHE_BYTES = 8 * 1024 * 1024
_HTML_TTL_S = 60.0
_STATIC_TTL_S = 3600.0
_STATIC_CACHE_EXTS = frozenset({".js", ".css", ".woff", ".woff2", ".svg", ".png", ".ico", ".webp"})
_AUTO_LOGIN_SNIPPET = (
    b'<script>(function(){var busy=0,last=0;'
    b'function fill(){if(busy)return;var now=Date.now();if(now-last<1500)return;'
    b'var re=document.querySelector("input.pin-code-input"),kb=document.querySelector(".pin-code-with-keyboard");'
    b'if(!re&&!kb)return;busy=1;last=now;'
    b'fetch("/__xh_geek_passcode",{cache:"no-store"}).then(function(r){return r.json();}).then(function(d){'
    b'if(!d||!d.passcode||!/^\\d{6}$/.test(d.passcode))return;'
    b'var inp=document.querySelector("input.pin-code-input");'
    b'if(inp){var st=Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype,"value").set;'
    b'st.call(inp,d.passcode);inp.dispatchEvent(new Event("input",{bubbles:true}));return;}'
    b'var c=d.passcode;for(var i=0;i<6;i++){var n=48+c.charCodeAt(i)-48;'
    b'document.dispatchEvent(new KeyboardEvent("keydown",{keyCode:n,which:n,key:c[i],bubbles:true}));}'
    b'}).catch(function(){}).finally(function(){busy=0;});}'
    b'setInterval(fill,600);})();</script>'
)

_BAD_URI_RE = re.compile(r"(?i)(?:<|>|%3c|%3e|<script|</script|\.\.)")
_SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@/%-]*$")
_SAFE_QUERY_RE = re.compile(r"^[A-Za-z0-9._~!$&'()*+,;=:@/?%-]{1,512}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

_SERVER_LOCK = threading.Lock()
_ACTIVE_SERVER: "GeekServer | None" = None
_CACHE_LOCK = threading.Lock()
# path -> (expires_monotonic, status_code, content_type, body_bytes, gz_bytes)
_ASSET_CACHE: dict[str, tuple[float, int, str, bytes, bytes | None]] = {}
_CACHE_BYTES = 0
_SSL_LOCK = threading.Lock()
_SSL_CTX: ssl.SSLContext | None = None


def log(msg: str) -> None:
    write_line(sys.stderr, f"[geek-ui] {msg}\n")


_err_log = RateLimitedLog(log, burst=6, window=60.0)


def _is_offline() -> bool:
    return (os.environ.get("XH_OFFLINE") or "").strip().lower() in _TRUE_FLAGS


def _disk_cache_dir() -> Path | None:
    if not ((os.environ.get("XH_DATA_DIR") or "").strip() or (os.environ.get("XIAOMIHUB_ROOT") or "").strip()):
        return None
    local_dir = _data_dir() / "local"
    if not local_dir.is_dir():
        return None
    return local_dir / "geek_ui_cache"


def _disk_cache_key(upstream_path: str) -> str:
    return hashlib.sha256(upstream_path.encode("utf-8", "replace")).hexdigest()


def geek_cached_count() -> int:
    """Return number of locally cached Geek UI assets."""
    cdir = _disk_cache_dir()
    if cdir is None or not cdir.is_dir():
        return 0
    try:
        return sum(1 for p in cdir.iterdir() if p.is_file() and p.name.endswith(".json"))
    except OSError:
        return 0


def _disk_cache_get(upstream_path: str) -> tuple[int, str, bytes] | None:
    cdir = _disk_cache_dir()
    if cdir is None or not cdir.is_dir():
        return None
    stem = _disk_cache_key(upstream_path)
    meta = safeio.read_json_capped(cdir / f"{stem}.json", 1024)
    if not isinstance(meta, dict):
        return None
    body = safeio.read_bytes_capped(cdir / f"{stem}.bin", _MAX_ASSET_BYTES // 2)
    if body is None:
        return None
    ctype = _CTRL_RE.sub("", str(meta.get("ctype") or "application/octet-stream"))[:128]
    return 200, ctype or "application/octet-stream", body


def _disk_cache_put(upstream_path: str, ctype: str, body: bytes) -> None:
    cdir = _disk_cache_dir()
    if cdir is None or not body or len(body) > _MAX_ASSET_BYTES // 2:
        return
    try:
        cdir.mkdir(parents=True, exist_ok=True)
        existing = [p for p in cdir.iterdir() if p.is_file() and p.name.endswith(".bin")]
        total_b = sum(p.stat().st_size for p in existing)
        if len(existing) >= _MAX_CACHE_ITEMS or total_b + len(body) > _MAX_DISK_CACHE_BYTES:
            existing.sort(key=lambda p: p.stat().st_mtime)
            while existing and (len(existing) >= _MAX_CACHE_ITEMS or total_b + len(body) > _MAX_DISK_CACHE_BYTES):
                victim = existing.pop(0)
                total_b = max(0, total_b - victim.stat().st_size)
                victim.unlink(missing_ok=True)
                (cdir / (victim.stem + ".json")).unlink(missing_ok=True)
        stem = _disk_cache_key(upstream_path)
        safeio.atomic_write_json(cdir / f"{stem}.json", {"ctype": ctype[:128]}, mode=0o600, sync=False)
        safeio.atomic_write_bytes(cdir / f"{stem}.bin", body, mode=0o600, sync=False)
    except OSError:
        pass


def _data_dir() -> Path:
    raw = (os.environ.get("XH_DATA_DIR") or "").strip()
    if raw:
        return Path(raw)
    base = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or ROOT)
    return base / "data"


def _read_small_nofollow(path: Path, cap: int = 64) -> bytes:
    return safeio.read_bytes_capped(path, cap, truncate=True) or b""


_ROLE_LOCK = threading.Lock()
_ROLE_CACHE: tuple[str, tuple[int, int, int] | None, str] | None = None
_PREFIX_CACHE: tuple[str, tuple[int, int, int] | None, str] | None = None


def _lstat_sig(path: Path) -> tuple[int, int, int] | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return (st.st_ino, st.st_mtime_ns, st.st_size)


def current_role() -> str:
    """Return active hub role (`primary` or `secondary` default)."""
    global _ROLE_CACHE
    env_role = (os.environ.get("XH_GEEK_ROLE") or "").strip().lower()
    if env_role in ("primary", "secondary", "bind", "unbind", "none"):
        return env_role
    role_path = _data_dir() / "local" / "gw_role"
    key = str(role_path)
    sig = _lstat_sig(role_path)
    with _ROLE_LOCK:
        if _ROLE_CACHE is not None and _ROLE_CACHE[0] == key and _ROLE_CACHE[1] == sig:
            return _ROLE_CACHE[2]
    raw = _read_small_nofollow(role_path, 64) if sig is not None else b""
    role = raw.decode("utf-8", "replace").strip().lower()
    resolved = role if role in ("primary", "secondary", "bind", "unbind", "none") else "secondary"
    with _ROLE_LOCK:
        _ROLE_CACHE = (key, sig, resolved)
    return resolved


def _central_link_sock_candidates() -> tuple[Path, ...]:
    env_sock = (os.environ.get("XH_CENTRAL_LINK_SOCK") or "").strip()
    if env_sock:
        return (Path(env_sock),)
    rootfs = (os.environ.get("XH_MIOT_ROOTFS") or "").strip()
    cands: list[Path] = []
    if rootfs:
        cands.append(Path(rootfs) / "tmp" / "central_link_server.sock")
    cands.append(Path("/opt/miot_rootfs/tmp/central_link_server.sock"))
    cands.append(Path("/tmp/central_link_server.sock"))
    return tuple(cands)


def _ssl_context() -> ssl.SSLContext:
    global _SSL_CTX
    with _SSL_LOCK:
        if _SSL_CTX is None:
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            _SSL_CTX = ctx
        return _SSL_CTX


def resolve_port() -> int:
    for env_name in ("XH_GEEK_NGINX_PORT", "XH_GEEK_PORT"):
        raw = (os.environ.get(env_name) or "").strip()
        if raw:
            if raw.isascii() and raw.isdigit() and len(raw) <= 5 and 0 <= int(raw) <= 65535:
                return int(raw)
            return DEFAULT_PORT
    cfg_raw = str(hubconf.get("local.geek_ui_port", str(DEFAULT_PORT)) or str(DEFAULT_PORT)).strip()
    if cfg_raw.isascii() and cfg_raw.isdigit() and len(cfg_raw) <= 5 and 0 <= int(cfg_raw) <= 65535:
        return int(cfg_raw)
    return DEFAULT_PORT


def _upstream_prefix() -> str:
    global _PREFIX_CACHE
    pv_flag = _data_dir() / "share" / "custom" / "autoWebConfig" / ".pv"
    key = str(pv_flag)
    try:
        st = os.lstat(pv_flag)
        sig: tuple[int, int, int] | None = (st.st_ino, st.st_mtime_ns, st.st_size)
        is_reg = stat.S_ISREG(st.st_mode)
    except OSError:
        sig = None
        is_reg = False
    with _ROLE_LOCK:
        if _PREFIX_CACHE is not None and _PREFIX_CACHE[0] == key and _PREFIX_CACHE[1] == sig:
            return _PREFIX_CACHE[2]
    resolved = UPSTREAM_PV_PREFIX if is_reg else UPSTREAM_PREFIX
    with _ROLE_LOCK:
        _PREFIX_CACHE = (key, sig, resolved)
    return resolved


def sanitize_upstream_path(raw_target: str, prefix: str = UPSTREAM_PREFIX) -> tuple[str, str] | None:
    """Validate incoming request target and map to `(cache_key, upstream_url)`."""
    if not raw_target or len(raw_target) > 1024:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_target):
        return None
    if _BAD_URI_RE.search(raw_target) or _BAD_URI_RE.search(unquote(raw_target)):
        return None
    parts = urlsplit(raw_target)
    path = parts.path or "/"
    if not path.startswith("/") or not _SAFE_PATH_RE.fullmatch(path):
        return None
    if path == "/":
        mapped = f"{prefix}/index.html"
        cache_key = f"{prefix}/index.html"
    else:
        mapped = f"{prefix}{path}"
        cache_key = f"{prefix}{path}"
    if parts.query:
        if not _SAFE_QUERY_RE.fullmatch(parts.query):
            return None
        mapped = f"{mapped}?{parts.query}"
    return cache_key, mapped


def _cache_clear() -> None:
    global _CACHE_BYTES
    with _CACHE_LOCK:
        if _ASSET_CACHE:
            _ASSET_CACHE.clear()
        _CACHE_BYTES = 0


def _cache_entry_bytes(entry: tuple[float, int, str, bytes, bytes | None, str]) -> int:
    return len(entry[3]) + (len(entry[4]) if entry[4] is not None else 0)


def _cache_get(key: str, now: float) -> tuple[int, str, bytes, bytes | None, str] | None:
    global _CACHE_BYTES
    with _CACHE_LOCK:
        entry = _ASSET_CACHE.get(key)
        if entry is None:
            return None
        exp, code, ctype, body, gz_body, etag = entry
        if now >= exp:
            _ASSET_CACHE.pop(key, None)
            _CACHE_BYTES = max(0, _CACHE_BYTES - _cache_entry_bytes(entry))
            return None
    if not body and gz_body is not None:
        inflated = _decode_gzip_capped(gz_body, _MAX_ASSET_BYTES)
        if inflated is None:
            return None
        body = inflated
    return code, ctype, body, gz_body, etag


def _cache_put(key: str, code: int, ctype: str, body: bytes, now: float) -> tuple[bytes | None, str]:
    global _CACHE_BYTES
    if code != 200 or not body or len(body) > _MAX_ASSET_BYTES // 2:
        return None, ""
    import hashlib
    etag = f'"{hashlib.blake2b(body, digest_size=8).hexdigest()}"'
    gz_body: bytes | None = None
    if (
        len(body) > 1024
        and ctype.startswith(("text/", "application/javascript", "application/json", "image/svg+xml"))
    ):
        comp = zlib.compressobj(6, zlib.DEFLATED, 16 + zlib.MAX_WBITS)
        gz = comp.compress(body) + comp.flush()
        if len(gz) < len(body):
            gz_body = gz
    stored_body = b"" if gz_body is not None else body
    entry_size = len(stored_body) + (len(gz_body) if gz_body is not None else 0)
    if entry_size > _MAX_CACHE_BYTES:
        return gz_body, etag
    ttl = _HTML_TTL_S if key.endswith(".html") else _STATIC_TTL_S
    with _CACHE_LOCK:
        old = _ASSET_CACHE.pop(key, None)
        if old is not None:
            _CACHE_BYTES = max(0, _CACHE_BYTES - _cache_entry_bytes(old))
        while (_CACHE_BYTES + entry_size > _MAX_CACHE_BYTES or len(_ASSET_CACHE) >= _MAX_CACHE_ITEMS) and _ASSET_CACHE:
            oldest_k = min(_ASSET_CACHE, key=lambda k: _ASSET_CACHE[k][0])
            removed = _ASSET_CACHE.pop(oldest_k)
            _CACHE_BYTES = max(0, _CACHE_BYTES - _cache_entry_bytes(removed))
        _ASSET_CACHE[key] = (now + ttl, code, ctype, stored_body, gz_body, etag)
        _CACHE_BYTES += entry_size
    return gz_body, etag


_UPSTREAM_LOCK = threading.Lock()
_UPSTREAM_CONNS: list[tuple[http.client.HTTPSConnection, float]] = []
_UPSTREAM_POOL_MAX = 4
_UPSTREAM_KEEPALIVE_TTL_S = 30.0


def _decode_gzip_capped(raw: bytes, cap: int) -> bytes | None:
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = dec.decompress(raw, cap + 1)
    if len(out) > cap:
        return None
    tail = dec.flush(cap - len(out) + 1)
    if len(out) + len(tail) > cap:
        return None
    return out + tail


def _close_upstream_conn() -> None:
    with _UPSTREAM_LOCK:
        entries = _UPSTREAM_CONNS[:]
        _UPSTREAM_CONNS.clear()
    for conn, _ in entries:
        try:
            conn.close()
        except Exception:
            pass


def _take_upstream_conn(now: float) -> tuple[http.client.HTTPSConnection, bool]:
    stale: list[http.client.HTTPSConnection] = []
    chosen: http.client.HTTPSConnection | None = None
    with _UPSTREAM_LOCK:
        while _UPSTREAM_CONNS:
            conn, ts = _UPSTREAM_CONNS.pop()
            if (now - ts) < _UPSTREAM_KEEPALIVE_TTL_S and conn.sock is not None:
                chosen = conn
                break
            stale.append(conn)
    for sc in stale:
        try:
            sc.close()
        except Exception:
            pass
    if chosen is not None:
        return chosen, True
    return (
        http.client.HTTPSConnection(
            UPSTREAM_HOST,
            443,
            timeout=UPSTREAM_TIMEOUT_S,
            context=_ssl_context(),
        ),
        False,
    )


def _return_upstream_conn(conn: http.client.HTTPSConnection, now: float) -> None:
    evicted: http.client.HTTPSConnection | None = None
    with _UPSTREAM_LOCK:
        if len(_UPSTREAM_CONNS) >= _UPSTREAM_POOL_MAX:
            evicted, _ = _UPSTREAM_CONNS.pop(0)
        _UPSTREAM_CONNS.append((conn, now))
    if evicted is not None:
        try:
            evicted.close()
        except Exception:
            pass


def fetch_upstream(upstream_path: str) -> tuple[int, str, bytes]:
    """Fetch one Geek UI resource from Xiaomi FDS CDN with keep-alive, gzip & disk fallback."""
    offline = _is_offline() or bool(ble_config.load_config().get("offline_mode"))
    if offline:
        cached = _disk_cache_get(upstream_path)
        if cached is not None:
            return cached
        return 503, "text/plain; charset=utf-8", b"Service Unavailable (XH_OFFLINE)\n"
    for attempt in range(2):
        now = time.monotonic()
        conn, reused = _take_upstream_conn(now)
        keep = False
        try:
            conn.request(
                "GET",
                upstream_path,
                headers={
                    "Host": UPSTREAM_HOST,
                    "User-Agent": "XiaomiHub-GeekProxy/2.0",
                    "Accept-Encoding": "gzip, identity",
                    "Connection": "keep-alive",
                },
            )
            resp = conn.getresponse()
            status = int(resp.status)
            raw_ct = resp.getheader("Content-Type") or "application/octet-stream"
            ctype = "".join(ch for ch in raw_ct if 32 <= ord(ch) < 127)[:128] or "application/octet-stream"
            data = resp.read(_MAX_ASSET_BYTES + 1)
            conn_hdr = (resp.getheader("Connection") or "").lower()
            keep = not resp.will_close and "close" not in conn_hdr
            if len(data) > _MAX_ASSET_BYTES:
                keep = False
                return 502, "text/plain; charset=utf-8", b"Upstream response exceeded size limit\n"
            cenc = (resp.getheader("Content-Encoding") or "").strip().lower()
            if cenc == "gzip" and data:
                try:
                    dec = _decode_gzip_capped(data, _MAX_ASSET_BYTES)
                except zlib.error:
                    return 502, "text/plain; charset=utf-8", b"Upstream gzip decode error\n"
                if dec is None:
                    return 502, "text/plain; charset=utf-8", b"Upstream response exceeded size limit\n"
                data = dec
            if keep:
                _return_upstream_conn(conn, time.monotonic())
            if status == 200:
                _disk_cache_put(upstream_path, ctype, data)
            return status, ctype, data
        except (http.client.HTTPException, OSError):
            keep = False
            if reused and attempt == 0:
                continue
            cached = _disk_cache_get(upstream_path)
            if cached is not None:
                return cached
            raise
        finally:
            if not keep:
                try:
                    conn.close()
                except Exception:
                    pass
    return 502, "text/plain; charset=utf-8", b"Upstream error\n"


def _connect_central_link_unix() -> socket.socket | None:
    if not hasattr(socket, "AF_UNIX"):
        return None
    for path in _central_link_sock_candidates():
        try:
            if path.is_symlink() or not path.exists():
                continue
        except OSError:
            continue
        us = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            us.settimeout(3.0)
            us.connect(str(path))
            return us
        except OSError:
            try:
                us.close()
            except OSError:
                pass
    return None


def _splice_sockets(
    a: socket.socket, b: socket.socket, timeout_s: float = HOLD_TIMEOUT_S, idle_s: float | None = None
) -> None:
    sel = selectors.DefaultSelector()
    buf = bytearray(65536)
    try:
        a.setblocking(False)
        b.setblocking(False)
        sel.register(a, selectors.EVENT_READ, data=b)
        sel.register(b, selectors.EVENT_READ, data=a)
        deadline = time.monotonic() + timeout_s
        last_io = time.monotonic()
        while True:
            now = time.monotonic()
            rem = deadline - now
            if idle_s is not None:
                rem = min(rem, last_io + idle_s - now)
            if rem <= 0:
                break
            events = sel.select(timeout=rem)
            if not events:
                continue
            last_io = time.monotonic()
            for key, _ in events:
                src = key.fileobj  # type: ignore[assignment]
                dst = key.data
                try:
                    n = src.recv_into(buf)
                except BlockingIOError:
                    continue
                except OSError:
                    return
                if not n:
                    return
                view = memoryview(buf)[:n]
                try:
                    sent = dst.send(view)
                except BlockingIOError:
                    sent = 0
                except OSError:
                    return
                if sent < n:
                    try:
                        tcp_splice.send_all_nb(dst, view[sent:], stall_s=10.0)
                    except (OSError, TimeoutError):
                        return
    finally:
        try:
            sel.close()
        except Exception:
            pass


class GeekHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 15
    server_version = "xiaomihub-geek"
    sys_version = ""

    def setup(self) -> None:
        super().setup()
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

    def log_message(self, _fmt: str, *_args) -> None:
        return

    def log_error(self, _fmt: str, *_args) -> None:
        return

    def __getattr__(self, name: str):
        if name.startswith("do_"):
            return self._method_not_allowed
        raise AttributeError(name)

    def _method_not_allowed(self) -> None:
        self._send_bytes(405, "text/plain; charset=utf-8", b"Method Not Allowed\n", extra=(("Allow", "GET, HEAD"),))

    def _send_bytes(
        self,
        code: int,
        content_type: str,
        body: bytes,
        *,
        head_only: bool = False,
        geek_headers: bool = False,
        no_cache: bool = False,
        static_cache: bool = False,
        gz_body: bytes | None = None,
        extra: tuple[tuple[str, str], ...] = (),
    ) -> None:
        req_conn = (self.headers.get("Connection") or "").lower()
        keep_alive = (
            not no_cache
            and not head_only
            and code < 400
            and self.request_version == "HTTP/1.1"
            and req_conn != "close"
        )
        gzip_ok = (
            code == 200
            and len(body) > 1024
            and content_type.startswith(("text/", "application/javascript", "application/json", "image/svg+xml"))
            and "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
        )
        send_gzip = False
        if gzip_ok:
            if gz_body is not None:
                body = gz_body
                send_gzip = True
            else:
                comp = zlib.compressobj(6, zlib.DEFLATED, 16 + zlib.MAX_WBITS)
                gz = comp.compress(body) + comp.flush()
                if len(gz) < len(body):
                    body = gz
                    send_gzip = True
        try:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "keep-alive" if keep_alive else "close")
            if send_gzip:
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            if static_cache and code == 200:
                self.send_header("Cache-Control", f"public, max-age={int(_STATIC_TTL_S)}")
            elif geek_headers or no_cache:
                self.send_header("Cache-Control", "max-age=0, no-cache, no-store, must-revalidate")
                self.send_header("Pragma", "no-cache")
            if geek_headers:
                self.send_header("x-mijia-geek-version", GEEK_VERSION)
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            if body and not head_only:
                self.wfile.write(body)
            self.wfile.flush()
            self.close_connection = not keep_alive
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            self.close_connection = True

    def _proxy_central_link_unix(self, us: socket.socket, *, head_only: bool, is_ws: bool) -> None:
        """Proxy `/centrallinkws/` HTTP/WebSocket directly onto `autoWebConfig_service`."""
        try:
            method = "HEAD" if head_only else "GET"
            target = self.path if (self.path and len(self.path) <= 1024 and not _CTRL_RE.search(self.path)) else "/centrallinkws/"
            lines = [f"{method} {target} HTTP/1.1"]
            host_hdr = _CTRL_RE.sub("", str(self.headers.get("Host") or "127.0.0.1"))[:128] or "127.0.0.1"
            lines.append(f"Host: {host_hdr}")
            if is_ws:
                lines.append("Upgrade: websocket")
                lines.append("Connection: Upgrade")
            else:
                lines.append("Connection: close")
            for hdr in (
                "Sec-WebSocket-Key",
                "Sec-WebSocket-Version",
                "Sec-WebSocket-Protocol",
                "Sec-WebSocket-Extensions",
                "Origin",
                "User-Agent",
            ):
                val = self.headers.get(hdr)
                if val:
                    clean_v = _CTRL_RE.sub("", str(val))[:256]
                    if clean_v:
                        lines.append(f"{hdr}: {clean_v}")
            raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "ignore")
            us.sendall(raw_req)
            self.close_connection = True
            self.connection.setblocking(False)
            while True:
                try:
                    pre = self.rfile.read1(65536)
                except (BlockingIOError, OSError, ValueError):
                    break
                if not pre:
                    break
                us.sendall(pre)
            _splice_sockets(
                self.connection,
                us,
                timeout_s=HOLD_TIMEOUT_S if is_ws else 15.0,
                idle_s=WS_IDLE_TIMEOUT_S if is_ws else None,
            )
        except OSError:
            self.close_connection = True
        finally:
            try:
                us.close()
            except OSError:
                pass

    def _handle_central_link(self, *, head_only: bool) -> None:
        is_ws = not head_only and central_link._is_websocket_upgrade(self.headers)
        if not is_ws:
            self._handle_central_link_held(head_only=head_only, is_ws=False)
            return
        server = self.server
        peer = str(self.client_address[0])
        counted = isinstance(server, GeekServer)
        if counted and not server.ws_acquire(peer):
            self._send_bytes(503, "text/plain; charset=utf-8", b"Too many WebSocket connections\n")
            return
        try:
            self._handle_central_link_held(head_only=head_only, is_ws=True)
        finally:
            if counted:
                server.ws_release(peer)

    def _handle_central_link_held(self, *, head_only: bool, is_ws: bool) -> None:
        us = _connect_central_link_unix()
        if us is not None:
            self._proxy_central_link_unix(us, head_only=head_only, is_ws=is_ws)
            return
        if is_ws:
            key = (self.headers.get("Sec-WebSocket-Key") or "").strip()
            accept = central_link._ws_accept(key) if key else None
            try:
                self.send_response(101, "Switching Protocols")
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                if accept is not None:
                    self.send_header("Sec-WebSocket-Accept", accept)
                self.end_headers()
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
                self.close_connection = True
                return
            self.close_connection = True
            sock = self.connection
            try:
                sock.settimeout(WS_IDLE_TIMEOUT_S)
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
            except (TimeoutError, OSError):
                pass
            return
        self._send_bytes(200, "text/plain", b"ok\n", head_only=head_only)

    def _serve_req(self, *, head_only: bool) -> None:
        sanitized = sanitize_upstream_path(self.path, prefix=UPSTREAM_PREFIX)
        if sanitized is None:
            self._send_bytes(400, "text/plain; charset=utf-8", b"Bad Request\n", head_only=head_only)
            return

        # Match Xiaomi autowebconfig_nginx_secondary whenever not Primary!
        if current_role() != "primary":
            if _CACHE_BYTES:
                _cache_clear()
                _close_upstream_conn()
            self._send_bytes(
                200,
                "text/html; charset=utf-8",
                SECONDARY_HELP_HTML,
                head_only=head_only,
                no_cache=True,
            )
            return

        clean_path = urlsplit(self.path).path if self.path else "/"
        if clean_path in ("/centrallinkws/", "/centrallinkws"):
            self._handle_central_link(head_only=head_only)
            return

        if clean_path == "/__xh_geek_passcode":
            if not ble_config.load_config().get("geek_auto_login"):
                self._send_bytes(
                    403,
                    "application/json",
                    b'{"code":403,"error":"geek_auto_login disabled"}\n',
                    head_only=head_only,
                    no_cache=True,
                )
                return
            res = geek_passcode.request_geek_passcode()
            st = 200 if res.get("code") == 0 else 503
            self._send_bytes(
                st,
                "application/json",
                (json.dumps(res, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"),
                head_only=head_only,
                no_cache=True,
            )
            return

        prefix = _upstream_prefix()
        if prefix != UPSTREAM_PREFIX:
            sanitized = sanitize_upstream_path(self.path, prefix=prefix)
            if sanitized is None:
                self._send_bytes(400, "text/plain; charset=utf-8", b"Bad Request\n", head_only=head_only)
                return
        cache_key, upstream_url = sanitized
        is_static = os.path.splitext(clean_path.lower())[1] in _STATIC_CACHE_EXTS
        now = time.monotonic()
        cached = _cache_get(cache_key, now)
        if cached is not None:
            code, ctype, body, gz_body, etag = cached
        else:
            try:
                code, ctype, body = fetch_upstream(upstream_url)
            except OSError as exc:
                _err_log(f"upstream fetch failed: {type(exc).__name__}")
                self._send_bytes(502, "text/plain; charset=utf-8", b"Bad Gateway\n", head_only=head_only)
                return
            gz_body, etag = _cache_put(cache_key, code, ctype, body, time.monotonic())

        extra_hdrs: tuple[tuple[str, str], ...] = ()
        if is_static and code == 200 and etag:
            inm = (self.headers.get("If-None-Match") or "").strip()
            if inm == etag or inm == f"W/{etag}":
                self._send_bytes(304, ctype, b"", head_only=True, extra=(("ETag", etag),))
                return
            extra_hdrs = (("ETag", etag),)

        if (
            not head_only
            and code == 200
            and clean_path in ("/", "/index.html")
            and "text/html" in ctype.lower()
            and ble_config.load_config().get("geek_auto_login")
        ):
            idx = body.rfind(b"</body>")
            if idx >= 0:
                body = body[:idx] + _AUTO_LOGIN_SNIPPET + body[idx:]
            else:
                body = body + _AUTO_LOGIN_SNIPPET
            gz_body = None

        self._send_bytes(
            code,
            ctype,
            body,
            head_only=head_only,
            geek_headers=True,
            static_cache=is_static,
            gz_body=gz_body,
            extra=extra_hdrs,
        )

    def do_GET(self) -> None:
        self._serve_req(head_only=False)

    def do_HEAD(self) -> None:
        self._serve_req(head_only=True)


class GeekServer(wake_loop.WakeableHTTPServerMixin, ThreadingHTTPServer):
    """Bounded ThreadingHTTPServer for Geek UI + `/centrallinkws/`."""

    address_family = socket.AF_INET
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64
    max_connections = MAX_CONNECTIONS

    def __init__(self, *args, **kwargs):
        self._live_lock = threading.Lock()
        self._live = 0
        self._ws_by_peer: dict[str, int] = {}
        self._conns: set[socket.socket] = set()
        self._init_wake()
        try:
            super().__init__(*args, **kwargs)
        except BaseException:
            self._close_wake()
            raise

    def ws_acquire(self, peer: str) -> bool:
        """Count one held WebSocket for `peer`; False once the peer is at MAX_WS_PER_PEER."""
        with self._live_lock:
            n = self._ws_by_peer.get(peer, 0)
            if n >= MAX_WS_PER_PEER:
                return False
            self._ws_by_peer[peer] = n + 1
            return True

    def ws_release(self, peer: str) -> None:
        with self._live_lock:
            n = self._ws_by_peer.get(peer, 0) - 1
            if n > 0:
                self._ws_by_peer[peer] = n
            else:
                self._ws_by_peer.pop(peer, None)

    def process_request(self, request, client_address):
        with self._live_lock:
            if self._live >= self.max_connections:
                over = True
            else:
                self._live += 1
                over = False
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
        with self._live_lock:
            self._conns.add(request)
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._live_lock:
                self._conns.discard(request)
                self._live = max(0, self._live - 1)

    def shutdown(self) -> None:
        super().shutdown()
        with self._live_lock:
            conns = list(self._conns)
        for sock in conns:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass


def close() -> None:
    _cache_clear()
    _close_upstream_conn()
    with _SERVER_LOCK:
        srv = _ACTIVE_SERVER
    if srv is not None:
        srv.shutdown()


def serve_forever(port: int | None = None, bind_host: str = DEFAULT_HOST, stop: threading.Event | None = None) -> int:
    global _ACTIVE_SERVER
    eff_port = resolve_port() if port is None else port
    if eff_port <= 0:
        return 0
    srv = GeekServer((bind_host, eff_port), GeekHandler)
    with _SERVER_LOCK:
        _ACTIVE_SERVER = srv

    unbind_stop = wake_loop.bind_stop_wake(stop, srv.request_stop, name="geek-ui-stop")

    try:
        log(f"listening http://{bind_host}:{srv.server_address[1]} (role-aware Geek UI + /centrallinkws/, zero nginx)")
        srv.serve_forever(poll_interval=0.5)
    finally:
        unbind_stop()
        with _SERVER_LOCK:
            if _ACTIVE_SERVER is srv:
                _ACTIVE_SERVER = None
        srv.server_close()
        _cache_clear()
        _close_upstream_conn()
        flush_all()
    return 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args:
        if len(args) == 1 and args[0] in _HELP_WORDS:
            write_line(sys.stdout, USAGE + "\n")
            return 0
        write_line(sys.stderr, f"geek_ui.py: unexpected argument '{args[0]}'\n")
        write_line(sys.stderr, USAGE + "\n")
        return 2
    return serve_forever()


if __name__ == "__main__":
    raise SystemExit(main())
