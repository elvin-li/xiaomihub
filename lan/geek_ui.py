#!/usr/bin/env python3
"""Native role-aware Xiaomi Geek UI + `/centrallinkws/` server (replaces nginx).

Matches `autowebconfig_nginx` (Primary) and `autowebconfig_nginx_secondary`
(Secondary) in one Python server:
  1. When `gw_role != "primary"`, serves the secondary-hub notice HTML.
  2. When `gw_role == "primary"`, proxies `GET`/`HEAD` to Xiaomi FDS Geek UI v5
     CDN with bounded RAM + disk asset cache and `x-mijia-geek-version: 2.0.0`,
     and proxies `/centrallinkws/` (HTTP & WebSocket) to `autoWebConfig_service`
     UNIX socket with an in-process keep-open fallback.
  3. Honours `XH_OFFLINE` (never opens outbound WAN sockets when pinned).
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import json
import os
import re
import selectors
import socket
import ssl
import stat
import sys
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or Path(__file__).resolve().parents[1])
for _p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ble_config
import central_link
import hubconf
from loglimit import RateLimitedLog, flush_all, write_line
from offline import geek_passcode
import safeio
from net import http_server, tcp_splice, wake_loop
import runtime

USAGE = """usage: geek_ui.py   (takes no arguments)
Native role-aware Xiaomi Geek UI + /centrallinkws/ HTTP server (replaces nginx)."""
_HELP_WORDS = ("-h", "--help", "help")

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 18086
UPSTREAM_HOST = "cnbj1.fds.api.xiaomi.com"
UPSTREAM_PREFIX = "/mijia-tob/prod/ai-config/ai-config-v5"
UPSTREAM_PV_PREFIX = "/mijia-tob/pv/ai-config/ai-config-v5"
GEEK_VERSION = "2.0.0"

SECONDARY_HELP_HTML = (
    "<!DOCTYPE html>\n"
    '<html lang="zh-CN">\n'
    "<head>\n"
    '    <meta charset="UTF-8">\n'
    '    <meta name="viewport" content="width=device-width, initial-scale=1.0">\n'
    "    <title>提示界面</title>\n"
    "    <style>\n"
    "        :root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--fg:#1b1f23;--bd:#d0d7de;--btn:#0550ae;--btn-fg:#fff;--ring:#0969da}\n"
    "        @media(prefers-color-scheme:dark){:root{--bg:#0d1117;--card:#161b22;--fg:#f0f6fc;--bd:#30363d;--btn:#1158c7;--btn-fg:#fff;--ring:#58a6ff}}\n"
    "        body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:var(--bg);color:var(--fg);font-family:system-ui,-apple-system,sans-serif;line-height:1.5}\n"
    "        main{max-width:34rem;background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:24px}\n"
    "        h1{margin:0 0 16px;font-size:1.25rem}\n"
    "        p{margin:0}\n"
    "        a{display:inline-flex;align-items:center;min-height:44px;padding:10px 18px;border-radius:8px;background:var(--btn);color:var(--btn-fg);text-decoration:none;font-weight:600;box-sizing:border-box}\n"
    "        a:focus-visible{outline:3px solid var(--ring);outline-offset:3px}\n"
    "    </style>\n"
    "</head>\n"
    "<body>\n"
    "    <main>\n"
    "        <h1>当前中枢为备中枢，请前往主中枢使用家庭自动化功能</h1>\n"
    '        <p><a id="xh-identity-link" href="http://127.0.0.1:18088/identity">前往本机控制台 (:18088/identity)</a></p>\n'
    "    </main>\n"
    '    <script>(function(){var a=document.getElementById("xh-identity-link");'
    'if(a&&location.hostname){a.href=location.protocol+"//"+location.hostname+":18088/identity";}})();</script>\n'
    "</body>\n"
    "</html>\n"
).encode("utf-8")

MAX_CONNECTIONS = 16
MAX_WS_TOTAL = 12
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
_AUTO_LOGIN_MAX_TRIES = 5
_AUTO_LOGIN_SNIPPET = (
    b'<script>(function(){var busy=0,last=0,tm=0,obs=null,K="__xh_geek_tries",MAX='
    + str(_AUTO_LOGIN_MAX_TRIES).encode("ascii")
    + b";"
    b'function tries(){try{return parseInt(sessionStorage.getItem(K)||"0",10)||0;}catch(_){return 0;}}'
    b'function bump(){try{sessionStorage.setItem(K,String(tries()+1));}catch(_){}}'
    b'function fill(){if(busy||document.hidden)return;'
    b'if(tries()>=MAX){if(obs){obs.disconnect();obs=null;}return;}'
    b'var now=Date.now();'
    b'if(now-last<1500){if(!tm)tm=setTimeout(function(){tm=0;fill();},1500-(now-last));return;}'
    b'var re=document.querySelector("input.pin-code-input"),kb=document.querySelector(".pin-code-with-keyboard");'
    b'if(!re&&!kb)return;busy=1;last=now;bump();'
    b'fetch("/__xh_geek_passcode",{cache:"no-store",credentials:"same-origin",headers:{"X-Requested-With":"xiaomihub-geek"}}).then(function(r){if(!r.ok)return null;return r.json();}).then(function(d){'
    b'if(!d||!d.passcode||!/^\\d{6}$/.test(d.passcode))return;'
    b'var inp=document.querySelector("input.pin-code-input");'
    b'if(inp){var st=Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype,"value").set;'
    b'st.call(inp,d.passcode);inp.dispatchEvent(new Event("input",{bubbles:true}));return;}'
    b'var c=d.passcode;for(var i=0;i<6;i++){var n=48+c.charCodeAt(i)-48;'
    b'document.dispatchEvent(new KeyboardEvent("keydown",{keyCode:n,which:n,key:c[i],bubbles:true}));}'
    b'}).catch(function(){}).finally(function(){busy=0;});}'
    b'if(typeof MutationObserver!=="undefined"){obs=new MutationObserver(fill);obs.observe(document.documentElement||document,{childList:true,subtree:true});}'
    b'document.addEventListener("visibilitychange",fill);window.addEventListener("focus",fill);fill();})();</script>'
)

_BAD_URI_RE = re.compile(r"(?i)(?:<|>|%3c|%3e|<script|</script|\.\.)")
_SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@/%-]*$")
_SAFE_QUERY_RE = re.compile(r"^[A-Za-z0-9._~!$&'()*+,;=:@/?%-]{1,512}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

_STOK_RE = re.compile(r"^[A-Fa-f0-9]{16,128}$")
_PASSCODE_RATE_MAX = 5
_PASSCODE_RATE_WINDOW_S = 60.0
_PASSCODE_RATE_MAX_PEERS = 256
_PASSCODE_RATE_LOCK = threading.Lock()
_PASSCODE_RATE: dict[str, list[float]] = {}

_SERVER_LOCK = threading.Lock()
_ACTIVE_SERVER: "GeekServer | None" = None
_CACHE_LOCK = threading.Lock()
_DISK_CACHE_LOCK = threading.Lock()
# path -> (expires_monotonic, status_code, content_type, body_bytes, gz_bytes, etag)
_ASSET_CACHE: dict[str, tuple[float, int, str, bytes, bytes | None, str]] = {}
_INJECTED_CACHE: dict[str, tuple[bytes, bytes | None]] = {}
_DISK_COUNT_CACHE: tuple[str, tuple[int, int, int], int] | None = None
_CACHE_BYTES = 0
_SSL_LOCK = threading.Lock()
_SSL_CTX: ssl.SSLContext | None = None


def log(msg: str) -> None:
    write_line(sys.stderr, f"[geek-ui] {msg}\n")


_err_log = RateLimitedLog(log, burst=6, window=60.0)


def _is_offline() -> bool:
    return safeio.is_offline_env()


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
    """Return number of locally cached Geek UI assets using dir stat cache."""
    global _DISK_COUNT_CACHE
    cdir = _disk_cache_dir()
    if cdir is None:
        return 0
    sig = _lstat_sig(cdir)
    if sig is None:
        return 0
    key = str(cdir)
    with _CACHE_LOCK:
        cached = _DISK_COUNT_CACHE
        if cached is not None and cached[0] == key and cached[1] == sig:
            return cached[2]
    try:
        with os.scandir(cdir) as it:
            cnt = sum(1 for entry in it if entry.name.endswith(".json") and entry.is_file())
    except OSError:
        return 0
    with _CACHE_LOCK:
        _DISK_COUNT_CACHE = (key, sig, cnt)
    return cnt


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
    global _DISK_COUNT_CACHE
    cdir = _disk_cache_dir()
    if cdir is None or not body or len(body) > _MAX_ASSET_BYTES // 2:
        return
    try:
        with _DISK_CACHE_LOCK:
            cdir.mkdir(parents=True, exist_ok=True)
            entries: list[tuple[Path, int, float]] = []
            total_b = 0
            with os.scandir(cdir) as it:
                for ent in it:
                    if ent.name.endswith(".bin") and ent.is_file(follow_symlinks=False):
                        st = ent.stat(follow_symlinks=False)
                        entries.append((Path(ent.path), st.st_size, st.st_mtime))
                        total_b += st.st_size
            if len(entries) >= _MAX_CACHE_ITEMS or total_b + len(body) > _MAX_DISK_CACHE_BYTES:
                entries.sort(key=lambda item: item[2])
                while entries and (len(entries) >= _MAX_CACHE_ITEMS or total_b + len(body) > _MAX_DISK_CACHE_BYTES):
                    victim, vsize, _ = entries.pop(0)
                    total_b = max(0, total_b - vsize)
                    victim.unlink(missing_ok=True)
                    (cdir / (victim.stem + ".json")).unlink(missing_ok=True)
            stem = _disk_cache_key(upstream_path)
            safeio.atomic_write_json(cdir / f"{stem}.json", {"ctype": ctype[:128]}, mode=0o600, sync=False)
            safeio.atomic_write_bytes(cdir / f"{stem}.bin", body, mode=0o600, sync=False)
        with _CACHE_LOCK:
            _DISK_COUNT_CACHE = None
    except OSError:
        pass


def _data_dir() -> Path:
    return safeio.data_dir(ROOT)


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
    suffix = "/index.html" if path == "/" else path
    cache_key = mapped = f"{prefix}{suffix}"
    if parts.query:
        if not _SAFE_QUERY_RE.fullmatch(parts.query):
            return None
        mapped = f"{mapped}?{parts.query}"
    return cache_key, mapped


def _check_passcode_csrf(headers) -> bool:
    """Enforce same-origin + custom header CSRF protection for ``/__xh_geek_passcode``."""
    sec_fetch = (headers.get("Sec-Fetch-Site") or "").strip().lower()
    if sec_fetch and sec_fetch not in ("same-origin", "none"):
        return False
    host = (headers.get("Host") or "").strip().lower()
    origin = (headers.get("Origin") or "").strip()
    if origin:
        parsed = urlsplit(origin)
        if parsed.scheme not in ("http", "https") or not host or parsed.netloc.lower() != host:
            return False
    else:
        referer = (headers.get("Referer") or "").strip()
        if referer:
            parsed = urlsplit(referer)
            if parsed.scheme not in ("http", "https") or not host or parsed.netloc.lower() != host:
                return False
    if not ((headers.get("X-Requested-With") or "").strip() or (headers.get("X-XH-CSRF") or "").strip()):
        return False
    return True


def _extract_luci_stok(headers) -> str:
    """Extract a syntactically valid LuCI ``stok`` from request headers or cookies."""
    tok = (headers.get("X-Luci-Stok") or "").strip()
    if not tok:
        auth = (headers.get("Authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            tok = auth[7:].strip()
    if not tok:
        cookie_hdr = headers.get("Cookie") or ""
        for part in cookie_hdr.split(";"):
            k, sep, v = part.strip().partition("=")
            if sep and k.strip() == "xh_stok":
                tok = v.strip()
                break
    return tok if _STOK_RE.fullmatch(tok) else ""


def _luci_port() -> int:
    raw = (os.environ.get("LUCI_PORT") or "").strip() or str(hubconf.get("local.luci_port", "18088") or "").strip()
    try:
        port = int(raw)
    except ValueError:
        return 18088
    return port if 1 <= port <= 65535 else 18088


def _verify_luci_session(stok: str) -> bool:
    """Validate ``stok`` against loopback ``luci_shim``; fail-closed on any error."""
    if not _STOK_RE.fullmatch(stok):
        return False
    conn = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", _luci_port(), timeout=1.5)
        conn.request(
            "GET",
            f"/cgi-bin/luci/;stok={stok}/api/xqsystem/get_miot_did",
            headers={"Connection": "close"},
        )
        resp = conn.getresponse()
        body = resp.read(4096)
        if resp.status != 200 or not body:
            return False
        doc = json.loads(body.decode("utf-8", "replace"))
        return isinstance(doc, dict) and doc.get("code") == 0
    except (OSError, http.client.HTTPException, ValueError):
        return False
    finally:
        if conn is not None:
            with contextlib.suppress(Exception):
                conn.close()


def _allow_passcode_rate(peer: str) -> bool:
    """Per-peer sliding-window rate limiter for ``/__xh_geek_passcode``."""
    now = time.monotonic()
    cutoff = now - _PASSCODE_RATE_WINDOW_S
    with _PASSCODE_RATE_LOCK:
        hits = [ts for ts in _PASSCODE_RATE.get(peer, ()) if ts > cutoff]
        if len(hits) >= _PASSCODE_RATE_MAX:
            _PASSCODE_RATE[peer] = hits
            return False
        if peer not in _PASSCODE_RATE and len(_PASSCODE_RATE) >= _PASSCODE_RATE_MAX_PEERS:
            stale_peers = [k for k, vals in _PASSCODE_RATE.items() if not any(ts > cutoff for ts in vals)]
            for k in stale_peers:
                _PASSCODE_RATE.pop(k, None)
            if len(_PASSCODE_RATE) >= _PASSCODE_RATE_MAX_PEERS:
                _PASSCODE_RATE.pop(next(iter(_PASSCODE_RATE)), None)
        hits.append(now)
        _PASSCODE_RATE[peer] = hits
        return True


def _cache_clear() -> bool:
    global _CACHE_BYTES, _DISK_COUNT_CACHE
    with _CACHE_LOCK:
        had_cache = bool(_CACHE_BYTES or _ASSET_CACHE or _INJECTED_CACHE)
        if _ASSET_CACHE:
            _ASSET_CACHE.clear()
        if _INJECTED_CACHE:
            _INJECTED_CACHE.clear()
        _DISK_COUNT_CACHE = None
        _CACHE_BYTES = 0
    return had_cache


def _cache_entry_bytes(entry: tuple[float, int, str, bytes, bytes | None, str]) -> int:
    return len(entry[3]) + (len(entry[4]) if entry[4] is not None else 0)


def _cache_get(
    key: str,
    now: float,
    *,
    need_body: bool = True,
) -> tuple[int, str, bytes, bytes | None, str] | None:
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
    if need_body and not body and gz_body is not None:
        inflated = _decode_gzip_capped(gz_body, _MAX_ASSET_BYTES)
        if inflated is None:
            return None
        body = inflated
    return code, ctype, body, gz_body, etag


def _gzip_if_smaller(ctype: str, body: bytes) -> bytes | None:
    if len(body) <= 1024 or not ctype.startswith(
        ("text/", "application/javascript", "application/json", "image/svg+xml")
    ):
        return None
    comp = zlib.compressobj(6, zlib.DEFLATED, 16 + zlib.MAX_WBITS)
    gz = comp.compress(body) + comp.flush()
    return gz if len(gz) < len(body) else None


def _cache_put(key: str, code: int, ctype: str, body: bytes, now: float) -> tuple[bytes | None, str]:
    global _CACHE_BYTES
    if code != 200 or not body or len(body) > _MAX_ASSET_BYTES // 2:
        return None, ""
    etag = f'"{hashlib.blake2b(body, digest_size=8).hexdigest()}"'
    gz_body = _gzip_if_smaller(ctype, body)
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


def _close_conn(conn: http.client.HTTPSConnection) -> None:
    with contextlib.suppress(Exception):
        conn.close()


def _close_upstream_conn() -> None:
    with _UPSTREAM_LOCK:
        entries = _UPSTREAM_CONNS[:]
        _UPSTREAM_CONNS.clear()
    for conn, _ in entries:
        _close_conn(conn)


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
        _close_conn(sc)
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
        _close_conn(evicted)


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
            want_keep = not resp.will_close and "close" not in conn_hdr
            if len(data) > _MAX_ASSET_BYTES:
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
            if want_keep:
                _return_upstream_conn(conn, time.monotonic())
                keep = True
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
                _close_conn(conn)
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
    socks = (a, b)
    bufs = [bytearray(), bytearray()]
    buf_cap = 65536
    eof_in = [False, False]
    stall_since: list[float | None] = [None, None]
    reg_ev = [0, 0]
    stall_limit = 10.0

    def _sync_reg() -> None:
        for idx in (0, 1):
            want = 0
            if not eof_in[idx] and len(bufs[idx]) < buf_cap:
                want |= selectors.EVENT_READ
            if bufs[1 - idx]:
                want |= selectors.EVENT_WRITE
            if want == reg_ev[idx]:
                continue
            sock = socks[idx]
            if want == 0:
                if reg_ev[idx]:
                    with contextlib.suppress(Exception):
                        sel.unregister(sock)
            elif reg_ev[idx] == 0:
                try:
                    sel.register(sock, want, data=idx)
                except Exception:
                    want = 0
            else:
                try:
                    sel.modify(sock, want, data=idx)
                except Exception:
                    want = 0
            reg_ev[idx] = want

    def _drain(dst_idx: int, now: float) -> tuple[bool, bool]:
        out = bufs[1 - dst_idx]
        dst = socks[dst_idx]
        sent_any = False
        while out:
            try:
                sent = dst.send(out)
            except BlockingIOError:
                break
            except OSError:
                return False, sent_any
            if sent <= 0:
                return False, sent_any
            sent_any = True
            if sent >= len(out):
                out.clear()
                break
            del out[:sent]
        if out:
            if sent_any or stall_since[1 - dst_idx] is None:
                stall_since[1 - dst_idx] = now
        else:
            stall_since[1 - dst_idx] = None
        return True, sent_any

    try:
        a.setblocking(False)
        b.setblocking(False)
        deadline = time.monotonic() + timeout_s
        last_io = time.monotonic()
        while True:
            now = time.monotonic()
            if (eof_in[0] and not bufs[0]) or (eof_in[1] and not bufs[1]):
                break
            rem = deadline - now
            if idle_s is not None:
                rem = min(rem, last_io + idle_s - now)
            for idx in (0, 1):
                if bufs[idx] and stall_since[idx] is not None:
                    dl = stall_since[idx] + stall_limit
                    if now >= dl:
                        return
                    rem = min(rem, dl - now)
            if rem <= 0:
                break
            _sync_reg()
            if reg_ev[0] == 0 and reg_ev[1] == 0:
                break
            events = sel.select(timeout=rem)
            if not events:
                continue
            now = time.monotonic()
            for key, mask in events:
                idx = key.data
                if mask & selectors.EVENT_READ and not eof_in[idx]:
                    space = buf_cap - len(bufs[idx])
                    if space > 0:
                        try:
                            chunk = socks[idx].recv(space)
                        except BlockingIOError:
                            chunk = None
                        except OSError:
                            return
                        if chunk == b"":
                            eof_in[idx] = True
                        elif chunk:
                            last_io = now
                            bufs[idx].extend(chunk)
                            ok, _ = _drain(1 - idx, now)
                            if not ok:
                                return
                if mask & selectors.EVENT_WRITE and bufs[1 - idx]:
                    ok, sent_any = _drain(idx, now)
                    if not ok:
                        return
                    if sent_any:
                        last_io = now
    finally:
        with contextlib.suppress(Exception):
            sel.close()


def _valid_ws_accept(key: str) -> str | None:
    """Validate RFC 6455 Sec-WebSocket-Key (16-byte base64) and return Sec-WebSocket-Accept."""
    if not key or not key.isascii() or len(key) > 64:
        return None
    try:
        raw = base64.b64decode(key, validate=True)
    except Exception:
        return None
    if len(raw) != 16:
        return None
    return central_link._ws_accept(key)


_SAFE_HOST_HDR_RE = re.compile(r"^[A-Za-z0-9.\-]{1,253}$")


def _secondary_help_body(host_header: str | None) -> bytes:
    """Render secondary standby HTML with clickable ``http://<host>:<luci_port>/identity`` link."""
    host_val = "127.0.0.1"
    raw_h = (host_header or "").strip()
    if raw_h:
        if raw_h.startswith("["):
            end_b = raw_h.find("]")
            if end_b > 1:
                cand = raw_h[: end_b + 1]
                if len(cand) <= 64 and not _CTRL_RE.search(cand):
                    host_val = cand
        else:
            cand = raw_h.split(":", 1)[0].strip()
            if _SAFE_HOST_HDR_RE.fullmatch(cand):
                host_val = cand
    raw_luci = str(hubconf.get("local.luci_port", 18088) or 18088).strip()
    luci_port = int(raw_luci) if raw_luci.isascii() and raw_luci.isdigit() and 1 <= int(raw_luci) <= 65535 else 18088
    target = f"http://{host_val}:{luci_port}/identity".encode("ascii")
    return SECONDARY_HELP_HTML.replace(b"http://127.0.0.1:18088/identity", target)


def _injected_html_pair(etag: str, ctype: str, body: bytes) -> tuple[bytes, bytes | None]:
    """Return cached ``(injected_body, injected_gz)`` keyed by ``etag``."""
    with _CACHE_LOCK:
        cached = _INJECTED_CACHE.get(etag)
        if cached is not None:
            return cached
    idx = body.rfind(b"</body>")
    inj_body = (body[:idx] + _AUTO_LOGIN_SNIPPET + body[idx:]) if idx >= 0 else (body + _AUTO_LOGIN_SNIPPET)
    inj_gz = _gzip_if_smaller(ctype, inj_body)
    with _CACHE_LOCK:
        if len(_INJECTED_CACHE) >= 8:
            _INJECTED_CACHE.clear()
        _INJECTED_CACHE[etag] = (inj_body, inj_gz)
    return inj_body, inj_gz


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
            and code < 400
            and self.request_version == "HTTP/1.1"
            and req_conn != "close"
        )
        send_gzip = False
        if code == 200 and "gzip" in (self.headers.get("Accept-Encoding") or "").lower():
            gz = gz_body if gz_body is not None else _gzip_if_smaller(content_type, body)
            if gz is not None:
                body = gz
                send_gzip = True
        try:
            self.send_response(code)
            if code != 304:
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
            tcp_splice.close_sock(us)

    def _handle_central_link(self, *, head_only: bool) -> None:
        is_ws = not head_only and central_link._is_websocket_upgrade(self.headers)
        if not is_ws:
            self._handle_central_link_held(head_only=head_only, is_ws=False)
            return
        key = (self.headers.get("Sec-WebSocket-Key") or "").strip()
        ws_accept = _valid_ws_accept(key)
        if ws_accept is None:
            self._send_bytes(400, "text/plain; charset=utf-8", b"Bad WebSocket Key\n")
            return
        server = self.server
        peer = str(self.client_address[0])
        counted = isinstance(server, GeekServer)
        if counted and not server.ws_acquire(peer):
            self._send_bytes(503, "text/plain; charset=utf-8", b"Too many WebSocket connections\n", no_cache=True)
            return
        try:
            self._handle_central_link_held(head_only=head_only, is_ws=True, ws_accept=ws_accept)
        finally:
            if counted:
                server.ws_release(peer)

    def _handle_central_link_held(self, *, head_only: bool, is_ws: bool, ws_accept: str | None = None) -> None:
        us = _connect_central_link_unix()
        if us is not None:
            self._proxy_central_link_unix(us, head_only=head_only, is_ws=is_ws)
            return
        if is_ws:
            accept = ws_accept or _valid_ws_accept((self.headers.get("Sec-WebSocket-Key") or "").strip())
            if accept is None:
                self._send_bytes(400, "text/plain; charset=utf-8", b"Bad WebSocket Key\n")
                return
            try:
                self.send_response(101, "Switching Protocols")
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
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
            if _cache_clear():
                _close_upstream_conn()
            self._send_bytes(
                200,
                "text/html; charset=utf-8",
                _secondary_help_body(self.headers.get("Host")),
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
            if not _check_passcode_csrf(self.headers):
                self._send_bytes(
                    403,
                    "application/json",
                    b'{"code":403,"error":"forbidden"}\n',
                    head_only=head_only,
                    no_cache=True,
                )
                return
            peer = self.client_address[0] if self.client_address else ""
            if not _allow_passcode_rate(peer):
                self._send_bytes(
                    429,
                    "application/json",
                    b'{"code":429,"error":"rate limited"}\n',
                    head_only=head_only,
                    no_cache=True,
                    extra=(("Retry-After", str(int(_PASSCODE_RATE_WINDOW_S))),),
                )
                return
            stok = _extract_luci_stok(self.headers)
            if not stok or not _verify_luci_session(stok):
                self._send_bytes(
                    401,
                    "application/json",
                    b'{"code":401,"error":"unauthorized"}\n',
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
        accepts_gz = "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
        want_inject = clean_path in ("/", "/index.html") and bool(ble_config.load_config().get("geek_auto_login"))
        now = time.monotonic()
        cached = _cache_get(cache_key, now, need_body=(want_inject or not accepts_gz))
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
            code == 200
            and want_inject
            and "text/html" in ctype.lower()
        ):
            eff_etag = etag or hashlib.blake2b(body, digest_size=8).hexdigest()
            body, gz_body = _injected_html_pair(eff_etag, ctype, body)

        self._send_bytes(
            code,
            ctype,
            body,
            head_only=head_only,
            geek_headers=True,
            no_cache=(code >= 400),
            static_cache=is_static,
            gz_body=gz_body,
            extra=extra_hdrs,
        )

    def do_GET(self) -> None:
        self._serve_req(head_only=False)

    def do_HEAD(self) -> None:
        self._serve_req(head_only=True)


class GeekServer(http_server.BoundedThreadingHTTPServer):
    """Bounded ThreadingHTTPServer for Geek UI + ``/centrallinkws/``."""

    request_queue_size = 64
    max_connections = MAX_CONNECTIONS

    def __init__(self, *args, **kwargs):
        self._ws_total = 0
        self._ws_by_peer: dict[str, int] = {}
        super().__init__(*args, **kwargs)

    def ws_acquire(self, peer: str) -> bool:
        """Count one held WebSocket; reserve HTTP slots above ``MAX_WS_TOTAL``."""
        with self._live_lock:
            n = self._ws_by_peer.get(peer, 0)
            if self._ws_total >= MAX_WS_TOTAL or n >= MAX_WS_PER_PEER:
                return False
            self._ws_total += 1
            self._ws_by_peer[peer] = n + 1
            return True

    def ws_release(self, peer: str) -> None:
        with self._live_lock:
            self._ws_total = max(0, self._ws_total - 1)
            n = self._ws_by_peer.get(peer, 0) - 1
            if n > 0:
                self._ws_by_peer[peer] = n
            else:
                self._ws_by_peer.pop(peer, None)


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
    rc = runtime.argless(argv, "geek_ui.py", USAGE)
    if rc is not None:
        return rc
    return serve_forever()


if __name__ == "__main__":
    raise SystemExit(main())
