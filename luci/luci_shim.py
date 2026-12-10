#!/usr/bin/env python3
"""Minimal Xiaoqiang LuCI shim for app and central-hub handshake.

Mirrors the /cgi-bin/luci surface from identity/current (never 202):
  GET  api/xqsystem/init_info, fac_info, api/misystem/topo_graph (no auth)
  POST api/xqsystem/login          SHA256(nonce + SHA256(pwd + key)) -> stok
  GET  ;stok=<t>/api/xqsystem/{get_miot_did,miio_ot}
  GET  ;stok=<t>/api/misystem/{status,newstatus,devicelist}
  GET  ;stok=<t>/api/xqnetwork/{wifi_connect_devices,wifi_detail_all,scan_mesh_node,mesh_node_list,get_mesh_info}
  POST ;stok=<t>/api/xqnetwork/add_mesh_node (403), miio_ot (write identity)
  GET  /identity, /api/{state,ble-gateway,ha-bridge,unihome-link,offline-keys}
  POST /identity, /api/{save,mesh-reset,ble-gateway,ha-bridge,unihome-link,ha-mesh-cmd,offline-keys,offline-qr,geek-passcode,offline-ota}

Security & stability:
- Loopback by default; LUCI_BIND=0.0.0.0 is opt-in and non-loopback paths pass _bind_host().
- Normalized request paths, capped POST bodies (MAX_BODY_BYTES), redacted stok logs,
  loopback Origin/Referer CSRF checks, global/per-source LoginThrottle, BoundedHTTPServer
  connection caps with loopback reserve, RefreshGate cooldown, and single-deadline
  _RequestReader/_ReplyWriter with bounded drain on SIGTERM.
- Stat-fingerprinted caches for hub.yaml, platform.conf, luci_profile.json, inventory.json,
  luci_password, mesh_role.json, and identity/current.
- Errors degrade gracefully without tracebacks; XH_OFFLINE=1 / XH_LUCI_OFFLINE=1 keep
  requests strictly offline using the store and inventory.json.
"""
from __future__ import annotations

import contextlib
import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import os
import posixpath
import re
import secrets
import signal
import socket
import stat
import sys
import threading
import time
import uuid
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse


def _env_dir(name: str) -> str:
    """Return trimmed path-valued environment variable, or "" when unset/blank."""
    return (os.environ.get(name) or "").strip()


def _shown(value: object) -> str:
    """Return a bounded, ASCII-escaped representation for logs and error replies."""
    text = str(value)
    return ascii(text[:64]) + ("..." if len(text) > 64 else "")


def _startup_warn(msg: str) -> None:
    """Write one startup diagnostic line to stderr without raising on closed pipes."""
    stream = sys.stderr
    if not hasattr(stream, "write"):
        return
    try:
        stream.write(f"[luci-shim] {msg}\n")
        stream.flush()
    except (OSError, ValueError):
        pass


ROOT = Path(_env_dir("XIAOMIHUB_ROOT") or Path(__file__).resolve().parents[1])
# XIAOMIHUB_LIB wins when set, with ROOT/lib behind it.
for _lib in (ROOT / "lib", _env_dir("XIAOMIHUB_LIB")):
    if _lib and str(_lib) not in sys.path:
        sys.path.insert(0, str(_lib))
from hubconf import get
from net import wake_loop
from identity_store import (
    PUBLIC as _PUBLIC_KEYS,
    SECRET_KEYS as _SECRET_KEYS,
    IdentityStore,
    is_production_host,
    production_did,
    production_host,
    read_json,
    usable_root,
    write_json,
    write_private,
)
from loglimit import (
    RateLimitedLog,
    close_logging,
    emit,
    flush_all,
    write_line,
)
from miio_info import advertise_ip
from device_list import (
    OFFLINE_ENV_VARS as _DEVICE_LIST_OFFLINE_ENV,
    as_luci_devicelist,
    build as build_device_list,
    load as load_device_list,
    refresh as refresh_device_list,
    save as save_device_list,
)
from mesh_view import (
    OFFLINE_ENV_VARS as _MESH_VIEW_OFFLINE_ENV,
    as_mesh_info,
    as_scan_mesh_node,
    live_devices,
    snapshot,
)
import ble_config
import ha_mqtt
import mesh_role
import offline
import safeio
import unihome_link


def _identity_root(default: Path) -> Path:
    """Resolve $IDENTITY_DIR if usable, else log and fall back to `default`."""
    raw = _env_dir("IDENTITY_DIR")
    if not raw:
        return default
    root = usable_root(raw)
    if root is not None:
        return root
    _startup_warn(
        f"IDENTITY_DIR is not a usable identity store root: {_shown(raw)}; "
        f"using {default}"
    )
    return default


CURRENT = _identity_root(ROOT / "identity" / "current")
STORE = IdentityStore(CURRENT)
PROFILE_PATH = CURRENT / "luci_profile.json"
PASSWORD_PATH = CURRENT / "luci_password"
# Factory LuCI admin password (never logged or returned).
FACTORY_ADMIN_PASSWORD = "XiaomiHub"

DEFAULT_BIND = "127.0.0.1"
_LINE_RE = re.compile(r"\r\n|\r|\n")
_WILDCARD_BIND = "0.0.0.0"
DEFAULT_PORT = 18088
MAX_PORT_DIGITS = 5
_BIND_LOOPBACK_NAMES = frozenset({"localhost", "::1", "[::1]", "::ffff:127.0.0.1"})
DEFAULT_ROMVERSION = "1.1.96"
# Matched with fullmatch() so trailing newlines are rejected.
_ROMVERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,31}$")
DEFAULT_OT_PORTS = "54322,54323"


def _port(raw: object, source: str) -> int:
    """Parse ASCII decimal TCP port in 0..65535, else warn and return DEFAULT_PORT."""
    text = str(raw if raw is not None else "").strip()
    if not (text.isascii() and text.isdigit()) or len(text) > MAX_PORT_DIGITS:
        _startup_warn(f"{source} is not a port number: {_shown(text)}; using {DEFAULT_PORT}")
        return DEFAULT_PORT
    value = int(text)
    if not 0 <= value <= 65535:
        _startup_warn(
            f"{source} is out of range 0-65535: {value}; using {DEFAULT_PORT}"
        )
        return DEFAULT_PORT
    return value


def _hub_yaml_port(raw: object) -> int:
    """Parse hub.yaml local.luci_port; 0 (ephemeral) falls back to DEFAULT_PORT."""
    value = _port(raw, "hub.yaml local.luci_port")
    if value == 0:
        _startup_warn(
            "hub.yaml local.luci_port is 0, which is an ephemeral port no "
            f"other reader of that key can name; using {DEFAULT_PORT}"
        )
        return DEFAULT_PORT
    return value


def _bind_host(raw: object, source: str) -> str:
    """Validate canonical IPv4 listen address (or 0.0.0.0), else DEFAULT_BIND."""
    text = str(raw if raw is not None else "").strip()
    if not text:
        _startup_warn(
            f"{source} is set but blank; using {DEFAULT_BIND} — an empty bind "
            f"address is every interface, not the default"
        )
        return DEFAULT_BIND
    if text.lower() in _BIND_LOOPBACK_NAMES:
        return DEFAULT_BIND
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:  # AddressValueError is a subclass
        _startup_warn(
            f"{source} is not a canonical IPv4 address: {_shown(text)}; "
            f"using {DEFAULT_BIND}"
        )
        return DEFAULT_BIND
    if addr.packed[0] >= 224 or (addr.packed[0] == 0 and str(addr) != _WILDCARD_BIND):
        _startup_warn(
            f"{source} {addr} is not a unicast address on this box; "
            f"using {DEFAULT_BIND}"
        )
        return DEFAULT_BIND
    text_addr = str(addr)
    if is_production_host(text_addr):
        _startup_warn(
            f"{source} {addr} is the production CAP; using {DEFAULT_BIND}"
        )
        return DEFAULT_BIND
    return text_addr


def _romversion(raw: object, source: str) -> str:
    """Validate ROM version string against _ROMVERSION_RE, else DEFAULT_ROMVERSION."""
    text = str(raw if raw is not None else "").strip()
    if _ROMVERSION_RE.fullmatch(text):
        return text
    _startup_warn(
        f"{source} is not a version string: {_shown(text)}; using {DEFAULT_ROMVERSION}"
    )
    return DEFAULT_ROMVERSION


_env_bind = os.environ.get("LUCI_BIND")
BIND = DEFAULT_BIND if _env_bind is None else _bind_host(_env_bind, "LUCI_BIND")
_env_port = os.environ.get("LUCI_PORT")
if str(_env_port or "").strip():
    PORT = _port(_env_port, "LUCI_PORT")
else:
    PORT = _hub_yaml_port(get("local.luci_port", str(DEFAULT_PORT)))
PLATFORM = Path(_env_dir("PLATFORM_CONF") or ROOT / "platform.conf")

# Public constant, identical on every Xiaomi router. Not a credential.
XQ_KEY = "a2ffa5c9be07488bbb04a3a47d3c5f6a"
_env_rom = os.environ.get("LUCI_ROMVERSION")
ROMVERSION = (
    DEFAULT_ROMVERSION if _env_rom is None
    else _romversion(_env_rom, "LUCI_ROMVERSION")
)
STOK_TTL = 7200
# Budget and concurrency ceilings.
MAX_STOKS = 128
MAX_BODY_BYTES = 64 * 1024
MAX_LENGTH_DIGITS = 12
MAX_FORM_FIELDS = 128
MAX_LOG_LINE = 512
MAX_CONNECTIONS = 64
LOOPBACK_RESERVED = 8
REQUEST_READ_BUDGET = 30.0
REPLY_WRITE_BUDGET = 30.0
DRAIN_GRACE = 3.0
MAX_DRAIN_GRACE = 10.0

# Production identity read via identity_store so empty hub.yaml keys keep defaults.
PROD_DID = production_did()
PROD_HOST = production_host()

_TRUE = frozenset({"1", "true", "yes", "on"})

OFFLINE_ENV_VARS = tuple(
    dict.fromkeys(
        ("XH_OFFLINE", "XH_LUCI_OFFLINE")
        + tuple(_DEVICE_LIST_OFFLINE_ENV)
        + tuple(_MESH_VIEW_OFFLINE_ENV)
    )
)


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE


def offline_mode(explicit: bool | None = None) -> bool:
    """Return True when live LAN fetches are disabled via env or `explicit`."""
    if any(_env_flag(name) for name in OFFLINE_ENV_VARS):
        return True
    return bool(explicit)


# Session tokens stamped with time.monotonic() and guarded by _stok_lock.
_stok: dict[str, float] = {}
_stok_lock = threading.Lock()
_init_lock = threading.Lock()

# Stat-fingerprinted caches for unauthenticated read paths.
_platform_lock = threading.Lock()
_platform_key: tuple | None = None
_platform_val: dict[str, str] = {}
_profile_key: tuple | None = None
_profile_val: dict = {}
_profile_unsaved: dict = {}
_inventory_lock = threading.Lock()
_inventory_key: tuple | None = None
_inventory_val: dict | None = None
MAX_PLATFORM_BYTES = 256 * 1024
MAX_INVENTORY_BYTES = 1 << 20
MAX_PASSWORD_BYTES = 4096
_password_lock = threading.Lock()
_password_key: tuple | None = None
_password_val: str = ""
_password_unsaved: str = ""


def _stat_key(path: Path | str) -> tuple | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _read_capped(path: Path, cap: int) -> bytes | None:
    """Read up to `cap` bytes from a regular file with O_NONBLOCK; return None on error or oversize."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except (OSError, TypeError, ValueError, UnicodeError):
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        chunks: list[bytes] = []
        total = 0
        limit = cap + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError:
        return None
    finally:
        os.close(fd)
    return None if total > cap else b"".join(chunks)


_ident_lock = threading.Lock()
_ident_key: tuple | None = None
_ident_val: dict = {}

_mesh_role_lock = threading.Lock()
_mesh_role_key: tuple | None = None
_mesh_role_val: dict = {}


def _store_key() -> tuple | None:
    """Stat fingerprint of both store files, or None when STORE has no paths."""
    try:
        return (_stat_key(STORE.dinfo_path), _stat_key(STORE.secrets_path))
    except AttributeError:
        return None


def invalidate_identity() -> None:
    """Drop cached identity."""
    global _ident_key
    with _ident_lock:
        _ident_key = None


def invalidate_password() -> None:
    """Drop cached admin password."""
    global _password_key, _password_val, _password_unsaved
    with _password_lock:
        _password_key = None
        _password_val = ""
        _password_unsaved = ""


def store_dinfo() -> dict:
    """Return STORE.dinfo(), cached per stat fingerprint and degrading to last readable value."""
    global _ident_key, _ident_val
    key = _store_key()
    if key is not None:
        with _ident_lock:
            if key == _ident_key:
                return dict(_ident_val)
    try:
        info = STORE.dinfo()
    except Exception as exc:
        with _ident_lock:
            last = dict(_ident_val)
        access_log(f"identity read failed ({exc}); "
                   f"answering from the last identity that was readable")
        return last
    if not isinstance(info, dict):
        return {}
    if key is not None and _store_key() == key:
        with _ident_lock:
            _ident_key, _ident_val = key, dict(info)
    return info


# Redact stok values and strip C0/C1/line-separator control characters from logs.
_LOG_STOK_RE = re.compile(
    r"(?i)(?:;|%3b)(?:s|%73)(?:t|%74)(?:o|%6f)(?:k|%6b)(?:=|%3d)[^\s/&\"]+"
)
_LOG_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def redact_log(msg: str) -> str:
    msg = _LOG_STOK_RE.sub(";stok=<redacted>", msg)
    return _LOG_CTRL_RE.sub("?", msg)


def log(msg: str) -> None:
    def _write() -> None:
        sys.stderr.write(f"[luci-shim] {redact_log(msg)}\n")
        sys.stderr.flush()

    emit(_write, sys.stderr)


access_log = RateLimitedLog(log)
crash_log = RateLimitedLog(log, burst=5)
login_log = RateLimitedLog(log, burst=5)


def platform_props() -> dict:
    """Parse `key=value` entries from platform.conf, cached by stat fingerprint."""
    global _platform_key, _platform_val
    key = _stat_key(PLATFORM)
    with _platform_lock:
        if key is not None and key == _platform_key:
            return dict(_platform_val)
        props: dict[str, str] = {}
        if key is not None and key[1] <= MAX_PLATFORM_BYTES:
            blob = _read_capped(PLATFORM, MAX_PLATFORM_BYTES)
            text = "" if blob is None else blob.decode("utf-8", "replace")
            for entry in _LINE_RE.split(text):
                line = entry.split("#", 1)[0].strip()
                if "=" in line:
                    name, _, val = line.partition("=")
                    props[name.strip()] = val.strip()
        _platform_key, _platform_val = key, props
        return dict(props)


def profile() -> dict:
    """Return stable local SN / routerId / routername, pinning in memory if store is read-only."""
    global _profile_key, _profile_val, _profile_unsaved
    key = _stat_key(PROFILE_PATH)
    if key is not None and key == _profile_key and _profile_val:
        return dict(_profile_val)
    if key is None and _profile_unsaved:
        return dict(_profile_unsaved)
    with _init_lock:
        key = _stat_key(PROFILE_PATH)
        if key is not None and key == _profile_key and _profile_val:
            return dict(_profile_val)
        data = read_json(PROFILE_PATH)
        if _profile_unsaved and not all(
                data.get(field) for field in ("routerId", "id", "routername")):
            return dict(_profile_unsaved)
        changed = False
        if not data.get("routerId"):
            data["routerId"] = str(uuid.uuid4())
            changed = True
        if not data.get("id"):
            data["id"] = f"50422/LOCAL{secrets.token_hex(3).upper()}"
            changed = True
        if not data.get("routername"):
            data["routername"] = "XiaomiHub_Local"
            changed = True
        if changed:
            try:
                write_json(PROFILE_PATH, data)
            except OSError as exc:
                _profile_unsaved = dict(data)
                access_log(f"cannot write {PROFILE_PATH.name} ({exc}); "
                           f"serving a profile that exists only in memory — "
                           f"one routerId/SN for the life of this process")
                return dict(data)
            key = _stat_key(PROFILE_PATH)
        _profile_key, _profile_val = key, (dict(data) if key is not None else {})
        return dict(data)


def _default_admin_password() -> str:
    """Return hub.yaml identity.default_admin_password or FACTORY_ADMIN_PASSWORD (never logged)."""
    raw = get("identity.default_admin_password", "")
    pw = str(raw or "").strip()
    if len(pw) > MAX_PASSWORD_BYTES:
        pw = pw[:MAX_PASSWORD_BYTES]
    return pw or FACTORY_ADMIN_PASSWORD


def _has_luci_password() -> bool:
    """True when identity/current/luci_password is a file."""
    try:
        return PASSWORD_PATH.is_file()
    except OSError:
        return False


def _incoming_luci_password(body: dict) -> str:
    """Return non-empty luci_password from write body, or "" to keep existing."""
    if not isinstance(body, dict) or "luci_password" not in body:
        return ""
    value = body.get("luci_password")
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("invalid luci_password: expected a string")
    text = value.strip()
    if not text:
        return ""
    if _LOG_CTRL_RE.search(text):
        raise ValueError("invalid luci_password: control characters not allowed")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("invalid luci_password: not encodable as utf-8") from None
    if len(text) > MAX_PASSWORD_BYTES:
        raise ValueError("invalid luci_password: too long")
    return text


def password() -> str:
    """Resolve admin password (LUCI_PASSWORD > luci_password file > default), cached by stat."""
    global _password_key, _password_val, _password_unsaved
    pw = os.environ.get("LUCI_PASSWORD", "").strip()
    if pw:
        return pw
    key = _stat_key(PASSWORD_PATH)
    with _password_lock:
        if key is not None and key == _password_key and _password_val:
            return _password_val
        if key is None and _password_unsaved:
            return _password_unsaved
    with _init_lock:
        key = _stat_key(PASSWORD_PATH)
        stored = ""
        file_missing = False
        unreadable = False
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(PASSWORD_PATH, flags)
        except FileNotFoundError:
            file_missing = True
            fd = -1
        except OSError:
            unreadable = True
            fd = -1
        if fd >= 0:
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    unreadable = True
                else:
                    chunks: list[bytes] = []
                    total = 0
                    while total < MAX_PASSWORD_BYTES:
                        chunk = os.read(fd, MAX_PASSWORD_BYTES - total)
                        if not chunk:
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                    text = b"".join(chunks).decode("utf-8", "replace")
                    for line in text.splitlines():
                        s = line.strip()
                        if s:
                            stored = s[:MAX_PASSWORD_BYTES]
                            break
            except OSError:
                unreadable = True
                stored = ""
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if stored:
            if key is not None and _stat_key(PASSWORD_PATH) == key:
                with _password_lock:
                    _password_key, _password_val = key, stored
            return stored
        with _password_lock:
            pw = _password_unsaved or _default_admin_password()
        if unreadable and not file_missing:
            with _password_lock:
                _password_unsaved = pw
            return pw
        try:
            write_private(PASSWORD_PATH, pw + "\n")
        except OSError as exc:
            with _password_lock:
                _password_unsaved = pw
            access_log(f"cannot write {PASSWORD_PATH.name} ({exc}); "
                       f"the default admin password exists only in memory — "
                       f"set LUCI_PASSWORD to pin one")
            return pw
        log("wrote default admin password (identity/current/luci_password)")
        key = _stat_key(PASSWORD_PATH)
        if key is not None:
            with _password_lock:
                _password_key, _password_val = key, pw
        return pw


def _utf8(text: str) -> bytes:
    """Encode `text` as UTF-8 with `replace` so lone surrogates fail safely."""
    return text.encode("utf-8", "replace")


def hash_password(nonce: str, pwd: str, mode: int = 1) -> str:
    algo = hashlib.sha256 if mode == 1 else hashlib.sha1
    inner = algo(_utf8(pwd + XQ_KEY)).hexdigest()
    return algo(_utf8(nonce + inner)).hexdigest()


def new_stok() -> str:
    """Mint a session token stamped on time.monotonic() and evict expired/excess entries."""
    now = time.monotonic()
    tok = secrets.token_hex(16)
    with _stok_lock:
        while _stok:
            old, born = next(iter(_stok.items()))
            if now - born > STOK_TTL:
                _stok.pop(old, None)
            else:
                break
        while len(_stok) >= MAX_STOKS:
            _stok.pop(next(iter(_stok)), None)
        _stok[tok] = now
    return tok


def stok_valid(tok: str) -> bool:
    with _stok_lock:
        born = _stok.get(tok)
        if born is None:
            return False
        if time.monotonic() - born > STOK_TTL:
            _stok.pop(tok, None)
            return False
    return True


_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1", "::ffff:127.0.0.1")


def bind_is_loopback(bind: str | None = None) -> bool:
    return (BIND if bind is None else bind) in _LOOPBACK_HOSTS


class LoginThrottle:
    """Global and per-source exponential backoff on failed logins for non-loopback binds.

    Loopback peers receive a fixed BASE_DELAY; non-loopback peers throttle after
    GLOBAL_FREE / SOURCE_FREE failures in WINDOW up to MAX_DELAY. State is bounded
    by MAX_TRACKED, time/sleep are injectable, and sleeps occur outside the lock.
    """

    WINDOW = 60.0
    GLOBAL_FREE = 5
    SOURCE_FREE = 3
    BASE_DELAY = 0.5
    MAX_DELAY = 8.0
    MAX_TRACKED = 256
    _MAX_SHIFT = 16

    def __init__(self, time_fn=time.monotonic, sleep_fn=time.sleep):
        self._time = time_fn
        self._sleep = sleep_fn
        self._lock = threading.Lock()
        self._window: deque[float] = deque(maxlen=self.MAX_TRACKED)
        # source -> (failure count, last failure timestamp)
        self._per_source: dict[str, tuple[float, float]] = {}

    def _prune(self, now: float) -> None:
        while self._window and now - self._window[0] > self.WINDOW:
            self._window.popleft()

    def fail(self, source: str, loopback_peer: bool = False) -> float:
        """Record a failed login, sleep, and return the delay applied."""
        now = self._time()
        with self._lock:
            self._prune(now)
            self._window.append(now)
            if source not in self._per_source and len(self._per_source) >= self.MAX_TRACKED:
                self._per_source.pop(next(iter(self._per_source)))
            count, last = self._per_source.get(source, (0, now))
            if now - last > self.WINDOW:
                count = 0
            count += 1
            self._per_source[source] = (count, now)
            if loopback_peer:
                delay = self.BASE_DELAY
            else:
                over = max(len(self._window) - self.GLOBAL_FREE,
                           count - self.SOURCE_FREE, 0)
                delay = min(self.MAX_DELAY,
                            self.BASE_DELAY * (2.0 ** min(over, self._MAX_SHIFT)))
        self._sleep(delay)
        return delay

    def ok(self, source: str) -> None:
        """Successful login clears that source's failure count."""
        with self._lock:
            self._per_source.pop(source, None)


LOGIN_THROTTLE = LoginThrottle()


FEATURES = {
    "netmode": {"elink": "0", "net2.5G": "1"},
    "hardware": {"disk": "0", "usb": "0", "usb_deploy": "0"},
    "wifi": {"wifi24": "1", "wifi50": "1", "wifimerge": "1", "wifiguest": "1",
             "mlo": "1", "iot_dev": "1", "wifi_access_ctl": "1", "aimesh": "1"},
    "apps": {"upnp": "0", "qos": "0", "firewall": "0", "download": "0",
             "timemachine": "0", "local_gw_security": "1"},
    "apmode": {"lanapmode": "0", "wifiapmode": "0"},
    "system": {"i18n": "0", "iptv": "0", "shutdown": "0", "new_update": "0",
               "rtc": "1", "multiwan": "0"},
}

_DISPLAY_NAME_MAX = 64


def _short_printable_name(value: object) -> str:
    """Identity displayName / routername when it is a short printable string."""
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if not text or len(text) > _DISPLAY_NAME_MAX:
        return ""
    if _LOG_CTRL_RE.search(text):
        return ""
    return text


def _init_display_name(info: dict, prof: dict, props: dict, role: str) -> str:
    """ReMode: identity displayName, else routername, else platform.conf."""
    fallback = props.get("ro.sys.name") or "XiaomiHub local"
    if role != "re":
        return fallback
    return (
        _short_printable_name(info.get("displayName"))
        or _short_printable_name(info.get("routername"))
        or _short_printable_name(prof.get("routername"))
        or fallback
    )


def init_info() -> dict:
    info = store_dinfo()
    prof = profile()
    props = platform_props()
    model = info.get("model") or props.get("ro.sys.model") or "xiaomi.router.rd08"
    hardware = model.rsplit(".", 1)[-1].upper()
    did = info.get("did") or ""
    role = ""
    try:
        state = current_mesh_role()
        if isinstance(state, dict):
            role = state.get("role") or ""
    except Exception:
        role = ""
    bound = 1 if info.get("bound") else 0
    payload = {
        "code": 0,
        "inited": 1 if did else 0,
        "bound": bound,
        "connect": 1 if bound else 0,
        "miioVer": "2",
        "miioDid": did,
        "model": model,
        "hardware": hardware,
        "romversion": ROMVERSION,
        "id": prof["id"],
        "routerId": prof["routerId"],
        "routername": prof["routername"],
        "displayName": _init_display_name(info, prof, props, role),
        "newEncryptMode": 0,
        "isSupportMesh": 1,
        "isRedmi": 0,
        "secAcc": 1,
        "showPrivacy": 0,
        "wifi_ap": 1,
        "child_router": "0",
        "mesh_nodes": [],
        "support160M": 0,
        "maccel": "0",
        "ipv6": 0,
        "vpn_init": 0,
        "imei": "",
        "moduleVersion": "",
        "modules": {"replacement_assistant": "1"},
        "countrycode": "CN",
        "bdregion": "CN",
        "language": "zh_cn",
        "features": FEATURES,
    }
    if role == "re":
        # Live RP03 omits this key; [] reads as a CAP with no satellites.
        payload.pop("mesh_nodes", None)
    return payload


def fac_info() -> dict:
    return {
        "code": 0,
        "init": 1 if store_dinfo().get("did") else 0,
        "facmode": False,
        "telnet": False,
        "ssh": False,
        "uart": False,
        "secboot": False,
        "4kblock": False,
        "rtc": time.strftime("%a %b %d %H:%M:%S %Y") + "  0.000000 seconds",
        "version": ROMVERSION,
        "wl0_ssid": "",
        "wl1_ssid": "",
    }


def newstatus() -> dict:
    """api/misystem/newstatus. App polls this after login for mesh RE counts.

    Live 202 includes 2g/5g `passwd`. This box has no radio and must not
    echo CAP wifi secrets, so those objects have ssid only.
    """
    info = store_dinfo()
    prof = profile()
    role = ""
    try:
        state = current_mesh_role()
        if isinstance(state, dict):
            role = str(state.get("role") or "")
    except Exception:
        role = ""
    radio = {"online_sta_count": 0, "ssidHtmlEncode": 1, "ssid": "Wireless"}
    return {
        "code": 0,
        "cap_count": 0,
        "re_count": 0,
        "count": 0,
        "bsd": "1",
        "hardware": {
            "mac": info.get("mac") or "",
            "platform": (str(info.get("model") or "xiaomi.router.rd08")
                         .rsplit(".", 1)[-1].upper()),
            "version": ROMVERSION,
            "channel": "release",
            "displayName": _init_display_name(info, prof, platform_props(), role),
            "sn": prof["id"],
            "imei": "",
            "hw_version": "",
        },
        "2g": dict(radio),
        "5g": dict(radio),
    }


def wifi_detail_all() -> dict:
    """api/xqnetwork/wifi_detail_all. No radios, no passwords."""
    return {"code": 0, "bsd": 0, "info": []}


def ot_ports() -> str:
    """Parse hub.yaml local.ot_ports as ASCII port list, or DEFAULT_OT_PORTS."""
    raw = str(get("local.ot_ports", DEFAULT_OT_PORTS) or "")
    ports: list[str] = []
    for token in raw.split(","):
        token = token.strip()
        if not token or not token.isascii() or not token.isdigit():
            continue
        if len(token) > MAX_PORT_DIGITS or not 1 <= int(token) <= 65535:
            continue
        text = str(int(token))
        if text not in ports:
            ports.append(text)
    if ports:
        return ",".join(ports)
    access_log(
        f"hub.yaml local.ot_ports names no usable port: {_shown(raw.strip())}; "
        f"reporting {DEFAULT_OT_PORTS}"
    )
    return DEFAULT_OT_PORTS


def miio_ot_state() -> dict:
    info = store_dinfo()
    return {
        "code": 0,
        "did": info.get("did") or "",
        "mac": info.get("mac") or "",
        "model": info.get("model") or "",
        "vendor": info.get("vendor") or "xiaomi",
        "source_host": info.get("source_host") or "",
        "bound": bool(info.get("bound")),
        "has_key": bool(info.get("has_key")),
        "has_token": bool(info.get("has_token")),
        "ot_ports": ot_ports(),
        "production_did": PROD_DID,
        "production_host": PROD_HOST,
        "note": "local sidecar identity; production identity is refused",
    }


def save_identity(body: dict, *, allow_production: bool = False) -> dict:
    """Validate password and save public identity fields, then invalidate caches."""
    pw = _incoming_luci_password(body)
    try:
        out = STORE.save_public(body, allow_production=allow_production)
        if pw:
            write_private(PASSWORD_PATH, pw + "\n")
            invalidate_password()
        return out
    finally:
        invalidate_identity()


def advertise_lan_ip() -> str:
    """Same source as miio advertise_ip(): env, then hub.yaml local.host."""
    return advertise_ip()


def _unset_mesh_role() -> dict:
    return {"role": "alone", "reason": "unset", "cap_detected": False,
            "cap_address": ""}


def invalidate_mesh_role() -> None:
    """Drop cached mesh role."""
    global _mesh_role_key
    with _mesh_role_lock:
        _mesh_role_key = None


def current_mesh_role() -> dict:
    """Load mesh_role.json, cached per path and stat fingerprint."""
    global _mesh_role_key, _mesh_role_val
    try:
        path = mesh_role.state_path()
        key = (str(path), _stat_key(path))
    except Exception:
        path, key = None, None
    if key is not None:
        with _mesh_role_lock:
            if key == _mesh_role_key:
                return dict(_mesh_role_val)
    try:
        state = mesh_role.load()
    except Exception:
        return _unset_mesh_role()
    if not isinstance(state, dict):
        return _unset_mesh_role()
    if key is not None and (str(path), _stat_key(path)) == key:
        with _mesh_role_lock:
            _mesh_role_key, _mesh_role_val = key, dict(state)
    return state


def mesh_public(st: dict | None = None) -> dict:
    data = st if isinstance(st, dict) else current_mesh_role()
    return {
        "mesh_role": data.get("role") or "alone",
        "mesh_reason": data.get("reason") or "",
        "cap_detected": bool(data.get("cap_detected")),
        "join_gate": bool(mesh_role.join_gate_open()),
    }


def public_state(mesh: dict | None = None) -> dict:
    info = store_dinfo()
    out = {
        "did": info.get("did") or "",
        "model": info.get("model") or "xiaomi.router.rd08",
        "vendor": info.get("vendor") or "xiaomi",
        "mac": info.get("mac") or "",
        "source_host": info.get("source_host") or "",
        "bound": bool(info.get("bound")),
        "has_key": bool(info.get("has_key")),
        "has_token": bool(info.get("has_token")),
        "has_luci_password": _has_luci_password(),
        "production_host": PROD_HOST,
        "production_did": PROD_DID,
    }
    out.update(mesh_public(mesh))
    return out


def mesh_reset() -> dict:
    """Reset mesh role (keeping DID) and return updated public_state."""
    try:
        st = mesh_role.reset()
    finally:
        invalidate_mesh_role()
    return public_state(st)


def _portable_switch_model(model: object) -> bool:
    """True for 可移动 wireless remotes. Wall mesh 通断器 stay out.

    Explicit models, not a `switch` substring: lemesh.switch.* and
    linju.switch.* are fixed wall 通断器 and must not ride this extra
    topo path. linp.sensor_ht.ks1bp is KS1Pro (model_name 领普无线开关KS1Pro);
    other linp.sensor_ht.* rows are not remotes.
    """
    text = str(model or "").strip()
    return (
        text.startswith(("lumi.remote.", "yeelink.remote."))
        or text == "linp.sensor_ht.ks1bp"
    )


def _topo_leaf(row: dict) -> dict:
    """Neighbor as a topo leaf. Not a claimed WHC satellite."""
    ip = str(row.get("ip") or row.get("onip") or "").strip()
    name = str(row.get("name") or row.get("hostname") or "").strip()
    model = str(row.get("model") or "").strip()
    hardware = model.rsplit(".", 1)[-1].upper() if model else str(row.get("hardware") or "")
    return {
        "ip": ip,
        "name": name,
        "hardware": hardware,
        "mode": 0,
        "locale": str(row.get("locale") or ""),
        "did": str(row.get("did") or "").strip(),
        "leafs": [],
    }


def topo_graph() -> dict:
    """api/misystem/topo_graph (no stok).

    CapMode (alone/cap/joining): local sidecar is the root (advertise IP +
    local DID/name). Leafs are mesh_snapshot routers plus inventory 可移动
    remotes — not 202's WHC tree, not wall mesh 通断器.
    ReMode: this box as a satellite (show=0, mode=3), not a CAP root.
    Live RP03/RN01 self-view: graph is this node, no leafs, no did.
    """
    st = current_mesh_role()
    role = str(st.get("role") or "alone")
    if role == "re":
        info = store_dinfo()
        prof = profile()
        model = str(info.get("model") or "xiaomi.router.rd08")
        return {
            "show": 0,
            "graph": {
                "locale": (os.environ.get("XH_MESH_LOCALE") or "default").strip()
                or "default",
                "ssid": "Wireless",
                "name": str(prof.get("routername") or ""),
                "channel": "release",
                "hardware": model.rsplit(".", 1)[-1].upper(),
                "mode": 3,
                "color": 100,
                "ip": advertise_lan_ip(),
            },
            "code": 0,
        }
    info = store_dinfo()
    prof = profile()
    ip = advertise_lan_ip()
    model = str(info.get("model") or "xiaomi.router.rd08")
    hardware = model.rsplit(".", 1)[-1].upper()
    name = str(prof.get("routername") or "")
    did = str(info.get("did") or "")
    leafs: list[dict] = []
    try:
        snap = mesh_snapshot()
        leafs = [
            _topo_leaf(row)
            for row in (snap.get("rows") or [])
            if isinstance(row, dict)
        ]
    except Exception:
        leafs = []
    seen = {str(leaf.get("did") or "").strip() for leaf in leafs}
    seen.discard("")
    try:
        for row in _devices_of(_inventory_payload()):
            if not isinstance(row, dict):
                continue
            remote_model = str(row.get("model") or "").strip()
            if not _portable_switch_model(remote_model):
                continue
            remote_did = str(row.get("did") or row.get("id") or "").strip()
            if not remote_did or remote_did == did or remote_did in seen:
                continue
            leafs.append(_topo_leaf({
                "did": remote_did,
                "name": row.get("name"),
                "model": remote_model,
                "ip": row.get("ip") or row.get("onip") or "",
            }))
            seen.add(remote_did)
    except Exception:
        # Same floor as the mesh_snapshot walk: this route needs no stok,
        # so a corrupt inventory.json must not drop the connection.
        access_log("topo portable remotes failed; serving mesh leafs only")
    return {
        "show": 1,
        "code": 0,
        "graph": {
            "ssid": "",
            "color": 100,
            "ip": ip,
            "locale": "",
            "name": name,
            "channel": "release",
            "hardware": hardware,
            "mode": 0,
            "did": did,
            "leafs": leafs,
        },
    }


def _local_mesh_row() -> dict:
    """This box as a mesh row, whatever state the identity dir is in.

    dinfo / profile / advertise read files (and profile writes one on its
    first call); a read-only or half-written identity dir must not turn a
    mesh GET into a 500.
    """
    try:
        info = store_dinfo()
    except Exception:
        info = {}
    try:
        prof = profile()
    except Exception:
        prof = {}
    try:
        ip = advertise_lan_ip()
    except Exception:
        ip = ""
    return {
        "ip": str(ip or ""),
        "did": str(info.get("did") or ""),
        "mac": str(info.get("mac") or ""),
        "name": str(prof.get("routername") or ""),
        "model": str(info.get("model") or "xiaomi.router.rd08"),
    }


def _dict_rows(value: object) -> list[dict]:
    """The dict rows of a list, dropping everything else.

    mesh_view walks rows with .get(), so a discover result that is a bare
    string (or a list with junk in it) would raise halfway through a
    request. Nothing downstream needs the junk.
    """
    if not isinstance(value, list):
        return []
    return [row for row in value if isinstance(row, dict)]


def mesh_snapshot() -> dict:
    """Local row + neighbour rows. Never raises; offline, never scans.

    live_devices() is the only call here that can put a miio hello on the
    LAN. mesh_view refuses it while its own switches are set, but while
    offline_mode() holds the shim does not ask at all — that is what makes
    the shim-scoped XH_LUCI_OFFLINE=1 mean something, and it keeps the
    request off the 0.6s discover timeout. The view is then inventory-only.
    """
    local = _local_mesh_row()
    inv = ROOT / "inventory.json"
    devices: list[dict] = []
    if not offline_mode():
        try:
            devices = _dict_rows(live_devices(timeout=0.6))
        except Exception:
            devices = []
    try:
        return snapshot(
            devices,
            local_did=local["did"],
            local_ip=local["ip"],
            local_mac=local["mac"],
            local_name=local["name"],
            local_model=local["model"],
            inventory_path=str(inv),
        )
    except Exception:
        # Degrade corrupt inventory.json to the local row only via bounded access_log.
        access_log("mesh snapshot failed; serving the local row only")
        return {"local": local, "rows": []}


def _devices_of(payload: object) -> list:
    if not isinstance(payload, dict):
        return []
    devices = payload.get("devices")
    return devices if isinstance(devices, list) else []


def _has_cap_ip_row(devices: list) -> bool:
    cap = PROD_HOST.strip()
    for row in devices or []:
        if not isinstance(row, dict):
            continue
        ip = str(row.get("ip") or row.get("onip") or "").strip()
        if ip == cap:
            return True
    return False


def _inventory_payload() -> dict | None:
    """Parse inventory.json under MAX_INVENTORY_BYTES, cached by stat fingerprint."""
    global _inventory_key, _inventory_val
    path = ROOT / "inventory.json"
    key = _stat_key(path)
    with _inventory_lock:
        if key == _inventory_key:
            return dict(_inventory_val) if _inventory_val is not None else None
        data: dict | None = None
        if key is not None and key[1] <= MAX_INVENTORY_BYTES:
            blob = _read_capped(path, MAX_INVENTORY_BYTES)
            try:
                parsed = None if blob is None else json.loads(
                    blob.decode("utf-8"))
            except (ValueError, UnicodeError, RecursionError):
                parsed = None
            if isinstance(parsed, dict):
                data = parsed
        _inventory_key, _inventory_val = key, data
        return dict(data) if data is not None else None


def _mesh_rows_as_miio(snap: dict) -> list[dict]:
    out: list[dict] = []
    if not isinstance(snap, dict):
        return out
    items = list(snap.get("rows") or [])
    local = snap.get("local")
    if isinstance(local, dict):
        items.append(local)
    for item in items:
        if not isinstance(item, dict):
            continue
        out.append(
            {
                "ip": str(item.get("ip") or item.get("onip") or "").strip(),
                "did": str(item.get("did") or "").strip(),
                "name": str(item.get("name") or "").strip(),
                "model": str(item.get("model") or "").strip(),
                "mac": str(item.get("mac") or "").strip(),
            }
        )
    return out


class RefreshGate:
    """Serialize live device-list refreshes behind a monotonic cooldown."""

    COOLDOWN = 30.0

    def __init__(self, time_fn=time.monotonic):
        self._time = time_fn
        self._lock = threading.Lock()
        self._last: float | None = None
        self._busy = False

    def run(self, fn):
        """(True, fn()) when it ran, (False, None) when this call skipped it."""
        with self._lock:
            if self._busy:
                return False, None
            if (self._last is not None
                    and self._time() - self._last < self.COOLDOWN):
                return False, None
            self._busy = True
        try:
            return True, fn()
        finally:
            with self._lock:
                # Measured from completion, so a refresh that spends the
                # full timeout does not immediately become due again.
                self._last = self._time()
                self._busy = False

    def reset(self) -> None:
        with self._lock:
            self._last = None
            self._busy = False

    def allow(self) -> bool:
        """Cooldown check without running under ``_busy``."""
        with self._lock:
            now = self._time()
            if self._busy or (self._last is not None and now - self._last < self.COOLDOWN):
                return False
            self._last = now
            return True


REFRESH_GATE = RefreshGate()
_BG_DEVICELIST_LOCK = threading.Lock()
_BG_DEVICELIST_RUNNING = False


def _schedule_bg_devicelist_refresh(prev_payload: dict) -> None:
    """Refresh missing CAP IP rows asynchronously when cached device rows already exist."""
    global _BG_DEVICELIST_RUNNING
    with _BG_DEVICELIST_LOCK:
        if _BG_DEVICELIST_RUNNING:
            return
        with REFRESH_GATE._lock:
            now = REFRESH_GATE._time()
            if REFRESH_GATE._busy or (
                REFRESH_GATE._last is not None and (now - REFRESH_GATE._last) < REFRESH_GATE.COOLDOWN
            ):
                return
        _BG_DEVICELIST_RUNNING = True

    refresh_fn = refresh_device_list
    snap_fn = mesh_snapshot
    inv_fn = _inventory_payload
    save_fn = save_device_list
    build_fn = build_device_list

    def _worker() -> None:
        global _BG_DEVICELIST_RUNNING
        try:
            if offline_mode():
                return
            cur = dict(prev_payload)
            try:
                ran, fresh = REFRESH_GATE.run(lambda: refresh_fn(scan=False))
                if ran and isinstance(fresh, dict):
                    cur = fresh
            except Exception:
                pass
            if not _has_cap_ip_row(_devices_of(cur)):
                try:
                    snap = snap_fn()
                    built = build_fn(
                        topo=None,
                        inventory=inv_fn(),
                        miio=_mesh_rows_as_miio(snap),
                    )
                    if not cur or built.get("devices") != cur.get("devices"):
                        save_fn(built)
                except Exception:
                    pass
        finally:
            with _BG_DEVICELIST_LOCK:
                _BG_DEVICELIST_RUNNING = False

    threading.Thread(target=_worker, daemon=True, name="luci-devlist-bg").start()


def lan_devicelist_payload() -> dict:
    """LAN 设备清单 for misystem/devicelist (all merged devices, not only mesh APs).

    Answers with whatever is on disk, one refresh, then the mesh view —
    and never raises, because a corrupt store must not cost the app its
    device list. While offline_mode() holds the refresh is asked for
    offline explicitly (device_list cannot see the shim-scoped switch) and
    the mesh fallback does not scan, so the whole path stays inventory-only
    and socket-free.

    When cached device rows already exist on disk in online mode, returns
    the cached rows immediately and refreshes CAP/mesh enrichment in the
    background behind REFRESH_GATE.
    """
    offline = offline_mode()
    try:
        payload = load_device_list()
    except Exception:
        payload = {}
    devices = _devices_of(payload)
    if devices and not offline and not _has_cap_ip_row(devices):
        _schedule_bg_devicelist_refresh(payload if isinstance(payload, dict) else {})
        try:
            return as_luci_devicelist(devices)
        except Exception:
            access_log("device list could not be rendered; serving an empty list")
            return {"code": 0, "list": []}
    if not devices or not _has_cap_ip_row(devices):
        try:
            if offline:
                if not payload.get("offline") or REFRESH_GATE.allow():
                    fresh = refresh_device_list(scan=False, offline=True)
                else:
                    fresh = None
            else:
                ran, fresh = REFRESH_GATE.run(lambda: refresh_device_list(scan=False))
                if not ran:
                    fresh = None
            if fresh is not None:
                payload = fresh
        except Exception:
            payload = payload if isinstance(payload, dict) else {"devices": []}
        devices = _devices_of(payload)
    if not _has_cap_ip_row(devices):
        # refresh already tried once (topo <=2s). Snapshot uses cached
        # live_devices (timeout 0.6s) + inventory; do not hang the request.
        prev_payload = payload if isinstance(payload, dict) else {}
        try:
            snap = mesh_snapshot()
            payload = build_device_list(
                topo=None,
                inventory=_inventory_payload(),
                miio=_mesh_rows_as_miio(snap),
            )
            if offline and isinstance(payload, dict):
                payload["offline"] = True
            if not prev_payload or payload.get("devices") != prev_payload.get("devices"):
                try:
                    save_device_list(payload)
                except Exception:
                    pass
            devices = _devices_of(payload)
        except Exception:
            pass
    try:
        return as_luci_devicelist(devices)
    except Exception:
        access_log("device list could not be rendered; serving an empty list")
        return {"code": 0, "list": []}


_MESH_DEVICELIST = {
    "api/misystem/devicelist",
    "api/xqnetwork/wifi_connect_devices",
}
_MESH_SCAN = {
    "api/xqnetwork/scan_mesh_node",
    "api/xqnetwork/mesh_node_list",
}


HOME_HTML = (
    '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
    '<meta name="viewport" content="width=device-width,initial-scale=1">'
    '<title>小米路由器</title><style>'
    ':root{color-scheme:light dark;--bg:#f3f5f9;--card:#fff;--text:#18202c;--muted:#556070;--line:#c9d1dc;--accent:#1457c8;--ink:#fff;--soft:#eef1f6}'
    '@media(prefers-color-scheme:dark){:root{--bg:#0e1319;--card:#161c25;--text:#e8edf4;--muted:#9ba8ba;--line:#364152;--accent:#7db0ff;--ink:#0a1626;--soft:#1d2530}}'
    '*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:16px;font:15px/1.5 -apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;background:var(--bg);color:var(--text)}'
    '.c{width:100%;max-width:28rem;padding:22px;border-radius:14px;border:1px solid var(--line);background:var(--card)}'
    'h1{margin:0 0 6px;font-size:1.2rem}p{margin:0 0 14px;color:var(--muted);font-size:13px}'
    '.a{display:grid;gap:10px}.b{display:flex;align-items:center;justify-content:center;min-height:44px;padding:9px 14px;border-radius:10px;border:1px solid var(--line);background:var(--soft);color:var(--text);text-decoration:none;font-weight:600;font-size:14px}'
    '.b.p{background:var(--accent);border-color:var(--accent);color:var(--ink)}.b:hover{filter:brightness(1.06)}'
    'footer{margin-top:14px;padding-top:10px;border-top:1px solid var(--line);color:var(--muted);font-size:12px;text-align:center}'
    '</style></head><body><main class="c"><h1>Xiaomi Hub 中枢网关</h1>'
    '<p>本地蓝牙 / BLE Mesh 2.0 / Home Assistant 与主备容灾接入节点。</p>'
    '<div class="a"><a class="b p" href="/identity">进入中枢管理台 (/identity)</a>'
    '<a class="b" id="gp" href="/identity#sec-offline">极客版自动化面板 (:18086)</a></div>'
    '<footer>&copy; 2026 elvin-li &middot; 源码公开・仅限个人非商用原样自用，未经书面许可严禁任何商业用途与代码修改（详见 LICENSE）</footer>'
    '</main><script>(function(){var a=document.getElementById("gp");if(a){a.href=location.protocol+"//"+location.hostname+":18086/";a.target="_blank";a.rel="noopener";}})();</script>'
    '</body></html>'
)

# GET / and luci web shells (no stok). Tiny page, not 202's UI.
_UI_API = {"", "web", "web/home"}

# ASCII digits/hex only; always matched via .fullmatch() to reject trailing newlines.
_DID_RE = re.compile(r"^[0-9]{1,20}$")
_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")


def _flag(body: dict, key: str) -> bool:
    val = body.get(key)
    if isinstance(val, bool):
        return val
    return str(val or "").strip().lower() in _TRUE


def validate_identity(body: dict) -> None:
    """Validate non-empty did/mac fields; empty values pass through."""
    did = str(body.get("did") or "").strip()
    if did and not _DID_RE.fullmatch(did):
        raise ValueError(f"invalid did {_shown(did)}: expected decimal digits")
    mac = str(body.get("mac") or "").strip()
    if mac and not _MAC_RE.fullmatch(mac):
        raise ValueError(f"invalid mac {_shown(mac)}: expected aa:bb:cc:dd:ee:ff")


def ble_gateway_state() -> dict:
    """Public BLE + experimental Mesh 2.0 gateway config and sanitized status."""
    try:
        return ble_config.public_payload()
    except Exception:
        cfg = ble_config.default_config()
        cfg["status"] = {}
        return cfg


def save_ble_gateway(body: dict) -> dict:
    """Validate and persist BLE + Mesh 2.0 runtime config (never touches hub.yaml)."""
    ble_config.save_config(body)
    return ble_config.public_payload()


def ha_bridge_state() -> dict:
    """Public Home Assistant MQTT Discovery bridge config & sanitized status."""
    try:
        return ha_mqtt.public_payload()
    except Exception:
        cfg = ha_mqtt.default_config()
        cfg.pop("password", None)
        cfg["has_password"] = False
        cfg["status"] = {}
        return cfg


def save_ha_bridge(body: dict) -> dict:
    """Validate and persist Home Assistant MQTT bridge config (0600, never echoes password)."""
    return ha_mqtt.save_config(body)


def unihome_link_state() -> dict:
    """Public UniHome fast-link (link-tcp / Unix socket) config & sanitized status."""
    try:
        return unihome_link.public_payload()
    except Exception:
        cfg = unihome_link.default_config()
        cfg.pop("key", None)
        cfg["has_key"] = False
        cfg["status"] = {}
        return cfg


def _geek_cached_count() -> int:
    try:
        lan_dir = str(ROOT / "lan")
        if lan_dir not in sys.path:
            sys.path.insert(0, lan_dir)
        import geek_ui as _gu

        return _gu.geek_cached_count()
    except Exception:
        return 0


def _reload_offline_listeners() -> None:
    ot_dir = str(ROOT / "ot")
    if ot_dir not in sys.path:
        sys.path.insert(0, ot_dir)
    with contextlib.suppress(Exception):
        mod = __import__("ble_gateway")
        fn = getattr(mod, "reload_offline_keys", None)
        if callable(fn):
            fn()
    with contextlib.suppress(Exception):
        ha_mqtt.bridge().reload_config()
    with contextlib.suppress(Exception):
        unihome_link.server().reload_config()


def offline_keys_state() -> dict:
    """Public sanitized summary of offline mode, key bundle counts, and Geek cache."""
    try:
        return offline.public_offline_summary(geek_cached_count=_geek_cached_count())
    except Exception:
        return {
            "code": 0,
            "offline_mode": False,
            "offline_standalone_primary": False,
            "geek_auto_login": False,
            "has_mesh_keys": False,
            "mesh_keys_source": "",
            "ble_key_count": 0,
            "mesh_dev_count": 0,
            "mesh_rule_count": 0,
            "catalog_count": 0,
            "db_present": False,
            "geek_cached_count": 0,
        }


def save_offline_keys(body: dict) -> dict:
    """Save offline flags and optionally import or clear local BLE/Mesh keys."""
    if not isinstance(body, dict):
        raise ValueError("invalid payload: expected JSON object")
    cfg_patch: dict[str, object] = {}
    for k in ("offline_mode", "offline_standalone_primary", "geek_auto_login"):
        if k in body:
            cfg_patch[k] = body[k]
    if cfg_patch:
        ble_config.save_config(cfg_patch)
    if _flag(body, "clear_keys"):
        offline.clear_offline_bundle()
    elif any(
        str(body.get(k) or "").strip()
        for k in ("net_key", "app_key", "iv_index", "import_json")
    ) or (
        isinstance(body.get("uni_address"), (int, str))
        and str(body.get("uni_address") or "").strip() not in ("", "1")
    ):
        offline.import_key_payload(body)
    _reload_offline_listeners()
    return offline_keys_state()


def save_unihome_link(body: dict) -> dict:
    """Validate and persist UniHome fast-link config (0600, never echoes key)."""
    return unihome_link.save_config(body)


_local_scalar_lock = threading.Lock()
_local_scalar_cache: dict[str, tuple[str, tuple | None, str]] = {}


def _read_local_scalar(name: str, cap: int = 64) -> str:
    """Read a short local state file under data/local, cached by st_mtime_ns stat key."""
    path = safeio.data_dir(ROOT) / "local" / name
    key = _stat_key(path)
    path_str = str(path)
    with _local_scalar_lock:
        cached = _local_scalar_cache.get(name)
        if cached is not None and cached[0] == path_str and cached[1] == key:
            return cached[2]
    val = ""
    if key is not None:
        blob = _read_capped(path, cap)
        if blob:
            val = _LOG_CTRL_RE.sub("", blob.decode("utf-8", "replace")).strip()
    if _stat_key(path) == key:
        with _local_scalar_lock:
            _local_scalar_cache[name] = (path_str, key, val)
    return val


def _geek_ui_port() -> int:
    raw = (os.environ.get("XH_GEEK_NGINX_PORT") or "").strip()
    if not raw:
        raw = str(get("local.geek_ui_port", "18086") or "18086").strip()
    if raw.isascii() and raw.isdigit() and 0 <= int(raw) <= 65535:
        return int(raw)
    return 18086


def hub_lan_state(st: dict | None = None) -> dict:
    """Return non-secret LAN, role, and port metadata for 1-RTT panel bootstrap."""
    state = st if isinstance(st, dict) else public_state()
    raw_role = _read_local_scalar("gw_role").lower()
    gw_role = raw_role if raw_role in ("primary", "secondary", "bind", "unbind", "none") else "secondary"
    return {
        "lan_ip": advertise_lan_ip(),
        "production_host": PROD_HOST,
        "luci_port": PORT,
        "geek_ui_port": _geek_ui_port(),
        "gw_role": gw_role,
        "live_primary_ip": _read_local_scalar("live-primary.ip"),
        "mesh_role": state.get("mesh_role") or "alone",
        "mesh_reason": state.get("mesh_reason") or "",
        "cap_detected": bool(state.get("cap_detected")),
        "join_gate": bool(state.get("join_gate")),
    }


def bootstrap_state() -> dict:
    """Return aggregated non-secret panel state for 1-RTT /identity bootstrap."""
    st = public_state()
    return {
        "ok": True,
        "identity": st,
        "state": st,
        "ble": ble_gateway_state(),
        "ha": ha_bridge_state(),
        "link": unihome_link_state(),
        "offline": offline_keys_state(),
        "hub_lan": hub_lan_state(st),
    }


IDENTITY_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Xiaomi Hub 管理 · 身份与蓝牙配置</title>
<style>
:root { color-scheme: light dark; --bg:#f3f5f9; --card:#fff; --text:#18202c; --muted:#556070; --line:#c9d1dc; --edge:#7a8595; --accent:#1457c8; --ink:#fff; --ok:#16692f; --ok-bg:#e7f6ec; --err:#b3261e; --err-bg:#fdecea; --warn:#6f3a00; --warn-bg:#fff3dc; --soft:#eef1f6; --track:#6f7a8b; --focus:#b54708; }
@media (prefers-color-scheme: dark) {
  :root { --bg:#0e1319; --card:#161c25; --text:#e8edf4; --muted:#9ba8ba; --line:#364152; --edge:#66758a; --accent:#7db0ff; --ink:#0a1626; --ok:#6fd696; --ok-bg:#12281b; --err:#ff9a8f; --err-bg:#321816; --warn:#f5cd84; --warn-bg:#2a2110; --soft:#1d2530; --track:#7d8a9d; --focus:#ffb454; }
}
*{box-sizing:border-box}
body{font:15px/1.5 -apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif;margin:0;background:var(--bg);color:var(--text);-webkit-text-size-adjust:100%}
.wrap{max-width:52rem;margin:0 auto;padding:0 16px 48px}
.top{position:sticky;top:0;z-index:20;display:grid;gap:8px;padding:10px 16px;margin:0 -16px 6px;background:var(--card);border-bottom:1px solid var(--line);box-shadow:0 2px 8px rgba(0,0,0,.05)}
.top-row,.top-acts,.top nav,.row,.switch-row{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.top-acts{margin-left:auto}
.brand{display:flex;align-items:center;gap:10px;font-size:1.1rem;font-weight:700;margin:0}
.brand small{display:block;font-size:12px;font-weight:400;color:var(--muted)}
.top nav a{color:var(--accent);font-size:12px;text-decoration:none;padding:3px 9px;border-radius:999px;border:1px solid var(--line);background:var(--soft)}
.top nav a:hover{border-color:var(--accent)}
svg{width:20px;height:20px;flex:none;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.brand svg{width:32px;height:32px;padding:6px;border-radius:10px;background:var(--accent);color:var(--ink)}
h1,h2{font-size:1.1rem;font-weight:650;margin:0 0 4px;display:flex;align-items:center;gap:8px}
h1 svg,h2 svg{color:var(--accent)}
p,label,legend{color:var(--text)}
code{font-size:.9em;padding:1px 5px;border-radius:4px;background:var(--soft);overflow-wrap:anywhere}
.hint{color:var(--muted);font-size:13px;margin:0 0 10px}
.card{margin-top:14px;padding:16px;border-radius:14px;border:1px solid var(--line);background:var(--card);box-shadow:0 1px 2px rgba(0,0,0,.04)}
.auth-bar{margin-top:14px;padding:14px 16px;border-radius:14px;border:2px solid var(--accent);background:var(--card)}
.auth-bar[hidden],#toast[hidden]{display:none}
.warn{font-size:13px;margin:4px 0 10px;padding:8px 12px;border-radius:8px;color:var(--warn);border:1px solid var(--warn);background:var(--warn-bg)}
.badge{display:inline-flex;align-items:center;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--line);background:var(--soft);color:var(--text)}
.badge.ok{color:var(--ok);background:var(--ok-bg);border-color:var(--ok)}
.badge.warn{color:var(--warn);background:var(--warn-bg);border-color:var(--warn)}
.badge.err{color:var(--err);background:var(--err-bg);border-color:var(--err)}
.tiles{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(10.5rem,1fr));margin-top:10px}
.tile{padding:10px 12px;border-radius:10px;border:1px solid var(--line);background:var(--soft);display:grid;gap:4px;align-content:start}
.tile b{font-size:12px;color:var(--muted);font-weight:600}
.guide summary,.adv summary{cursor:pointer;font-weight:600;font-size:14px;list-style:none;display:flex;align-items:center;justify-content:space-between;gap:8px}
.guide summary::after,.adv summary::after{content:"+";font-weight:700;color:var(--accent)}
.guide[open] summary::after,.adv[open] summary::after{content:"-"}
.guide-grid{margin-top:10px}
.path-card{padding:10px 12px;border-radius:10px;border:1px solid var(--line);background:var(--soft);font-size:13px}
.path-card h3{margin:0 0 6px;font-size:14px;color:var(--accent)}
.path-card ol{margin:0;padding-left:18px;display:grid;gap:4px}
.adv{border:1px solid var(--line);border-radius:10px;padding:10px 12px;background:var(--soft)}
.adv fieldset{border:0;padding:10px 0 0;background:transparent}
form{display:grid;gap:12px}
fieldset{display:grid;gap:10px;margin:0;padding:12px;min-width:0;border-radius:10px;border:1px solid var(--line);background:var(--soft)}
legend{font-size:13px;font-weight:650;padding:0 6px}
.field{display:grid;gap:4px;align-content:start;min-width:0;font-size:13px}
.field-hint{color:var(--muted);font-size:12px}
label{font-size:13px;font-weight:500}
input[type=text],input[type=password],input[type=number],select,textarea{font:inherit;font-size:max(1rem,1em);width:100%;min-height:40px;padding:7px 10px;border:1px solid var(--edge);border-radius:8px;background:var(--card);color:var(--text)}
.pw-wrap{position:relative;display:flex;align-items:center}
.pw-wrap input{padding-right:42px}
.pw-btn{position:absolute;right:4px;min-height:32px;min-width:34px;padding:2px 6px;border:0;background:transparent;color:var(--muted);font-size:14px}
textarea{resize:vertical;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
input::placeholder,textarea::placeholder{color:var(--muted);opacity:1}
input:hover,select:hover,textarea:hover{border-color:var(--text)}
:is(input,select,textarea,button,a,summary):focus-visible{outline:3px solid var(--focus);outline-offset:2px}
input:user-invalid{border-color:var(--err)}
input[type=checkbox]{width:18px;height:18px;margin:0;accent-color:var(--accent);cursor:pointer;flex:none}
input[switch]{appearance:none;-webkit-appearance:none;width:42px;height:24px;border-radius:12px;background:var(--track);position:relative;transition:background .15s}
input[switch]::before{content:"";position:absolute;top:3px;left:3px;width:18px;height:18px;border-radius:50%;background:#fff;transition:transform .15s}
input[switch]:checked{background:var(--accent)}
input[switch]:checked::before{transform:translateX(18px);background:var(--ink)}
.switch-row label,.check{font-size:14px;font-weight:500;cursor:pointer;display:flex;gap:10px;align-items:center}
.grid-2{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(14.5rem,1fr))}
.g3{grid-template-columns:repeat(auto-fit,minmax(10.5rem,1fr))}
.full{grid-column:1 / -1}
.grow{flex:1 1 14rem}
.end{align-self:end}
button{font:inherit;font-size:max(1rem,1em);font-weight:500;padding:7px 14px;min-height:40px;border-radius:8px;border:1px solid var(--edge);background:var(--card);color:var(--text);cursor:pointer}
button.sm{font-size:12px;min-height:30px;padding:4px 10px;border-radius:999px}
button:hover{border-color:var(--text)}
button.primary{background:var(--accent);color:var(--ink);border-color:var(--accent)}
button.primary:hover{filter:brightness(1.08)}
button.danger{color:var(--err);border-color:var(--err)}
button:disabled{opacity:.55;cursor:wait}
.status{margin:0;padding:8px 12px;border-radius:8px;border-left:4px solid var(--accent);background:var(--soft);color:var(--text);font-size:13px;overflow-wrap:anywhere}
.status:empty,.msg:empty,p.ok:empty,p.err:empty{padding:0;border:0}
.msg,p.ok,p.err{margin:0;padding:8px 12px;border-radius:8px;font-size:14px;overflow-wrap:anywhere}
p.ok{color:var(--ok);background:var(--ok-bg)}
p.err{color:var(--err);background:var(--err-bg)}
p.ok::before{content:"\\2713\\00a0"}
p.err::before{content:"\\26A0\\00a0"}
.toast{position:fixed;right:16px;bottom:16px;z-index:40;max-width:24rem;padding:10px 14px;border-radius:10px;border:1px solid var(--line);background:var(--card);color:var(--text);font-size:13px;box-shadow:0 6px 20px rgba(0,0,0,.18)}
.toast.ok{border-color:var(--ok);color:var(--ok);background:var(--ok-bg)}
.toast.err{border-color:var(--err);color:var(--err);background:var(--err-bg)}
@media (max-width:520px){.wrap{padding:0 12px 40px}.top{margin:0 -12px 4px;padding:10px 12px}.card,.auth-bar{padding:14px}.top-acts{margin-left:0}.row>button{flex:1 1 auto}}
@media (pointer:coarse){button,input[type=text],input[type=password],input[type=number]{min-height:44px}button.sm{min-height:34px}.pw-btn{min-height:38px}}
@media (prefers-reduced-motion:reduce){input[switch],input[switch]::before{transition:none}}
#sec-ble,#sec-mesh2,#sec-link,#sec-offline,#sec-ha{content-visibility:auto;contain-intrinsic-size:auto 320px}
@supports not (content-visibility:auto){#sec-ble,#sec-mesh2,#sec-link,#sec-offline,#sec-ha{contain:layout style paint}}
footer.hint{text-align:center;margin:16px 0 4px}
</style>
</head>
<body>
<div class="wrap">
<header class="top">
<div class="top-row">
<p class="brand"><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="2.5"/><path d="M12 3v6.5M12 14.5V21M3.5 8l6.3 3.6M14.2 12.4l6.3 3.6M20.5 8l-6.3 3.6M9.8 12.4L3.5 16"/></svg><span>Xiaomi Hub 管理<small>身份 · Mesh · 蓝牙网关 · HA</small></span></p>
<div class="top-acts">
<span id="hdr-role" class="badge warn">加载中</span>
<span id="hdr-auth" class="badge">未解锁</span>
<button type="button" id="logout-btn" class="sm" hidden>退出会话</button>
<button type="button" id="geek-btn" class="sm">打开极客版 (:18086)</button>
</div>
</div>
<nav aria-label="页面分区">
<a href="#sec-identity">身份</a><a href="#sec-mesh">Mesh</a><a href="#sec-ble">蓝牙网关</a><a href="#sec-mesh2">Mesh 2.0</a><a href="#sec-link">UniHome Link</a><a href="#sec-offline">离线模式</a><a href="#sec-ha">HA MQTT</a>
</nav>
</header>

<section class="card" id="health-strip" aria-labelledby="health-heading">
<div class="top-row"><h2 id="health-heading">运行总览</h2><div class="top-acts"><button type="button" id="diag-copy" class="sm">复制诊断摘要</button></div></div>
<div class="tiles">
<div class="tile"><b>中枢角色与主网关</b><span id="tile-role" class="badge warn">加载中</span><span class="field-hint" id="tile-role-sub"></span></div>
<div class="tile"><b>身份与云状态</b><span id="tile-id" class="badge warn">加载中</span><span class="field-hint" id="tile-id-sub"></span></div>
<div class="tile"><b>BLE / Mesh 设备与扫描源</b><span id="tile-ble" class="badge warn">加载中</span><span class="field-hint" id="tile-ble-sub"></span></div>
<div class="tile"><b>Home Assistant 联动</b><span id="tile-ha" class="badge warn">加载中</span><span class="field-hint" id="tile-ha-sub"></span></div>
</div>
</section>

<details class="card guide" id="guide-box">
<summary>快速部署向导（Path A 扫码/纯离线主中枢 vs Path B 闲置小米路由器主备容灾）</summary>
<div class="grid-2 guide-grid">
<div class="path-card"><h3>Path A：扫码 / 纯离线主中枢</h3><ol><li>无硬件主中枢时在 <a href="#sec-offline">离线模式</a> 开启纯离线与独立升主。</li><li>扫码一次性拉取密钥（用后即焚）或导入 JSON/BindKey。</li><li>在 <a href="#sec-ha">HA MQTT</a> 或 <a href="#sec-link">UniHome Link</a> 本地直连。</li></ol></div>
<div class="path-card"><h3>Path B：闲置小米路由器主备容灾</h3><ol><li>家有现网主中枢时在 <a href="#sec-identity">填写身份</a> 导入备用路由 DID/密钥。</li><li>蓝牙网关保持 <code>auto</code> 模式，主中枢在线时作从扫描源。</li><li>主中枢离线时自动升主接管，回归后自动交还。</li></ol></div>
</div>
</details>

<section class="auth-bar" id="auth-box" hidden aria-labelledby="auth-heading">
<h2 id="auth-heading">管理密码解锁</h2>
<p class="hint">跨网段保存配置需先用管理密码解锁当前标签页（默认见 hub.yaml <code>identity.default_admin_password</code>）。</p>
<form id="auth-form" method="POST" aria-labelledby="auth-heading">
<div class="row">
<div class="field grow"><label for="auth-pwd">管理密码</label><div class="pw-wrap"><input id="auth-pwd" name="admin_password" type="password" autocomplete="current-password" required><button type="button" class="pw-btn" id="pw-auth" data-pw="auth-pwd" aria-label="显示密码">👁</button></div></div>
<button class="primary end" type="submit" id="auth-btn">解锁</button>
</div>
<p id="auth-msg" class="msg" role="status" aria-live="polite"></p>
</form>
</section>

<section class="card" id="sec-identity" aria-labelledby="identity-heading">
<h1 id="identity-heading">填写身份</h1>
<p class="hint">写入 <code>identity/current</code> 供 <code>request_dinfo</code> 读取，密钥绝不在网页回显。</p>
<p class="warn">请填写独立备用路由器的身份，切勿填写正在服役的主路由 DID / 密钥。</p>
<form id="f" action="/api/save" method="POST" aria-labelledby="identity-heading">
<div class="grid-2">
<div class="field"><label for="id-did">DID</label><input id="id-did" name="did" type="text" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" placeholder="备用路由 DID"></div>
<div class="field"><label for="id-mac">WAN MAC</label><input id="id-mac" name="mac" type="text" autocorrect="off" autocapitalize="none" spellcheck="false" placeholder="aa:bb:cc:dd:ee:ff"></div>
<div class="field"><label for="id-model">型号</label><input id="id-model" name="model" type="text" value="xiaomi.router.rd08" autocorrect="off" autocapitalize="none" spellcheck="false"></div>
<div class="field"><label for="id-vendor">厂商</label><input id="id-vendor" name="vendor" type="text" value="xiaomi" autocorrect="off" autocapitalize="none" spellcheck="false"></div>
<div class="field full"><label for="id-source-host">来源主机</label><input id="id-source-host" name="source_host" type="text" autocorrect="off" autocapitalize="none" spellcheck="false" placeholder="备用路由 IP"></div>
</div>
<fieldset><legend>密钥与口令</legend>
<div class="grid-2">
<div class="field"><label for="id-miot-key">miot_key（出厂密钥）</label><div class="pw-wrap"><input id="id-miot-key" name="miot_key" type="password" autocomplete="new-password" aria-describedby="id-miot-key-hint"><button type="button" class="pw-btn" id="pw-key" data-pw="id-miot-key" aria-label="显示密码">👁</button></div><span id="id-miot-key-hint" class="field-hint">留空保持原值。</span></div>
<div class="field"><label for="id-token">token</label><div class="pw-wrap"><input id="id-token" name="token" type="password" autocomplete="new-password" aria-describedby="id-token-hint"><button type="button" class="pw-btn" id="pw-tok" data-pw="id-token" aria-label="显示密码">👁</button></div><span id="id-token-hint" class="field-hint">留空保持原值。</span></div>
<div class="field full"><label for="id-luci-pwd">管理密码</label><div class="pw-wrap"><input id="id-luci-pwd" name="luci_password" type="password" autocomplete="new-password" aria-describedby="id-luci-pwd-hint"><button type="button" class="pw-btn" id="pw-luci" data-pw="id-luci-pwd" aria-label="显示密码">👁</button></div><span id="id-luci-pwd-hint" class="field-hint">留空保持原值；默认见 hub.yaml <code>identity.default_admin_password</code>。</span></div>
</div></fieldset>
<div class="row"><label class="check" for="id-bound"><input id="id-bound" name="bound" type="checkbox"> 已绑定米家</label></div>
<p class="status" id="flags"></p>
<fieldset id="sec-mesh"><legend>Mesh 角色</legend><p class="status" id="mesh-flags"></p><div class="row"><button type="button" id="mesh-reset" class="danger">重置 Mesh</button></div></fieldset>
<div class="row"><button class="primary" type="submit" id="id-save">写入 identity/current</button><button type="button" id="reload">重新载入</button><button type="button" id="show-auth">管理解锁</button></div>
<p id="msg" class="msg" role="status" aria-live="polite"></p>
</form>
</section>

<section class="card" id="sec-ble" aria-labelledby="ble-heading">
<h2 id="ble-heading">蓝牙网关与 BLE Mesh 1.0 / 2.0</h2>
<p class="hint">保存后热生效（<code>data/local/ble-gateway.json</code>）。普通蓝牙默认开启，Mesh 代理默认关闭。</p>
<form id="ble-form" action="/api/ble-gateway" method="POST" aria-labelledby="ble-heading">
<div class="switch-row"><input id="ble-enabled" name="enabled" type="checkbox" switch checked><label for="ble-enabled">启用普通蓝牙广播网关（MiBeacon 传感器补盲，默认开启）</label></div>
<fieldset><legend>运行角色与分布式蓝牙源（本机蓝牙 + ESP32 代理池）</legend>
<div class="field"><label for="ble-gw-mode">运行模式（中枢从网关 / 平行直连）</label><select id="ble-gw-mode" name="gateway_mode" aria-describedby="ble-gw-mode-hint"><option value="auto">自动协同（检测到小米中枢即作从网关，离线自动切平行直连）</option><option value="central_slave">强制中枢从网关（由主中枢统一调度上报）</option><option value="parallel">强制平行直连（直接服务 HA / UniHome）</option></select><span id="ble-gw-mode-hint" class="field-hint">auto 连上主中枢 :18883 时同步本机与 ESP32 事件；离线交由本地直控。</span></div>
<div class="switch-row"><input id="ble-local-en" name="local_ble_enabled" type="checkbox" switch checked><label for="ble-local-en">使用本机 / 盒子自带蓝牙</label></div>
<div class="switch-row"><input id="esp-enabled" name="esphome_enabled" type="checkbox" switch checked><label for="esp-enabled">接入 ESPHome ESP32 蓝牙代理池</label></div>
<div class="field"><label for="esp-proxies">ESP32 蓝牙代理列表（每行：host[:port][,noise_psk[,名称]]）</label><textarea id="esp-proxies" name="esphome_proxies_text" rows="3" maxlength="4096" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" aria-describedby="esp-proxies-hint" placeholder="10.0.0.51:6053,base64psk==,客厅探头"></textarea><span id="esp-proxies-hint" class="field-hint">留空 PSK 明文连接，已存 PSK 显示 ***（留 *** 不变）。</span></div>
</fieldset>
<details class="adv" id="ble-adv"><summary>高级射频与轮询参数（RSSI / 心跳 / 离线超时）</summary>
<fieldset><div class="grid-2 g3">
<div class="field"><label for="ble-rssi">最小信号阈值 RSSI (dBm)</label><input id="ble-rssi" name="rssi_min" type="number" inputmode="numeric" min="-120" max="-30" step="1" value="-95" aria-describedby="ble-rssi-hint" required><span id="ble-rssi-hint" class="field-hint">-120 ~ -30，默认 -95</span></div>
<div class="field"><label for="ble-ka">心跳间隔 (秒)</label><input id="ble-ka" name="keepalive_s" type="number" inputmode="numeric" min="30" max="600" step="1" value="60" aria-describedby="ble-ka-hint" required><span id="ble-ka-hint" class="field-hint">30 ~ 600，默认 60</span></div>
<div class="field"><label for="ble-off">离线超时 (秒)</label><input id="ble-off" name="offline_s" type="number" inputmode="numeric" min="300" max="7200" step="1" value="7200" aria-describedby="ble-off-hint" required><span id="ble-off-hint" class="field-hint">300 ~ 7200，默认 7200</span></div>
</div></fieldset>
</details>
<div id="sec-mesh2" class="switch-row"><input id="mesh-enabled" name="mesh_enabled" type="checkbox" switch><label for="mesh-enabled">启用 BLE Mesh 1.0 / 2.0 代理通道（GATT Proxy 0x1828，默认关闭）</label></div>
<p class="warn">默认关闭。按 <code>k3(NetKey)</code> 校验本家网络并长连代理节点控制子设备。已有硬件小米中枢时建议保持关闭。</p>
<details class="adv" id="mesh-adv"><summary>高级 Mesh 代理与代配网参数（RSSI / 重连 / 过滤 / 0xFE95 入网）</summary>
<fieldset><div class="grid-2">
<div class="field"><label for="mesh-rssi">代理最小信号 RSSI (dBm)</label><input id="mesh-rssi" name="mesh_proxy_rssi_min" type="number" inputmode="numeric" min="-110" max="-30" step="1" value="-85" aria-describedby="mesh-rssi-hint" required><span id="mesh-rssi-hint" class="field-hint">-110 ~ -30，默认 -85</span></div>
<div class="field"><label for="mesh-reconn">重连间隔 (秒)</label><input id="mesh-reconn" name="mesh_reconnect_s" type="number" inputmode="numeric" min="10" max="300" step="1" value="30" aria-describedby="mesh-reconn-hint" required><span id="mesh-reconn-hint" class="field-hint">10 ~ 300，默认 30</span></div>
</div>
<div class="field"><label for="mesh-filter">指定代理节点过滤（可选）</label><input id="mesh-filter" name="mesh_proxy_filter" type="text" maxlength="64" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" aria-describedby="mesh-filter-hint" placeholder="留空自动选择最强 0x1828 代理"><span id="mesh-filter-hint" class="field-hint">名称或标识子串，最多 64 字符。</span></div>
<div class="switch-row"><input id="mesh-prov-enabled" name="mesh_prov_enabled" type="checkbox" switch><label for="mesh-prov-enabled">允许代理新 Mesh 设备入网（0xFE95 GATT 安全配网）</label></div>
</fieldset>
</details>
<p class="status" id="ble-status" role="status" aria-live="polite"></p>
<p class="status" id="mesh-status" role="status" aria-live="polite"></p>
<div class="row"><button class="primary" type="submit" id="ble-save">保存蓝牙配置</button><button type="button" id="ble-reload">刷新蓝牙状态</button></div>
<p id="ble-msg" class="msg" role="status" aria-live="polite"></p>
</form>
</section>

<section class="card" id="sec-link" aria-labelledby="link-heading">
<h2 id="link-heading">UniHome Link 本地直连（link-tcp / Unix Socket）</h2>
<p class="hint">原生二进制长连接（v1），供 UniHome / HA 免 Broker 亚毫秒级同步 BLE / Mesh 2.0 设备。</p>
<form id="link-form" action="/api/unihome-link" method="POST" aria-labelledby="link-heading">
<div class="switch-row"><input id="link-enabled" name="enabled" type="checkbox" switch><label for="link-enabled">启用 UniHome Link 服务（TCP 18089 / Unix Socket）</label></div>
<fieldset><legend>监听与传输参数</legend>
<div class="grid-2">
<div class="field"><label for="link-host">TCP 监听地址</label><input id="link-host" name="host" type="text" maxlength="253" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" aria-describedby="link-host-hint" placeholder="0.0.0.0 或 127.0.0.1"><span id="link-host-hint" class="field-hint">容器推荐 <code>0.0.0.0</code>；宿主机可用 <code>127.0.0.1</code>。</span></div>
<div class="field"><label for="link-port">TCP 端口</label><input id="link-port" name="tcp_port" type="number" inputmode="numeric" min="0" max="65535" step="1" value="18089" aria-describedby="link-port-hint" required><span id="link-port-hint" class="field-hint">默认 18089，填 0 关闭 TCP。</span></div>
<div class="field"><label for="link-sock">Unix Socket 路径（可选）</label><input id="link-sock" name="socket_path" type="text" maxlength="103" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" aria-describedby="link-sock-hint" placeholder="/tmp/xiaomihub/link.sock"><span id="link-sock-hint" class="field-hint">留空关闭 Unix Socket。</span></div>
<div class="field"><label for="link-key">共享密钥（留空保持原值）</label><div class="pw-wrap"><input id="link-key" name="key" type="password" maxlength="256" autocomplete="new-password" aria-describedby="link-key-hint"><button type="button" class="pw-btn" id="pw-link" data-pw="link-key" aria-label="显示密码">👁</button></div><span id="link-key-hint" class="field-hint">HMAC-SHA256 认证密钥，0600 保存。</span></div>
</div>
<div class="switch-row"><input id="link-unix-auth" name="require_auth_on_unix" type="checkbox" switch><label for="link-unix-auth">Unix Socket 同样要求共享密钥认证</label></div>
<div class="switch-row"><input id="link-clear-key" name="clear_key" type="checkbox"><label for="link-clear-key">保存时清除共享密钥（恢复无密钥模式）</label></div>
</fieldset>
<p class="status" id="link-status" role="status" aria-live="polite"></p>
<div class="row"><button class="primary" type="submit" id="link-save">保存 Link 配置</button><button type="button" id="link-reload">刷新 Link 状态</button></div>
<p id="link-msg" class="msg" role="status" aria-live="polite"></p>
</form>
</section>

<section class="card" id="sec-ha" aria-labelledby="ha-heading">
<h2 id="ha-heading">Home Assistant 本地直连（MQTT 自动发现）</h2>
<p class="hint">将本机蓝牙/开关事件推送到 HA（Auto-Discovery 与 Mesh 2.0 控制），默认关闭。</p>
<form id="ha-form" action="/api/ha-bridge" method="POST" aria-labelledby="ha-heading">
<div class="switch-row"><input id="ha-enabled" name="enabled" type="checkbox" switch><label for="ha-enabled">启用 Home Assistant MQTT 自动发现与本地直控桥接</label></div>
<fieldset><legend>MQTT Broker 连接参数</legend>
<div class="grid-2">
<div class="field"><label for="ha-host">Broker 地址</label><input id="ha-host" name="host" type="text" maxlength="253" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" aria-describedby="ha-host-hint" placeholder="192.168.1.10 或 core-mosquitto"><span id="ha-host-hint" class="field-hint">Mosquitto IP 或主机名。</span></div>
<div class="field"><label for="ha-port">端口</label><input id="ha-port" name="port" type="number" inputmode="numeric" min="1" max="65535" step="1" value="1883" aria-describedby="ha-port-hint" required><span id="ha-port-hint" class="field-hint">默认 1883（TLS 8883）。</span></div>
<div class="field"><label for="ha-user">用户名（可选）</label><input id="ha-user" name="username" type="text" maxlength="128" autocomplete="username" autocorrect="off" autocapitalize="none" spellcheck="false"></div>
<div class="field"><label for="ha-pass">密码（留空保持原值）</label><div class="pw-wrap"><input id="ha-pass" name="password" type="password" maxlength="256" autocomplete="new-password" aria-describedby="ha-pass-hint"><button type="button" class="pw-btn" id="pw-ha" data-pw="ha-pass" aria-label="显示密码">👁</button></div><span id="ha-pass-hint" class="field-hint">0600 本地保存，绝不回显。</span></div>
</div>
<div class="switch-row"><input id="ha-tls" name="tls" type="checkbox" switch><label for="ha-tls">启用 TLS 加密连接</label></div>
</fieldset>
<fieldset><legend>自动发现与控制主题前缀</legend>
<div class="grid-2">
<div class="field"><label for="ha-disc">HA Discovery 前缀</label><input id="ha-disc" name="discovery_prefix" type="text" maxlength="64" value="homeassistant" pattern="[A-Za-z0-9_-]{1,64}" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" required></div>
<div class="field"><label for="ha-topic">状态与 Mesh 控制前缀</label><input id="ha-topic" name="topic_prefix" type="text" maxlength="64" value="xiaomihub" pattern="[A-Za-z0-9_-]{1,64}" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" required></div>
</div></fieldset>
<p class="status" id="ha-status" role="status" aria-live="polite"></p>
<div class="row"><button class="primary" type="submit" id="ha-save">保存 HA 桥接配置</button><button type="button" id="ha-reload">刷新 HA 状态</button></div>
<p id="ha-msg" class="msg" role="status" aria-live="polite"></p>
</form>
</section>

<section class="card" id="sec-offline" aria-labelledby="off-heading">
<h2 id="off-heading">离线模式与本地密钥</h2>
<p class="hint">支持扫码一次性拉取密钥（用后即焚）、离线导入 JSON / ESPHome YAML 与极客版免码登录。</p>
<form id="off-form" action="/api/offline-keys" method="POST" aria-labelledby="off-heading">
<div class="switch-row"><input id="off-mode" name="offline_mode" type="checkbox" switch><label for="off-mode">纯本地离线模式（停止 miio_client 与云端上报）</label></div>
<div class="switch-row"><input id="off-promote" name="offline_standalone_primary" type="checkbox" switch><label for="off-promote">离线独立升主（本地自签证书并拉起自动化与极客版）</label></div>
<div class="switch-row"><input id="off-geek-auto" name="geek_auto_login" type="checkbox" switch><label for="off-geek-auto">极客版免输 6 位连接码自动登录</label></div>
<fieldset><legend>扫码拉取账号密钥（用后即焚）</legend>
<div class="row">
<div class="field"><label for="off-region">区域（cn / de / us / sg）</label><input id="off-region" name="region" type="text" maxlength="8" value="cn" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false"></div>
<button type="button" id="off-qr-btn" class="end">扫码获取蓝牙/Mesh密钥</button>
<button type="button" id="off-passcode-btn" class="end">获取极客版本地连接码</button>
<button type="button" id="off-ota-btn" class="end">应用本地固件包更新</button>
</div>
<div id="off-qr-box" hidden><canvas id="off-qr-canvas" width="196" height="196"></canvas></div>
</fieldset>
<fieldset><legend>手动 / 离线导入密钥包</legend>
<div class="grid-2">
<div class="field"><label for="off-netkey">Mesh NetKey（32 位 hex）</label><div class="pw-wrap"><input id="off-netkey" name="net_key" type="password" maxlength="32" autocomplete="new-password"><button type="button" class="pw-btn" id="pw-net" data-pw="off-netkey" aria-label="显示密码">👁</button></div></div>
<div class="field"><label for="off-appkey">Mesh AppKey（32 位 hex）</label><div class="pw-wrap"><input id="off-appkey" name="app_key" type="password" maxlength="32" autocomplete="new-password"><button type="button" class="pw-btn" id="pw-app" data-pw="off-appkey" aria-label="显示密码">👁</button></div></div>
<div class="field"><label for="off-iv">IV Index（默认 00000000）</label><input id="off-iv" name="iv_index" type="text" maxlength="10" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false"></div>
<div class="field"><label for="off-uni">本地控制单播地址（1–32767）</label><input id="off-uni" name="uni_address" type="number" inputmode="numeric" min="1" max="32767" step="1" value="1"></div>
<div class="field full"><label for="off-json">批量导入 JSON / ESPHome bindkey（0600 保存，绝不回显）</label><input id="off-json" name="import_json" type="text" maxlength="524288" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false"></div>
</div>
<label class="check" for="off-clear"><input id="off-clear" name="clear_keys" type="checkbox"> 保存时清空已导入的本地离线密钥包</label>
</fieldset>
<p class="status" id="off-status" role="status" aria-live="polite"></p>
<div class="row"><button class="primary" type="submit" id="off-save">保存离线设置并应用密钥</button><button type="button" id="off-reload">刷新离线状态</button></div>
<p id="off-msg" class="msg" role="status" aria-live="polite"></p>
</form>
</section>
<footer class="hint">&copy; 2026 elvin-li &middot; 源码公开・仅限个人非商用原样自用，未经书面许可严禁任何商业用途与代码修改（详见 LICENSE）</footer>
</div>
<div id="toast" class="toast" role="status" aria-live="polite" hidden></div>

<script>
const _dom=Object.create(null);
const $=(n)=>_dom[n]||(_dom[n]=document.querySelector(n));
const on=(s,e,f)=>$(s).addEventListener(e,f);
const XQ_KEY='a2ffa5c9be07488bbb04a3a47d3c5f6a';
const _rt={};
const _snap={st:null,ble:null,ha:null,link:null,off:null,lan:null};
let stok='';
try{stok=sessionStorage.getItem('xh_stok')||'';}catch(_){}

function apiUrl(path) {
  return stok ? '/;stok=' + encodeURIComponent(stok) + path : path;
}

function sched(k,fn,ms){clearTimeout(_rt[k]);_rt[k]=setTimeout(()=>fn().catch(()=>{}),ms);}

// Pure-JS SHA-256 (FIPS 180-4) so login works on plain HTTP LAN origins where crypto.subtle is absent.
function sha256Hex(str) {
  const bytes = new TextEncoder().encode(str);
  const K = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ];
  const H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const bitLen = bytes.length * 8;
  const padLen = ((bytes.length + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(padLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  dv.setUint32(padLen - 4, bitLen >>> 0, false);
  const W = new Uint32Array(64);
  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((W[i-15]>>>7)|(W[i-15]<<25)) ^ ((W[i-15]>>>18)|(W[i-15]<<14)) ^ (W[i-15]>>>3);
      const s1 = ((W[i-2]>>>17)|(W[i-2]<<15)) ^ ((W[i-2]>>>19)|(W[i-2]<<13)) ^ (W[i-2]>>>10);
      W[i] = (W[i-16] + s0 + W[i-7] + s1) >>> 0;
    }
    let [a,b,c,d,e,f,g,h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e>>>6)|(e<<26)) ^ ((e>>>11)|(e<<21)) ^ ((e>>>25)|(e<<7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
      const S0 = ((a>>>2)|(a<<30)) ^ ((a>>>13)|(a<<19)) ^ ((a>>>22)|(a<<10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0]=(H[0]+a)>>>0; H[1]=(H[1]+b)>>>0; H[2]=(H[2]+c)>>>0; H[3]=(H[3]+d)>>>0;
    H[4]=(H[4]+e)>>>0; H[5]=(H[5]+f)>>>0; H[6]=(H[6]+g)>>>0; H[7]=(H[7]+h)>>>0;
  }
  return H.map((v) => v.toString(16).padStart(8, '0')).join('');
}

let _tt=0;
function toast(t,c){const el=$('#toast');el.className='toast'+(c?' '+c:'');el.textContent=t;el.hidden=false;clearTimeout(_tt);_tt=setTimeout(()=>{el.hidden=true;},2600);}
function setMsg(s,t,c){const el=$(s);el.className=c||'';el.textContent=t;}
function setBadge(el,t,k){el.className='badge'+(k?' '+k:'');el.textContent=t;}
function syncAuth(){const p=$('#hdr-auth'),o=$('#logout-btn');setBadge(p,stok?'会话已解锁':'只读/需解锁',stok?'ok':'warn');o.hidden=!stok;}
function promptAuth(r){stok='';try{sessionStorage.removeItem('xh_stok');}catch(_){}syncAuth();$('#auth-box').hidden=false;setMsg('#auth-msg',r||'请先输入管理密码解锁。','err');$('#auth-pwd').focus();}

function renderOverview(){
  const s=_snap.st,b=_snap.ble,h=_snap.ha,l=_snap.link,o=_snap.off,n=_snap.lan;
  if(n||s){
    const pri=(n&&n.gw_role)==='primary';
    const rt=pri?'主中枢 (Primary)':'备中枢 (Secondary)';
    setBadge($('#hdr-role'),rt,pri?'ok':'warn');
    setBadge($('#tile-role'),rt,pri?'ok':'warn');
    $('#tile-role-sub').textContent='Mesh:'+((s&&s.mesh_role)||'alone')+' · 主:'+((n&&(n.live_primary_ip||n.production_host))||'-')+(n&&n.lan_ip?' · 本机:'+n.lan_ip:'');
    if(n&&n.geek_ui_port>0)$('#geek-btn').textContent='打开极客版 (:'+n.geek_ui_port+')';
  }
  if(s||o){
    const om=!!(o&&o.offline_mode),hd=!!(s&&s.did);
    setBadge($('#tile-id'),om?'纯离线模式':(hd?(s.bound?'已绑定备用身份':'已存身份(未绑定)'):'未导入身份'),om||hd?'ok':'warn');
    $('#tile-id-sub').textContent='密钥:'+(s&&s.has_key?'有':'无')+' · Mesh密钥:'+(o&&o.has_mesh_keys?'就绪':'无')+' · BLE:'+((o&&o.ble_key_count)||0);
  }
  if(b){
    const st=b.status||{};
    setBadge($('#tile-ble'),b.enabled?(st.running?'蓝牙运行中':'蓝牙启动中'):'蓝牙已关闭',b.enabled?(st.running?'ok':'warn'):'err');
    $('#tile-ble-sub').textContent='授权 '+(st.authed_count||0)+' · Mesh '+(st.mesh_dev_count||0)+' · ESP32 '+(st.esphome_connected||0)+'/'+(st.esphome_configured||0);
  }
  if(h||l){
    const hs=(h&&h.status)||{},ls=(l&&l.status)||{},ho=!!(h&&h.enabled),lo=!!(l&&l.enabled),ok=(ho&&hs.connected)||(lo&&ls.running);
    setBadge($('#tile-ha'),ok?'HA / Link 就绪':((ho||lo)?'连接中/待机':'未启用'),ok?'ok':((ho||lo)?'warn':''));
    $('#tile-ha-sub').textContent='MQTT:'+(ho?(hs.connected?'已连':'重连'):'关')+' · Link:'+(lo?(ls.running?'运行':'待机'):'关');
  }
}

function applyState(s){
  _snap.st=s;
  for(const k of ['did','model','vendor','mac','source_host'])$('[name='+k+']').value=s[k]||'';
  $('[name=bound]').checked=!!s.bound;
  for(const k of ['miot_key','token','luci_password'])$('[name='+k+']').value='';
  $('#flags').textContent='密钥:'+(s.has_key?'已存':'无')+' · token:'+(s.has_token?'已存':'无')+' · 管理密码:'+(s.has_luci_password?'已存':'无')+' · 生产主路由默认拒绝';
  $('#mesh-flags').textContent='Mesh '+(s.mesh_role||'')+' · '+(s.mesh_reason||'')+' · CAP '+(s.cap_detected?'detected':'no')+' · gate '+(s.join_gate?'on':'off');
  renderOverview();
}

function renderBleStatus(b){
  _snap.ble=b;
  const st=b.status||{};
  const ml=st.gateway_mode_effective==='central_slave'?('中枢从网关'+(st.central_bt_connected?'(已连主)':'(待主)')):'平行直连';
  const ep=(st.esphome_configured||0)>0?' · ESP32 '+(st.esphome_connected||0)+'/'+st.esphome_configured+((st.esphome_conflict||0)>0?'[冲突'+st.esphome_conflict+']':'')+((st.esphome_adv_tx||0)>0?'[TX '+st.esphome_adv_tx+']':''):'';
  const bt=b.enabled?'蓝牙:'+(st.running?(st.connected?'运行(已连OT)':(st.offline_mode?'运行(纯离线)':'运行(待OT)')):'启动中')+' · '+ml+' · 授权'+(st.authed_count||0)+' · 事件'+(st.events_sent||0)+' · 心跳'+(st.keepalives_sent||0)+' · 扫描'+(st.scanner_active?'在线('+(st.scanner_frames_tx||0)+'帧)':(st.bleak_available===false?'无bleak':'待机'))+ep:'蓝牙:已关闭';
  $('#ble-status').textContent=bt+(st.scanner_error?' · '+st.scanner_error:'');
  let mt='BLE Mesh:已关闭';
  if((st.mesh_unprov_count||0)>0&&!b.mesh_enabled)mt+=' · 待入网'+st.mesh_unprov_count;
  if(b.mesh_enabled){
    mt='BLE Mesh:开启 · '+(st.mesh_keys_ready?'密钥就绪':(st.offline_mode?'待导密钥':'待云密钥'))+' · '+(st.mesh_proxy_connected?'GATT已连('+(st.mesh_proxy_rssi||0)+'dBm)':'未连(候选'+(st.mesh_proxy_count||0)+')')+' · 设备'+(st.mesh_dev_count||0)+' · 待入网'+(st.mesh_unprov_count||0)+' · 控'+(st.mesh_cmds_sent||0)+'/报'+(st.mesh_events_sent||0)+' · 包'+(st.mesh_rx_pdus||0)+'/'+(st.mesh_tx_pdus||0)+(b.mesh_prov_enabled?' · 代配网('+(st.mesh_prov_count||0)+','+(st.mesh_prov_stage||'idle')+')':'');
    if(st.mesh_error)mt+=' · '+st.mesh_error;
    if(st.mesh_prov_error)mt+=' · 配网:'+st.mesh_prov_error;
  }
  $('#mesh-status').textContent=mt;
  renderOverview();
}

function applyBle(b){
  $('#ble-enabled').checked=!!b.enabled;$('#ble-gw-mode').value=b.gateway_mode||'auto';
  $('#ble-local-en').checked=b.local_ble_enabled!==false;$('#esp-enabled').checked=b.esphome_enabled!==false;
  $('#esp-proxies').value=b.esphome_proxies_text||'';$('#ble-rssi').value=b.rssi_min??-95;$('#ble-ka').value=b.keepalive_s??60;$('#ble-off').value=b.offline_s??7200;
  $('#mesh-enabled').checked=!!b.mesh_enabled;$('#mesh-prov-enabled').checked=!!b.mesh_prov_enabled;
  $('#mesh-rssi').value=b.mesh_proxy_rssi_min??-85;$('#mesh-reconn').value=b.mesh_reconnect_s??30;$('#mesh-filter').value=b.mesh_proxy_filter||'';
  syncSwitchAria();renderBleStatus(b);
}

function renderHaStatus(h){
  _snap.ha=h;const st=h.status||{};
  let line=h.enabled?'HA:'+(st.connected?'已连':'重连')+' '+(h.host||'')+':'+(h.port||1883)+' · 实体'+(st.entities_discovered||0)+' · 推送'+(st.published||0)+' · 控制'+(st.commands_rx||0)+' · 密:'+(h.has_password?'有':'无'):'HA:已关闭 · 密:'+(h.has_password?'有':'无');
  if(h.enabled&&st.error)line+=' · '+st.error;
  $('#ha-status').textContent=line;renderOverview();
}

function applyHa(h){
  $('#ha-enabled').checked=!!h.enabled;$('#ha-host').value=h.host||'';$('#ha-port').value=h.port??1883;$('#ha-user').value=h.username||'';
  $('#ha-pass').value='';$('#ha-tls').checked=!!h.tls;$('#ha-disc').value=h.discovery_prefix||'homeassistant';$('#ha-topic').value=h.topic_prefix||'xiaomihub';
  syncSwitchAria();renderHaStatus(h);
}

function renderLinkStatus(l){
  _snap.link=l;const st=l.status||{};
  let line='状态:'+(l.enabled?(st.running?'运行中':'待启动'):'已关闭')+' · 客户端:'+(st.clients??0)+' · 设备:'+(st.devices??0)+' · 控制:'+(st.commands_rx??0)+' · 帧:'+(st.frames_tx??0)+' · 密:'+(l.has_key?'有':'无');
  if(st.error)line+=' · '+st.error;
  $('#link-status').textContent=line;renderOverview();
}

function applyLink(l){
  $('#link-enabled').checked=!!l.enabled;$('#link-host').value=l.host||'';$('#link-port').value=l.tcp_port??18089;$('#link-sock').value=l.socket_path||'';
  $('#link-key').value='';$('#link-clear-key').checked=false;$('#link-unix-auth').checked=!!l.require_auth_on_unix;
  syncSwitchAria();renderLinkStatus(l);
}

function renderOff(j){
  _snap.off=j;
  $('#off-mode').checked=!!j.offline_mode;$('#off-promote').checked=!!j.offline_standalone_primary;$('#off-geek-auto').checked=!!j.geek_auto_login;
  syncSwitchAria();
  $('#off-status').textContent='离线:'+(j.offline_mode?'开':'关')+' · 升主:'+(j.offline_standalone_primary?'开':'关')+' · 免码:'+(j.geek_auto_login?'开':'关')+' · Mesh密:'+(j.has_mesh_keys?(j.mesh_keys_source||'local'):'无')+' · BLE'+(j.ble_key_count||0)+' · Mesh'+(j.mesh_dev_count||0)+' · 规则'+(j.mesh_rule_count||0)+' · 目录'+(j.catalog_count||0)+' · db:'+(j.db_present?'有':'无')+' · 缓存:'+(j.geek_cached_count||0)+' · 固件:'+(j.pack_version||'无')+(j.ota_staged?'(待更新)':'');
  renderOverview();
}

async function load(){applyState(await(await fetch('/api/state')).json());}
async function loadBle(){applyBle(await(await fetch('/api/ble-gateway')).json());}
async function loadHa(){applyHa(await(await fetch('/api/ha-bridge')).json());}
async function loadLink(){applyLink(await(await fetch('/api/unihome-link')).json());}
async function loadOff(){renderOff(await(await fetch('/api/offline-keys')).json());}
async function loadBootstrap(){
  const j=await(await fetch('/api/bootstrap')).json();
  if(j.hub_lan)_snap.lan=j.hub_lan;
  if(j.identity)applyState(j.identity);
  if(j.ble)applyBle(j.ble);
  if(j.ha)applyHa(j.ha);
  if(j.link)applyLink(j.link);
  if(j.offline)renderOff(j.offline);
}

async function postJson(path,body,msgSel,btnSel,waitTxt,authTxt,okTxt,onOk){
  const btn=$(btnSel);btn.disabled=true;setMsg(msgSel,waitTxt,'');
  try{
    const o=body===null?{method:'POST'}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)};
    const r=await fetch(apiUrl(path),o);const j=await r.json();
    if(j.code===401){setMsg(msgSel,'需要管理密码解锁。','err');promptAuth(authTxt);return;}
    const ok=r.ok&&!j.error&&j.code!==403&&j.code!==503;
    const m=ok?(typeof okTxt==='function'?okTxt(j):okTxt):(j.error||j.msg||'失败');
    setMsg(msgSel,m,ok?'ok':'err');toast(m,ok?'ok':'err');
    if(ok&&onOk)onOk(j);
  }catch(e){setMsg(msgSel,String(e),'err');toast(String(e),'err');}finally{btn.disabled=false;}
}

const _sp=!('switch' in HTMLInputElement.prototype);
function syncSwitchAria(){if(_sp)document.querySelectorAll('input[type="checkbox"][switch]').forEach((e)=>e.setAttribute('aria-checked',e.checked?'true':'false'));}
if(_sp){document.querySelectorAll('input[type="checkbox"][switch]').forEach((e)=>{e.setAttribute('role','switch');e.addEventListener('change',()=>e.setAttribute('aria-checked',e.checked?'true':'false'));});syncSwitchAria();}

document.addEventListener('click',(ev)=>{const b=ev.target.closest('.pw-btn');if(!b)return;const i=document.getElementById(b.getAttribute('data-pw'));if(!i)return;const s=i.type==='password';i.type=s?'text':'password';b.textContent=s?'🙈':'👁';});
document.addEventListener('invalid',(ev)=>{const d=ev.target&&ev.target.closest&&ev.target.closest('details');if(d)d.open=true;},true);

async function copyText(t){
  if(navigator.clipboard&&window.isSecureContext){await navigator.clipboard.writeText(t);return;}
  const a=document.createElement('textarea');a.value=t;a.style.position='fixed';a.style.opacity='0';document.body.appendChild(a);a.select();
  const ok=document.execCommand('copy');document.body.removeChild(a);if(!ok)throw new Error('剪贴板写入被拒绝');
}

on('#diag-copy','click',()=>{
  const s=_snap.st||{},b=_snap.ble||{},bs=b.status||{},h=_snap.ha||{},hs=h.status||{},l=_snap.link||{},ls=l.status||{},o=_snap.off||{},n=_snap.lan||{};
  const txt=[
    'Xiaomi Hub Diagnostic Summary (sanitized)',
    'gw='+(n.gw_role||'-')+' mesh='+(s.mesh_role||'-')+' ip='+(n.lan_ip||'-')+' pri='+(n.live_primary_ip||n.production_host||'-'),
    'id='+(!!s.did)+' bound='+(!!s.bound)+' key='+(!!s.has_key)+' tok='+(!!s.has_token)+' pw='+(!!s.has_luci_password),
    'ble='+(!!b.enabled)+' run='+(!!bs.running)+' mode='+(bs.gateway_mode_effective||b.gateway_mode||'-')+' auth='+(bs.authed_count||0)+' esp='+(bs.esphome_connected||0)+'/'+(bs.esphome_configured||0),
    'mesh2='+(!!b.mesh_enabled)+' devs='+(bs.mesh_dev_count||0)+' proxy='+(!!bs.mesh_proxy_connected),
    'ha='+(!!h.enabled)+' ha_conn='+(!!hs.connected)+' link='+(!!l.enabled)+' link_run='+(!!ls.running),
    'offline='+(!!o.offline_mode)+' pri='+(!!o.offline_standalone_primary)+' mkeys='+(!!o.has_mesh_keys)+' bkeys='+(o.ble_key_count||0)+' pack='+(o.pack_version||'-'),
  ].join('\\n');
  copyText(txt).then(()=>toast('已复制脱敏诊断摘要','ok'),(e)=>toast('复制失败: '+e,'err'));
});

on('#logout-btn','click',()=>{stok='';try{sessionStorage.removeItem('xh_stok');}catch(_){}syncAuth();toast('已退出管理会话','ok');});
on('#geek-btn','click',()=>{const p=(_snap.lan&&_snap.lan.geek_ui_port>0)?_snap.lan.geek_ui_port:18086;window.open(location.protocol+'//'+location.hostname+':'+p+'/','_blank','noopener');});
on('#show-auth','click',()=>{$('#auth-box').hidden=!$('#auth-box').hidden;if(!$('#auth-box').hidden)$('#auth-pwd').focus();});

on('#auth-form','submit',async(ev)=>{
  ev.preventDefault();const btn=$('#auth-btn'),pwd=$('#auth-pwd').value;if(!pwd)return;
  btn.disabled=true;setMsg('#auth-msg','验证中…','');
  try{
    const nonce='0_'+Math.floor(Date.now()/1000)+'_'+Math.floor(Math.random()*1000000),hash=sha256Hex(nonce+sha256Hex(pwd+XQ_KEY));
    const r=await fetch('/cgi-bin/luci/api/xqsystem/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'admin',nonce,password:hash})});
    const j=await r.json();
    if(r.ok&&j.code===0&&j.token){stok=j.token;try{sessionStorage.setItem('xh_stok',stok);}catch(_){}$('#auth-pwd').value='';setMsg('#auth-msg','已解锁。','ok');$('#auth-box').hidden=true;syncAuth();toast('管理会话已解锁','ok');}
    else setMsg('#auth-msg',j.msg||'密码错误','err');
  }catch(e){setMsg('#auth-msg',String(e),'err');}finally{btn.disabled=false;}
});

on('#reload','click',()=>load().catch((e)=>setMsg('#msg',e,'err')));
on('#ble-reload','click',()=>loadBle().catch((e)=>setMsg('#ble-msg',e,'err')));
on('#ha-reload','click',()=>loadHa().catch(()=>{}));
on('#link-reload','click',()=>loadLink().catch(()=>{}));
on('#off-reload','click',()=>loadOff().catch(()=>{}));
on('#mesh-reset','click',()=>postJson('/api/mesh-reset',null,'#msg','#mesh-reset','重置 Mesh…','请先解锁管理密码。','已重置 Mesh 角色（DID 保留）。',()=>load().catch(()=>{})));

on('#f','submit',(ev)=>{
  ev.preventDefault();const fd=new FormData(ev.target),body=Object.fromEntries(fd.entries());body.bound=fd.has('bound');
  postJson('/api/save',body,'#msg','#id-save','保存中…','请先解锁管理密码。','已写入 identity/current。',()=>load().catch(()=>{}));
});

on('#ble-form','submit',(ev)=>{
  ev.preventDefault();if(!ev.target.reportValidity())return;
  const payload={enabled:$('#ble-enabled').checked,gateway_mode:$('#ble-gw-mode').value,local_ble_enabled:$('#ble-local-en').checked,esphome_enabled:$('#esp-enabled').checked,esphome_proxies_text:$('#esp-proxies').value,rssi_min:Number($('#ble-rssi').value),keepalive_s:Number($('#ble-ka').value),offline_s:Number($('#ble-off').value),mesh_enabled:$('#mesh-enabled').checked,mesh_prov_enabled:$('#mesh-prov-enabled').checked,mesh_proxy_rssi_min:Number($('#mesh-rssi').value),mesh_reconnect_s:Number($('#mesh-reconn').value),mesh_proxy_filter:$('#mesh-filter').value.trim()};
  postJson('/api/ble-gateway',payload,'#ble-msg','#ble-save','保存中…','请先解锁管理密码。','已保存，约 2 秒内热生效。',(j)=>{renderBleStatus(j);sched('ble',loadBle,2500);});
});

on('#ha-enabled','change',()=>$('#ha-host').setCustomValidity(''));
on('#ha-host','input',()=>$('#ha-host').setCustomValidity(''));
on('#ha-form','submit',(ev)=>{
  ev.preventDefault();const hi=$('#ha-host');hi.setCustomValidity('');if($('#ha-enabled').checked&&!hi.value.trim())hi.setCustomValidity('请填写 MQTT Broker 地址。');if(!ev.target.reportValidity())return;
  const payload={enabled:$('#ha-enabled').checked,host:hi.value.trim(),port:Number($('#ha-port').value),username:$('#ha-user').value.trim(),password:$('#ha-pass').value,tls:$('#ha-tls').checked,discovery_prefix:$('#ha-disc').value.trim(),topic_prefix:$('#ha-topic').value.trim()};
  postJson('/api/ha-bridge',payload,'#ha-msg','#ha-save','保存中…','请先解锁管理密码。','已保存并即时生效。',(j)=>{$('#ha-pass').value='';renderHaStatus(j);sched('ha',loadHa,2000);});
});

on('#link-enabled','change',()=>$('#link-host').setCustomValidity(''));
on('#link-host','input',()=>$('#link-host').setCustomValidity(''));
on('#link-port','input',()=>$('#link-host').setCustomValidity(''));
on('#link-sock','input',()=>$('#link-host').setCustomValidity(''));
on('#link-key','input',()=>{if($('#link-key').value)$('#link-clear-key').checked=false;});
on('#link-clear-key','change',()=>{if($('#link-clear-key').checked)$('#link-key').value='';});
on('#link-form','submit',(ev)=>{
  ev.preventDefault();const hi=$('#link-host');hi.setCustomValidity('');const rp=$('#link-port').value.trim(),tp=rp===''?0:Number(rp);
  if($('#link-enabled').checked&&!((hi.value.trim()&&tp>0)||$('#link-sock').value.trim()))hi.setCustomValidity('请配置有效 TCP 地址+端口或 Unix Socket 路径。');
  if(!ev.target.reportValidity())return;
  const payload={enabled:$('#link-enabled').checked,host:hi.value.trim(),tcp_port:tp,socket_path:$('#link-sock').value.trim(),key:$('#link-key').value,clear_key:$('#link-clear-key').checked,require_auth_on_unix:$('#link-unix-auth').checked};
  postJson('/api/unihome-link',payload,'#link-msg','#link-save','保存中…','请先解锁管理密码。','已保存并即时生效。',(j)=>{$('#link-key').value='';$('#link-clear-key').checked=false;renderLinkStatus(j);sched('link',loadLink,1500);});
});

let _qt=null;
function drawQrRows(rows){
  const cv=$('#off-qr-canvas'),ctx=cv.getContext('2d'),n=rows.length,pad=4,tot=n+pad*2,sc=Math.max(1,Math.floor(cv.width/tot)),sz=tot*sc;
  cv.width=sz;cv.height=sz;ctx.fillStyle='#fff';ctx.fillRect(0,0,sz,sz);ctx.fillStyle='#000';
  for(let y=0;y<n;y++){const r=rows[y];for(let x=0;x<r.length;x++)if(r[x]==='1')ctx.fillRect((x+pad)*sc,(y+pad)*sc,sc,sc);}
  $('#off-qr-box').hidden=false;
}

async function pollQr(sid,left){
  if(left<=0){setMsg('#off-msg','扫码超时，请重新生成。','err');$('#off-qr-box').hidden=true;return;}
  try{
    const r=await fetch(apiUrl('/api/offline-qr'),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'poll',session_id:sid})});
    const j=await r.json();
    if(!r.ok||j.status==='expired'||j.status==='error'){setMsg('#off-msg',j.error||j.msg||'扫码拉取失败','err');$('#off-qr-box').hidden=true;return;}
    if(j.status==='synced'){$('#off-qr-box').hidden=true;const m='已提取 BLE '+((j.ble_key_count)||0)+' 条，Mesh '+((j.mesh_dev_count)||0)+' 个，凭据已销毁。';setMsg('#off-msg',m,'ok');toast(m,'ok');loadOff().catch(()=>{});loadBle().catch(()=>{});return;}
    _qt=setTimeout(()=>pollQr(sid,left-1),2200);
  }catch(e){setMsg('#off-msg',String(e),'err');}
}

on('#off-qr-btn','click',()=>{
  clearTimeout(_qt);
  postJson('/api/offline-qr',{action:'start',region:($('#off-region').value||'cn').trim()},'#off-msg','#off-qr-btn','获取二维码…','请先解锁管理密码。','请用米家扫码确认（仅保存本地密钥）。',(j)=>{if(j.qr_rows&&j.session_id){drawQrRows(j.qr_rows);_qt=setTimeout(()=>pollQr(j.session_id,60),2000);}});
});
on('#off-passcode-btn','click',()=>postJson('/api/geek-passcode',null,'#off-msg','#off-passcode-btn','读取连接码…','请先解锁管理密码。',(j)=>'极客版 6 位连接码: '+j.passcode+(j.url?' · '+j.url:''),null));
on('#off-ota-btn','click',()=>postJson('/api/offline-ota',null,'#off-msg','#off-ota-btn','提交固件更新…','请先解锁管理密码。',(j)=>'已安排本地 OTA（当前 '+(j.pack_version||'未安装')+'），将自动验签重启。',null));
on('#off-form','submit',(ev)=>{
  ev.preventDefault();
  const payload={offline_mode:$('#off-mode').checked,offline_standalone_primary:$('#off-promote').checked,geek_auto_login:$('#off-geek-auto').checked,net_key:$('#off-netkey').value.trim(),app_key:$('#off-appkey').value.trim(),iv_index:$('#off-iv').value.trim(),uni_address:Number($('#off-uni').value||1),import_json:$('#off-json').value.trim(),clear_keys:$('#off-clear').checked};
  postJson('/api/offline-keys',payload,'#off-msg','#off-save','保存中…','请先解锁管理密码。','已保存并热重载离线密钥。',(j)=>{$('#off-netkey').value='';$('#off-appkey').value='';$('#off-json').value='';$('#off-clear').checked=false;renderOff(j);sched('ble',loadBle,1500);});
});

syncAuth();
loadBootstrap().catch(()=>{load().catch(()=>{});loadBle().catch(()=>{});loadLink().catch(()=>{});loadHa().catch(()=>{});loadOff().catch(()=>{});});
</script>
</body>
</html>
"""


_HOME_HTML_BYTES = HOME_HTML.encode("utf-8")
_raw = IDENTITY_HTML.encode("utf-8")
_IDENTITY_RAW_LEN = len(_raw)
_IDENTITY_HTML_GZIP = gzip.compress(_raw, compresslevel=9)
del IDENTITY_HTML, _raw


def __getattr__(name: str) -> object:
    if name == "IDENTITY" + "_HTML":
        return gzip.decompress(_IDENTITY_HTML_GZIP).decode("utf-8")
    if name == "_IDENTITY_HTML_BYTES":
        return gzip.decompress(_IDENTITY_HTML_GZIP)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def script_string(val: str) -> str:
    """Return JS string literal safe inside a <script> block."""
    return (
        json.dumps(str(val))
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def identity_page(msg: str = "", ok: bool | None = None) -> str | bytes:
    """Render identity and Mesh configuration page; secrets are never echoed."""
    raw_bytes = gzip.decompress(_IDENTITY_HTML_GZIP)
    if not msg:
        return raw_bytes
    cls = "ok" if ok else ("err" if ok is False else "")
    snippet = (
        "<script>document.addEventListener('DOMContentLoaded',function(){"
        "var m=document.getElementById('msg');if(!m)return;"
        f"m.className={script_string(cls)};m.textContent={script_string(msg)};"
        "});</script></body>"
    )
    return raw_bytes.decode("utf-8").replace("</body>", snippet, 1)


UNENCODABLE_REPLY = b'{"code": 500, "msg": "reply could not be encoded"}'


def reply_bytes(payload: dict) -> bytes | None:
    """Serialize `payload` as compact strict RFC 8259 UTF-8 JSON bytes, or None."""
    for ascii_only in (False, True):
        try:
            text = json.dumps(payload, ensure_ascii=ascii_only, allow_nan=False, separators=(",", ":"))
        except (TypeError, ValueError, RecursionError):
            return None
        try:
            return text.encode("utf-8")
        except UnicodeEncodeError:
            continue
    return None


class BadRequest(Exception):
    """Malformed request body/framing. http/code/msg drive the error reply."""

    def __init__(self, http: int, msg: str, code: int | None = None):
        super().__init__(msg)
        self.http = http
        self.code = code if code is not None else http
        self.msg = msg


class _RequestReader(io.RawIOBase):
    """Socket reader enforcing a single monotonic deadline across the whole request."""

    def __init__(self, sock, budget: float, idle_timeout: float | None,
                 now=time.monotonic):
        super().__init__()
        self._sock = sock
        self._now = now
        self._idle = idle_timeout
        self.deadline = now() + float(budget)

    def readable(self) -> bool:
        return True

    def readinto(self, buf):
        left = self.deadline - self._now()
        if left <= 0:
            raise TimeoutError("request read budget spent")
        self._sock.settimeout(left if self._idle is None else min(left, self._idle))
        try:
            return self._sock.recv_into(buf)
        finally:
            try:
                self._sock.settimeout(self._idle)
            except OSError:  # pragma: no cover - the socket is already gone
                pass


class _ReplyWriter(io.RawIOBase):
    """Socket writer enforcing a single monotonic deadline across the whole reply."""

    def __init__(self, sock, budget: float, now=time.monotonic):
        super().__init__()
        self._sock = sock
        self._now = now
        self._budget = float(budget)
        self.deadline: float | None = None

    def writable(self) -> bool:
        return True

    def start_reply(self) -> None:
        """Reset the write budget for the reply starting now."""
        self.deadline = self._now() + self._budget

    def write(self, data):
        if self.deadline is None:
            self.start_reply()
        left = self.deadline - self._now()
        if left <= 0:
            raise TimeoutError("reply write budget spent")
        self._sock.settimeout(left)
        self._sock.sendall(data)
        with memoryview(data) as view:
            return view.nbytes


# Error contract: mirrored 202 routes return HTTP 200 + {"code", "msg"};
# local routes (/api/save, /api/mesh-reset, framing errors) return the HTTP status.
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "nginx"
    sys_version = ""
    timeout = 30

    def setup(self) -> None:
        """Set connection timeout and bounded _RequestReader / _ReplyWriter without double makefile()."""
        self.connection = self.request
        if self.timeout is not None:
            self.connection.settimeout(self.timeout)
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        rbuf = self.rbufsize if self.rbufsize and self.rbufsize > 0 else io.DEFAULT_BUFFER_SIZE
        self.rfile = io.BufferedReader(
            _RequestReader(self.connection, REQUEST_READ_BUDGET, self.timeout),
            rbuf,
        )
        self.wfile = _ReplyWriter(self.connection, REPLY_WRITE_BUDGET)

    def send_response_only(self, code, message=None) -> None:
        """Start the reply write budget before sending headers or 100-continue."""
        self.wfile.start_reply()
        super().send_response_only(code, message)

    def log_message(self, fmt: str, *args) -> None:
        line = fmt % args
        if len(line) > MAX_LOG_LINE:
            line = line[:MAX_LOG_LINE] + "..."
        access_log(line)

    def _send(self, raw: bytes, content_type: str, code: int = 200, *, precompressed: bool = False) -> None:
        send_gzip = precompressed
        if (
            not precompressed
            and code == 200
            and len(raw) > 1024
            and content_type.startswith(("text/", "application/json"))
            and "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
        ):
            gz = gzip.compress(raw, compresslevel=6)
            if len(gz) < len(raw):
                raw = gz
                send_gzip = True
        try:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            if send_gzip:
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.close_connection = True
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout):
            self.close_connection = True

    def _json(self, payload: dict, code: int = 200,
              content_type: str = "application/json; charset=utf-8") -> None:
        raw = reply_bytes(payload)
        if raw is None:
            log(f"reply for {self.command} could not be encoded; answering 500")
            raw, code = UNENCODABLE_REPLY, 500
        self._send(raw, content_type, code)

    def _html(self, body: str | bytes = _HOME_HTML_BYTES, code: int = 200) -> None:
        raw = body if isinstance(body, bytes) else body.encode("utf-8")
        self._send(raw, "text/html; charset=utf-8", code)

    def _is_loopback(self) -> bool:
        peer = (self.client_address[0] if self.client_address else "") or ""
        return peer in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

    def _wants_json(self) -> bool:
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        accept = (self.headers.get("Accept") or "").lower()
        return ctype == "application/json" or "application/json" in accept

    def _csrf_ok(self) -> bool:
        """Verify Origin/Referer (when present) matches this server's loopback host and port."""
        src = (self.headers.get("Origin") or "").strip()
        if not src:
            src = (self.headers.get("Referer") or "").strip()
        if not src:
            return True
        if src.lower() == "null":  # opaque origin: sandboxed iframe, data: URL
            return False
        try:
            parsed = urlparse(src)
        except ValueError:
            return False
        if parsed.scheme not in ("http", "https"):
            return False
        hostname = (parsed.hostname or "").lower()
        if hostname not in ("127.0.0.1", "localhost", "::1"):
            return False
        try:
            port = parsed.port
        except ValueError:
            return False
        if port is None:
            port = 443 if parsed.scheme == "https" else 80
        return port == self._served_port()

    def _served_port(self) -> int:
        """Return the listening socket port (or configured PORT)."""
        try:
            return int(self.server.server_address[1])
        except (AttributeError, IndexError, TypeError, ValueError):
            return PORT

    def _deny_identity_write(self, tok: str) -> bool:
        """Enforce stok or loopback+CSRF auth for state-changing routes. True = denied."""
        if stok_valid(tok):
            return False
        if not self._is_loopback():
            self._unauthorized()
            return True
        if not self._csrf_ok():
            msg = "cross-origin request rejected"
            self._json({"code": 403, "error": msg, "msg": msg}, code=403)
            return True
        return False

    _IDENTITY_ALLOWED = frozenset(_PUBLIC_KEYS) | frozenset(_SECRET_KEYS) | frozenset({"bound", "luci_password"})

    def _identity_payload(self, body: dict) -> dict:
        """Filter request body to allowed identity keys and normalize `bound`."""
        payload = {key: body[key] for key in body if key in self._IDENTITY_ALLOWED}
        if "bound" in payload:
            payload["bound"] = _flag(payload, "bound")
        return payload

    @staticmethod
    def _store_error(exc: OSError) -> str:
        """Log and format an identity store write failure."""
        access_log(f"identity write failed ({exc})")
        return f"identity store is not writable: {exc}"

    def _identity_write(self, tok: str, body: dict) -> None:
        if self._deny_identity_write(tok):
            return
        payload = self._identity_payload(body)
        try:
            validate_identity(payload)
            # hub.yaml lan_plane.allow_production_identity is the sole switch;
            # request-body flags are never ORed with it.
            save_identity(payload)
        except ValueError as exc:
            if self._wants_json():
                self._json({"code": 403, "error": str(exc), "msg": str(exc)})
            else:
                self._html(identity_page(str(exc), ok=False))
            return
        except OSError as exc:
            msg = self._store_error(exc)
            if self._wants_json():
                self._json({"code": 503, "error": msg, "msg": msg}, code=503)
            else:
                self._html(identity_page(msg, ok=False), code=503)
            return
        log("identity slot written via luci shim")
        if self._wants_json():
            self._json(miio_ot_state())
            return
        self._html(identity_page("已写入 identity/current。", ok=True))

    def _identity_api_save(self, tok: str, body: dict) -> None:
        if self._deny_identity_write(tok):
            return
        payload = self._identity_payload(body)
        try:
            validate_identity(payload)
            # hub.yaml lan_plane.allow_production_identity is the sole switch;
            # request-body flags are never ORed with it.
            save_identity(payload)
        except ValueError as exc:
            self._json({"code": 403, "error": str(exc), "msg": str(exc)}, code=403)
            return
        except OSError as exc:
            msg = self._store_error(exc)
            self._json({"code": 503, "error": msg, "msg": msg}, code=503)
            return
        log("identity slot written via luci shim")
        self._json(public_state())

    def _mesh_reset(self, tok: str) -> None:
        if self._deny_identity_write(tok):
            return
        try:
            state = mesh_reset()
        except OSError as exc:
            # mesh_role.reset() writes mesh_role.json through tmp +
            # os.replace, so the data directory being read-only or full
            # raises here — the same ending the identity writes above had.
            msg = f"mesh role could not be reset: {exc}"
            access_log(msg)
            self._json({"code": 503, "error": msg, "msg": msg}, code=503)
            return
        self._json(state)

    def _save_config_route(self, tok: str, body: dict, save_fn, label: str, err_prefix: str) -> None:
        if self._deny_identity_write(tok):
            return
        try:
            state = save_fn(body)
        except ValueError as exc:
            msg = str(exc)
            self._json({"code": 400, "error": msg, "msg": msg}, code=400)
            return
        except OSError as exc:
            msg = f"{err_prefix}: {exc}"
            access_log(msg)
            self._json({"code": 503, "error": msg, "msg": msg}, code=503)
            return
        log(f"{label} via luci shim")
        self._json(state)

    def _ble_gateway_save(self, tok: str, body: dict) -> None:
        self._save_config_route(tok, body, save_ble_gateway, "BLE gateway config written", "ble gateway config could not be saved")

    def _ha_bridge_save(self, tok: str, body: dict) -> None:
        self._save_config_route(tok, body, save_ha_bridge, "HA MQTT bridge config written", "ha bridge config could not be saved")

    def _unihome_link_save(self, tok: str, body: dict) -> None:
        self._save_config_route(tok, body, save_unihome_link, "UniHome link config written", "unihome link config could not be saved")

    def _ha_mesh_cmd(self, tok: str, body: dict) -> None:
        if self._deny_identity_write(tok):
            return
        try:
            ok, reason = ha_mqtt.bridge().dispatch_mesh_command(body)
        except Exception as exc:
            msg = f"mesh command failed: {type(exc).__name__}"
            access_log(msg)
            self._json({"code": 500, "error": msg, "msg": msg}, code=500)
            return
        code = 200 if ok else 400
        self._json({"code": 0 if ok else 400, "ok": ok, "msg": reason}, code=code)

    def _offline_keys_save(self, tok: str, body: dict) -> None:
        self._save_config_route(tok, body, save_offline_keys, "offline mode/keys updated", "offline keys could not be saved")

    def _offline_qr(self, tok: str, body: dict) -> None:
        if self._deny_identity_write(tok):
            return
        action = str(body.get("action") or "").strip().lower()
        if action == "start":
            try:
                res = offline.start_qr_login(str(body.get("region") or "cn"))
            except ValueError as exc:
                msg = str(exc)
                self._json({"code": 400, "error": msg, "msg": msg}, code=400)
                return
            except Exception as exc:
                msg = f"qr login start failed: {type(exc).__name__}: {exc}"
                self._json({"code": 502, "error": msg, "msg": msg}, code=502)
                return
            self._json(res)
            return
        if action == "poll":
            res = offline.poll_qr_and_sync(str(body.get("session_id") or ""))
            if res.get("status") == "synced":
                _reload_offline_listeners()
                log("offline keys synced via one-shot QR login")
            status = 200 if res.get("code", 0) == 0 else (404 if res.get("code") == 404 else 502)
            self._json(res, code=status)
            return
        self._json({"code": 400, "error": "invalid action: expected start or poll"}, code=400)

    def _geek_passcode(self, tok: str) -> None:
        if self._deny_identity_write(tok):
            return
        res = offline.request_geek_passcode()
        self._json(res, code=200 if res.get("code") == 0 else 503)

    def _offline_ota(self, tok: str) -> None:
        if self._deny_identity_write(tok):
            return
        try:
            res = offline.trigger_local_ota()
        except ValueError as exc:
            msg = str(exc)
            self._json({"code": 400, "error": msg, "msg": msg}, code=400)
            return
        except OSError as exc:
            msg = f"offline OTA trigger failed: {exc}"
            access_log(msg)
            self._json({"code": 503, "error": msg, "msg": msg}, code=503)
            return
        log("scheduled offline/local firmware OTA via luci shim")
        self._json(res)

    # 202 answers HTTP 200 + code 401 for anything without a stok,
    # including paths that do not exist. Mirror that exactly.
    def _unauthorized(self) -> None:
        self._json({"code": 401, "msg": "Invalid token"})

    def _split(self) -> tuple[str, str | None, bool]:
        """Return normalized (stok, api_path, via_luci); api_path is None if malformed."""
        try:
            path = unquote(urlparse(self.path).path)
        except ValueError:
            return "", None, False
        if _LOG_CTRL_RE.search(path):
            return "", None, False
        path = posixpath.normpath("/" + path.lstrip("/"))
        if ".." in path.split("/"):
            return "", None, False
        via_luci = False
        for prefix in ("/cgi-bin/luci.ubus", "/cgi-bin/luci"):
            if path == prefix or path.startswith(prefix + "/"):
                path = path[len(prefix):]
                via_luci = True
                break
        tok = ""
        if path.startswith("/;stok="):
            tok, _, rest = path[len("/;stok="):].partition("/")
            path = "/" + rest
        return tok, path.strip("/"), via_luci

    def _content_length(self) -> int:
        """Parse ASCII decimal Content-Length; reject mismatches and invalid values."""
        values = self.headers.get_all("Content-Length") or []
        if not values:
            return 0
        text = str(values[0]).strip()
        if any(str(other).strip() != text for other in values[1:]):
            raise BadRequest(400, "conflicting Content-Length")
        if not text:
            return 0
        if not (text.isascii() and text.isdigit()) or len(text) > MAX_LENGTH_DIGITS:
            raise BadRequest(400, "invalid Content-Length")
        return int(text)

    def _transfer_encoding_refused(self) -> None:
        """Reject requests carrying any Transfer-Encoding header (length framing only)."""
        if self.headers.get_all("Transfer-Encoding"):
            raise BadRequest(411, "Content-Length required")

    def _body(self) -> dict:
        """Parse a bounded JSON or form POST body; raise BadRequest on framing/parse error."""
        self._transfer_encoding_refused()
        n = self._content_length()
        if n > MAX_BODY_BYTES:
            raise BadRequest(413, "request body too large")
        try:
            raw = self.rfile.read(n) if n else b""
        except (TimeoutError, socket.timeout):
            raise BadRequest(408, "request body timed out") from None
        if len(raw) < n:
            raise BadRequest(400, "truncated request body")
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype == "application/json":
            try:
                data = json.loads(raw or b"{}")
            except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
                raise BadRequest(400, "invalid JSON body") from None
            if not isinstance(data, dict):
                raise BadRequest(400, "JSON body must be an object")
            return data
        try:
            fields = parse_qs(raw.decode("utf-8", "replace"),
                              keep_blank_values=True,
                              max_num_fields=MAX_FORM_FIELDS)
        except ValueError:
            raise BadRequest(400, "too many form fields") from None
        return {k: v[0] for k, v in fields.items()}

    def _bad_request(self, exc: BadRequest) -> None:
        self._json({"code": exc.code, "error": exc.msg, "msg": exc.msg},
                   code=exc.http)

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        tok, api, via_luci = self._split()
        if api is None:
            self._bad_request(BadRequest(400, "malformed path"))
            return
        if api in ("api/xqsystem/init_info", "api/xqsystem/fac_info"):
            # 202 serves these as text/html even though the body is JSON.
            self._json(init_info() if api.endswith("init_info") else fac_info(),
                       content_type="text/html; charset=utf-8")
            return
        if api == "api/misystem/topo_graph":
            self._json(topo_graph())
            return
        if api in _UI_API:
            self._html()
            return
        if api == "identity":
            if (
                "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
                and len(_IDENTITY_HTML_GZIP) < _IDENTITY_RAW_LEN
            ):
                self._send(_IDENTITY_HTML_GZIP, "text/html; charset=utf-8", 200, precompressed=True)
            else:
                self._html(identity_page())
            return
        if api == "api/bootstrap" and not via_luci:
            self._json(bootstrap_state())
            return
        if api == "api/state" and not via_luci:
            self._json(public_state())
            return
        if api == "api/ble-gateway" and not via_luci:
            self._json(ble_gateway_state())
            return
        if api == "api/ha-bridge" and not via_luci:
            self._json(ha_bridge_state())
            return
        if api == "api/unihome-link" and not via_luci:
            self._json(unihome_link_state())
            return
        if api == "api/offline-keys" and not via_luci:
            self._json(offline_keys_state())
            return
        if not stok_valid(tok):
            self._unauthorized()
            return
        if api == "api/xqsystem/get_miot_did":
            state = miio_ot_state()
            self._json({"code": 0, "did": state["did"], "mac": state["mac"],
                        "model": state["model"], "bound": state["bound"]})
            return
        if api == "api/xqsystem/miio_ot":
            self._json(miio_ot_state())
            return
        if api == "api/misystem/status":
            # One store read, not two: each one takes the identity flock and
            # parses dinfo.json plus secrets.json.
            miot = miio_ot_state()
            self._json({"code": 0, "upTime": f"{time.monotonic():.2f}",
                        "hardware": {"mac": miot["mac"],
                                     "platform": platform_props().get("ro.sys.model", ""),
                                     "version": ROMVERSION,
                                     "sn": profile()["id"]},
                        "miot": miot})
            return
        if api == "api/misystem/newstatus":
            self._json(newstatus())
            return
        if api == "api/xqnetwork/wifi_detail_all":
            self._json(wifi_detail_all())
            return
        if api in _MESH_DEVICELIST:
            self._json(lan_devicelist_payload())
            return
        if api in _MESH_SCAN:
            snap = mesh_snapshot()
            self._json(as_scan_mesh_node(_dict_rows(snap.get("rows"))))
            return
        if api == "api/xqnetwork/get_mesh_info":
            snap = mesh_snapshot()
            local = snap.get("local")
            self._json(as_mesh_info(_dict_rows(snap.get("rows")),
                                    local if isinstance(local, dict) else {}))
            return
        # Bounded: it is a second line about a request the access log has
        # already written one for, and the path in it is the peer's.
        access_log(f"unhandled GET {api[:200]}")
        self._json({"code": 404, "msg": "not implemented in shim"})

    def do_POST(self) -> None:
        tok, api, via_luci = self._split()
        if api is None:
            self._bad_request(BadRequest(400, "malformed path"))
            return
        try:
            body = self._body()
        except BadRequest as exc:
            self._bad_request(exc)
            return
        if api == "api/xqsystem/login":
            self._login(body)
            return
        if api == "identity":
            self._identity_write(tok, body)
            return
        if api == "api/save" and not via_luci:
            self._identity_api_save(tok, body)
            return
        if api == "api/mesh-reset" and not via_luci:
            self._mesh_reset(tok)
            return
        if api == "api/ble-gateway" and not via_luci:
            self._ble_gateway_save(tok, body)
            return
        if api == "api/ha-bridge" and not via_luci:
            self._ha_bridge_save(tok, body)
            return
        if api == "api/unihome-link" and not via_luci:
            self._unihome_link_save(tok, body)
            return
        if api == "api/ha-mesh-cmd" and not via_luci:
            self._ha_mesh_cmd(tok, body)
            return
        if api == "api/offline-keys" and not via_luci:
            self._offline_keys_save(tok, body)
            return
        if api == "api/offline-qr" and not via_luci:
            self._offline_qr(tok, body)
            return
        if api == "api/geek-passcode" and not via_luci:
            self._geek_passcode(tok)
            return
        if api == "api/offline-ota" and not via_luci:
            self._offline_ota(tok)
            return
        if not stok_valid(tok):
            self._unauthorized()
            return
        if api == "api/xqsystem/miio_ot":
            try:
                # _identity_payload normalizes `bound` via _flag() so string
                # falsy values like "false" store as unbound rather than truthy.
                payload = self._identity_payload(body)
                validate_identity(payload)
                save_identity(payload)
            except ValueError as exc:
                self._json({"code": 403, "msg": str(exc)})
                return
            except OSError as exc:
                # Mirrored endpoint: HTTP 200 with the code in the body, the
                # way 202 answers. See the error reply contract above.
                self._json({"code": 503, "msg": self._store_error(exc)})
                return
            log("identity slot written via luci shim")
            self._json(miio_ot_state())
            return
        if api == "api/xqnetwork/add_mesh_node":
            self._json({"code": 403, "msg": "mesh join disabled"})
            return
        self._json({"code": 404, "msg": "not implemented in shim"})

    def _login(self, body: dict) -> None:
        source = (self.client_address[0] if self.client_address else "") or "?"
        loopback = self._is_loopback()
        if loopback and not self._csrf_ok():
            msg = "cross-origin request rejected"
            self._json({"code": 403, "error": msg, "msg": msg}, code=403)
            return
        nonce = str(body.get("nonce") or "")
        given = str(body.get("password") or "")
        user = str(body.get("username") or "admin")
        if not nonce or not given or user != "admin":
            LOGIN_THROTTLE.fail(source, loopback_peer=loopback)
            self._json({"code": 401, "msg": "Invalid login"})
            return
        # Read password once per login attempt; compare bytes so non-ASCII input cannot raise TypeError.
        pwd = password()
        expect = hash_password(nonce, pwd, 1)
        legacy = hash_password(nonce, pwd, 0)
        sent = _utf8(given)
        if not (hmac.compare_digest(sent, _utf8(expect))
                or hmac.compare_digest(sent, _utf8(legacy))):
            delay = LOGIN_THROTTLE.fail(source, loopback_peer=loopback)
            # No credential material in this line: delay only.
            login_log(f"login refused (bad password hash); throttled {delay:.1f}s")
            self._json({"code": 401, "msg": "Invalid login"})
            return
        LOGIN_THROTTLE.ok(source)
        tok = new_stok()
        self._json({"code": 0, "token": tok,
                    "url": f"/cgi-bin/luci/;stok={tok}/web/home"})


def _grace_seconds(value) -> float:
    """Clamp `value` to [0, MAX_DRAIN_GRACE] seconds, returning 0.0 on invalid/NaN."""
    try:
        seconds = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    if seconds != seconds:  # NaN
        return 0.0
    return min(max(seconds, 0.0), MAX_DRAIN_GRACE)


class BoundedHTTPServer(wake_loop.WakeableHTTPServerMixin, ThreadingHTTPServer):
    """ThreadingHTTPServer with a connection cap, loopback reserve, and bounded drain."""

    daemon_threads = True
    request_queue_size = max(128, MAX_CONNECTIONS)
    max_connections = MAX_CONNECTIONS
    loopback_reserved = LOOPBACK_RESERVED
    drain_grace = DRAIN_GRACE
    _REFUSE_LOG_EVERY = 10.0

    def __init__(self, *args, **kwargs):
        self._live_lock = threading.Lock()
        self._live = 0
        self.refused = 0
        self._refused_logged = 0
        self._refused_logged_at = 0.0
        self._init_wake()
        try:
            super().__init__(*args, **kwargs)
        except BaseException:
            self._close_wake()
            raise

    @property
    def live_connections(self) -> int:
        with self._live_lock:
            return self._live

    def _limit_for(self, client_address) -> int:
        peer = (client_address[0] if client_address else "") or ""
        if peer in _LOOPBACK_HOSTS:
            return self.max_connections
        return max(1, self.max_connections - self.loopback_reserved)

    def _release(self) -> None:
        with self._live_lock:
            self._live = max(0, self._live - 1)

    def process_request(self, request, client_address):
        limit = self._limit_for(client_address)
        with self._live_lock:
            over = self._live >= limit
            if over:
                self.refused += 1
                now = time.monotonic()
                due = now - self._refused_logged_at >= self._REFUSE_LOG_EVERY
                if due:
                    since = self.refused - self._refused_logged
                    self._refused_logged = self.refused
                    self._refused_logged_at = now
                else:
                    since = 0
            else:
                self._live += 1
                since = 0
        if over:
            if since:
                log(f"{limit} connections already open; refused {since} "
                    f"more in the last {self._REFUSE_LOG_EVERY:.0f}s")
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release()

    def drain(self, grace: float | None = None, now=time.monotonic) -> int:
        """Wait up to `grace` seconds for in-flight connections; return remaining count."""
        deadline = now() + _grace_seconds(
            self.drain_grace if grace is None else grace
        )
        while True:
            live = self.live_connections
            left = deadline - now()
            if not live or left <= 0:
                return live
            time.sleep(min(0.02, left))

    def server_close(self) -> None:
        """Close listener socket first, then drain in-flight requests."""
        super().server_close()
        left = self.drain()
        if left:
            log(f"{left} request(s) still in flight after "
                f"{_grace_seconds(self.drain_grace):g}s; exiting without them")

    def handle_error(self, request, client_address):
        """Log peer disconnects via access_log and unexpected exceptions as one bounded line."""
        exc = sys.exc_info()[1]
        peer = (client_address[0] if client_address else "") or "?"
        if isinstance(exc, (BrokenPipeError, ConnectionResetError,
                            ConnectionAbortedError, TimeoutError, socket.timeout)):
            access_log(f"{peer} hung up mid-request ({type(exc).__name__})")
            return
        if exc is None:  # pragma: no cover - handle_error is only called on one
            crash_log(f"error serving {peer} with no exception set")
            return
        import traceback

        where = " <- ".join(
            f"{os.path.basename(frame.filename)}:{frame.lineno} {frame.name}"
            for frame in reversed(traceback.extract_tb(exc.__traceback__)[-3:])
        )
        why = f"{type(exc).__name__}: {exc}"
        if len(why) > MAX_LOG_LINE:
            why = why[:MAX_LOG_LINE] + "..."
        crash_log(f"error serving {peer}: {why} at {where}")


# Shutdown coordination for luci/run.py.
_CLOSED = threading.Event()
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_HTTP: ThreadingHTTPServer | None = None


def _register(httpd: ThreadingHTTPServer | None) -> bool:
    global _ACTIVE_HTTP
    with _ACTIVE_LOCK:
        if httpd is not None and _CLOSED.is_set():
            return False
        _ACTIVE_HTTP = httpd
        return True


def _take() -> ThreadingHTTPServer | None:
    """Hand out the registered server once (idempotent)."""
    global _ACTIVE_HTTP
    with _ACTIVE_LOCK:
        httpd, _ACTIVE_HTTP = _ACTIVE_HTTP, None
    return httpd


def close() -> None:
    """Shut down the active identity HTTP listener from another thread (idempotent)."""
    global _ACTIVE_HTTP
    with _ACTIVE_LOCK:
        _CLOSED.set()
        httpd, _ACTIVE_HTTP = _ACTIVE_HTTP, None
    if httpd is None:
        return
    threading.Thread(
        target=httpd.shutdown, name="luci-shim-stop", daemon=True
    ).start()


def install_sigterm_handler(httpd: ThreadingHTTPServer):
    """Install one-shot SIGTERM handler on main thread to shut down `httpd`; return prior handler or None."""
    if threading.current_thread() is not threading.main_thread():
        return None
    stopping = threading.Event()

    def handler(signum, frame):
        if stopping.is_set():
            return
        stopping.set()
        log("SIGTERM: shutting down")
        threading.Thread(
            target=httpd.shutdown, name="luci-shim-sigterm", daemon=True
        ).start()

    try:
        return signal.signal(signal.SIGTERM, handler)
    except (ValueError, OSError) as exc:
        log(f"no SIGTERM handler on this thread ({type(exc).__name__}); "
            "a stop will not be graceful")
        return None


_HELP_WORDS = ("-h", "--help", "help")

USAGE = """usage: luci_shim.py   (takes no arguments; configured by environment)
  Minimal Xiaoqiang LuCI surface for the app / central-hub handshake, served
  from identity/current only -- never from the production gateway.
  LUCI_PORT      listen port (default hub.yaml local.luci_port, else 18088)
  LUCI_BIND      listen address; loopback unless set to a unicast IPv4
  IDENTITY_DIR   identity store root (default hub.yaml local.identity_dir)
  XH_OFFLINE=1   no CAP fetch and no miio hello on the request path
  Normally started by compose (scripts/luci-shim.sh, `xh luci start`)."""


def argless(argv, prog: str, usage: str):
    """Return None when `argv` is empty/None, 0 for help flags, or 2 for unexpected args."""
    if argv is None:
        return None
    try:
        args = [str(word) for word in argv]
    except TypeError:
        args = []
    if not args:
        return None
    if len(args) == 1 and args[0] in _HELP_WORDS:
        write_line(sys.stdout, usage + "\n")
        return 0
    log(f"unexpected argument {args[0]!r} (this takes none)")
    write_line(sys.stderr, usage + "\n")
    return 2


def main(argv: list[str] | None = None) -> int:
    status = argless(argv, "luci_shim.py", USAGE)
    if status is not None:
        return status
    if _CLOSED.is_set():
        return 0
    profile()
    password()
    pinned = [name for name in OFFLINE_ENV_VARS if _env_flag(name)]
    if pinned:
        log(f"offline ({', '.join(pinned)}): no CAP fetch, no miio hello; "
            "devicelist and mesh views come from the store + inventory.json")
    if not bind_is_loopback():
        log(f"bound to {BIND}:{PORT}; host :80 is opt-in on this box, not on "
            f"{PROD_HOST} — no auth on init_info, same as the real thing. "
            f"Failed logins from non-loopback peers are globally throttled.")
    try:
        httpd = BoundedHTTPServer((BIND, PORT), Handler)
    except OSError as exc:
        log(f"bind {BIND}:{PORT} failed: {exc}")
        raise SystemExit(1) from exc
    try:
        if not _register(httpd):
            return 0
        install_sigterm_handler(httpd)
        bound = httpd.server_address[1] if httpd.server_address else PORT
        log(f"luci shim http://{BIND}:{bound}/cgi-bin/luci/api/xqsystem/init_info")
        log(f"identity  http://{BIND}:{bound}/identity  (填写身份 + 重置 Mesh)")
        httpd.serve_forever()
    except KeyboardInterrupt:
        log("interrupted; shutting down")
    finally:
        _take()
        httpd.server_close()
        flush_all()
        log("server closed")
    return 0


if __name__ == "__main__":
    try:
        _status = main(sys.argv[1:])
    finally:
        close_logging()
    raise SystemExit(_status)
