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


_CODE_ROOT = Path(__file__).resolve().parents[1]
ROOT = Path(_env_dir("XIAOMIHUB_ROOT") or _CODE_ROOT)
# XIAOMIHUB_LIB wins when set, with ROOT/lib and _CODE_ROOT behind it.
for _lib in (_CODE_ROOT, ROOT / "lib", _env_dir("XIAOMIHUB_LIB")):
    if _lib and str(_lib) not in sys.path:
        sys.path.insert(0, str(_lib))
from luci import auth as _luci_auth, views as _luci_views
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
# Generated on first boot and persisted to PASSWORD_PATH (mode 0600) when unset.
_GENERATED_PASSWORD_BYTES = 18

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
    """Return configured hub.yaml identity.default_admin_password, or "" to auto-generate."""
    raw = get("identity.default_admin_password", "")
    pw = str(raw or "").strip()
    if len(pw) > MAX_PASSWORD_BYTES:
        pw = pw[:MAX_PASSWORD_BYTES]
    return pw


def _generate_admin_password() -> str:
    """Generate a cryptographically strong random admin password (never logged)."""
    return secrets.token_urlsafe(_GENERATED_PASSWORD_BYTES)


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
            pw = _password_unsaved or _default_admin_password() or _generate_admin_password()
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
                       f"the generated admin password exists only in memory — "
                       f"set LUCI_PASSWORD to pin one")
            return pw
        log("wrote admin password (identity/current/luci_password, mode 0600)")
        key = _stat_key(PASSWORD_PATH)
        if key is not None:
            with _password_lock:
                _password_key, _password_val = key, pw
        return pw


_utf8 = _luci_auth._utf8
hash_password = _luci_auth.hash_password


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


LoginThrottle = _luci_auth.LoginThrottle
LOGIN_THROTTLE = LoginThrottle()
ChallengeStore = _luci_auth.ChallengeStore
LOGIN_CHALLENGES = ChallengeStore()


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

    __slots__ = ("_busy", "_last", "_lock", "_time")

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


_HOME_HTML_BYTES = HOME_HTML.encode("utf-8")
_IDENTITY_RAW_LEN = _luci_views.IDENTITY_RAW_LEN
_IDENTITY_HTML_GZIP = _luci_views.IDENTITY_HTML_GZIP
script_string = _luci_views.script_string
identity_page = _luci_views.identity_page


def __getattr__(name: str) -> object:
    if name == "IDENTITY" + "_HTML":
        return _luci_views.identity_html_text()
    if name == "_IDENTITY_HTML_BYTES":
        return _luci_views.identity_html_bytes()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

UNENCODABLE_REPLY = b'{"code": 500, "msg": "reply could not be encoded"}'
_UNAUTHORIZED_REPLY = b'{"code":401,"msg":"Invalid token"}'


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

    def _send(
        self,
        raw: bytes,
        content_type: str,
        code: int = 200,
        *,
        precompressed: bool = False,
        content_length: int | None = None,
    ) -> None:
        send_gzip = precompressed
        if (
            not precompressed
            and code == 200
            and content_length is None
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
            self.send_header("Content-Length", str(len(raw) if content_length is None else content_length))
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
        """Enforce valid stok on all mutating routes regardless of peer address, plus loopback CSRF."""
        if not stok_valid(tok):
            self._unauthorized()
            return True
        if self._is_loopback() and not self._csrf_ok():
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
            res_code = res.get("code", 0)
            status = 200 if res_code == 0 else (res_code if res_code in (400, 403, 404) else 502)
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
        self._send(_UNAUTHORIZED_REPLY, "application/json; charset=utf-8")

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
        if api == "api/xqsystem/login_challenge" or (api == "api/login-challenge" and not via_luci):
            source = (self.client_address[0] if self.client_address else "") or "?"
            if self._is_loopback() and not self._csrf_ok():
                msg = "cross-origin request rejected"
                self._json({"code": 403, "error": msg, "msg": msg}, code=403)
                return
            nonce, expires_in = LOGIN_CHALLENGES.issue(client=source)
            self._json({"code": 0, "nonce": nonce, "expires_in": int(expires_in)})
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
            elif self.command == "HEAD":
                self._send(b"", "text/html; charset=utf-8", 200, content_length=_IDENTITY_RAW_LEN)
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
        if not nonce or not given or user != "admin":
            LOGIN_THROTTLE.fail(source, loopback_peer=loopback)
            self._json({"code": 401, "msg": "Invalid login"})
            return
        if not LOGIN_CHALLENGES.consume(nonce, client=source):
            delay = LOGIN_THROTTLE.fail(source, loopback_peer=loopback)
            login_log(f"login refused (invalid or expired challenge); throttled {delay:.1f}s")
            self._json({"code": 401, "msg": "Invalid or expired login challenge"})
            return
        # Read password once per login attempt; compare bytes (SHA-256 only).
        pwd = password()
        expect = hash_password(nonce, pwd, 1)
        sent = _utf8(given)
        if not hmac.compare_digest(sent, _utf8(expect)):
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
