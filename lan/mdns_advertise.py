#!/usr/bin/env python3
"""Advertise this box over mDNS (stdlib only).

Gated by ``hub.yaml`` ``lan_plane.{enabled,mdns_miot_central,miwifi_discovery}``.
While every gate is closed (or ``XH_OFFLINE=1`` / ``XH_MDNS_ADVERTISE_OFFLINE=1``
is set), the process answers nothing and joins no multicast group.

_miot-central (``lan_plane.mdns_miot_central``; mesh RE does not suppress this):
  PTR  _miot-central._tcp.local        -> <instance>._miot-central._tcp.local
  SRV  <instance>._miot-central._tcp   -> live central hostname : mqtt_lan_port
                                         (backup: production.mdns_host / XiaoQiang;
                                          primary only if lan_plane.allow_primary)
  TXT  one RFC 6763 string profile=<std base64 of a 23-byte vendor blob>
  A    xiaomihub-local.local           -> advertise IP (never production.mdns_host)

MiWiFi hostname (``lan_plane.miwifi_discovery``; not XiaoQiang.local):
  A    MiWiFi-{HW}-srv.local           -> advertise IP

Inputs from env, ``hub.yaml``, and ``identity/current`` are validated before
reaching wire records or ``socket.inet_aton()``. Answers are rate-limited per
record (RFC 6762 §6), query logs are rate-limited, and TXT refreshes on store
stat() changes (RFC 6762 §8.4).
"""
from __future__ import annotations

import base64
import fcntl
import ipaddress
import os
import re
import secrets
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

_REAL_SOCKET_TYPE = socket.socket


def _env_dir(name: str) -> str:
    """Return stripped path-valued env var, or ``""`` when unset or blank."""
    return (os.environ.get(name) or "").strip()


def emit(write, stream=None):
    """Bootstrap stand-in for ``loglimit.emit()`` before ``lib/`` is on ``sys.path``."""
    if stream is not None and not hasattr(stream, "write"):
        return False
    try:
        write()
    except (OSError, ValueError):
        return False
    return True


def log(msg: str) -> None:
    def _write() -> None:
        sys.stderr.write(f"[mdns] {msg}\n")
        sys.stderr.flush()

    emit(_write, sys.stderr)


ROOT = Path(_env_dir("XIAOMIHUB_ROOT") or Path(__file__).resolve().parents[1])
for _lib in (ROOT / "lib", _env_dir("XIAOMIHUB_LIB")):
    if _lib and str(_lib) not in sys.path:
        sys.path.insert(0, str(_lib))

import lanplane
import safeio
from central_host import is_self as central_is_self
from central_host import seen_fresh
from hubconf import get
from identity_store import (
    IdentityStore,
    is_production_did,
    usable_root,
)
from loglimit import RateLimitedLog, emit, flush_all, write_line  # noqa: F811
from miio_info import _advertisable, advertise_ip
from wire import mdns as mdns_wire

GATE = "mdns_miot_central"
MIWIFI_GATE = "miwifi_discovery"
GROUP = "224.0.0.251"
MPORT = 5353
TTL = 120
SERVICE = "_miot-central._tcp.local"
DEFAULT_MODEL = "xiaomi.router.rd08"
DEFAULT_TOKEN = "RD08"
DEFAULT_INSTANCE = "xiaomihub-local"
DEFAULT_HOSTNAME = "xiaomihub-local"
VENDOR_INSTANCE_FMT = "xiaomi-gateway-hub1-%04d"
DEFAULT_PRODUCTION_INSTANCE = "xiaomi-gateway-hub1-0001"
OBSERVER_ENV = "XH_MDNS_OBSERVER_ONLY"
PRODUCTION_SEEN_ENV = "XH_PRODUCTION_SEEN_FILE"
PRODUCTION_SEEN_NAME = "production-central.seen"
ADVERTISE_PID_ENV = "XH_MDNS_ADVERTISE_PIDFILE"
OBSERVER_PID_ENV = "XH_MDNS_OBSERVER_PIDFILE"
ROLE_LEASE_TTL_S = 45.0
ROLE_LEASE_REFRESH_S = 15.0
PRODUCTION_QUERY_INTERVAL = 15.0
PRODUCTION_HEARTBEAT_INTERVAL = 15.0
DEFAULT_SRV_PORT = 18883
DEFAULT_VERSION = "160.0.0"
# 23-byte profile blob: prefix(5) | DID u32be(4) | mid(8) | priority(3) | tail(3)
_PROFILE_PREFIX_PRIMARY = b"\x14\x00\x00\x00\x00"
_PROFILE_PREFIX_BACKUP = b"\x04\x00\x00\x00\x00"
_PROFILE_TAIL = b"\x10\x00\x02"
DEFAULT_SRV_TARGET = "XiaoQiang"
DEFAULT_PROFILE_MID = bytes.fromhex("0102030405060708")
_PROFILE_BLOB_LEN = 23
DEFAULT_PRIORITY_OCTETS = bytes((160, 0, 0))
FALLBACK_IP = "127.0.0.1"


def _identity_root(default: Path) -> Path:
    """Return ``$IDENTITY_DIR`` if usable by ``IdentityStore``, else ``default``."""
    raw = _env_dir("IDENTITY_DIR")
    if not raw:
        return default
    root = usable_root(raw)
    if root is not None:
        return root
    shown = ascii(raw[:64]) + ("..." if len(raw) > 64 else "")
    log(f"IDENTITY_DIR is not a usable identity store root: {shown}; using {default}")
    return default


CURRENT = _identity_root(ROOT / "identity" / "current")
STORE = IdentityStore(CURRENT)

TYPE_A, TYPE_PTR, TYPE_TXT, TYPE_SRV, TYPE_ANY = 1, 12, 16, 33, 255
CLASS_IN = 1
CACHE_FLUSH = 0x8000
_ANY_TYPES = (TYPE_PTR, TYPE_SRV, TYPE_TXT, TYPE_A)
_MIOT_TRIGGER_TYPES = (TYPE_PTR, TYPE_SRV, TYPE_TXT)
_EXTRA_TYPES = (TYPE_SRV, TYPE_TXT, TYPE_A)

OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MDNS_ADVERTISE_OFFLINE")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})

_MAX_LABEL = 63          # RFC 1035 label
_MAX_NAME = 255          # RFC 1035 name
_MAX_TXT_STRING = 255    # one TXT character-string
_MAX_RDATA = 0xFFFF      # u16 rdlength
_MAX_TXT_RDATA = 1024
_MAX_TXT_VALUE = 128     # per value, matching miio_info._MAX_FIELD
_MAX_TOKEN = 32          # MiWiFi-{HW}-srv hardware token
_MAX_STATE_LINE = 64
_MAX_NAME_JUMPS = 16
_MAX_NAME_LABELS = 128

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_LABEL_DROP_RE = re.compile(r"[^A-Za-z0-9 _-]")
_TOKEN_DROP_RE = re.compile(r"[^A-Za-z0-9]")
_SPACE_RE = re.compile(r"[ ]+")
_NON_HEX_RE = re.compile(r"[^0-9a-f]")

_TXT_SUFFIX = "." + SERVICE.lower()
_PROFILE_EQ = b"profile="

query_log = RateLimitedLog(log)

RECORD_MIN_INTERVAL = 1.0
HOLDDOWN_MIN_S = 300.0
HOLDDOWN_MAX_S = 3600.0
HOLDDOWN_RESET_S = 3600.0
REANNOUNCE_COUNT = 2
GATE_ROLE_MAX_AGE_S = 45.0


def _mono() -> float:
    return time.monotonic()


class RecordRateLimit:
    """Thread-safe per-record multicast budget (RFC 6762 §6)."""

    def __init__(self, interval: float = RECORD_MIN_INTERVAL, time_fn=time.monotonic):
        self.interval = float(interval)
        self._time = time_fn
        self._lock = threading.Lock()
        self._sent: dict[tuple[str, int], float] = {}

    @staticmethod
    def _key(key) -> tuple[str, int]:
        name, rtype = key
        return str(name).lower(), rtype

    def allow(self, key) -> bool:
        """Return True and charge ``key`` when it may be multicast now."""
        key = self._key(key)
        now = self._time()
        with self._lock:
            last = self._sent.get(key)
            if last is not None and now - last < self.interval:
                return False
            self._sent[key] = now
            return True

    def mark(self, keys) -> None:
        """Charge ``keys`` that were just multicast by an announcement."""
        now = self._time()
        with self._lock:
            for key in keys:
                self._sent[self._key(key)] = now

    def reset(self) -> None:
        with self._lock:
            self._sent.clear()


_CLOSED = threading.Event()
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_SOCK: socket.socket | None = None
_ROLE_LOCK: object | None = None
_ROLE_LEASE: Path | None = None
_ROLE_LEASE_AT = 0.0


def _register(sock: socket.socket | None) -> None:
    global _ACTIVE_SOCK
    with _ACTIVE_LOCK:
        _ACTIVE_SOCK = sock


def _take() -> socket.socket | None:
    """Consume and return the registered socket once."""
    global _ACTIVE_SOCK
    with _ACTIVE_LOCK:
        sock, _ACTIVE_SOCK = _ACTIVE_SOCK, None
    return sock


def _poke(host: str, port: int) -> None:
    """Send an empty datagram to wake a blocked ``recvfrom`` on close."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(b"", (host, port))
    except OSError:
        pass


def close() -> None:
    """Shut down the advertiser or observer from another thread."""
    _CLOSED.set()
    _release_role()
    _close_reflect()
    sock = _take()
    if sock is None:
        return
    send_goodbye(sock)
    try:
        host, port = sock.getsockname()[:2]
    except OSError:
        host, port = "", 0
    try:
        sock.close()
    except OSError:
        pass
    if port:
        _poke("127.0.0.1" if host in ("", "0.0.0.0") else host, port)


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_FLAGS


def offline_mode() -> bool:
    """True when ``XH_OFFLINE`` or ``XH_MDNS_ADVERTISE_OFFLINE`` disables mDNS."""
    return any(_env_flag(name) for name in OFFLINE_ENV_VARS)


def _strip_local(value) -> str:
    """Strip trailing ``.`` and ``.local`` from a configured name."""
    text = value.strip() if isinstance(value, str) else ""
    text = text.rstrip(".")
    if text.lower().endswith(".local"):
        text = text[:-6]
    return text.strip()


def _label(value, *, spaces: bool = False) -> str:
    """Sanitize operator input into one DNS label (dots become ``-``, <= 63 chars)."""
    if not isinstance(value, str):
        return ""
    text = _LABEL_DROP_RE.sub("", value.replace(".", "-"))
    text = _SPACE_RE.sub(" ", text) if spaces else text.replace(" ", "")
    return text.strip(" -")[:_MAX_LABEL]


def _port(value) -> int:
    """Parse TCP port in 1..65535, or return 0."""
    if not isinstance(value, str):
        return 0
    text = value.strip()
    if not (1 <= len(text) <= 5) or not text.isascii() or not text.isdigit():
        return 0
    num = int(text)
    return num if 1 <= num <= 65535 else 0


def advertisable(value) -> str:
    """Return canonical unicast dotted-quad IPv4 for ``value``, or ``""``."""
    if not isinstance(value, str):
        return ""
    try:
        addr = ipaddress.IPv4Address(value.strip())
    except ValueError:
        return ""
    return _advertisable(str(addr))


_REFLECT_LOCK = threading.Lock()
_REFLECT_SOCK: socket.socket | None = None
_REFLECT_SOCK_DEST = ""


def _unicast_ip(raw: str) -> str:
    """Validate IPv4 for reflector bind/dest (allows OrbStack 192.168.139.x)."""
    text = (raw or "").strip()
    if not text:
        return ""
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        return ""
    if addr.is_unspecified or addr.is_multicast or addr.is_reserved:
        return ""
    first = addr.packed[0]
    if first == 0 or first >= 224:
        return ""
    return str(addr)


def _reflect_port() -> int:
    """Return UDP destination port for VM mDNS reflection."""
    raw = _env_dir("MDNS_REFLECT_PORT")
    if not (raw.isascii() and raw.isdigit()) or len(raw) > 5:
        return MPORT
    port = int(raw)
    if port <= 0 or port > 65535 or port == 8086:
        return MPORT
    return port


def _reflect_dest() -> str:
    """Return unicast mDNS reflection target from ``MDNS_REFLECT_TO``."""
    return _unicast_ip(_env_dir("MDNS_REFLECT_TO"))


def _reflect_bind_ip(dest: str) -> str:
    """Return local IP routing to ``dest``, or ``MDNS_REFLECT_BIND``."""
    pinned = _unicast_ip(_env_dir("MDNS_REFLECT_BIND"))
    if pinned:
        return pinned
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect((dest, MPORT))
            return _unicast_ip(probe.getsockname()[0])
    except OSError:
        return ""


def _reflect_socket(dest: str) -> socket.socket | None:
    global _REFLECT_SOCK, _REFLECT_SOCK_DEST
    with _REFLECT_LOCK:
        if _REFLECT_SOCK is not None and _REFLECT_SOCK_DEST == dest:
            return _REFLECT_SOCK
        bind_ip = _reflect_bind_ip(dest)
        if not bind_ip:
            return None
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((bind_ip, 0))
        except OSError:
            sock.close()
            return None
        old, _REFLECT_SOCK = _REFLECT_SOCK, sock
        _REFLECT_SOCK_DEST = dest
    if old is not None:
        try:
            old.close()
        except OSError:
            pass
    return sock


def _close_reflect() -> None:
    global _REFLECT_SOCK, _REFLECT_SOCK_DEST
    with _REFLECT_LOCK:
        sock, _REFLECT_SOCK = _REFLECT_SOCK, None
        _REFLECT_SOCK_DEST = ""
    if sock is None:
        return
    try:
        sock.close()
    except OSError:
        pass


def _maybe_reflect(data: bytes, peer, _sock: socket.socket, *, force: bool = False) -> None:
    dest = _reflect_dest()
    if not dest or not data or (not force and b"_miot-central" not in data):
        return
    peer_ip = str(peer[0]) if isinstance(peer, tuple) and peer else ""
    if peer_ip in (dest, "") or peer_ip.startswith("127."):
        return
    rsock = _reflect_socket(dest)
    if rsock is None:
        query_log(f"production reflect has no socket for {dest}")
        return
    try:
        rsock.sendto(data, (dest, _reflect_port()))
    except OSError as exc:
        query_log(f"production reflect to {dest} failed: {exc}")


def local_ip() -> str:
    """Resolve advertisable local IP, falling back to ``127.0.0.1``."""
    return advertisable(advertise_ip()) or FALLBACK_IP


def production_host() -> str:
    """Return ``production.mdns_host`` label (never published as our A record)."""
    value = get("production.mdns_host", DEFAULT_SRV_TARGET)
    name = _label(_strip_local(value if isinstance(value, str) else ""))
    return name or DEFAULT_SRV_TARGET


def production_instance() -> str:
    """Return ``production.mdns_instance``, falling back to ``DEFAULT_PRODUCTION_INSTANCE``."""
    value = get("production.mdns_instance", DEFAULT_PRODUCTION_INSTANCE)
    return (value.strip() if isinstance(value, str) else "") or DEFAULT_PRODUCTION_INSTANCE


def _vendor_instance(did: int) -> str:
    """Format ``xiaomi-gateway-hub1-%04d`` from last four decimal digits of ``did``."""
    return VENDOR_INSTANCE_FMT % (did % 10000)


def instance_name() -> str:
    """Resolve ``_miot-central`` instance label, refusing any spelling of production."""
    production = _label(_strip_local(production_instance()), spaces=True).lower()
    env_name = _label(_strip_local(os.environ.get("MDNS_INSTANCE")), spaces=True)
    if env_name and env_name.lower() != production:
        return env_name
    did = _publishable_did(_dinfo())
    for candidate in (
        _vendor_instance(did) if did is not None else "",
        get("lan_plane.mdns_instance"),
        DEFAULT_INSTANCE,
    ):
        name = _label(_strip_local(candidate), spaces=True)
        if name and name.lower() != production:
            return name
    return ""


def host_name() -> str:
    """Local A-record owner label without ``.local`` (env ``MDNS_HOST``)."""
    return _label(_strip_local(os.environ.get("MDNS_HOST"))) or DEFAULT_HOSTNAME


def srv_target() -> str:
    """SRV target hostname without ``.local`` (backup points to ``production_host()``)."""
    env_name = _label(_strip_local(os.environ.get("MDNS_SRV_TARGET")))
    if env_name:
        return env_name
    if profile_prefix() == _PROFILE_PREFIX_BACKUP:
        return production_host()
    return host_name() or DEFAULT_HOSTNAME


def _gw_role_path() -> Path:
    raw = _env_dir("GW_ROLEFILE")
    return Path(raw) if raw else ROOT / "data" / "local" / "gw_role"


def _first_line(path: Path, *, encoding: str = "utf-8") -> str:
    """Return the first stripped line of regular file ``path``, or ``""``."""
    raw = safeio.read_bytes_capped(path, _MAX_STATE_LINE + 1, truncate=True)
    if not raw:
        return ""
    line = raw.decode(encoding, errors="replace")
    return line.splitlines()[0].strip() if line else ""


def _gw_role() -> str:
    """Return lowercased role word from ``gw_role``, or ``""``."""
    return _first_line(_gw_role_path()).lower()


def profile_prefix() -> bytes:
    """Return 5-byte profile prefix: ``0x14`` only when ``allow_primary`` is open and role is ``primary``."""
    if not lanplane.open_gate("allow_primary"):
        return _PROFILE_PREFIX_BACKUP
    role = _env_dir("MDNS_PROFILE_ROLE").lower() or _gw_role()
    return _PROFILE_PREFIX_PRIMARY if role == "primary" else _PROFILE_PREFIX_BACKUP


def profile_mid() -> bytes:
    """Return 8-byte family mid shared with primary TXT."""
    raw = get("production.mdns_profile_mid", "")
    text = raw.strip() if isinstance(raw, str) else ""
    compact = _NON_HEX_RE.sub("", text.lower())
    if len(compact) == 16:
        try:
            blob = bytes.fromhex(compact)
        except ValueError:
            blob = b""
        if len(blob) == 8:
            return blob
    return DEFAULT_PROFILE_MID


def srv_port() -> int:
    """Resolve SRV port from ``MDNS_SRV_PORT``, ``local.mqtt_lan_port``, or default."""
    for candidate in (os.environ.get("MDNS_SRV_PORT"), get("local.mqtt_lan_port")):
        port = _port(candidate)
        if port:
            return port
    return DEFAULT_SRV_PORT


def encode_name(name: str) -> bytes:
    """Encode a dotted DNS name using bounded RFC 1035 label and total lengths."""
    return mdns_wire.encode_name(name, max_label=_MAX_LABEL, max_name=_MAX_NAME)


def decode_name(data: bytes, off: int) -> tuple[str, int]:
    """Decode a DNS wire name with pointer-loop and length bounds."""
    return mdns_wire.decode_name(
        data,
        off,
        max_jumps=_MAX_NAME_JUMPS,
        max_labels=_MAX_NAME_LABELS,
        max_name=_MAX_NAME,
        strict=False,
    )


def _walk_questions(data: bytes, qd: int, names: set[str] | None = None) -> int:
    off = 12
    data_len = len(data)
    for _ in range(min(qd, 64)):
        name, end = decode_name(data, off)
        if end <= off or end + 4 > data_len:
            return -1
        if names is not None and name:
            names.add(name.lower().rstrip("."))
        off = end + 4
    return off


def _iter_rrs(data: bytes, off: int, count: int):
    data_len = len(data)
    for _ in range(min(count, 256)):
        name, end = decode_name(data, off)
        if end <= off or end + 10 > data_len:
            return
        rtype, _rclass, _ttl, rdlen = struct.unpack_from(">HHIH", data, end)
        start = end + 10
        finish = start + rdlen
        if finish > data_len:
            return
        yield name, rtype, start, finish
        off = finish


def packet_names(data: bytes) -> set[str]:
    """Decode bounded owner and PTR/SRV target names from a DNS packet."""
    if len(data) < 12:
        return set()
    qd, an, ns, ar = struct.unpack_from(">HHHH", data, 4)
    names: set[str] = set()
    off = _walk_questions(data, qd, names)
    if off < 0:
        return names
    for name, rtype, start, finish in _iter_rrs(data, off, an + ns + ar):
        if name:
            names.add(name.lower().rstrip("."))
        rdlen = finish - start
        target_off = start if rtype == TYPE_PTR else start + 6 if rtype == TYPE_SRV and rdlen >= 6 else -1
        if target_off >= 0:
            target, _ = decode_name(data, target_off)
            if target:
                names.add(target.lower().rstrip("."))
    return names


def txt_profiles(data: bytes) -> list[bytes]:
    """Return up to 16 decoded ``profile=`` values from ``*.SERVICE`` TXT records."""
    if len(data) < 12:
        return []
    qd, an, ns, ar = struct.unpack_from(">HHHH", data, 4)
    off = _walk_questions(data, qd)
    if off < 0:
        return []
    out: list[bytes] = []
    prefix_len = len(_PROFILE_EQ)
    for name, rtype, start, finish in _iter_rrs(data, off, an + ns + ar):
        if rtype != TYPE_TXT or finish - start > _MAX_TXT_RDATA:
            continue
        if not name.lower().rstrip(".").endswith(_TXT_SUFFIX):
            continue
        pos = start
        while pos < finish:
            size = data[pos]
            val_start = pos + 1
            end_str = val_start + size
            if end_str > finish:
                break
            pos = end_str
            if size < prefix_len or size > _MAX_TXT_STRING:
                continue
            if not data.startswith(_PROFILE_EQ, val_start):
                continue
            try:
                blob = base64.b64decode(data[val_start + prefix_len:end_str], validate=True)
            except ValueError:
                continue
            out.append(blob)
            if len(out) >= 16:
                return out
    return out


def production_did() -> int | None:
    """Return ``production.did`` as a u32, or None."""
    raw = get("production.did", "100000001")
    text = str(raw if raw is not None else "").strip()
    if not text or not (text.isascii() and text.isdigit()) or len(text) > 10:
        return None
    n = int(text)
    return n if n <= 0xFFFFFFFF else None


def production_ip() -> str:
    return _unicast_ip(str(get("production.host", "192.168.1.202") or ""))


def role_pidfile(observer: bool) -> Path:
    env = OBSERVER_PID_ENV if observer else ADVERTISE_PID_ENV
    raw = _env_dir(env)
    if raw:
        return Path(raw)
    name = "mdns-observer.pid" if observer else "mdns-advertise.pid"
    return ROOT / "data" / "local" / name


def _pid_live(pid: int) -> bool:
    if pid <= 1 or pid == os.getpid():
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _proc_start_token(pid: int) -> str:
    """Return a normalized process start-time token for ``pid``, or ``""``."""
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.is_file():
        try:
            raw = stat_path.read_text(encoding="ascii", errors="ignore")
            rparen = raw.rfind(")")
            if rparen != -1:
                fields = raw[rparen + 2:].split()
                if len(fields) >= 20:
                    return fields[19]
        except OSError:
            return ""
    try:
        res = subprocess.run(
            ["ps", "-o", "lstart=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return "_".join(res.stdout.strip().split())
    except (OSError, subprocess.SubprocessError):
        return ""
    return ""


def _proc_cmdline(pid: int) -> str:
    """Return process command line text for ``pid``, or ``""``."""
    cmd_path = Path(f"/proc/{pid}/cmdline")
    if cmd_path.is_file():
        try:
            return cmd_path.read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
        except OSError:
            return ""
    try:
        res = subprocess.run(
            ["ps", "-o", "command=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
        )
        if res.returncode == 0:
            return res.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""
    return ""


def _proc_matches_root(pid: int, root: Path, cmdline: str) -> bool:
    """Verify ``pid`` belongs to ``root`` via cmdline, ``/proc/<pid>/environ``, or cwd."""
    root_str = str(root)
    if root_str and root_str in cmdline:
        return True
    env_path = Path(f"/proc/{pid}/environ")
    if env_path.is_file():
        try:
            env_raw = env_path.read_bytes()
            if f"XIAOMIHUB_ROOT={root_str}".encode("utf-8", "replace") in env_raw:
                return True
        except OSError:
            pass
    cwd_link = Path(f"/proc/{pid}/cwd")
    if cwd_link.is_symlink():
        try:
            if os.readlink(cwd_link) == root_str:
                return True
        except OSError:
            pass
    return False


def _parse_pidfile(path: Path) -> tuple[int, str, str]:
    """Parse ``<pid> [<start_time> <gen_token>]`` from ``path``; returns ``(0, '', '')`` if invalid."""
    line = _first_line(path, encoding="ascii")
    if not line:
        return 0, "", ""
    parts = line.split()
    if len(parts) not in (1, 3):
        return 0, "", ""
    pid_s = parts[0]
    if not pid_s.isascii() or not pid_s.isdigit() or len(pid_s) > 20:
        return 0, "", ""
    pid = int(pid_s)
    if len(parts) == 3:
        return pid, parts[1], parts[2]
    return pid, "", ""


def _read_pidfile(path: Path) -> int:
    return _parse_pidfile(path)[0]


def _verify_pid_identity(
    pid: int,
    *,
    expected_start: str = "",
    expected_modules: tuple[str, ...] = (),
    root: Path | None = None,
) -> bool:
    """Verify PID start time, module/executable, and optional repo root before signalling."""
    if not expected_start or not _pid_live(pid):
        return False
    actual_start = _proc_start_token(pid)
    if not actual_start or actual_start != expected_start:
        return False
    cmdline = _proc_cmdline(pid)
    if not cmdline:
        return False
    if expected_modules and not any(mod in cmdline for mod in expected_modules):
        return False
    if root is not None and not _proc_matches_root(pid, root, cmdline):
        return False
    return True


def _lease_path(pidfile: Path) -> Path:
    return pidfile.with_name(pidfile.name + ".lease")


def _lease_held_by_other(path: Path) -> bool:
    """True when another PID refreshed the role lease within ``ROLE_LEASE_TTL_S``."""
    parts = _first_line(path, encoding="ascii").split(" ")
    if len(parts) != 2:
        return False
    ts_s, pid_s = parts
    if (
        not ts_s.isascii()
        or not ts_s.isdigit()
        or not pid_s.isascii()
        or not pid_s.isdigit()
        or len(ts_s) > 10
        or len(pid_s) > 20
    ):
        return False
    age = time.time() - int(ts_s)
    if age < 0 or age > ROLE_LEASE_TTL_S:
        return False
    return int(pid_s) != os.getpid()


def refresh_role_lease() -> None:
    global _ROLE_LEASE_AT
    path = _ROLE_LEASE
    if path is None:
        return
    now = time.monotonic()
    if now - _ROLE_LEASE_AT < ROLE_LEASE_REFRESH_S:
        return
    _ROLE_LEASE_AT = now
    try:
        safeio.atomic_write_bytes(
            path,
            f"{int(time.time())} {os.getpid()}\n".encode("ascii"),
            mode=0o644,
            sync=False,
        )
    except OSError:
        pass


def _release_role() -> None:
    global _ROLE_LOCK, _ROLE_LEASE
    lock, _ROLE_LOCK = _ROLE_LOCK, None
    lease, _ROLE_LEASE = _ROLE_LEASE, None
    if lock is not None:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            lock.close()
        except OSError:
            pass
    if lease is not None:
        try:
            lease.unlink()
        except OSError:
            pass


def claim_pidfile(path: Path, *, role: str, what: str = "") -> str:
    """Claim ``path`` with ``flock`` + lease; return ``""`` or an error message."""
    global _ROLE_LOCK, _ROLE_LEASE, _ROLE_LEASE_AT
    refuse = what or f"a second {role}"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return f"cannot create {path.parent}: {exc}"
    existing = _read_pidfile(path)
    if existing and _pid_live(existing):
        return (
            f"{role} already running (pid {existing} in {path}); "
            f"refusing {refuse}"
        )
    lease = _lease_path(path)
    if _lease_held_by_other(lease):
        return (
            f"{role} already running (lease {lease} is fresh); "
            f"container and host must not both run"
        )
    flags = (
        os.O_RDWR
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags, 0o644)
    except OSError as exc:
        return f"cannot open {path}: {exc}"
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            return f"refusing non-regular pidfile {path}"
        fh = os.fdopen(fd, "r+b")
    except OSError as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        return f"cannot open {path}: {exc}"
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        return (
            f"{role} already running ({path} is locked); "
            f"refusing {refuse}"
        )
    try:
        my_pid = os.getpid()
        start_tok = _proc_start_token(my_pid) or "0"
        gen_tok = secrets.token_hex(8)
        fh.seek(0)
        fh.truncate()
        fh.write(f"{my_pid} {start_tok} {gen_tok}\n".encode("ascii"))
        fh.flush()
    except OSError as exc:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        fh.close()
        return f"cannot write {path}: {exc}"
    _ROLE_LOCK = fh
    _ROLE_LEASE = lease
    _ROLE_LEASE_AT = 0.0
    refresh_role_lease()
    return ""


def claim_role(observer: bool) -> str:
    """Claim the advertiser or observer pidfile/lease; return ``""`` or refusal."""
    path = role_pidfile(observer)
    role = "observer" if observer else "advertiser"
    return claim_pidfile(
        path, role=role, what="a second python -m lan.mdns_advertise"
    )


def production_seen_path() -> Path:
    raw = _env_dir(PRODUCTION_SEEN_ENV)
    return Path(raw) if raw else ROOT / "data" / "local" / PRODUCTION_SEEN_NAME


def _clear_production_seen() -> None:
    path = production_seen_path()
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        log(f"cannot clear production heartbeat {path}: {exc}")


_IGNORED_LOG_S = 3600.0
_IGNORED_LOG_MAX = 64
_ignored_logged: dict[tuple[str, str], float] = {}
_ignored_lock = threading.Lock()


def _log_ignored_heartbeat(peer: str, prod: str, msg: str, now: float | None = None) -> None:
    now = time.monotonic() if now is None else now
    key = (peer, prod)
    with _ignored_lock:
        last = _ignored_logged.get(key)
        if last is not None and 0.0 <= now - last < _IGNORED_LOG_S:
            return
        if key not in _ignored_logged and len(_ignored_logged) >= _IGNORED_LOG_MAX:
            del _ignored_logged[min(_ignored_logged, key=_ignored_logged.__getitem__)]
        _ignored_logged[key] = now
    log(msg)


def _write_production_seen(peer_ip: str) -> None:
    ip = _unicast_ip(peer_ip)
    if not ip or central_is_self(ip):
        _log_ignored_heartbeat(str(peer_ip)[:64], "self", f"ignoring production heartbeat from this box ({peer_ip})")
        return
    prod = production_ip()
    if ip != prod:
        _log_ignored_heartbeat(
            ip, prod, f"ignoring production heartbeat from {ip}: only production.host ({prod or 'unset'}) may write it"
        )
        return
    path = production_seen_path()
    try:
        safeio.atomic_write_bytes(
            path,
            f"{int(time.time())} {ip}\n".encode("ascii"),
            mode=0o644,
            sync=False,
        )
    except OSError as exc:
        log(f"cannot write production heartbeat {path}: {exc}")


def is_production_response(data: bytes, peer) -> bool:
    """True only for ``production.host`` responses carrying its primary profile."""
    if len(data) < 12 or not (struct.unpack_from(">H", data, 2)[0] & 0x8000):
        return False
    if b"profile=" not in data:
        return False
    peer_ip = str(peer[0]) if isinstance(peer, tuple) and peer else ""
    ip = _unicast_ip(peer_ip)
    if not ip or central_is_self(ip) or ip != production_ip():
        return False
    did = production_did()
    if did is None:
        return False
    mid = profile_mid()
    for blob in txt_profiles(data):
        if (
            len(blob) == _PROFILE_BLOB_LEN
            and blob[0] == _PROFILE_PREFIX_PRIMARY[0]
            and struct.unpack_from(">I", blob, 5)[0] == did
            and blob[9:17] == mid
        ):
            return True
    return False


def production_query() -> bytes:
    """Build PTR + production TXT mDNS query for ``production.host``."""
    return (
        struct.pack(">HHHHHH", 0, 0, 2, 0, 0, 0)
        + encode_name(SERVICE)
        + struct.pack(">HH", TYPE_PTR, CLASS_IN)
        + encode_name(f"{production_instance()}.{SERVICE}")
        + struct.pack(">HH", TYPE_TXT, CLASS_IN)
    )


def observer_mode() -> bool:
    """True when running in observer-only mode (``XH_MDNS_OBSERVER_ONLY``)."""
    return _env_flag(OBSERVER_ENV)


def observer_enabled() -> bool:
    """True when observer mode may query mDNS (online and ``allow_secondary`` open)."""
    return not offline_mode() and lanplane.open_gate("allow_secondary")


def _wait_for_bind_ip(target: str, timeout: float = 30.0) -> str:
    """Poll until ``target`` is bindable locally, or return ``""`` on timeout/close."""
    if not target:
        return ""
    deadline = time.monotonic() + timeout
    while not _CLOSED.is_set():
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.bind((target, 0))
                return target
        except OSError:
            pass
        if time.monotonic() >= deadline:
            return ""
        if _CLOSED.wait(1.0):
            return ""
    return ""


def _send_query_dest(sock: socket.socket, query: bytes, dest: tuple[str, int]) -> bool:
    try:
        sock.sendto(query, dest)
    except OSError as exc:
        if sock.fileno() < 0 or _CLOSED.is_set():
            return False
        query_log(f"production query {dest[0]} failed: {exc}")
    return True


def observe_production() -> None:
    """Query production central, record heartbeat, and unicast-reflect primary replies."""
    if not observer_enabled():
        why = "offline switch is set" if offline_mode() else "allow_secondary gate is closed"
        log(f"production observer idle: {why}")
        _park()
        return
    if _CLOSED.is_set():
        log("production observer stop requested before bind")
        return

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    _register(sock)
    try:
        if _CLOSED.is_set():
            log("production observer stop requested during bind")
            return
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        try:
            lan = local_ip()
            if lan and not _wait_for_bind_ip(lan):
                log(f"production observer: {lan} not local after 30s; falling back to 0.0.0.0")
                lan = ""
            sock.bind((lan or "0.0.0.0", 0))
            membership = lan or "0.0.0.0"
            try:
                sock.setsockopt(
                    socket.IPPROTO_IP,
                    socket.IP_ADD_MEMBERSHIP,
                    socket.inet_aton(GROUP) + socket.inet_aton(membership),
                )
            except OSError as exc:
                log(f"production observer multicast join {membership} failed: {exc}")
                log("production observer continuing with unicast queries only")
        except OSError as exc:
            log(f"production observer cannot listen on mDNS: {exc}")
            raise SystemExit(1) from exc
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        sock.settimeout(0.5)
        log(
            f"observing {production_ip() or 'production.host'} "
            f"({production_instance()}.{SERVICE}, primary profile 0x14); "
            f"publishing nothing; heartbeat only from production.host"
        )

        next_query = 0.0
        last_heartbeat = 0.0
        gate_checked_at = 0.0
        obs_buf = bytearray(4096)
        obs_view = memoryview(obs_buf)
        use_obs_recv_into = isinstance(sock, _REAL_SOCKET_TYPE)
        while not _CLOSED.is_set():
            refresh_role_lease()
            now = time.monotonic()
            if (now - gate_checked_at) >= 3.0:
                gate_checked_at = now
                if not observer_enabled():
                    _clear_production_seen()
                    log("production observer gate closed; stopping mDNS observation")
                    return
            if now >= next_query:
                query = production_query()
                dests = [(GROUP, MPORT)]
                ip = production_ip()
                if ip and not central_is_self(ip):
                    dests.append((ip, MPORT))
                for dest in dests:
                    if not _send_query_dest(sock, query, dest):
                        break
                next_query = now + PRODUCTION_QUERY_INTERVAL
            try:
                if use_obs_recv_into:
                    nbytes, peer = sock.recvfrom_into(obs_buf)
                    data = bytes(obs_view[:nbytes])
                else:
                    data, peer = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError as exc:
                if sock.fileno() < 0 or _CLOSED.is_set():
                    break
                log(f"production observer recv failed: {exc}")
                continue
            if not is_production_response(data, peer):
                continue
            now = time.monotonic()
            if now - last_heartbeat >= PRODUCTION_HEARTBEAT_INTERVAL:
                _write_production_seen(str(peer[0]))
                last_heartbeat = now
                query_log(f"production heartbeat from {peer[0]}")
            _maybe_reflect(data, peer, sock, force=True)
    except KeyboardInterrupt:
        log("production observer interrupted; shutting down")
    finally:
        _register(None)
        _close_reflect()
        flush_all()
        sock.close()


def record(name: str, rtype: int, rdata: bytes, flush: bool = True) -> bytes:
    """Encode one DNS resource record with bounded ``rdlength``."""
    rclass = CLASS_IN | (CACHE_FLUSH if flush else 0)
    blob = rdata if isinstance(rdata, bytes) and len(rdata) <= _MAX_RDATA else bytes(rdata)[:_MAX_RDATA]
    return encode_name(name) + struct.pack(">HHIH", rtype, rclass, TTL, len(blob)) + blob


def _dinfo() -> dict:
    """Read public ``identity/current`` device fields, or ``{}`` on store error."""
    try:
        info = STORE.dinfo()
    except Exception as exc:
        log(f"identity read failed ({exc}); advertising without did/model")
        return {}
    return dict(info) if isinstance(info, dict) else {}


def _txt_value(value) -> str:
    """Normalize a scalar TXT field: strip control chars and clamp to ``_MAX_TXT_VALUE``."""
    if isinstance(value, str):
        text = value
    elif isinstance(value, int) and not isinstance(value, bool):
        text = str(value)
    else:
        return ""
    return _CTRL_RE.sub("", text).strip()[:_MAX_TXT_VALUE]


def _did_u32(value) -> int | None:
    """Parse ``value`` as an unsigned 32-bit DID, or return None."""
    text = _txt_value(value)
    if not text:
        return None
    try:
        n = int(text)
    except ValueError:
        return None
    return n if 0 <= n <= 0xFFFFFFFF else None


def _publishable_did(info: dict, *, log_refuse: bool = False) -> int | None:
    """Return publishable DID, withholding ``production.did`` while its gate is closed."""
    if not isinstance(info, dict):
        return None
    raw = info.get("did")
    n = _did_u32(raw)
    if n is None:
        return None
    if lanplane.open_gate("allow_production_identity"):
        return n
    if is_production_did(raw) or is_production_did(n):
        if log_refuse:
            log("not publishing production did in TXT "
                "(lan_plane.allow_production_identity is closed)")
        return None
    return n


def _parse_priority(text: str) -> bytes:
    """Parse three dotted octets, or return ``b""``."""
    parts = text.split(".")
    if len(parts) != 3:
        return b""
    out: list[int] = []
    for part in parts:
        if not part.isascii() or not part.isdigit() or not (1 <= len(part) <= 3):
            return b""
        n = int(part)
        if n > 255:
            return b""
        out.append(n)
    return bytes(out)


def _priority_octets() -> bytes:
    """Return 3-byte ``local.priority`` octets, or ``DEFAULT_PRIORITY_OCTETS``."""
    raw = _txt_value(get("local.priority", DEFAULT_VERSION)) or DEFAULT_VERSION
    return _parse_priority(raw) or DEFAULT_PRIORITY_OCTETS


def profile_blob(info: dict | None = None) -> bytes:
    """Build 23-byte vendor profile: prefix(5) | DID u32be(4) | mid(8) | priority(3) | tail(3)."""
    if info is None:
        info = _dinfo()
    did = _publishable_did(info, log_refuse=True) or 0
    blob = (
        profile_prefix()
        + struct.pack(">I", did)
        + profile_mid()
        + _priority_octets()
        + _PROFILE_TAIL
    )
    return blob[:_PROFILE_BLOB_LEN]


def txt_rdata() -> bytes:
    """Encode TXT rdata as a single ``profile=<std base64>`` character-string."""
    raw = mdns_wire.clamp_utf8(
        "profile=" + base64.b64encode(profile_blob()).decode("ascii"),
        _MAX_TXT_STRING,
    )
    if len(raw) + 1 > _MAX_TXT_RDATA:
        raw = raw[: _MAX_TXT_RDATA - 1]
    return bytes([len(raw)]) + raw


_TXT_LOCK = threading.Lock()
_TXT_KEY: tuple | None = None


def _stat_key(path: Path) -> tuple[int, int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _identity_key() -> tuple | None:
    """Return ``(mtime_ns, size, ino)`` tuple for store files and ``gw_role``, or None."""
    try:
        dinfo_path = STORE.dinfo_path
        secrets_path = STORE.secrets_path
    except AttributeError:
        return None
    return (_stat_key(dinfo_path), _stat_key(secrets_path), _stat_key(_gw_role_path()))


def reset_txt_tracking() -> None:
    """Clear cached TXT stat fingerprint (for tests)."""
    global _TXT_KEY
    with _TXT_LOCK:
        _TXT_KEY = None


def refresh_txt(table: dict[tuple[str, int], bytes]) -> bool:
    """Rebuild the TXT record in ``table`` when identity/role files change."""
    global _TXT_KEY
    key = _identity_key()
    with _TXT_LOCK:
        if key is not None and key == _TXT_KEY:
            return False
    txt_keys = [k for k in table if k[1] == TYPE_TXT]
    if not txt_keys:
        with _TXT_LOCK:
            _TXT_KEY = key
        return False
    name = txt_keys[0][0]
    try:
        fresh = record(name, TYPE_TXT, txt_rdata())
    except Exception as exc:
        log(f"txt refresh failed ({exc}); keeping the published record")
        return False
    changed = fresh != table.get((name, TYPE_TXT))
    if changed:
        table[(name, TYPE_TXT)] = fresh
    with _TXT_LOCK:
        _TXT_KEY = key
    return changed


def hardware_token(model: str = "") -> str:
    """Extract uppercased alphanumeric hardware token from ``model`` (e.g. ``RD08``)."""
    raw = model.strip() if isinstance(model, str) else ""
    token = _TOKEN_DROP_RE.sub("", (raw or DEFAULT_MODEL).rsplit(".", 1)[-1])
    return token[:_MAX_TOKEN].upper() or DEFAULT_TOKEN


def miwifi_hostname(*, model: str = "", override: str | None = None) -> str:
    """Resolve sanitized ``MiWiFi-{HW}-srv`` label (env, ``hub.yaml``, or identity model)."""
    if override is None:
        override = os.environ.get("MIWIFI_HOSTNAME") or get("lan_plane.miwifi_hostname", "")
    name = _label(_strip_local(override))
    if name:
        return name
    src = model if isinstance(model, str) and model.strip() else _dinfo().get("model")
    return _label(f"MiWiFi-{hardware_token(_txt_value(src) or DEFAULT_MODEL)}-srv")


def active_flags() -> tuple[bool, bool]:
    """Return ``(include_miot, include_miwifi)``; ``(False, False)`` means idle."""
    if offline_mode():
        return False, False
    return lanplane.open_gate(GATE), lanplane.open_gate(MIWIFI_GATE)


def answers(
    ip: str,
    *,
    include_miot: bool = False,
    include_miwifi: bool = False,
    miwifi_host: str | None = None,
) -> dict[tuple[str, int], bytes]:
    """Build sanitized mDNS record table for enabled advertisement gates."""
    table: dict[tuple[str, int], bytes] = {}
    addr = advertisable(ip)
    if not addr and (include_miot or include_miwifi):
        addr = advertisable(local_ip())
        log(f"advertise ip {ip!r} is not a usable unicast address; "
            f"using {addr or 'none — publishing no A record'}")
    rdata = socket.inet_aton(addr) if addr else b""
    if include_miot:
        instance = instance_name()
        if not instance:
            log(f"not advertising {SERVICE}: no instance name that differs from "
                f"production {production_instance()!r}")
        else:
            inst = f"{instance}.{SERVICE}"
            target_host = srv_target()
            target = f"{target_host}.local"
            srv = struct.pack(">HHH", 0, 0, srv_port()) + encode_name(target)
            table[(SERVICE, TYPE_PTR)] = record(SERVICE, TYPE_PTR, encode_name(inst), flush=False)
            table[(inst, TYPE_SRV)] = record(inst, TYPE_SRV, srv)
            table[(inst, TYPE_TXT)] = record(inst, TYPE_TXT, txt_rdata())
            own_host = host_name() or DEFAULT_HOSTNAME
            central_label = production_host().lower()
            own_lower = own_host.lower()
            if rdata and own_lower != central_label:
                own = f"{own_host}.local"
                table[(own, TYPE_A)] = record(own, TYPE_A, rdata, flush=True)
            target_lower = target_host.lower()
            if rdata and target_lower != central_label and target_lower != own_lower:
                table[(target, TYPE_A)] = record(target, TYPE_A, rdata, flush=True)
    if include_miwifi and rdata:
        name = f"{miwifi_hostname(override=miwifi_host)}.local"
        table[(name, TYPE_A)] = record(name, TYPE_A, rdata)
    return table


_REPLY_LOOKUP_CACHE: tuple[dict[tuple[str, int], bytes], dict[tuple[str, int], bytes]] | None = None


_QUERY_HDR_STRUCT = struct.Struct(">HH")


def reply_for(
    query: bytes,
    table: dict[tuple[str, int], bytes],
    limiter: RecordRateLimit | None = None,
) -> bytes:
    """Build mDNS response for ``query`` from ``table``, or ``b""`` if nothing applies."""
    global _REPLY_LOOKUP_CACHE
    query_len = len(query)
    if query_len < 12 or not table:
        return b""
    flags, qdcount = _QUERY_HDR_STRUCT.unpack_from(query, 2)
    if (flags & 0x8000) or qdcount == 0:
        return b""
    qdcount = min(qdcount, 64)
    cached_l = _REPLY_LOOKUP_CACHE
    if cached_l is not None and cached_l[0] == table:
        lookup = cached_l[1]
    else:
        lookup = {(n.lower(), t): rec for (n, t), rec in table.items()}
        _REPLY_LOOKUP_CACHE = (dict(table), lookup)
    body_parts: list[bytes] = []
    count = 0
    off = 12
    answered: set[tuple[str, int]] = set()
    for _ in range(qdcount):
        name, off = decode_name(query, off)
        if off + 4 > query_len:
            break
        qtype = _QUERY_HDR_STRUCT.unpack_from(query, off)[0]
        off += 4
        name_lower = name.lower()
        wants = _ANY_TYPES if qtype == TYPE_ANY else (qtype,)
        for want in wants:
            key = (name_lower, want)
            rec = lookup.get(key)
            if not rec or key in answered:
                continue
            if limiter is not None and not limiter.allow(key):
                continue
            answered.add(key)
            body_parts.append(rec)
            count += 1
    if not count:
        return b""
    extra_parts: list[bytes] = []
    extra_n = 0
    if any(typ in _MIOT_TRIGGER_TYPES and "_miot-central" in name for name, typ in answered):
        for key, rec in lookup.items():
            if key in answered or key[1] not in _EXTRA_TYPES:
                continue
            if limiter is not None and not limiter.allow(key):
                continue
            answered.add(key)
            extra_parts.append(rec)
            extra_n += 1
    return struct.pack(">HHHHHH", 0, 0x8400, 0, count, 0, extra_n) + b"".join(body_parts) + b"".join(extra_parts)


def central_gate_why() -> str:
    """Return reason ``_miot-central`` must be withheld, or ``""`` when servable."""
    ip = seen_fresh(production_seen_path())
    want = production_ip()
    if not ip or not want or ip != want:
        return "no fresh production heartbeat from production.host"
    path = _gw_role_path()
    try:
        st = os.lstat(path)
    except OSError:
        return "gw_role is missing"
    if not stat.S_ISREG(st.st_mode):
        return "gw_role is not a regular file"
    age = time.time() - st.st_mtime
    if age < 0 or age > GATE_ROLE_MAX_AGE_S:
        return "gw_role is stale (gw_runlevel is not running)"
    role = _gw_role()
    if role != "secondary":
        return f"gw_role is {role or 'empty'!r}, not 'secondary'"
    return ""


def central_gate_open() -> bool:
    return not central_gate_why()


def miot_keys(table: dict[tuple[str, int], bytes]) -> frozenset:
    """Return keys of ``table`` belonging to ``_miot-central`` (excluding MiWiFi A)."""
    wifi = f"{miwifi_hostname()}.local".lower()
    return frozenset(k for k in table if k[1] != TYPE_A or k[0].lower() != wifi)


def _with_ttl(rec: bytes, ttl: int) -> bytes:
    """Return encoded resource record ``rec`` with TTL replaced by ``ttl``."""
    _name, off = decode_name(rec, 0)
    if off + 10 > len(rec):
        return rec
    return rec[:off + 4] + struct.pack(">I", ttl) + rec[off + 8:]


def goodbye(table: dict[tuple[str, int], bytes]) -> bytes:
    """Build RFC 6762 §10.1 goodbye packet (TTL 0) for ``table``."""
    return announcement({k: _with_ttl(v, 0) for k, v in table.items()})


_GOODBYE = b""
_GOODBYE_LOCK = threading.Lock()


def _arm_goodbye(payload: bytes) -> None:
    global _GOODBYE
    with _GOODBYE_LOCK:
        _GOODBYE = payload


def send_goodbye(sock) -> bool:
    """Multicast the armed goodbye packet once and clear it."""
    global _GOODBYE
    with _GOODBYE_LOCK:
        payload, _GOODBYE = _GOODBYE, b""
    if not payload or sock is None:
        return False
    try:
        sock.sendto(payload, (GROUP, MPORT))
    except (OSError, ValueError) as exc:
        log(f"goodbye not sent: {exc}")
        return False
    return True


def holddown_s(flaps: int) -> float:
    """Compute exponential withdrawal hold-down in seconds (5 min..1 h)."""
    return min(HOLDDOWN_MIN_S * (2 ** max(0, flaps - 1)), HOLDDOWN_MAX_S)


def announcement(table: dict[tuple[str, int], bytes]) -> bytes:
    recs = list(table.values())
    if not recs:
        return b""
    return struct.pack(">HHHHHH", 0, 0x8400, 0, len(recs), 0, 0) + b"".join(recs)


def _announce_txt(sock, table: dict[tuple[str, int], bytes], limiter: RecordRateLimit) -> bool:
    """Multicast the updated TXT record alone if permitted by ``limiter``."""
    keys = [k for k in table if k[1] == TYPE_TXT]
    if not keys or not limiter.allow(keys[0]):
        return False
    try:
        sock.sendto(announcement({keys[0]: table[keys[0]]}), (GROUP, MPORT))
    except OSError as exc:
        if sock.fileno() < 0:
            return False
        log(f"txt re-announce failed: {exc}")
        return False
    return True


def _idle_why() -> str:
    if offline_mode():
        pinned = "/".join(name for name in OFFLINE_ENV_VARS if _env_flag(name))
        return f"{pinned} is set"
    seen: list[str] = []
    for name in (GATE, MIWIFI_GATE):
        why = lanplane.why_closed(name)
        if why and why not in seen:
            seen.append(why)
    return "; ".join(seen) or "gate closed"


def _park() -> None:
    """Idle until ``close()`` without opening a socket."""
    while not _CLOSED.wait(ROLE_LEASE_REFRESH_S):
        refresh_role_lease()


_HELP_WORDS = ("-h", "--help", "help")

USAGE = """usage: mdns_advertise.py   (takes no arguments)
  Advertises _miot-central._tcp and MiWiFi-{HW}-srv.local A on 224.0.0.251.
  Gated by lan_plane.enabled plus lan_plane.mdns_miot_central /
  lan_plane.miwifi_discovery in hub.yaml, and never edits that file. While a
  gate is closed, or XH_OFFLINE=1 is set, it prints why and idles: no socket,
  no multicast membership, no answers.
  Normally started by lan/run.py inside the sidecar container; `xh lan start`
  arms it (hub.yaml gates plus the arm flag). There is no compose profile for
  the LAN plane."""


def argless(argv, prog: str, usage: str):
    """Handle ``-h/--help/help`` (0) or unexpected CLI args (2); return None to run."""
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
    write_line(
        sys.stderr,
        f"{prog}: unexpected argument {args[0]!r} (this takes none)\n{usage}\n",
    )
    return 2


def idle_closed() -> None:
    log(f"not advertising: {_idle_why()}")
    log(f"would publish {instance_name() or '(no instance)'}.{SERVICE} on "
        f":{srv_port()} and {miwifi_hostname()}.local A; "
        f"production instance is {production_instance()}")
    _park()


def main(argv: list[str] | None = None) -> int:
    status = argless(argv, "mdns_advertise.py", USAGE)
    if status is not None:
        return status
    why = claim_role(observer_mode())
    if why:
        log(why)
        if __name__ == "__main__":
            raise SystemExit(1)
        _park()
        return 1
    try:
        return _main_claimed()
    finally:
        _release_role()


def _main_claimed() -> int:
    if observer_mode():
        observe_production()
        return 0
    while not _CLOSED.is_set():
        miot, miwifi = active_flags()
        if not miot and not miwifi:
            log(f"not advertising: {_idle_why()}")
            while not _CLOSED.wait(min(ROLE_LEASE_REFRESH_S, 1.0)):
                refresh_role_lease()
                miot, miwifi = active_flags()
                if miot or miwifi:
                    break
            if _CLOSED.is_set():
                return 0
        if not _serve_active_round(miot=miot, miwifi=miwifi):
            return 0
    return 0


def _serve_active_round(*, miot: bool, miwifi: bool) -> bool:
    """Advertise active records until gates close (returns True) or stop (False)."""
    ip = local_ip()
    table = answers(ip, include_miot=miot, include_miwifi=miwifi)
    if not table:
        log("nothing publishable after validating instance/host/ip; waiting for config change")
        return not _CLOSED.wait(1.0)
    miot_set = miot_keys(table)
    miwifi_only = {k: v for k, v in table.items() if k not in miot_set} if miot_set else table

    def served() -> dict[tuple[str, int], bytes]:
        return table if (not miot_set or gate_open) else miwifi_only

    gate_open = False
    if miot_set:
        why_closed = central_gate_why()
        gate_open = not why_closed
        if why_closed:
            log(f"_miot-central withheld: {why_closed}")
    published = {name for (name, _rtype) in table}
    parts: list[str] = []
    inst_name = instance_name() if miot else ""
    if inst_name:
        parts.append(
            f"{inst_name}.{SERVICE} SRV {srv_target()}.local:{srv_port()} "
            f"(A {ip} only if not 主 hostname) — {lanplane.risk(GATE)}"
        )
    if miwifi:
        wifi_name = miwifi_hostname()
        if f"{wifi_name}.local" in published:
            parts.append(f"{wifi_name}.local A -> {ip} — {lanplane.risk(MIWIFI_GATE)}")
    log("advertising " + "; ".join(parts))
    if _CLOSED.is_set():
        log("stop requested before bind; no socket opened")
        return False
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    _register(sock)
    reopen = False
    try:
        if _CLOSED.is_set():
            log("stop requested during bind; releasing the socket")
            return False
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        try:
            sock.bind(("", MPORT))
        except OSError as exc:
            log(f"bind :{MPORT} failed: {exc}")
            raise SystemExit(1) from exc
        membership = ip
        try:
            sock.setsockopt(
                socket.IPPROTO_IP,
                socket.IP_ADD_MEMBERSHIP,
                socket.inet_aton(GROUP) + socket.inet_aton(membership),
            )
        except OSError as exc:
            membership = "0.0.0.0"
            log(f"multicast join {ip} failed ({exc}); joining {membership}")
            try:
                sock.setsockopt(
                    socket.IPPROTO_IP,
                    socket.IP_ADD_MEMBERSHIP,
                    socket.inet_aton(GROUP) + socket.inet_aton(membership),
                )
            except OSError as fallback_exc:
                log(f"multicast join {membership} failed: {fallback_exc}")
                raise SystemExit(1) from fallback_exc
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        sock.settimeout(1.0 if miot_set else 5.0)
        limiter = RecordRateLimit()
        if gate_open:
            _arm_goodbye(goodbye({k: v for k, v in table.items() if k in miot_set}))
        served_table = served()
        announce = announcement(served_table)
        for _ in range(3):
            if announce:
                try:
                    sock.sendto(announce, (GROUP, MPORT))
                except OSError as exc:
                    if sock.fileno() < 0:
                        log("socket closed; exiting")
                        return False
                    log(f"announce failed: {exc}")
                else:
                    limiter.mark(served_table)
            if _CLOSED.wait(1):
                log("socket closed; exiting")
                return False
        errors = 0
        txt_checked_at = 0.0
        gate_checked_at = _mono()
        flags_checked_at = gate_checked_at
        flaps = 0
        holddown_until = 0.0
        held_logged = False
        published_at = _mono() if gate_open else None
        srv_buf = bytearray(4096)
        srv_view = memoryview(srv_buf)
        use_srv_recv_into = isinstance(sock, _REAL_SOCKET_TYPE)
        while not _CLOSED.is_set():
            refresh_role_lease()
            try:
                if use_srv_recv_into:
                    nbytes, peer = sock.recvfrom_into(srv_buf)
                    data = bytes(srv_view[:nbytes])
                else:
                    data, peer = sock.recvfrom(4096)
                errors = 0
            except socket.timeout:
                data, peer = None, None
                errors = 0
            except OSError as exc:
                if sock.fileno() < 0 or _CLOSED.is_set():
                    log("socket closed; exiting")
                    break
                errors += 1
                log(f"recv failed: {exc}")
                if errors >= 5:
                    log("too many consecutive recv errors; exiting")
                    raise SystemExit(1) from exc
                if _CLOSED.wait(0.2):
                    break
                continue
            now = _mono()
            if now - flags_checked_at >= 1.0:
                flags_checked_at = now
                cur_miot, cur_miwifi = active_flags()
                if (cur_miot, cur_miwifi) != (miot, miwifi):
                    if gate_open:
                        send_goodbye(sock)
                        gate_open = False
                    log(f"lan_plane gates changed ({miot},{miwifi}) -> ({cur_miot},{cur_miwifi}); closing socket")
                    reopen = True
                    break
            if miot_set and now - gate_checked_at >= RECORD_MIN_INTERVAL:
                gate_checked_at = now
                why_closed = central_gate_why()
                if gate_open and why_closed:
                    gate_open = False
                    send_goodbye(sock)
                    limiter.reset()
                    if published_at is not None and now - published_at >= HOLDDOWN_RESET_S:
                        flaps = 0
                    published_at = None
                    flaps += 1
                    hold = holddown_s(flaps)
                    holddown_until = now + hold
                    held_logged = False
                    log(f"_miot-central withdrawn: {why_closed}; flap #{flaps}, "
                        f"held down for {hold:.0f} s")
                elif not gate_open and not why_closed:
                    if now < holddown_until:
                        if not held_logged:
                            held_logged = True
                            log(f"_miot-central stays withheld: held down for "
                                f"{holddown_until - now:.0f} s more after flap #{flaps}")
                    else:
                        gate_open = True
                        published_at = now
                        miot_records = {k: v for k, v in table.items() if k in miot_set}
                        announce = announcement(miot_records)
                        gone = False
                        for n in range(REANNOUNCE_COUNT):
                            try:
                                sock.sendto(announce, (GROUP, MPORT))
                            except OSError as exc:
                                if sock.fileno() < 0:
                                    gone = True
                                    break
                                log(f"announce failed: {exc}")
                            else:
                                limiter.mark(miot_set)
                            if n + 1 < REANNOUNCE_COUNT and _CLOSED.wait(1):
                                gone = True
                                break
                        if gone:
                            log("socket closed; exiting")
                            break
                        _arm_goodbye(goodbye(miot_records))
                        log("_miot-central published: production.host is a visible primary and this box is secondary")
            if data is None:
                continue
            now = time.monotonic()
            if now - txt_checked_at >= RECORD_MIN_INTERVAL:
                txt_checked_at = now
                if refresh_txt(table) and gate_open and _announce_txt(sock, table, limiter):
                    query_log("identity changed; re-announced TXT")
            _maybe_reflect(data, peer, sock)
            if len(data) < 12 or (data[2] & 0x80):
                continue
            out = reply_for(data, served(), limiter)
            if not out:
                continue
            try:
                sock.sendto(out, (GROUP, MPORT))
            except OSError as exc:
                if sock.fileno() < 0:
                    log("socket closed; exiting")
                    break
                query_log(f"answer to {peer[0]} failed: {exc}")
                continue
            query_log(f"answered query from {peer[0]}")
    except KeyboardInterrupt:
        reopen = False
        log("interrupted; shutting down")
    finally:
        _register(None)
        _close_reflect()
        send_goodbye(sock)
        sock.close()
        flush_all()
    return reopen and not _CLOSED.is_set()


def _term(_signum, _frame):
    raise KeyboardInterrupt


def _set_signal(sig: int, handler, old: dict | None = None) -> None:
    try:
        prev = signal.signal(sig, handler)
    except (OSError, ValueError, TypeError):
        return
    if old is not None:
        old[sig] = prev


def run_as_script(argv: list[str] | None) -> int:
    """Entrypoint for ``python -m lan.mdns_advertise``; turns SIGTERM into clean stop."""
    old = {}
    if threading.current_thread() is threading.main_thread():
        _set_signal(signal.SIGTERM, _term, old)
        _set_signal(signal.SIGINT, _term, old)
    try:
        return main(argv)
    except KeyboardInterrupt:
        log("interrupted; shutting down")
        return 0
    finally:
        for sig, handler in old.items():
            _set_signal(sig, handler)


if __name__ == "__main__":
    raise SystemExit(run_as_script(sys.argv[1:]))
