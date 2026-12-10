"""Shared pure-Python mDNS primary-hub election and peer-state helpers.

Used by ``lan/linux_mdns.py`` and ``lan/apple_hostd.py`` so Linux containers
do not import macOS-only ``dns-sd`` / host daemon code.
"""
from __future__ import annotations

import base64
import contextlib
from dataclasses import dataclass
import errno
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import threading
import time

import hubconf
import identity_store
from net.tcp_splice import close_sock
import safeio

_DEFAULT_ROOT = Path(__file__).resolve().parents[1]

_SEEN_REFRESH_S = 30.0
_LIVENESS_POLL_S = 8.0
_LIVENESS_FAIL_LIMIT = 2
_FAILOVER_GRACE_S = 12.0
_STARTUP_HOLD_S = 30.0
_TCP_PROBE_TIMEOUT_S = 2.5
_RECONFIRM_REPEAT_S = 300.0

_OFFLINE_ENVS = ("XH_OFFLINE", "XH_MDNS_ADVERTISE_OFFLINE")
_DEFAULT_INSTANCE = "xiaomi-gateway-hub1-0002"
_DEFAULT_PROD_INSTANCE = "xiaomi-gateway-hub1-0001"
_VENDOR_INSTANCE_FMT = "xiaomi-gateway-hub1-%04d"
_PLACEHOLDER_PROFILE_MID = bytes.fromhex("0102030405060708")

_DIAG_LOCK = threading.Lock()
_PROBE_ERRORS: dict[tuple[str, int], str] = {}
_RESOLVE_FAIL: dict[str, str] = {}
_DIAG_CAP = 64

_LAST_ATOMIC_LOCK = threading.Lock()
_LAST_ATOMIC_TEXT: dict[str, tuple[str, int, int, int]] = {}

_ROLE_LOCK = threading.Lock()
_ROLE_CACHE: dict[Path, tuple[tuple[int, int, int], str]] = {}

_REG_INST_RE = re.compile(r"[A-Za-z0-9_-]+")
_REG_PROF_RE = re.compile(r"[A-Za-z0-9+/=]{1,128}")
_SAFE_LABEL_RE = re.compile(r"[^A-Za-z0-9._ -]")


@dataclass
class PeerHub:
    instance: str
    host: str
    ip: str
    port: int
    role_byte: int
    did: int
    mid: bytes
    priority: tuple[int, int, int]
    profile_b64: str = ""

    @property
    def priority_str(self) -> str:
        return f"{self.priority[0]}.{self.priority[1]}.{self.priority[2]}"

    @property
    def role_name(self) -> str:
        return "primary" if self.role_byte == 0x14 else "backup"

    def to_json_dict(self) -> dict:
        out = {
            "ip": self.ip,
            "port": self.port,
            "did": self.did,
            "priority": self.priority_str,
            "role": self.role_name,
            "role_byte": self.role_byte,
            "instance": self.instance,
            "host": self.host,
            "mid": self.mid.hex(),
        }
        if self.profile_b64:
            out["profile"] = self.profile_b64
        return out


def offline_env() -> str | None:
    """Return active offline override env var name, or None."""
    for name in _OFFLINE_ENVS:
        if safeio.env_flag(name):
            return name
    return None


def miwifi_hostname(default: str) -> str:
    """Return configured MiWiFi hostname, falling back from ``XiaoQiang*``."""
    host = str(hubconf.get("lan_plane.miwifi_hostname", default) or default).strip()
    return default if host.lower().startswith("xiaoqiang") else host


def prod_config(default_did: str = "", fallback_host: str = "192.168.1.202") -> tuple[str, int]:
    """Return ``(production.host, production.did_int)``."""
    host = str(hubconf.get("production.host", "192.168.1.202") or fallback_host).strip()
    raw_did = str(hubconf.get("production.did", default_did) or default_did).strip()
    did = int(raw_did) if raw_did.isascii() and raw_did.isdigit() else 0
    return host, did


def file_sig(path: Path, *, follow_symlinks: bool = True) -> tuple[int, int] | None:
    """Return ``(st_mtime_ns, st_size)`` for ``path``, or None."""
    try:
        st = path.stat() if follow_symlinks else os.lstat(path)
    except OSError:
        return None
    if not follow_symlinks and not stat.S_ISREG(st.st_mode):
        return None
    return (int(st.st_mtime_ns), int(st.st_size))


def udp_send(sock: socket.socket, data: bytes, addr: tuple[str, int]) -> bool:
    """Send UDP datagram quietly; return False on OSError."""
    try:
        sock.sendto(data, addr)
        return True
    except OSError:
        return False


def parse_txt_profile(rdata: bytes) -> str:
    """Extract ``profile=<b64>`` from RFC 6763 length-prefixed TXT rdata."""
    pos = 0
    n = len(rdata)
    while pos < n:
        ln = rdata[pos]
        pos += 1
        if pos + ln > n:
            break
        item = rdata[pos : pos + ln].decode("utf-8", "replace")
        pos += ln
        if item.startswith("profile="):
            return item.split("=", 1)[1].strip()
    return ""


def parse_profile_blob(profile_b64: str) -> tuple[int, int, bytes, tuple[int, int, int]] | None:
    """Decode 23-byte Xiaomi ``_miot-central._tcp`` profile TXT blob."""
    text = (profile_b64 or "").strip()
    if not text or len(text) > 128:
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception:
        return None
    if len(raw) < 20:
        return None
    role_byte = raw[0]
    did = struct.unpack(">I", raw[5:9])[0]
    mid = raw[9:17]
    priority = (raw[17], raw[18], raw[19])
    return role_byte, did, mid, priority


def _valid_lan_ip(ip: str, self_ip: str = "") -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return False
    return not (self_ip and ip == self_ip)


def select_primary(
    peers: dict[str, PeerHub],
    own_mid: bytes,
    own_inst: str,
    self_ip: str,
) -> PeerHub | None:
    """Return the highest-priority 0x14 primary hub matching our family mid."""
    own_inst_l = own_inst.lower()
    candidates = [
        peer
        for inst, peer in peers.items()
        if inst.lower() != own_inst_l
        and _valid_lan_ip(peer.ip, self_ip)
        and peer.role_byte == 0x14
        and (not own_mid or peer.mid == own_mid)
    ]
    return max(candidates, key=lambda p: (p.priority, p.did)) if candidates else None


def learn_family_mid(peers: dict[str, PeerHub], family_mid: bytes, prod_did: int) -> bytes:
    """Learn the production hub's 8-byte family mid once visible in ``peers``."""
    if not prod_did:
        return family_mid
    for peer in peers.values():
        if peer.did == prod_did and len(peer.mid) == 8 and peer.mid != family_mid:
            return peer.mid
    return family_mid


def _probe_reason(exc: BaseException) -> str:
    if isinstance(exc, socket.timeout):
        return "timeout"
    code = getattr(exc, "errno", None)
    if isinstance(code, int):
        return errno.errorcode.get(code, f"errno {code}")
    return type(exc).__name__


def _remember(table: dict, key, value: str) -> None:
    if key not in table and len(table) >= _DIAG_CAP:
        table.clear()
    table[key] = value


def record_probe_errno(key: tuple[str, int], err_no: int) -> None:
    """Record or clear a probe failure errno under ``_DIAG_LOCK``."""
    err_name = errno.errorcode.get(err_no, f"ERR_{err_no}") if err_no else ""
    with _DIAG_LOCK:
        if err_name:
            _remember(_PROBE_ERRORS, key, err_name)
        else:
            _PROBE_ERRORS.pop(key, None)


def last_probe_error(ip: str, port: int) -> str:
    """Return failure reason from last ``tcp_reachable(ip, port)``."""
    with _DIAG_LOCK:
        return _PROBE_ERRORS.get((ip, port), "")


def last_resolve_failure(inst: str) -> str:
    """Return step where last ``resolve_peer(inst)`` failed."""
    with _DIAG_LOCK:
        return _RESOLVE_FAIL.get(inst, "")


def tcp_reachable(ip: str, port: int, timeout: float = _TCP_PROBE_TIMEOUT_S) -> bool:
    """Return True if ``(ip, port)`` accepts TCP within ``timeout`` seconds."""
    if not ip or not (1 <= port <= 65535):
        return False
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
        with _DIAG_LOCK:
            _PROBE_ERRORS.pop((ip, port), None)
        return True
    except OSError as exc:
        with _DIAG_LOCK:
            _remember(_PROBE_ERRORS, (ip, port), _probe_reason(exc))
        return False
    finally:
        close_sock(sock)


def _atomic_write_text(path: Path, text: str) -> None:
    key = str(path)
    try:
        st = os.lstat(path)
        sig = (int(st.st_mtime_ns), int(st.st_size), int(st.st_ino))
    except OSError:
        sig = None
    with _LAST_ATOMIC_LOCK:
        prev = _LAST_ATOMIC_TEXT.get(key)
        if prev is not None and prev[0] == text and sig is not None and prev[1:] == sig:
            return
    safeio.atomic_write_text(path, text, refuse_symlink=False)
    try:
        st2 = os.lstat(path)
        new_sig = (int(st2.st_mtime_ns), int(st2.st_size), int(st2.st_ino))
    except OSError:
        return
    with _LAST_ATOMIC_LOCK:
        if len(_LAST_ATOMIC_TEXT) >= 32:
            _LAST_ATOMIC_TEXT.clear()
        _LAST_ATOMIC_TEXT[key] = (text, *new_sig)


def _read_small_nofollow(path: Path, cap: int = 4096) -> bytes:
    return safeio.read_bytes_capped(path, cap, truncate=True) or b""


def _read_local_gw_role(root: Path) -> str:
    role_path = root / "data" / "local" / "gw_role"
    try:
        st = os.lstat(role_path)
    except OSError:
        with _ROLE_LOCK:
            _ROLE_CACHE.pop(role_path, None)
        return ""
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        with _ROLE_LOCK:
            _ROLE_CACHE.pop(role_path, None)
        return ""
    sig = (int(st.st_mtime_ns), int(st.st_size), int(st.st_ino))
    with _ROLE_LOCK:
        cached = _ROLE_CACHE.get(role_path)
        if cached is not None and cached[0] == sig:
            return cached[1]
    raw = _read_small_nofollow(role_path, 64)
    role = raw.decode("utf-8", "replace").strip().lower()
    with _ROLE_LOCK:
        if len(_ROLE_CACHE) >= 32:
            _ROLE_CACHE.clear()
        _ROLE_CACHE[role_path] = (sig, role)
    return role


def write_live_peers(root: Path, peers: dict[str, PeerHub]) -> None:
    local_dir = root / "data" / "local"
    payload = {"peers": [peers[k].to_json_dict() for k in sorted(peers)]}
    _atomic_write_text(
        local_dir / "live-peers.json",
        json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n",
    )


def read_central_register(root: Path) -> tuple[str, int, str] | None:
    """Read ``central-register.json`` written by ``dnssd_bridge``."""
    obj = safeio.read_json_capped(root / "data" / "local" / "central-register.json", 4096)
    if not isinstance(obj, dict):
        return None
    inst = str(obj.get("instance") or "").strip()
    port = obj.get("port", 18883)
    prof = str(obj.get("profile") or "").strip()
    if not inst or len(inst) > 63 or not _REG_INST_RE.fullmatch(inst):
        return None
    prod_inst = str(hubconf.get("production.mdns_instance", _DEFAULT_PROD_INSTANCE) or "").strip()
    if prod_inst and inst == prod_inst:
        return None
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        return None
    if prof and not _REG_PROF_RE.fullmatch(prof):
        return None
    return inst, port, prof


class _FailoverGrace:
    """Hold off flushing an empty peer set during brief primary-hub handovers."""

    __slots__ = ("grace_s", "empty_since", "startup_until")

    def __init__(
        self,
        grace_s: float = _FAILOVER_GRACE_S,
        startup_s: float = 0.0,
        now: float | None = None,
    ) -> None:
        self.grace_s = grace_s
        self.empty_since: float | None = None
        start = time.monotonic() if now is None else now
        self.startup_until: float | None = start + startup_s if startup_s > 0 else None

    def note_winner(self) -> None:
        self.startup_until = None

    def in_startup_hold(self, now: float) -> bool:
        return self.startup_until is not None and now < self.startup_until

    def startup_hold_expired(self, now: float) -> bool:
        if self.startup_until is not None and now >= self.startup_until:
            self.startup_until = None
            return True
        return False

    def should_flush_empty(self, now: float, *, had_winner: bool) -> bool:
        if not had_winner:
            self.empty_since = None
            return True
        if self.empty_since is None:
            self.empty_since = now
            return False
        if (now - self.empty_since) >= self.grace_s:
            self.empty_since = None
            return True
        return False

    def reset(self) -> None:
        self.empty_since = None


def write_production_seen(peer_ip: str, *, root: Path | None = None) -> None:
    """Record production primary heartbeat via ``mdns_advertise._write_production_seen``."""
    import mdns_advertise

    mdns_advertise._write_production_seen(peer_ip)


def _write_negotiated(root: Path, winner: PeerHub, prod_host: str, *, seen_writer=None) -> None:
    local_dir = root / "data" / "local"
    _atomic_write_text(local_dir / "live-primary.ip", f"{winner.ip}\n")
    _atomic_write_text(
        local_dir / "live-primary.json",
        json.dumps(winner.to_json_dict(), separators=(",", ":"), sort_keys=True) + "\n",
    )
    if prod_host and winner.ip == prod_host:
        if callable(seen_writer):
            seen_writer(prod_host)
        else:
            write_production_seen(prod_host, root=root)


def _clear_negotiated(root: Path) -> None:
    local_dir = root / "data" / "local"
    for leaf in ("live-primary.ip", "live-primary.json"):
        with contextlib.suppress(OSError):
            (local_dir / leaf).unlink(missing_ok=True)


def instance_name(root: Path | None = None) -> str:
    """Non-production ``_miot-central`` instance label matching ``mdns_advertise``."""
    prod = str(hubconf.get("production.mdns_instance", _DEFAULT_PROD_INSTANCE) or _DEFAULT_PROD_INSTANCE).strip()
    prod_norm = _SAFE_LABEL_RE.sub("-", prod.removesuffix(".local").removesuffix(".")).strip("-").lower()
    did_int: int | None = None
    try:
        base_root = root if root is not None else safeio.repo_root(_DEFAULT_ROOT)
        id_dir = (os.environ.get("IDENTITY_DIR") or "").strip()
        dinfo = identity_store.IdentityStore(id_dir if id_dir else base_root / "identity").dinfo()
        raw_did = str(dinfo.get("did") or "").strip()
        if raw_did.isascii() and raw_did.isdigit():
            val = int(raw_did)
            prod_did = str(hubconf.get("production.did", "100000001") or "100000001").strip()
            if str(val) != prod_did and val > 0:
                did_int = val
    except Exception:
        did_int = None
    for cand in (
        os.environ.get("MDNS_INSTANCE"),
        (_VENDOR_INSTANCE_FMT % (did_int % 10000)) if did_int is not None else "",
        hubconf.get("lan_plane.mdns_instance"),
        _DEFAULT_INSTANCE,
    ):
        if not isinstance(cand, str):
            continue
        cleaned = _SAFE_LABEL_RE.sub("-", cand.strip().removesuffix(".local").removesuffix(".")).strip("-")[:63]
        if cleaned and cleaned.lower() != prod_norm:
            return cleaned
    return ""


def profile_mid() -> bytes:
    """8-byte family mid shared with primary TXT, or ``b""`` when unset or placeholder."""
    raw = hubconf.get("production.mdns_profile_mid", "")
    text = raw.strip() if isinstance(raw, str) else ""
    compact = "".join(ch for ch in text.lower() if ch in "0123456789abcdef")
    if len(compact) == 16:
        try:
            blob = bytes.fromhex(compact)
        except ValueError:
            blob = b""
        if len(blob) == 8 and blob != _PLACEHOLDER_PROFILE_MID:
            return blob
    return b""
