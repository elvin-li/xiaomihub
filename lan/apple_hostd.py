#!/usr/bin/env python3
"""Unified event-driven macOS host daemon for xiaomihub on Apple `container`.

Replaces three separate host processes (scripts/apple-mdns.sh + periodic
python3/dns-sd fork storms, standalone lan/apple_bridge.py, and standalone
ot/apple_ota_apply.py) with one lightweight Python process:

1. Event-driven mDNS auto-negotiator:
   - Keeps one persistent `/usr/bin/dns-sd -B _miot-central._tcp local.` stream
     (zero 20s polling fork storms).
   - Decodes every peer's 23-byte Xiaomi `profile=` TXT blob (role byte 0x14
     primary vs 0x04 backup, DID u32be, 8-byte family mid, 3-byte priority).
   - Keeps every peer while mDNS lists it (goes on Rmv; a failed TCP check
     only asks mDNSResponder to reconfirm the records) and selects the
     highest-priority 0x14 primary of our family (`mid` match, then priority
     tuple, then DID; never self or loopback). Backups never win.
   - Atomically writes `data/local/live-primary.json` and `live-primary.ip` on
     changes and refreshes `data/local/production-central.seen` in-process via
     `mdns_advertise._write_production_seen` without spawning subprocesses.
   - Publishes `_miwifi._tcp` for `MiWiFi-RD08-0206.local.` (never
     `XiaoQiang.local.`, never `xiaomi-gateway-hub1-0001`), and the vendor's
     own `_miot-central._tcp` registration exactly while the vendor holds it
     (it registers as primary; the official election decides).
   - Cleans up every child `dns-sd` process deterministically on exit.
2. In-process LAN bridge (`apple_bridge.UdpBridge` for `local.host:54321/udp`,
   and `TcpBridge` for `:18883/tcp` only while gw_role is primary).
3. In-process Apple container OTA watcher (`apple_ota_apply.process_once`)
   unless `XH_OTA_APPLY=0`.
"""
from __future__ import annotations

import atexit
import base64
import errno
import ipaddress
import json
import os
import pty
import re
import select
import selectors
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import apple_bridge  # noqa: E402
import hubconf  # noqa: E402
import lanplane  # noqa: E402
from loglimit import write_line as _write_line  # noqa: E402
import mdns_advertise  # noqa: E402
import safeio  # noqa: E402
from net import wake_loop  # noqa: E402

USAGE = """usage: apple_hostd.py   (takes no arguments)
Unified event-driven macOS host daemon (mDNS auto-negotiator + LAN bridge + OTA applier)."""
_HELP_WORDS = ("-h", "--help", "help")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_OFFLINE_ENVS = ("XH_OFFLINE", "XH_MDNS_ADVERTISE_OFFLINE")

_DNSSD = "/usr/bin/dns-sd"
_SEEN_REFRESH_S = 30.0
_LOOKUP_TIMEOUT_S = 2.0
_LIVENESS_POLL_S = 8.0
_LIVENESS_FAIL_LIMIT = 2
_REVIVE_POLL_S = 20.0
_FAILOVER_GRACE_S = 12.0
# After a (re)start, how long an empty or primary-less peer set is kept off
# disk while the first browse/resolve round has not found a primary yet.
_STARTUP_HOLD_S = 30.0
_TCP_PROBE_TIMEOUT_S = 2.5
# A failed TCP check of a primary only asks mDNSResponder to reconfirm its
# records (DNSServiceReconfirmRecord); asked again at most this often while
# the check keeps failing (the API asks callers to use it conservatively).
_RECONFIRM_REPEAT_S = 300.0
# Backstop when a reconfirm does not take (an error code, no interface known,
# no matching cache record): while a primary keeps failing its TCP check it is
# re-resolved at most this often, and `dns-sd -L` finding no SRV for it (the
# cached record expired and nobody answered the query) counts as its Rmv.
_RERESOLVE_FAILING_S = 60.0
_NO_SRV_PREFIX = "dns-sd -L found no SRV"
# One -L miss is not evidence: a 2 s window can be lost to host load, a
# dropped multicast packet or a busy mDNSResponder while the hub is up. Only
# this many misses in a row (each re-resolve at least _RERESOLVE_FAILING_S
# apart, no SRV found and no TCP success in between) count as its Rmv.
_NO_SRV_LIMIT = 3
# After a `dns-sd -B` restart, an instance it has not listed again within
# this long is treated as removed (the old browse may have missed its Rmv).
_RELIST_S = 5.0
_SERVICE_FQDN = "_miot-central._tcp.local."
_DNS_TYPE_A = 1
_DNS_TYPE_PTR = 12
_DNS_CLASS_IN = 1
# Probe diagnostics: a failed check is logged once per peer and reason,
# again at most this often while it lasts; a dormant instance whose revive
# failed this many times gets one line naming the step that failed.
_PROBE_LOG_REPEAT_S = 600.0
_REVIVE_LOG_AFTER = 3
_PROBE_MEANING = {
    "EHOSTUNREACH": "macOS is blocking this process (Local Network privacy) or there is no route",
    "ECONNREFUSED": "the broker on the peer is down",
    "timeout": "the path is down",
}
_SAFE_INST_RE = re.compile(r"[A-Za-z0-9_-]{1,63}")
_SAFE_HOST_RE = re.compile(r"[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.?")
_OTA_POLL_S = 15.0
_OTA_FAIL_BACKOFF_S = 15.0
_MAX_LINE_BYTES = 4096
_SRV_RE = re.compile(r"can be reached at\s+([A-Za-z0-9._-]+):(\d+)")
_PROFILE_RE = re.compile(r"\bprofile=([A-Za-z0-9+/=]+)")
_GV4_RE = re.compile(r"\bAdd\b\s+\S+\s+\S+\s+\S+\s+(\d+\.\d+\.\d+\.\d+)\b")

BEACON_PORT = 53535
BEACON_VM_PORT = 15353
BEACON_MAGIC = b"\x01\x00\x1d\x10\x17"
_BEACON_SYNC_S = 1.5
_PRIMARY_BEACON_S = 60.0

_LOCAL_BROKER_PORT = 18884  # the container's :18883 (the vendor's primary broker), published on loopback
_ROLE_POLL_S = 3.0

_STOP = threading.Event()


def log(msg: str) -> None:
    _write_line(sys.stderr, f"[apple-hostd] {msg}\n")


LOG_SOCKET_NAME = "apple-hostd.log.sock"


_CRASH_FILE = None  # keeps the faulthandler file object alive


def _keep_crash_output_on_disk(disk_path: str):
    """Point faulthandler at the disk log, then silence fd 2.

    scripts/apple-up.sh starts hostd with stderr appended to data/log/apple-hostd.log,
    so anything written before the Tee exists (an import error, a syntax error)
    reaches disk. Once the Tee is installed, fd 2 would only repeat every routine
    line there, so it goes to /dev/null, and a Python crash dump (faulthandler
    writes straight to a descriptor) keeps a dup of the disk file. Only done when
    fd 2 really is that file; a terminal or a pipe is left alone. Never raises.
    """
    global _CRASH_FILE
    try:
        a, b = os.fstat(2), os.stat(disk_path)
        if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino):
            return None
        if not sys.stderr.crash_dumps_to_disk():
            return None
        null = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(null, 2)
        finally:
            os.close(null)
        _CRASH_FILE = sys.stderr
        return sys.stderr
    except Exception:  # noqa: BLE001 - fd 2 stays on the disk log
        return None


def _install_ramlog(root: Path):
    """Routine log lines live in RAM, important ones go to data/log/apple-hostd.log.

    scripts/apple-up.sh starts hostd with stdout on /dev/null and stderr appended
    to that log. The RAM ring is served on data/local/apple-hostd.log.sock
    (`dump` / `follow`, see lib/loglines.py and `apple-up.sh hostd-log`). If the
    Tee cannot be installed, fd 2 stays on the disk log and every line reaches it
    as before. Never raises; returns the uninstall function or None.
    """
    try:
        import loglines  # noqa: E402

        disk_path = str(root / "data" / "log" / "apple-hostd.log")
        _ring, _server, uninstall = loglines.install(
            disk_path,
            str(root / "data" / "local" / LOG_SOCKET_NAME),
        )
    except Exception as exc:  # noqa: BLE001 - logging must never stop the daemon
        _write_line(sys.stderr, f"[apple-hostd] ram log not installed: {type(exc).__name__}: {exc}\n")
        return None
    _keep_crash_output_on_disk(disk_path)
    atexit.register(uninstall)
    return uninstall


def _offline_env() -> str | None:
    for name in _OFFLINE_ENVS:
        val = (os.environ.get(name) or "").strip().lower()
        if val in _TRUE_FLAGS:
            return name
    return None


def _repo_root() -> Path:
    raw = (os.environ.get("XIAOMIHUB_ROOT") or "").strip()
    if raw:
        return Path(raw).resolve()
    return ROOT


@dataclass(frozen=True)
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


def parse_profile_blob(profile_b64: str) -> tuple[int, int, bytes, tuple[int, int, int]] | None:
    """Decode 23-byte Xiaomi `_miot-central._tcp` profile TXT blob.

    Layout: prefix(5) | did_u32be(4) | mid(8) | priority(3) | tail(3).
    Returns `(role_byte, did, mid, (p0, p1, p2))` or None if malformed.
    """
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


def _valid_lan_ip(ip: str, self_ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return False
    if self_ip and ip == self_ip:
        return False
    return True


def select_primary(
    peers: dict[str, PeerHub],
    own_mid: bytes,
    own_inst: str,
    self_ip: str,
) -> PeerHub | None:
    """The primary the vendor follows: the best 0x14 hub of this family.

    Factory hubs follow only primaries of their own family (TXT `profile=`
    byte 0 == 0x14, bytes 9-16 == family mid). Backups and other families'
    hubs stay in live-peers.json, where the vendor sees them as a factory hub
    would, but are never the negotiated primary. Among the rest: higher
    priority, then higher DID; never self or a loopback/own address. An empty
    `own_mid` means the family is unknown, and any 0x14 qualifies.
    """
    candidates: list[PeerHub] = []
    for inst, peer in peers.items():
        if inst == own_inst:
            continue
        if not _valid_lan_ip(peer.ip, self_ip):
            continue
        if peer.role_byte != 0x14:
            continue
        if own_mid and peer.mid != own_mid:
            continue
        candidates.append(peer)
    if not candidates:
        return None
    return max(candidates, key=lambda p: (p.priority, p.did))


def learn_family_mid(peers: dict[str, PeerHub], family_mid: bytes, prod_did: int) -> bytes:
    """The family mid to follow: the production hub's, once seen, else `family_mid`.

    The production hub (`production.did`) is this family's primary by
    definition, so the mid in its TXT is the family's even when
    `production.mdns_profile_mid` is not configured (the placeholder default).
    """
    if not prod_did:
        return family_mid
    for peer in peers.values():
        if peer.did == prod_did and len(peer.mid) == 8 and peer.mid != family_mid:
            return peer.mid
    return family_mid


_LAST_ATOMIC_LOCK = threading.Lock()
_LAST_ATOMIC_TEXT: dict[str, tuple[str, int, int, int]] = {}


def _atomic_write_text(path: Path, text: str) -> None:
    key = str(path)
    try:
        st = path.stat()
        sig: tuple[int, int, int] | None = (st.st_ino, st.st_mtime_ns, st.st_size)
    except OSError:
        sig = None
    if sig is not None:
        with _LAST_ATOMIC_LOCK:
            prev = _LAST_ATOMIC_TEXT.get(key)
            if prev is not None and prev[0] == text and prev[1:] == sig:
                return
    safeio.atomic_write_text(path, text, sync=False, refuse_symlink=False)
    try:
        st2 = path.stat()
        sig2 = (st2.st_ino, st2.st_mtime_ns, st2.st_size)
    except OSError:
        return
    with _LAST_ATOMIC_LOCK:
        if len(_LAST_ATOMIC_TEXT) >= 32:
            _LAST_ATOMIC_TEXT.clear()
        _LAST_ATOMIC_TEXT[key] = (text, *sig2)


def _run_dnssd_brief(
    args: list[str],
    *,
    timeout: float = _LOOKUP_TIMEOUT_S,
    stop_pattern: re.Pattern | None = None,
    settle_s: float | None = None,
) -> str:
    """Run a brief dns-sd lookup/resolve over a PTY so output flushes immediately."""
    master_fd, slave_fd = pty.openpty()
    proc: subprocess.Popen | None = None
    chunks: list[bytes] = []
    try:
        try:
            proc = subprocess.Popen(
                args,
                stdin=subprocess.DEVNULL,
                stdout=slave_fd,
                stderr=slave_fd,
                close_fds=True,
            )
        finally:
            os.close(slave_fd)

        deadline = time.monotonic() + timeout
        total = 0
        matched = False
        while total < _MAX_LINE_BYTES * 8:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            wait = min(0.2, rem)
            ready, _, _ = select.select([master_fd], [], [], wait)
            if not ready:
                if proc.poll() is not None:
                    break
                continue
            try:
                data = os.read(master_fd, _MAX_LINE_BYTES)
            except OSError:
                break
            if not data:
                break
            chunks.append(data)
            total += len(data)
            if stop_pattern is not None and not matched:
                text_so_far = b"".join(chunks).decode("utf-8", "replace")
                if stop_pattern.search(text_so_far):
                    matched = True
                    settle = 0.12 if settle_s is None else settle_s
                    if settle <= 0:
                        break
                    deadline = min(deadline, time.monotonic() + settle)
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass
        _terminate_proc(proc)
    return b"".join(chunks).decode("utf-8", "replace")


_DIAG_LOCK = threading.Lock()
_PROBE_ERRORS: dict[tuple[str, int], str] = {}
_RESOLVE_FAIL: dict[str, str] = {}
_DIAG_CAP = 64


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


def last_probe_error(ip: str, port: int) -> str:
    """Why the last `tcp_reachable(ip, port)` failed ("" after a success or none yet)."""
    with _DIAG_LOCK:
        return _PROBE_ERRORS.get((ip, port), "")


def last_resolve_failure(inst: str) -> str:
    """The step at which the last `resolve_peer(inst)` failed ("" after a success)."""
    with _DIAG_LOCK:
        return _RESOLVE_FAIL.get(inst, "")


def tcp_reachable(ip: str, port: int, timeout: float = _TCP_PROBE_TIMEOUT_S) -> bool:
    """Return True if `(ip, port)` accepts a TCP connection within `timeout` seconds.

    The reason of a failure (errno name, or "timeout") is kept for
    `last_probe_error()`.
    """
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
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _probe_many_tcp(ips: list[str], port: int, timeout: float = _TCP_PROBE_TIMEOUT_S) -> list[str]:
    """Probe candidate IPs concurrently within a single ``timeout`` budget."""
    if not (1 <= port <= 65535):
        return []
    sel = selectors.DefaultSelector()
    pending: dict[socket.socket, str] = {}
    reachable: set[str] = set()
    try:
        for ip in ips:
            if not ip:
                continue
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.setblocking(False)
                err = sock.connect_ex((ip, port))
                if err == 0:
                    _PROBE_ERRORS.pop((ip, port), None)
                    reachable.add(ip)
                    sock.close()
                elif err in (errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK):
                    sel.register(sock, selectors.EVENT_WRITE, data=ip)
                    pending[sock] = ip
                else:
                    _remember(_PROBE_ERRORS, (ip, port), _probe_reason(OSError(err, os.strerror(err))))
                    sock.close()
            except OSError as exc:
                _remember(_PROBE_ERRORS, (ip, port), _probe_reason(exc))
                try:
                    sock.close()
                except OSError:
                    pass
        deadline = time.monotonic() + timeout
        while pending:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            events = sel.select(timeout=rem)
            if not events:
                break
            for key, _ in events:
                sock = key.fileobj  # type: ignore[assignment]
                ip = key.data
                pending.pop(sock, None)
                try:
                    sel.unregister(sock)
                except Exception:
                    pass
                err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if err == 0:
                    _PROBE_ERRORS.pop((ip, port), None)
                    reachable.add(ip)
                else:
                    _remember(_PROBE_ERRORS, (ip, port), _probe_reason(OSError(err, os.strerror(err))))
                try:
                    sock.close()
                except OSError:
                    pass
        for sock, ip in list(pending.items()):
            _remember(_PROBE_ERRORS, (ip, port), "timeout")
            try:
                sel.unregister(sock)
            except Exception:
                pass
            try:
                sock.close()
            except OSError:
                pass
        return [ip for ip in ips if ip in reachable]
    finally:
        try:
            sel.close()
        except Exception:
            pass


def _pick_peer_ip(
    ips: list[str],
    port: int,
    *,
    role_byte: int,
    did: int,
    prod_did: int = 0,
    prod_host: str = "",
    claimed_ips: set[str] | None = None,
    probe_fn=tcp_reachable,
) -> str:
    """Choose the best IPv4 for a peer when multiple routers share `XiaoQiang.local.`."""
    unique: list[str] = []
    for ip in ips:
        if ip and ip not in unique:
            unique.append(ip)
    if not unique:
        return ""
    claimed = claimed_ips or set()

    if role_byte == 0x14 and len(unique) > 1:
        reachable = (
            _probe_many_tcp(unique, port)
            if probe_fn is tcp_reachable
            else [ip for ip in unique if probe_fn(ip, port)]
        )
        if reachable:
            if prod_did and did == prod_did and prod_host in reachable:
                return prod_host
            unclaimed = [ip for ip in reachable if ip not in claimed]
            return unclaimed[0] if unclaimed else reachable[0]

    # Backup hubs (role_byte == 0x04) do not listen on :18883; prefer matching prod_host or unclaimed IP.
    if prod_did and did == prod_did and prod_host in unique:
        return prod_host
    unclaimed = [ip for ip in unique if ip not in claimed]
    return unclaimed[0] if unclaimed else unique[0]


def resolve_peer(
    inst: str,
    self_ip: str,
    *,
    prod_did: int = 0,
    prod_host: str = "",
    claimed_ips: set[str] | None = None,
    probe_fn=tcp_reachable,
) -> PeerHub | None:
    """Resolve one `_miot-central._tcp` instance's SRV, TXT profile, and verified IPv4."""
    lookup = _run_dnssd_brief(
        [_DNSSD, "-L", inst, "_miot-central._tcp", "local."],
        stop_pattern=_PROFILE_RE,
    )
    srv_m = _SRV_RE.search(lookup)
    if not srv_m:
        with _DIAG_LOCK:
            _remember(_RESOLVE_FAIL, inst, f"dns-sd -L found no SRV within {_LOOKUP_TIMEOUT_S:g}s")
        return None
    host = srv_m.group(1)
    if host.startswith("-"):
        with _DIAG_LOCK:
            _remember(_RESOLVE_FAIL, inst, f"dns-sd -L gave invalid SRV host {host!r}")
        return None
    port = int(srv_m.group(2))
    if not (1 <= port <= 65535):
        with _DIAG_LOCK:
            _remember(_RESOLVE_FAIL, inst, f"dns-sd -L gave SRV port {port}")
        return None

    role_byte, did, mid, priority = 0x04, 0, b"", (0, 0, 0)
    prof_b64 = ""
    prof_m = _PROFILE_RE.search(lookup)
    if prof_m:
        prof_b64 = prof_m.group(1)
        parsed = parse_profile_blob(prof_b64)
        if parsed is not None:
            role_byte, did, mid, priority = parsed

    # Collect all A records (brief window) because multiple Xiaomi routers share `XiaoQiang.local.`
    gv4 = _run_dnssd_brief(
        [_DNSSD, "-G", "v4", host],
        timeout=0.6,
        stop_pattern=_GV4_RE,
        settle_s=0.12 if host.lower().startswith("xiaoqiang.") else 0.02,
    )
    ips: list[str] = []
    for line in gv4.splitlines():
        m = _GV4_RE.search(line)
        if m and _valid_lan_ip(m.group(1), self_ip):
            ips.append(m.group(1))
    if not ips and prod_did and did == prod_did and _valid_lan_ip(prod_host, self_ip):
        ips.append(prod_host)

    ip = _pick_peer_ip(
        ips,
        port,
        role_byte=role_byte,
        did=did,
        prod_did=prod_did,
        prod_host=prod_host,
        claimed_ips=claimed_ips,
        probe_fn=probe_fn,
    )
    if not ip:
        with _DIAG_LOCK:
            _remember(_RESOLVE_FAIL, inst, f"dns-sd -G v4 {host} found no usable IPv4 address within 0.6s")
        return None

    with _DIAG_LOCK:
        _RESOLVE_FAIL.pop(inst, None)
    return PeerHub(
        instance=inst,
        host=host,
        ip=ip,
        port=port,
        role_byte=role_byte,
        did=did,
        mid=mid,
        priority=priority,
        profile_b64=prof_b64,
    )


_dnssd_reconfirm_fn = None
_dnssd_load_tried = False


def _load_dnssd():
    """`DNSServiceReconfirmRecord` from libSystem (macOS dns_sd API), or None."""
    global _dnssd_reconfirm_fn, _dnssd_load_tried
    if _offline_env():
        # Tripwire: an offline run never calls DNSServiceReconfirmRecord. It
        # does not stop dns-sd -B/-L/-G; main() already exits when offline.
        return None
    if _dnssd_load_tried:
        return _dnssd_reconfirm_fn
    _dnssd_load_tried = True
    if sys.platform != "darwin":
        return None
    try:
        import ctypes

        fn = ctypes.CDLL("/usr/lib/libSystem.B.dylib").DNSServiceReconfirmRecord
        fn.argtypes = [
            ctypes.c_uint32,  # flags (not used)
            ctypes.c_uint32,  # interfaceIndex (must be given, no wildcard)
            ctypes.c_char_p,  # fullname
            ctypes.c_uint16,  # rrtype
            ctypes.c_uint16,  # rrclass
            ctypes.c_uint16,  # rdlen
            ctypes.c_char_p,  # rdata
        ]
        fn.restype = ctypes.c_int32
    except (ImportError, OSError, AttributeError):
        return None
    _dnssd_reconfirm_fn = fn
    return fn


def _dns_wire_name(name: str) -> bytes | None:
    """Uncompressed DNS wire form of an ASCII name, or None."""
    out = bytearray()
    for label in name.rstrip(".").split("."):
        try:
            raw = label.encode("ascii")
        except UnicodeEncodeError:
            return None
        if not 1 <= len(raw) <= 63:
            return None
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out) if len(out) <= 255 else None


_RECONFIRM_RC_LOGGED: set[int] = set()


def reconfirm_peer(peer: PeerHub, ifaces) -> int:
    """Ask mDNSResponder to reconfirm `peer`'s PTR and A records (RFC 6762 10.4).

    A host that no longer answers is flushed from every cache on the link, and
    `dns-sd -B` reports `Rmv`; a host that still answers keeps its records.
    Returns how many records were accepted for reconfirmation, -1 without the
    dns_sd API.
    """
    fn = _load_dnssd()
    if fn is None:
        return -1
    ptr_rdata = None
    if _SAFE_INST_RE.fullmatch(peer.instance):
        ptr_rdata = _dns_wire_name(f"{peer.instance}.{_SERVICE_FQDN}")
    a_rdata = None
    host = peer.host if _SAFE_HOST_RE.fullmatch(peer.host or "") else ""
    if host:
        try:
            a_rdata = socket.inet_aton(str(ipaddress.IPv4Address(peer.ip)))
        except (ValueError, OSError):
            a_rdata = None
    asked = 0
    for ifi in sorted(i for i in ifaces if isinstance(i, int) and 0 < i < 2**32):
        records = []
        if ptr_rdata is not None:
            records.append((_SERVICE_FQDN.encode("ascii"), _DNS_TYPE_PTR, ptr_rdata))
        if a_rdata is not None:
            records.append((host.encode("ascii"), _DNS_TYPE_A, a_rdata))
        for fullname, rrtype, rdata in records:
            try:
                rc = fn(0, ifi, fullname, rrtype, _DNS_CLASS_IN, len(rdata), rdata)
            except Exception:  # noqa: BLE001 - ctypes.ArgumentError and friends
                continue
            if rc == 0:
                asked += 1
            elif rc not in _RECONFIRM_RC_LOGGED and len(_RECONFIRM_RC_LOGGED) < 32:
                _RECONFIRM_RC_LOGGED.add(rc)
                log(
                    f"DNSServiceReconfirmRecord returned rc={rc} for {fullname.decode('ascii', 'replace')} "
                    f"type {rrtype} on interface {ifi}; that record was not reconfirmed"
                )
    return asked


def _read_small_nofollow(path: Path, cap: int = 4096) -> bytes:
    return safeio.read_bytes_capped(path, cap, truncate=True) or b""


_ROLE_LOCK = threading.Lock()
_ROLE_CACHE: dict[Path, tuple[tuple[int, int, int], str]] = {}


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
    payload = {
        "peers": [peers[k].to_json_dict() for k in sorted(peers)],
    }
    _atomic_write_text(
        local_dir / "live-peers.json",
        json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n",
    )


_REG_INST_RE = re.compile(r"[A-Za-z0-9_-]+")
_REG_PROF_RE = re.compile(r"[A-Za-z0-9+/=]{1,128}")


def read_central_register(root: Path) -> tuple[str, int, str] | None:
    """Read `central-register.json` written by `dnssd_bridge` when local `central_service` registers."""
    raw = _read_small_nofollow(root / "data" / "local" / "central-register.json", 4096)
    if not raw:
        return None
    try:
        obj = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(obj, dict):
        return None
    inst = str(obj.get("instance") or "").strip()
    port = obj.get("port", 18883)
    prof = str(obj.get("profile") or "").strip()
    if not inst or len(inst) > 63 or not _REG_INST_RE.fullmatch(inst):
        return None
    prod_inst = str(hubconf.get("production.mdns_instance", "xiaomi-gateway-hub1-0001") or "").strip()
    if prod_inst and inst == prod_inst:
        return None
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        return None
    if prof and not _REG_PROF_RE.fullmatch(prof):
        return None
    return inst, port, prof


class _FailoverGrace:
    """Hold off flushing an empty peer set during brief primary-hub handovers.

    With `startup_s`, also hold it after a (re)start until the first primary is
    negotiated or `startup_s` runs out: a hostd that has not browsed yet knows
    nothing, and the live-peers.json it would overwrite still names the hubs the
    container is following. Writing its empty set there told the container that
    every hub had left, which is the signal its election acts on.
    """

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
        """A primary was negotiated: the startup hold is over for good."""
        self.startup_until = None

    def in_startup_hold(self, now: float) -> bool:
        return self.startup_until is not None and now < self.startup_until

    def startup_hold_expired(self, now: float) -> bool:
        """True once, at the first call after the hold ran out without a winner."""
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


def _write_negotiated(root: Path, winner: PeerHub, prod_host: str) -> None:
    local_dir = root / "data" / "local"
    _atomic_write_text(local_dir / "live-primary.ip", f"{winner.ip}\n")
    _atomic_write_text(
        local_dir / "live-primary.json",
        json.dumps(winner.to_json_dict(), separators=(",", ":"), sort_keys=True) + "\n",
    )
    if prod_host and winner.ip == prod_host:
        mdns_advertise._write_production_seen(prod_host)


def _clear_negotiated(root: Path) -> None:
    local_dir = root / "data" / "local"
    for leaf in ("live-primary.ip", "live-primary.json"):
        try:
            (local_dir / leaf).unlink(missing_ok=True)
        except OSError:
            pass


def _terminate_proc(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=1.5)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=1.0)
        except Exception:
            pass


def _mdns_negotiator_loop(
    root: Path,
    self_ip: str,
    prod_host: str,
    own_inst: str,
    own_mid: bytes,
    miwifi_host: str,
    want_miwifi: bool,
    want_sec: bool,
    stop: threading.Event,
    wake: wake_loop.WakePipe | None = None,
) -> None:
    """Persistent event-driven mDNS negotiator + MiWiFi publisher."""
    pub_proc: subprocess.Popen | None = None
    central_pub_proc: subprocess.Popen | None = None
    active_central_reg: tuple[str, int, str] | None = None
    last_reg_sig: tuple[int, int] | None = None
    # A 0x14 registration file that is already there when hostd starts may
    # be left by a container that was killed (P1d F7): publish it only once
    # the local broker it advertises answers. A registration written while
    # hostd runs is the vendor's own event and is published at once.
    start_reg_sig: tuple[int, int] | None = None
    start_reg_checked = False
    start_reg_probe_ts = -1e9
    start_reg_logged = False
    browse_proc: subprocess.Popen | None = None
    peers: dict[str, PeerHub] = {}
    fail_counts: dict[str, int] = {}
    dormant_insts: dict[str, float] = {}  # inst -> last_revive_attempt
    # Interfaces on which `dns-sd -B` currently lists each instance: a peer
    # stays while mDNS lists it anywhere, and goes on the Rmv of the last one.
    browse_ifs: dict[str, set[int]] = {}
    # Per primary: when it was last reconfirmed / re-resolved while failing.
    # A single successful TCP check does not clear these (a flapping path
    # would otherwise be reconfirmed every two failed checks); a new record
    # from Add, an IP change or the peer's removal does.
    reconfirm_at: dict[str, float] = {}  # inst -> last reconfirm request
    resolve_at: dict[str, float] = {}  # inst -> last re-resolve while failing
    probe_next_at: dict[str, float] = {}  # inst -> earliest next TCP probe after EHOSTUNREACH
    nosrv_counts: dict[str, int] = {}  # inst -> -L misses in a row while failing
    noif_logged: set[str] = set()
    relist_pending: set[str] = set()
    probe_log: dict[str, tuple[str, float]] = {}  # inst -> (last logged reason, when)
    fail_logged: set[str] = set()  # a failure line was logged and no recovery line since
    recover_log: dict[str, float] = {}  # inst -> when the last recovery line was logged
    last_fail_reason: dict[str, str] = {}
    revive_fails: dict[str, int] = {}
    _DIAG_CAP = 64
    _DORMANT_CAP = 16
    relist_until: float | None = None
    browse_started = False
    last_winner_key: tuple | None = None
    last_seen_ts = 0.0
    family_mid = own_mid
    last_unfollowed: tuple[str, ...] = ()
    placeholder_logged = False
    last_liveness_ts = 0.0
    grace = _FailoverGrace(_FAILOVER_GRACE_S, startup_s=_STARTUP_HOLD_S)
    reg_file = root / "data" / "local" / "central-register.json"
    raw_prod_did = str(hubconf.get("production.did", "") or "").strip()
    prod_did = int(raw_prod_did) if raw_prod_did.isdigit() else 0
    backup_refresh_next_at = 0.0
    backup_refresh_backoff = _LIVENESS_POLL_S

    def _claimed_ips(exclude_inst: str) -> set[str]:
        return {p.ip for k, p in peers.items() if k != exclude_inst and p.ip}

    def _revive_dormant(now: float, *, force: bool = False) -> bool:
        revived_any = False
        for inst, last_try in list(dormant_insts.items()):
            if inst in peers:
                dormant_insts.pop(inst, None)
                continue
            if not force and (now - last_try) < _REVIVE_POLL_S:
                continue
            dormant_insts[inst] = now
            revived = resolve_peer(
                inst,
                self_ip,
                prod_did=prod_did,
                prod_host=prod_host,
                claimed_ips=_claimed_ips(inst),
            )
            if revived is not None:
                peers[inst] = revived
                dormant_insts.pop(inst, None)
                revive_fails.pop(inst, None)
                log(f"revived peer inst={inst} ip={revived.ip}:{revived.port} did={revived.did} role={revived.role_name}")
                revived_any = True
            else:
                n = revive_fails.get(inst, 0) + 1
                revive_fails[inst] = n
                if n == _REVIVE_LOG_AFTER:
                    log(
                        f"revive of inst={inst} failed {n} times; last failed step: "
                        f"{last_resolve_failure(inst) or 'unknown'}"
                    )
        for inst in [k for k in revive_fails if k not in dormant_insts]:
            revive_fails.pop(inst, None)
        return revived_any

    def _add_dormant(inst: str, when: float) -> None:
        if inst not in dormant_insts and len(dormant_insts) >= _DORMANT_CAP:
            oldest = min(dormant_insts, key=lambda k: dormant_insts[k])
            dormant_insts.pop(oldest, None)
            revive_fails.pop(oldest, None)
            browse_ifs.pop(oldest, None)
        dormant_insts[inst] = when

    def _prune_diag(inst: str) -> None:
        probe_log.pop(inst, None)
        probe_log.pop("resolve:" + inst, None)
        fail_logged.discard(inst)
        recover_log.pop(inst, None)

    def _note_probe(inst: str, peer: PeerHub, ok: bool, fails: int, now: float) -> None:
        if ok:
            last = recover_log.get(inst)
            if inst in fail_logged and (last is None or (now - last) >= _PROBE_LOG_REPEAT_S):
                fail_logged.discard(inst)
                if len(recover_log) >= _DIAG_CAP and inst not in recover_log:
                    recover_log.clear()
                recover_log[inst] = now
                log(f"TCP check of inst={inst} {peer.ip}:{peer.port} succeeds again after {fails} failure(s)")
            return
        reason = last_probe_error(peer.ip, peer.port) or "unknown"
        last_fail_reason[inst] = reason
        if reason == "timeout" and fails < _LIVENESS_FAIL_LIMIT:
            return
        prev = probe_log.get(inst)
        if reason == "EHOSTUNREACH" and prev is not None and prev[0] == reason:
            return
        if prev is not None and prev[0] == reason and (now - prev[1]) < _PROBE_LOG_REPEAT_S:
            return
        if len(probe_log) >= _DIAG_CAP and inst not in probe_log:
            probe_log.clear()
        probe_log[inst] = (reason, now)
        if len(fail_logged) >= _DIAG_CAP:
            fail_logged.clear()
        fail_logged.add(inst)
        meaning = _PROBE_MEANING.get(reason)
        log(
            f"TCP check of inst={inst} {peer.ip}:{peer.port} failed: {reason}"
            + (f" ({meaning})" if meaning else "")
            + f"; {fails} in a row"
        )

    def _refresh_backups() -> bool:
        refreshed_any = False
        for inst, peer in list(peers.items()):
            if peer.role_byte == 0x14:
                continue
            refreshed = resolve_peer(
                inst,
                self_ip,
                prod_did=prod_did,
                prod_host=prod_host,
                claimed_ips=_claimed_ips(inst),
            )
            if refreshed is not None and refreshed != peer:
                peers[inst] = refreshed
                refreshed_any = True
        return refreshed_any

    def _apply_peer_changes(now: float | None = None) -> None:
        nonlocal last_winner_key, last_seen_ts, family_mid, last_unfollowed, placeholder_logged
        ts = time.monotonic() if now is None else now
        if not peers and last_winner_key is not None:
            _revive_dormant(ts, force=True)
        learned = learn_family_mid(peers, family_mid, prod_did)
        if learned != family_mid:
            log("family mid taken from the production hub's TXT (it differs from production.mdns_profile_mid)")
            family_mid = learned
        # Only a same-family 0x14 is a winner. Backups only, or other families
        # only, is held like an empty set: during the startup hold the file
        # on disk may still name the primary the container follows.
        winner = select_primary(peers, family_mid, own_inst, self_ip)
        unfollowed = tuple(sorted(k for k, p in peers.items() if p.role_byte == 0x14 and p is not winner
                                  and family_mid and p.mid != family_mid))
        if unfollowed and unfollowed != last_unfollowed:
            log(f"not followed (other family): {', '.join(unfollowed)}")
        last_unfollowed = unfollowed
        if (winner is None and unfollowed and not placeholder_logged
                and family_mid == mdns_advertise.DEFAULT_PROFILE_MID
                and not any(prod_did and p.did == prod_did for p in peers.values())):
            # Every 0x14 is "other family" only because the mid is the public
            # placeholder and the production hub (whose mid would be learned)
            # was not seen: no live primary is written until one of them changes.
            placeholder_logged = True
            log(
                "no live primary: the family mid is the placeholder and production.did was not seen; "
                "set production.mdns_profile_mid and production.did in hub.local.yaml"
            )
        if winner is not None:
            grace.reset()
            grace.note_winner()
            wkey = (winner.ip, winner.port, winner.did, winner.priority, winner.role_byte)
            if wkey != last_winner_key:
                _write_negotiated(root, winner, prod_host)
                last_winner_key = wkey
                if prod_host and winner.ip == prod_host:
                    last_seen_ts = ts
                log(
                    f"negotiated primary={winner.ip}:{winner.port} "
                    f"inst={winner.instance} did={winner.did} "
                    f"priority={winner.priority_str} role={winner.role_name}"
                )
            write_live_peers(root, peers)
        else:
            if grace.in_startup_hold(ts):
                # Not browsed long enough to know: keep the file as it is.
                return
            was_holding = grace.empty_since is not None
            if not grace.should_flush_empty(ts, had_winner=last_winner_key is not None):
                if not was_holding:
                    log(
                        f"all LAN central hubs temporarily absent; "
                        f"holding failover for {_FAILOVER_GRACE_S:.0f}s grace window"
                    )
                return
            _clear_negotiated(root)
            write_live_peers(root, peers)
            if last_winner_key is not None:
                log("all LAN central hubs departed; awaiting local failover promotion")
            last_winner_key = None

    def _forget_failing(inst: str) -> None:
        fail_counts.pop(inst, None)
        reconfirm_at.pop(inst, None)
        resolve_at.pop(inst, None)
        probe_next_at.pop(inst, None)
        nosrv_counts.pop(inst, None)
        last_fail_reason.pop(inst, None)
        noif_logged.discard(inst)

    def _probe_liveness(now: float) -> None:
        nonlocal last_liveness_ts, backup_refresh_next_at, backup_refresh_backoff
        if (now - last_liveness_ts) < _LIVENESS_POLL_S:
            return
        last_liveness_ts = now
        changed = False
        primary_ips = {p.ip for p in peers.values() if p.role_byte == 0x14 and p.ip}
        for inst, peer in list(peers.items()):
            if peer.role_byte != 0x14:
                # Backups sharing XiaoQiang.local resolve to the primary's IP;
                # skip probing them against the primary's live :18883 port.
                if (peer.ip and peer.ip in primary_ips) or now < probe_next_at.get(inst, 0.0):
                    continue
                # If a known backup hub opens :18883, it just promoted to Primary:
                # dns-sd -B does not re-fire Add on TXT-only updates, so refresh its profile now.
                if tcp_reachable(peer.ip, peer.port):
                    probe_next_at.pop(inst, None)
                    promoted = resolve_peer(
                        inst,
                        self_ip,
                        prod_did=prod_did,
                        prod_host=prod_host,
                        claimed_ips=_claimed_ips(inst),
                    )
                    if promoted is not None and promoted != peer:
                        peers[inst] = promoted
                        changed = True
                elif last_probe_error(peer.ip, peer.port) == "EHOSTUNREACH":
                    probe_next_at[inst] = now + min(_LIVENESS_POLL_S * 10.0, 60.0)
                continue
            if now < probe_next_at.get(inst, 0.0):
                continue
            if tcp_reachable(peer.ip, peer.port):
                # Success resets the failure count only; the reconfirm and
                # re-resolve times stay, so a flapping path is not reconfirmed
                # on every second check.
                probe_next_at.pop(inst, None)
                _note_probe(inst, peer, True, fail_counts.pop(inst, 0), now)
                nosrv_counts.pop(inst, None)  # it answers: earlier -L misses were not a departure
                continue
            fails = fail_counts.get(inst, 0) + 1
            fail_counts[inst] = fails
            _note_probe(inst, peer, False, fails, now)
            if last_fail_reason.get(inst) == "EHOSTUNREACH" and fails >= _LIVENESS_FAIL_LIMIT:
                probe_next_at[inst] = now + min(
                    300.0,
                    _LIVENESS_POLL_S * (2 ** min(6, fails - _LIVENESS_FAIL_LIMIT + 1)),
                )
            if fails < _LIVENESS_FAIL_LIMIT:
                continue
            rc_intvl = _RECONFIRM_REPEAT_S
            res_intvl = _RERESOLVE_FAILING_S
            if last_fail_reason.get(inst) == "EHOSTUNREACH" and fails > _LIVENESS_FAIL_LIMIT:
                step = min(5, max(0, (fails // _LIVENESS_FAIL_LIMIT) - 1))
                rc_intvl = min(1800.0, _RECONFIRM_REPEAT_S * (2**step))
                res_intvl = min(1800.0, _RERESOLVE_FAILING_S * (2**step))
            last_rc = reconfirm_at.get(inst)
            due_reconfirm = last_rc is None or (now - last_rc) >= rc_intvl
            last_res = resolve_at.get(inst)
            due_resolve = last_res is None or (now - last_res) >= res_intvl
            if not (due_reconfirm or due_resolve):
                continue
            resolve_at[inst] = now
            # A failed connect from this process is not a departure: the peer
            # stays while mDNS lists it. Re-resolve in case it moved or
            # stepped down, and ask mDNSResponder to reconfirm its records: a
            # host that is really gone is flushed and `dns-sd -B` sends Rmv.
            refreshed = resolve_peer(
                inst,
                self_ip,
                prod_did=prod_did,
                prod_host=prod_host,
                claimed_ips=_claimed_ips(inst),
            )
            no_srv = refreshed is None and last_resolve_failure(inst).startswith(_NO_SRV_PREFIX)
            misses = nosrv_counts.get(inst, 0) + 1 if no_srv else 0
            if misses:
                nosrv_counts[inst] = misses
            else:
                nosrv_counts.pop(inst, None)
            if 0 < misses < _NO_SRV_LIMIT:
                log(
                    f"primary inst={inst} ip={peer.ip}:{peer.port}: {last_resolve_failure(inst)} "
                    f"while its TCP check fails ({misses} of {_NO_SRV_LIMIT} in a row); kept"
                )
            elif misses:
                # mDNS evidence: its SRV left every cache and nobody answered
                # _NO_SRV_LIMIT queries in a row. Same as an Rmv (the 12 s
                # grace applies); a revive brings it back if it answers again.
                log(
                    f"primary inst={inst} ip={peer.ip}:{peer.port}: {last_resolve_failure(inst)} "
                    f"{misses} times in a row while its TCP check fails; treated as Rmv"
                )
                peers.pop(inst, None)
                browse_ifs.pop(inst, None)
                _forget_failing(inst)
                _add_dormant(inst, now)
                changed = True
                continue
            if refreshed is not None and refreshed != peer:
                peers[inst] = refreshed
                changed = True
                if refreshed.role_byte != 0x14 or refreshed.ip != peer.ip:
                    _forget_failing(inst)
                    continue
            if last_fail_reason.get(inst) == "EHOSTUNREACH" and refreshed == peer and last_rc is not None:
                continue
            if not due_reconfirm:
                continue
            reconfirm_at[inst] = now
            ifaces = browse_ifs.get(inst, ())
            if not ifaces and inst not in noif_logged:
                noif_logged.add(inst)
                log(
                    f"primary inst={inst}: no interface index known from dns-sd -B; "
                    f"nothing to reconfirm, re-resolving every {_RERESOLVE_FAILING_S:g}s instead"
                )
            asked = reconfirm_peer(peer, ifaces)
            if asked < 0:
                log(
                    f"primary inst={inst} ip={peer.ip}:{peer.port} failed {fails} TCP checks; "
                    f"no dns_sd API to reconfirm it, it stays while mDNS lists it"
                )
            else:
                log(
                    f"primary inst={inst} ip={peer.ip}:{peer.port} failed {fails} TCP checks; "
                    f"asked mDNSResponder to reconfirm {asked} record(s), it stays while mDNS lists it"
                )

        # With no primary left, refresh the backups with exponential backoff so a
        # newly promoted backup propagates promptly without spawning dns-sd every 8s forever.
        if any(p.role_byte == 0x14 for p in peers.values()):
            backup_refresh_next_at = 0.0
            backup_refresh_backoff = _LIVENESS_POLL_S
        elif now >= backup_refresh_next_at:
            if _refresh_backups():
                changed = True
                backup_refresh_backoff = _LIVENESS_POLL_S
                backup_refresh_next_at = 0.0
            else:
                backup_refresh_next_at = now + backup_refresh_backoff
                backup_refresh_backoff = min(60.0, max(_LIVENESS_POLL_S, backup_refresh_backoff * 2.0))

        # Periodically re-probe dormant instances (in case an unplugged hub returns while macOS still cached its PTR)
        if _revive_dormant(now, force=False):
            changed = True

        if changed:
            _apply_peer_changes(now)

    def _sync_central_pub() -> None:
        nonlocal central_pub_proc, active_central_reg, last_reg_sig
        nonlocal start_reg_sig, start_reg_checked, start_reg_probe_ts, start_reg_logged
        try:
            st = reg_file.stat()
            sig: tuple[int, int] | None = (st.st_mtime_ns, st.st_size)
        except OSError:
            sig = None
        if not start_reg_checked:
            start_reg_checked = True
            start_reg_sig = sig
        if start_reg_sig is not None and sig == start_reg_sig:
            pre = read_central_register(root)
            parsed = parse_profile_blob(pre[2]) if pre is not None else None
            if parsed is not None and parsed[0] == 0x14:
                now_ts = time.monotonic()
                if (now_ts - start_reg_probe_ts) < _LIVENESS_POLL_S:
                    return
                start_reg_probe_ts = now_ts
                if not tcp_reachable(apple_bridge.LOOPBACK, _LOCAL_BROKER_PORT):
                    if not start_reg_logged:
                        start_reg_logged = True
                        log(
                            "central-register.json (0x14) predates this hostd and the local broker "
                            f"({apple_bridge.LOOPBACK}:{_LOCAL_BROKER_PORT}) does not answer; not published until it does"
                        )
                    return
        start_reg_sig = None  # verified, changed or gone: the normal path from here on
        if sig == last_reg_sig and (central_pub_proc is None or central_pub_proc.poll() is None):
            return
        last_reg_sig = sig
        desired = read_central_register(root) if sig is not None else None
        if desired == active_central_reg and (central_pub_proc is None or central_pub_proc.poll() is None):
            return
        _terminate_proc(central_pub_proc)
        central_pub_proc = None
        active_central_reg = desired
        if desired is not None:
            r_inst, r_port, r_prof = desired
            cmd = [_DNSSD, "-P", r_inst, "_miot-central._tcp", "local.", str(r_port), f"{miwifi_host}.local.", self_ip]
            if r_prof:
                cmd.append(f"profile={r_prof}")
            central_pub_proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            log(f"advertised _miot-central._tcp inst={r_inst} -> {self_ip}:{r_port} (failover/election)")
        else:
            log("withdrew local _miot-central._tcp advertisement")

    owned_wake = wake is None
    try:
        if want_miwifi:
            pub_proc = subprocess.Popen(
                [_DNSSD, "-P", miwifi_host, "_miwifi._tcp", "local.", "80", f"{miwifi_host}.local.", self_ip],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            log(f"registered {miwifi_host}.local. -> {self_ip} (_miwifi._tcp)")

        if not want_sec:
            log("allow_secondary closed; mDNS observer idle")
            stop.wait()
            return

        # No write here: `peers` is empty until the first browse round, and the
        # file on disk is what the container follows. The startup hold above
        # decides when an empty set may replace it.
        log("backup auto-negotiator started (event-driven dns-sd -B + dynamic failover advertisement)")
        if owned_wake:
            wake = wake_loop.WakePipe()

            def _wake_on_stop() -> None:
                stop.wait()
                if wake is not None:
                    wake.poke()

            threading.Thread(target=_wake_on_stop, name="hostd-mdns-stop", daemon=True).start()
        last_reg_poll = 0.0
        while not stop.is_set():
            browse_ifs.clear()
            if browse_started:
                # A new browse lists every present instance again. One that
                # vanished while the old browse was down never gets its Rmv.
                relist_pending = set(peers) | set(dormant_insts)
                relist_until = time.monotonic() + _RELIST_S if relist_pending else None
            browse_started = True
            # macOS /usr/bin/dns-sd block-buffers stdout on pipes; give it a PTY
            # so Add/Rmv events flush line-by-line immediately (<5ms latency).
            master_fd, slave_fd = pty.openpty()
            try:
                browse_proc = subprocess.Popen(
                    [_DNSSD, "-B", "_miot-central._tcp", "local."],
                    stdin=subprocess.DEVNULL,
                    stdout=slave_fd,
                    stderr=slave_fd,
                    close_fds=True,
                )
            except Exception:
                try:
                    os.close(master_fd)
                except OSError:
                    pass
                raise
            finally:
                os.close(slave_fd)

            buf = bytearray()
            try:
                while not stop.is_set():
                    now = time.monotonic()
                    if (now - last_reg_poll) >= 3.0 or last_reg_poll == 0.0:
                        last_reg_poll = now
                        _sync_central_pub()
                    _probe_liveness(now)
                    if grace.startup_hold_expired(now):
                        _apply_peer_changes(now)
                    if relist_until is not None and now >= relist_until:
                        relist_until = None
                        gone = False
                        for inst in sorted(relist_pending):
                            dormant_insts.pop(inst, None)
                            _forget_failing(inst)
                            _prune_diag(inst)
                            if peers.pop(inst, None) is not None:
                                gone = True
                                log(f"peer inst={inst} not listed again after a dns-sd -B restart; treated as Rmv")
                        relist_pending = set()
                        if gone:
                            _apply_peer_changes(now)
                    if grace.empty_since is not None and (now - grace.empty_since) >= grace.grace_s:
                        _apply_peer_changes(now)
                    if (
                        last_winner_key is not None
                        and prod_host
                        and last_winner_key[0] == prod_host
                        and (now - last_seen_ts) >= _SEEN_REFRESH_S
                    ):
                        try:
                            mdns_advertise._write_production_seen(prod_host)
                        except OSError:
                            pass
                        last_seen_ts = now

                    next_due = min(
                        last_liveness_ts + _LIVENESS_POLL_S,
                        last_reg_poll + 3.0,
                        relist_until if relist_until is not None else float("inf"),
                        (grace.empty_since + grace.grace_s) if grace.empty_since is not None else float("inf"),
                        (last_seen_ts + _SEEN_REFRESH_S)
                        if (last_winner_key is not None and prod_host and last_winner_key[0] == prod_host)
                        else float("inf"),
                    )
                    wait_s = min(5.0, max(0.05, next_due - time.monotonic()))
                    rlist = [master_fd]
                    wr = wake.r if wake is not None else None
                    if wr is not None:
                        rlist.append(wr)
                    ready, _, _ = select.select(rlist, [], [], wait_s)
                    if wr is not None and wr in ready and wake is not None:
                        wake.drain()
                        if stop.is_set():
                            break
                    if master_fd not in ready:
                        if browse_proc.poll() is not None:
                            break
                        continue

                    try:
                        chunk = os.read(master_fd, _MAX_LINE_BYTES)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if len(buf) > _MAX_LINE_BYTES * 8:
                        del buf[:-_MAX_LINE_BYTES]

                    pos = 0
                    while True:
                        nl = buf.find(b"\n", pos)
                        if nl < 0:
                            break
                        raw_line = bytes(buf[pos:nl])
                        pos = nl + 1
                        line = raw_line.decode("utf-8", "replace").strip()
                        if "_miot-central._tcp." not in line:
                            continue
                        parts = line.split()
                        if len(parts) < 7:
                            continue
                        action = parts[1]
                        inst = parts[-1]
                        ifi = int(parts[3]) if parts[3].isdigit() else None
                        own_reg_inst = active_central_reg[0] if active_central_reg is not None else ""
                        if not inst or inst.startswith("-") or inst == own_inst or (own_reg_inst and inst == own_reg_inst):
                            continue

                        changed = False
                        if action == "Add":
                            relist_pending.discard(inst)
                            if ifi is not None:
                                browse_ifs.setdefault(inst, set()).add(ifi)
                            peer = resolve_peer(
                                inst,
                                self_ip,
                                prod_did=prod_did,
                                prod_host=prod_host,
                                claimed_ips=_claimed_ips(inst),
                            )
                            if peer is not None:
                                dormant_insts.pop(inst, None)
                                probe_log.pop("resolve:" + inst, None)
                                if peers.get(inst) != peer:
                                    _forget_failing(inst)
                                    peers[inst] = peer
                                    changed = True
                            else:
                                why = last_resolve_failure(inst) or "unknown"
                                key = "resolve:" + inst
                                prev = probe_log.get(key)
                                t_now = time.monotonic()
                                if prev is None or prev[0] != why or (t_now - prev[1]) >= _PROBE_LOG_REPEAT_S:
                                    if len(probe_log) >= _DIAG_CAP and key not in probe_log:
                                        probe_log.clear()
                                    probe_log[key] = (why, t_now)
                                    log(f"resolve of listed inst={inst} failed: {why}")
                                if inst not in peers:
                                    # Listed but not resolvable yet; track for later revival.
                                    # A known peer keeps its last resolved record: mDNS still lists it.
                                    _add_dormant(inst, t_now)
                        elif action == "Rmv":
                            listed_on = browse_ifs.get(inst)
                            if listed_on is not None and ifi is not None:
                                listed_on.discard(ifi)
                                if listed_on:
                                    continue  # still listed on another interface
                            browse_ifs.pop(inst, None)
                            dormant_insts.pop(inst, None)
                            _forget_failing(inst)
                            _prune_diag(inst)
                            removed_peer = peers.pop(inst, None)
                            if removed_peer is not None:
                                changed = True
                                if removed_peer.role_byte == 0x14 and peers:
                                    _refresh_backups()

                        if changed:
                            _apply_peer_changes(time.monotonic())
                    if pos:
                        del buf[:pos]
            finally:
                try:
                    os.close(master_fd)
                except OSError:
                    pass

            _terminate_proc(browse_proc)
            browse_proc = None
            if not stop.is_set():
                stop.wait(2.0)
    finally:
        if owned_wake and wake is not None:
            wake.close()
        _terminate_proc(browse_proc)
        _terminate_proc(central_pub_proc)
        _terminate_proc(pub_proc)


def encode_ot_beacon(profile_b64: str, port: int = 18883) -> bytes | None:
    """Build 32-byte Xiaomi `ot_beacon_server` UDP `:53535` packet from 23-byte `profile=`."""
    text = (profile_b64 or "").strip()
    if not text or len(text) > 128 or not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception:
        return None
    if len(raw) != 23:
        return None
    return BEACON_MAGIC + raw + struct.pack(">BBH", 0x11, 2, port)


class BeaconBridge:
    """Event-driven UDP `:53535` Xiaomi `ot_beacon_server` election & failover bridge."""

    def __init__(
        self,
        root: Path,
        bind_ip: str,
        lan_port: int = BEACON_PORT,
        vm_port: int = BEACON_VM_PORT,
        lan_bind: str = "0.0.0.0",
    ) -> None:
        self.root = root
        self.bind_ip = bind_ip
        self.vm_port = vm_port
        self._last_voter_ip = ""
        self._last_pri_bcast = 0.0
        self._peers_stat: tuple[int, int] | None = None
        self._peers_pkts: list[bytes] = []
        self._state = threading.Lock()
        self._serving = False
        self._closing = False
        self._wake = wake_loop.WakePipe()
        self._vm_sock: socket.socket | None = None
        self._tx_sock: socket.socket | None = None
        self._lan_sock: socket.socket | None = None
        try:
            self._vm_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._vm_sock.bind(("127.0.0.1", 0))
            self._vm_sock.setblocking(False)

            self._tx_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._tx_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._tx_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            try:
                self._tx_sock.bind((bind_ip, 0))
            except OSError:
                self._tx_sock.bind(("0.0.0.0", 0))
            self._tx_sock.setblocking(False)
        except Exception:
            self._close_sockets()
            raise

        self._lan_sock: socket.socket | None = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self._lan_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                try:
                    self._lan_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass
            self._lan_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            self._lan_sock.bind((lan_bind, lan_port))
            self._lan_sock.setblocking(False)
            self.lan_port = int(self._lan_sock.getsockname()[1])
        except OSError as exc:
            log(f"beacon UDP :{lan_port} bind skipped ({exc}); using live-peers relay")
            try:
                self._lan_sock.close()
            except OSError:
                pass
            self._lan_sock = None
            self.lan_port = lan_port

    def _close_sockets(self) -> None:
        self._wake.close()
        for s in (self._lan_sock, self._tx_sock, self._vm_sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass

    def close(self) -> None:
        with self._state:
            if self._closing:
                return
            self._closing = True
            serving = self._serving
        self._wake.poke()
        if not serving:
            self._close_sockets()

    def _sync_peer_beacons(self, now: float, role: str | None = None) -> None:
        if role is None:
            role = _read_local_gw_role(self.root)
        if role != "secondary":
            peers_file = self.root / "data" / "local" / "live-peers.json"
            try:
                pst = os.lstat(peers_file)
                psig: tuple[int, int] | None = (
                    (int(pst.st_mtime_ns), int(pst.st_size)) if stat.S_ISREG(pst.st_mode) else None
                )
            except OSError:
                psig = None
            if psig != self._peers_stat:
                self._peers_stat = psig
                pkts: list[bytes] = []
                if psig is not None:
                    raw = _read_small_nofollow(peers_file, 32768)
                    if raw:
                        try:
                            doc = json.loads(raw.decode("utf-8"))
                        except Exception:
                            doc = None
                        if isinstance(doc, dict) and isinstance(doc.get("peers"), list):
                            for item in doc["peers"]:
                                if not isinstance(item, dict):
                                    continue
                                ip = str(item.get("ip") or "").strip()
                                if not ip or ip == self.bind_ip or ip.startswith("127."):
                                    continue
                                prof = str(item.get("profile") or "").strip()
                                port = item.get("port", 18883)
                                pkt = encode_ot_beacon(prof, port if isinstance(port, int) else 18883)
                                if pkt is not None:
                                    pkts.append(pkt)
                self._peers_pkts = pkts
            for pkt in self._peers_pkts:
                try:
                    self._vm_sock.sendto(pkt, ("127.0.0.1", self.vm_port))
                except OSError:
                    pass

        if role == "primary" and (now - self._last_pri_bcast) >= _PRIMARY_BEACON_S:
            reg = read_central_register(self.root)
            if reg is not None:
                pkt = encode_ot_beacon(reg[2], reg[1])
                if pkt is not None:
                    try:
                        self._tx_sock.sendto(pkt, ("255.255.255.255", self.lan_port))
                        self._last_pri_bcast = now
                    except OSError:
                        pass

    def _on_lan_packet(self) -> None:
        if self._lan_sock is None:
            return
        try:
            pkt, (src_ip, _src_port) = self._lan_sock.recvfrom(512)
        except OSError:
            return
        if not src_ip or src_ip == self.bind_ip or src_ip.startswith("127."):
            return
        if len(pkt) < 32 or pkt[:5] != BEACON_MAGIC:
            return
        frame = pkt[:32]
        try:
            self._vm_sock.sendto(frame, ("127.0.0.1", self.vm_port))
        except OSError:
            pass
        role_nibble = (frame[25] >> 4) & 0x0F
        if role_nibble == 0:
            self._last_voter_ip = src_ip
            if _read_local_gw_role(self.root) == "primary":
                reg = read_central_register(self.root)
                if reg is not None:
                    reply = encode_ot_beacon(reg[2], reg[1])
                    if reply is not None:
                        try:
                            self._tx_sock.sendto(reply, (src_ip, self.lan_port))
                        except OSError:
                            pass

    def _on_vm_packet(self) -> None:
        try:
            pkt, _ = self._vm_sock.recvfrom(512)
        except OSError:
            return
        if len(pkt) < 32 or pkt[:5] != BEACON_MAGIC:
            return
        frame = pkt[:32]
        role_nibble = (frame[25] >> 4) & 0x0F
        dst_ip = "255.255.255.255" if role_nibble == 0 else self._last_voter_ip
        if dst_ip:
            try:
                self._tx_sock.sendto(frame, (dst_ip, self.lan_port))
            except OSError:
                pass

    def serve(self, stop: threading.Event) -> None:
        with self._state:
            if self._closing:
                self._close_sockets()
                return
            self._serving = True
        sel = selectors.DefaultSelector()
        try:
            if self._wake.r is not None:
                sel.register(self._wake.r, selectors.EVENT_READ, data="wake")
            sel.register(self._vm_sock, selectors.EVENT_READ, data="vm")
            if self._lan_sock is not None:
                sel.register(self._lan_sock, selectors.EVENT_READ, data="lan")
            last_sync = 0.0
            while not stop.is_set():
                now = time.monotonic()
                role = _read_local_gw_role(self.root)
                if (role != "secondary" or self._peers) and (now - last_sync) >= _BEACON_SYNC_S:
                    last_sync = now
                    self._sync_peer_beacons(now, role=role)
                wait_s = 5.0 if role == "secondary" else _BEACON_SYNC_S
                try:
                    events = sel.select(timeout=wait_s)
                except (OSError, ValueError):
                    break
                for key, _ in events:
                    if key.data == "wake":
                        return
                    if key.data == "lan":
                        self._on_lan_packet()
                    elif key.data == "vm":
                        self._on_vm_packet()
        finally:
            try:
                sel.close()
            except Exception:
                pass
            with self._state:
                self._serving = False
                self._closing = True
            self._close_sockets()


class PrimaryBrokerListener:
    """LAN `:18883` that listens only while the vendor stack here is primary.

    A factory primary's broker accepts on :18883; a factory backup's :18883
    refuses connections (P1d section 5 E3: a hub that stepped down stopped
    accepting :18883, and hostd's own probe uses "backup opens :18883" as the
    sign of a promotion). The old router accepted every connection in every
    role and closed it at once unless gw_role was primary. Now the listening
    socket exists only while gw_role is primary, spliced to the local broker.
    """

    def __init__(self, root: Path, bind_ip: str, port: int, *, factory=None, poll_s: float = _ROLE_POLL_S) -> None:
        self.root = root
        self.bind_ip = bind_ip
        self.port = port
        self.poll_s = poll_s
        self._factory = factory or (lambda: apple_bridge.TcpBridge(bind_ip, port, _LOCAL_BROKER_PORT))
        self.bridge = None
        self._bridge_stop: threading.Event | None = None
        self._bridge_thread: threading.Thread | None = None
        self._closed = threading.Event()
        self._bind_failed_logged = False

    def sync(self, role: str) -> None:
        want = role == "primary" and not self._closed.is_set()
        if want and self.bridge is None:
            try:
                bridge = self._factory()
            except OSError as exc:
                if not self._bind_failed_logged:
                    self._bind_failed_logged = True
                    log(f"tcp[central-tls] cannot listen on {self.bind_ip}:{self.port} ({exc}); retrying")
                return
            self._bind_failed_logged = False
            ev = threading.Event()
            th = threading.Thread(target=bridge.serve, args=(ev,), daemon=True, name="hostd-central-tls-l")
            th.start()
            self.bridge, self._bridge_stop, self._bridge_thread = bridge, ev, th
            log(f"tcp[central-tls] listening on {self.bind_ip}:{bridge.port} -> local broker (gw_role primary)")
        elif not want and self.bridge is not None:
            bridge, ev, th = self.bridge, self._bridge_stop, self._bridge_thread
            self.bridge = self._bridge_stop = self._bridge_thread = None
            if ev is not None:
                ev.set()
            try:
                bridge.close()
            except Exception:  # noqa: BLE001
                pass
            if th is not None:
                th.join(timeout=2.0)
            log(f"tcp[central-tls] closed {self.bind_ip}:{self.port} (gw_role {role or 'unknown'})")

    def serve(self, stop: threading.Event) -> None:
        try:
            while not stop.is_set() and not self._closed.is_set():
                self.sync(_read_local_gw_role(self.root))
                if stop.wait(self.poll_s):
                    break
        finally:
            self._closed.set()
            self.sync("")

    def close(self) -> None:
        self._closed.set()


def _handle_signal(_signum, _frame) -> None:
    _STOP.set()


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args:
        if len(args) == 1 and args[0] in _HELP_WORDS:
            _write_line(sys.stdout, USAGE + "\n")
            return 0
        _write_line(sys.stderr, f"apple_hostd.py: unexpected argument '{args[0]}'\n")
        _write_line(sys.stderr, USAGE + "\n")
        return 2

    try:
        threading.stack_size(256 * 1024)
    except (ValueError, RuntimeError):
        pass
    if argv is None:
        _install_ramlog(_repo_root())

    offline = _offline_env()
    if offline:
        log(f"offline mode is pinned ({offline}); exiting")
        return 0

    try:
        bind_ip = apple_bridge.resolve_bind_ip()
    except ValueError as exc:
        log(str(exc))
        return 2

    try:
        signal.signal(signal.SIGTERM, _handle_signal)
        signal.signal(signal.SIGINT, _handle_signal)
    except ValueError:
        pass

    log(f"started pid={os.getpid()}")
    root = _repo_root()
    prod_host = str(hubconf.get("production.host", "192.168.1.202") or "192.168.1.202").strip()
    miwifi_host = str(hubconf.get("lan_plane.miwifi_hostname", "MiWiFi-RD08-0206") or "MiWiFi-RD08-0206").strip()
    if miwifi_host.lower().startswith("xiaoqiang"):
        miwifi_host = "MiWiFi-RD08-0206"
    own_inst = mdns_advertise.instance_name()
    own_mid = mdns_advertise.profile_mid()

    want_udp = lanplane.open_gate("miio_udp_54321")
    want_mqtt_tcp = not lanplane.flag("mosquitto_18883")
    want_miwifi = lanplane.open_gate("miwifi_discovery")
    want_sec = lanplane.open_gate("allow_secondary")
    ble_offline = (os.environ.get("XH_BLE_GATEWAY_OFFLINE") or "").strip().lower() in _TRUE_FLAGS
    want_ota = (os.environ.get("XH_OTA_APPLY") or "1").strip().lower() in _TRUE_FLAGS

    def _cfg_port(key: str, default: int) -> int:
        raw = str(hubconf.get(key, default) or default).strip()
        return int(raw) if raw.isascii() and raw.isdigit() and 1 <= int(raw) <= 65535 else default

    geek_port = _cfg_port("local.geek_ui_port", 18086)
    luci_port = _cfg_port("local.luci_port", 18088)
    mqtt_port = _cfg_port("local.mqtt_lan_port", apple_bridge.MQTT_PORT)

    closables: list[object] = []
    threads: list[threading.Thread] = []
    worker_failed = threading.Event()
    wake_main = threading.Event()

    def _run_hostd_worker(target, *args) -> None:
        try:
            target(*args)
        except Exception as exc:  # noqa: BLE001
            log(f"worker crashed: {type(exc).__name__}: {exc}")
        finally:
            if not _STOP.is_set():
                worker_failed.set()
                _STOP.set()
            wake_main.set()

    def _add_thread(target, args: tuple, name: str) -> None:
        threads.append(threading.Thread(target=_run_hostd_worker, args=(target, *args), daemon=True, name=name))

    def _stop_all() -> None:
        _STOP.set()
        wake_main.set()

    try:
        try:
            signal.signal(signal.SIGTERM, lambda _s, _f: _stop_all())
            signal.signal(signal.SIGINT, lambda _s, _f: _stop_all())
        except ValueError:
            pass
        if want_udp:
            ub = apple_bridge.UdpBridge(bind_ip, apple_bridge.MIIO_PORT, apple_bridge.MIIO_TARGET_PORT)
            closables.append(ub)
            log(f"udp {bind_ip}:{ub.port} <-> {apple_bridge.LOOPBACK}:{apple_bridge.MIIO_TARGET_PORT}")
            _add_thread(ub.serve, (_STOP,), "hostd-udp")

        tcp_forwards: list[tuple[str, str, int, int]] = [
            ("geek-ui", bind_ip, geek_port, geek_port),
            ("luci", bind_ip, luci_port, luci_port),
            # Bind 0.0.0.0:18873 -> 127.0.0.1:28873 so Primary filesync_primary reaches our
            # stunnel_server whether vmnet NAT showed the primary NIC IP or alias IP.
            ("filesync", "0.0.0.0", 18873, 28873),
        ]
        for label, listen_ip, lan_port, target_port in tcp_forwards:
            tb = apple_bridge.TcpBridge(listen_ip, lan_port, target_port)
            closables.append(tb)
            log(f"tcp[{label}] {listen_ip}:{tb.port} <-> {apple_bridge.LOOPBACK}:{target_port}")
            _add_thread(tb.serve, (_STOP,), f"hostd-{label}")

        mqtt_l: PrimaryBrokerListener | None = None
        if want_mqtt_tcp and (want_sec or lanplane.open_gate("allow_primary")):
            # :18883 as a factory hub has it: the broker while the vendor here
            # is primary (local mosquitto via :18884), nothing listening otherwise.
            mqtt_l = PrimaryBrokerListener(root, bind_ip, mqtt_port)
            closables.append(mqtt_l)
            log(f"tcp[central-tls] {bind_ip}:{mqtt_port} listens only while gw_role is primary")

        if want_sec:
            bb = BeaconBridge(root, bind_ip)
            closables.append(bb)
            log(f"udp[ot-beacon] 0.0.0.0:{bb.lan_port} <-> {apple_bridge.LOOPBACK}:{BEACON_VM_PORT}")
            _add_thread(bb.serve, (_STOP,), "hostd-beacon")

        mdns_wake = wake_loop.WakePipe() if want_sec else None
        _add_thread(
            _mdns_negotiator_loop,
            (root, bind_ip, prod_host, own_inst, own_mid, miwifi_host, want_miwifi, want_sec, _STOP, mdns_wake),
            "hostd-mdns",
        )

        if not ble_offline:
            import ble_scanner  # noqa: E402

            _add_thread(ble_scanner.serve_forever, (_STOP,), "hostd-ble")
            log("CoreBluetooth BLE/Mesh2 scanner watcher active (standard BLE default ON; Mesh 2.0 configurable on :18088)")

        ota_req = root / "external" / "ota-apply.request"
        ota_tracker = None
        ota_aoa = None
        ota_oa = None
        if want_ota:
            log(f"watching {ota_req}")

        for t in threads:
            t.start()

        mqtt_due = 0.0 if mqtt_l is not None else float("inf")
        ota_due = 0.0 if want_ota else float("inf")
        while not _STOP.is_set():
            now_m = time.monotonic()
            if mqtt_l is not None and now_m >= mqtt_due:
                mqtt_l.sync(_read_local_gw_role(root))
                mqtt_due = time.monotonic() + _ROLE_POLL_S
            if want_ota and now_m >= ota_due:
                ota_status = "none"
                if ota_req.exists() or ota_req.is_symlink():
                    if ota_aoa is None:
                        import apple_ota_apply as _aoa  # noqa: E402
                        import ota_apply as _oa  # noqa: E402
                        import ota_common as _oc  # noqa: E402

                        ota_aoa = _aoa
                        ota_oa = _oa
                        ota_tracker = _oc.RequestRetryTracker(ota_aoa._MAX_ATTEMPTS)
                    assert ota_aoa is not None and ota_oa is not None and ota_tracker is not None
                    payload = ota_oa.read_request(ota_req)
                    skip, key = ota_tracker.should_skip(payload)
                    if not skip:
                        try:
                            ota_status = ota_aoa.process_once(root)
                        except Exception as exc:  # noqa: BLE001
                            log(f"ota check failed: {type(exc).__name__}: {exc}")
                            ota_status = "failed"
                        if ota_status == "applied":
                            ota_tracker.note_success()
                        elif ota_status == "failed":
                            ota_tracker.note_failure(
                                ota_req,
                                key,
                                ota_oa.read_request,
                                rejected_name=ota_aoa._REJECTED_NAME,
                                log_fn=log,
                            )
                ota_due = time.monotonic() + (_OTA_FAIL_BACKOFF_S if ota_status == "failed" else _OTA_POLL_S)
            next_due = min(mqtt_due, ota_due)
            if next_due == float("inf"):
                wake_main.wait()
            else:
                wake_main.wait(max(0.05, next_due - time.monotonic()))
            wake_main.clear()
        if worker_failed.is_set():
            log("a hostd worker exited unexpectedly; stopping")
            return 1
    except KeyboardInterrupt:
        _STOP.set()
    finally:
        _STOP.set()
        if mqtt_l is not None:
            mqtt_l.sync("")
        if mdns_wake is not None:
            try:
                mdns_wake.poke()
            except Exception:
                pass
        for obj in closables:
            if hasattr(obj, "poke"):
                try:
                    obj.poke()
                    continue
                except Exception:
                    pass
            try:
                obj.close()
            except Exception:
                pass
        for t in threads:
            if t.ident is not None:
                t.join(timeout=3.0)
        if mdns_wake is not None:
            try:
                mdns_wake.close()
            except Exception:
                pass
        apple_bridge.flush_all()
        log("stopped")
    return 1 if worker_failed.is_set() else 0


if __name__ == "__main__":
    raise SystemExit(main())
