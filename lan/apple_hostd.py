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
   - Auto-selects the highest-priority primary in our family (`mid` match,
     0x14 > 0x04, higher priority tuple, higher DID; never self or loopback).
   - Atomically writes `data/local/live-primary.json` and `live-primary.ip` on
     changes and refreshes `data/local/production-central.seen` in-process via
     `mdns_advertise._write_production_seen` without spawning subprocesses.
   - Publishes `_miwifi._tcp` for `MiWiFi-RD08-0206.local.` only (never
     `XiaoQiang.local.`, never `xiaomi-gateway-hub1-0001`, and never a
     competing `_miot-central._tcp` while `allow_primary` is closed).
   - Cleans up every child `dns-sd` process deterministically on exit.
2. In-process LAN bridge (`apple_bridge.UdpBridge` for `local.host:54321/udp`,
   and `TcpBridge` for `:18883/tcp` only when `allow_primary` is open).
3. In-process Apple container OTA watcher (`apple_ota_apply.process_once`)
   unless `XH_OTA_APPLY=0`.
"""
from __future__ import annotations

import atexit
import base64
import faulthandler
import gc
import ipaddress
import json
import os
import pty
import re
import select
import selectors
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import apple_bridge  # noqa: E402
import central_secondary  # noqa: E402
import hubconf  # noqa: E402
import lanplane  # noqa: E402
import mdns_advertise  # noqa: E402

USAGE = """usage: apple_hostd.py   (takes no arguments)
Unified event-driven macOS host daemon (mDNS auto-negotiator + LAN bridge + OTA applier)."""
_HELP_WORDS = ("-h", "--help", "help")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_OFFLINE_ENVS = ("XH_OFFLINE", "XH_MDNS_ADVERTISE_OFFLINE")

_DNSSD = "/usr/bin/dns-sd"
_SEEN_REFRESH_S = 20.0
_LOOKUP_TIMEOUT_S = 2.0
_LIVENESS_POLL_S = 8.0
_LIVENESS_FAIL_LIMIT = 2
_REVIVE_POLL_S = 20.0
_FAILOVER_GRACE_S = 12.0
# After a (re)start, how long an empty or primary-less peer set is kept off
# disk while the first browse/resolve round has not found a primary yet.
_STARTUP_HOLD_S = 30.0
_TCP_PROBE_TIMEOUT_S = 1.5
_OTA_POLL_S = 2.0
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

_STOP = threading.Event()


def _write_line(stream, text: str) -> None:
    if stream is None:
        return
    try:
        stream.write(text)
        stream.flush()
    except (OSError, ValueError):
        pass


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
        crash = os.fdopen(os.dup(2), "w")
        faulthandler.enable(file=crash)
        null = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(null, 2)
        finally:
            os.close(null)
        _CRASH_FILE = crash
        return crash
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
    """Auto-negotiate the best primary hub following Xiaomi election rules."""
    candidates: list[PeerHub] = []
    for inst, peer in peers.items():
        if inst == own_inst:
            continue
        if not _valid_lan_ip(peer.ip, self_ip):
            continue
        candidates.append(peer)
    if not candidates:
        return None

    def _rank(p: PeerHub) -> tuple[int, int, tuple[int, int, int], int]:
        same_family = 1 if (own_mid and p.mid == own_mid) else 0
        is_primary = 1 if p.role_byte == 0x14 else 0
        return (same_family, is_primary, p.priority, p.did)

    candidates.sort(key=_rank, reverse=True)
    return candidates[0]


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
    try:
        data = text.encode("utf-8")
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise OSError("short write")
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _run_dnssd_brief(
    args: list[str],
    *,
    timeout: float = _LOOKUP_TIMEOUT_S,
    stop_pattern: re.Pattern | None = None,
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
        while time.monotonic() < deadline and total < _MAX_LINE_BYTES * 8:
            wait = max(0.05, min(0.2, deadline - time.monotonic()))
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
            if stop_pattern is not None:
                text_so_far = b"".join(chunks).decode("utf-8", "replace")
                if stop_pattern.search(text_so_far):
                    break
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass
        _terminate_proc(proc)
    return b"".join(chunks).decode("utf-8", "replace")


def tcp_reachable(ip: str, port: int, timeout: float = _TCP_PROBE_TIMEOUT_S) -> bool:
    """Return True if `(ip, port)` accepts a TCP connection within `timeout` seconds."""
    if not ip or not (1 <= port <= 65535):
        return False
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
        return True
    except OSError:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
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

    # For Primary hubs (role_byte == 0x14), filter strictly to TCP-reachable candidates on :18883
    # so stale mDNSResponder entries for unplugged routers are rejected immediately.
    if role_byte == 0x14:
        reachable = [ip for ip in unique if probe_fn(ip, port)]
        if not reachable:
            return ""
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
        return None
    host = srv_m.group(1)
    port = int(srv_m.group(2))
    if not (1 <= port <= 65535):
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
        stop_pattern=None,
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
        return None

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


def _read_small_nofollow(path: Path, cap: int = 4096) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return b""
    try:
        return os.read(fd, cap)
    except OSError:
        return b""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _read_local_gw_role(root: Path) -> str:
    raw = _read_small_nofollow(root / "data" / "local" / "gw_role", 64)
    return raw.decode("utf-8", "replace").strip().lower()


def write_live_peers(root: Path, peers: dict[str, PeerHub]) -> None:
    local_dir = root / "data" / "local"
    payload = {
        "peers": [peers[k].to_json_dict() for k in sorted(peers)],
    }
    _atomic_write_text(
        local_dir / "live-peers.json",
        json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n",
    )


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
    if not inst or len(inst) > 63 or not re.fullmatch(r"[A-Za-z0-9_-]+", inst):
        return None
    prod_inst = str(hubconf.get("production.mdns_instance", "xiaomi-gateway-hub1-0001") or "").strip()
    if prod_inst and inst == prod_inst:
        return None
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        return None
    if prof and not re.fullmatch(r"[A-Za-z0-9+/=]{1,128}", prof):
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
) -> None:
    """Persistent event-driven mDNS negotiator + MiWiFi publisher."""
    pub_proc: subprocess.Popen | None = None
    central_pub_proc: subprocess.Popen | None = None
    active_central_reg: tuple[str, int, str] | None = None
    last_reg_sig: tuple[int, int] | None = None
    browse_proc: subprocess.Popen | None = None
    peers: dict[str, PeerHub] = {}
    fail_counts: dict[str, int] = {}
    dormant_insts: dict[str, float] = {}  # inst -> last_revive_attempt
    last_winner_key: tuple | None = None
    last_seen_ts = 0.0
    last_liveness_ts = 0.0
    grace = _FailoverGrace(_FAILOVER_GRACE_S, startup_s=_STARTUP_HOLD_S)
    reg_file = root / "data" / "local" / "central-register.json"
    raw_prod_did = str(hubconf.get("production.did", "") or "").strip()
    prod_did = int(raw_prod_did) if raw_prod_did.isdigit() else 0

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
                log(f"revived peer inst={inst} ip={revived.ip}:{revived.port} did={revived.did} role={revived.role_name}")
                revived_any = True
        return revived_any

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
        nonlocal last_winner_key, last_seen_ts
        ts = time.monotonic() if now is None else now
        if not peers and last_winner_key is not None:
            _revive_dormant(ts, force=True)
        winner = select_primary(peers, own_mid, own_inst, self_ip)
        if winner is not None and winner.role_byte != 0x14 and grace.in_startup_hold(ts):
            # Only backups so far: the file on disk may still name the primary
            # the container follows. Keep it until a primary or the hold's end.
            return
        if winner is not None:
            grace.reset()
            grace.note_winner()
            write_live_peers(root, peers)
            wkey = (winner.ip, winner.port, winner.did, winner.priority, winner.role_byte)
            if wkey != last_winner_key:
                _write_negotiated(root, winner, prod_host)
                last_winner_key = wkey
                if prod_host and any(p.ip == prod_host for p in peers.values()):
                    last_seen_ts = ts
                log(
                    f"negotiated primary={winner.ip}:{winner.port} "
                    f"inst={winner.instance} did={winner.did} "
                    f"priority={winner.priority_str} role={winner.role_name}"
                )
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
            write_live_peers(root, peers)
            if last_winner_key is not None:
                log("all LAN central hubs departed; awaiting local failover promotion")
            last_winner_key = None
            _clear_negotiated(root)

    def _probe_liveness(now: float) -> None:
        nonlocal last_liveness_ts
        if (now - last_liveness_ts) < _LIVENESS_POLL_S:
            return
        last_liveness_ts = now
        changed = False
        evicted_any = False
        for inst, peer in list(peers.items()):
            if peer.role_byte != 0x14:
                # If a known backup hub opens :18883, it just promoted to Primary:
                # dns-sd -B does not re-fire Add on TXT-only updates, so refresh its profile now.
                if tcp_reachable(peer.ip, peer.port):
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
                continue
            if tcp_reachable(peer.ip, peer.port):
                fail_counts.pop(inst, None)
                continue
            fails = fail_counts.get(inst, 0) + 1
            fail_counts[inst] = fails
            if fails < _LIVENESS_FAIL_LIMIT:
                continue
            # Re-verify via dns-sd before evicting in case peer changed IP or stepped down
            refreshed = resolve_peer(
                inst,
                self_ip,
                prod_did=prod_did,
                prod_host=prod_host,
                claimed_ips=_claimed_ips(inst),
            )
            if refreshed is not None and (refreshed.role_byte != 0x14 or tcp_reachable(refreshed.ip, refreshed.port)):
                fail_counts.pop(inst, None)
                if refreshed != peer:
                    peers[inst] = refreshed
                    changed = True
            else:
                log(f"evicted unreachable primary inst={inst} ip={peer.ip}:{peer.port} did={peer.did}")
                peers.pop(inst, None)
                fail_counts.pop(inst, None)
                dormant_insts[inst] = now
                changed = True
                evicted_any = True

        # After evicting a dead primary, immediately refresh remaining backups so any newly
        # promoted primary's fresh 0x14 TXT profile propagates without waiting for dns-sd -B.
        if evicted_any or not any(p.role_byte == 0x14 for p in peers.values()):
            if _refresh_backups():
                changed = True

        # Periodically re-probe dormant instances (in case an unplugged hub returns while macOS still cached its PTR)
        if _revive_dormant(now, force=False):
            changed = True

        if changed:
            _apply_peer_changes(now)

    def _sync_central_pub() -> None:
        nonlocal central_pub_proc, active_central_reg, last_reg_sig
        try:
            st = reg_file.stat()
            sig: tuple[int, int] | None = (st.st_mtime_ns, st.st_size)
        except OSError:
            sig = None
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
        while not stop.is_set():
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
            finally:
                os.close(slave_fd)

            buf = bytearray()
            try:
                while not stop.is_set():
                    now = time.monotonic()
                    _sync_central_pub()
                    _probe_liveness(now)
                    if grace.startup_hold_expired(now):
                        _apply_peer_changes(now)
                    if grace.empty_since is not None and (now - grace.empty_since) >= grace.grace_s:
                        _apply_peer_changes(now)
                    if prod_host and any(p.ip == prod_host for p in peers.values()) and (now - last_seen_ts >= _SEEN_REFRESH_S):
                        try:
                            mdns_advertise._write_production_seen(prod_host)
                            last_seen_ts = now
                        except OSError:
                            pass

                    ready, _, _ = select.select([master_fd], [], [], 1.0)
                    if not ready:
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

                    while b"\n" in buf:
                        nl = buf.index(b"\n")
                        raw_line = bytes(buf[:nl])
                        del buf[: nl + 1]
                        line = raw_line.decode("utf-8", "replace").strip()
                        if "_miot-central._tcp." not in line:
                            continue
                        parts = line.split()
                        if len(parts) < 6:
                            continue
                        action = parts[1]
                        inst = parts[-1]
                        own_reg_inst = active_central_reg[0] if active_central_reg is not None else ""
                        if not inst or inst == own_inst or (own_reg_inst and inst == own_reg_inst):
                            continue

                        changed = False
                        if action == "Add":
                            peer = resolve_peer(
                                inst,
                                self_ip,
                                prod_did=prod_did,
                                prod_host=prod_host,
                                claimed_ips=_claimed_ips(inst),
                            )
                            if peer is not None:
                                dormant_insts.pop(inst, None)
                                fail_counts.pop(inst, None)
                                if peers.get(inst) != peer:
                                    peers[inst] = peer
                                    changed = True
                            else:
                                # Stale macOS cache entry (e.g. unplugged router); track for later revival
                                dormant_insts[inst] = time.monotonic()
                                if inst in peers:
                                    del peers[inst]
                                    changed = True
                        elif action == "Rmv":
                            dormant_insts.pop(inst, None)
                            fail_counts.pop(inst, None)
                            removed_peer = peers.pop(inst, None)
                            if removed_peer is not None:
                                changed = True
                                if removed_peer.role_byte == 0x14 and peers:
                                    _refresh_backups()

                        if changed:
                            _apply_peer_changes(time.monotonic())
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
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)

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

    def close(self) -> None:
        try:
            self._wake_w.send(b"\x01")
        except OSError:
            pass
        for s in (self._lan_sock, self._tx_sock, self._vm_sock, self._wake_r, self._wake_w):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass

    def _sync_peer_beacons(self, now: float) -> None:
        role = _read_local_gw_role(self.root)
        if role != "secondary":
            raw = _read_small_nofollow(self.root / "data" / "local" / "live-peers.json", 32768)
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
        sel = selectors.DefaultSelector()
        try:
            sel.register(self._wake_r, selectors.EVENT_READ, data="wake")
            sel.register(self._vm_sock, selectors.EVENT_READ, data="vm")
            if self._lan_sock is not None:
                sel.register(self._lan_sock, selectors.EVENT_READ, data="lan")
            last_sync = 0.0
            while not stop.is_set():
                now = time.monotonic()
                if (now - last_sync) >= _BEACON_SYNC_S:
                    last_sync = now
                    self._sync_peer_beacons(now)
                wait_s = 2.0 if _read_local_gw_role(self.root) == "secondary" else _BEACON_SYNC_S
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
            self.close()


def _ota_watcher_loop(root: Path, stop: threading.Event) -> None:
    req = root / "external" / "ota-apply.request"
    log(f"watching {req}")
    while not stop.is_set():
        status = "none"
        if req.exists() or req.is_symlink():
            import apple_ota_apply  # noqa: E402

            status = apple_ota_apply.process_once(root)
        stop.wait(_OTA_FAIL_BACKOFF_S if status == "failed" else _OTA_POLL_S)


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

    try:
        if want_udp:
            ub = apple_bridge.UdpBridge(bind_ip, apple_bridge.MIIO_PORT, apple_bridge.MIIO_TARGET_PORT)
            closables.append(ub)
            log(f"udp {bind_ip}:{ub.port} <-> {apple_bridge.LOOPBACK}:{apple_bridge.MIIO_TARGET_PORT}")
            threads.append(threading.Thread(target=ub.serve, args=(_STOP,), daemon=True, name="hostd-udp"))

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
            threads.append(threading.Thread(target=tb.serve, args=(_STOP,), daemon=True, name=f"hostd-{label}"))

        if want_mqtt_tcp:
            # Role-aware :18883 router: local Primary mosquitto (:18884) when primary;
            # closed when secondary (matching hardware backup routers so clients use Primary).
            def _resolve_central_tls() -> tuple[str, int]:
                if _read_local_gw_role(root) == "primary":
                    return (apple_bridge.LOOPBACK, 18884)
                return ("", 0)

            tb_mqtt = apple_bridge.TcpBridge(
                bind_ip,
                mqtt_port,
                0,
                target_resolver=_resolve_central_tls,
            )
            closables.append(tb_mqtt)
            log(f"tcp[central-tls] {bind_ip}:{tb_mqtt.port} -> role-aware primary/failover broker")
            threads.append(threading.Thread(target=tb_mqtt.serve, args=(_STOP,), daemon=True, name="hostd-central-tls"))

        if want_sec:
            bb = BeaconBridge(root, bind_ip)
            closables.append(bb)
            log(f"udp[ot-beacon] 0.0.0.0:{bb.lan_port} <-> {apple_bridge.LOOPBACK}:{BEACON_VM_PORT}")
            threads.append(threading.Thread(target=bb.serve, args=(_STOP,), daemon=True, name="hostd-beacon"))

        threads.append(
            threading.Thread(
                target=_mdns_negotiator_loop,
                args=(root, bind_ip, prod_host, own_inst, own_mid, miwifi_host, want_miwifi, want_sec, _STOP),
                daemon=True,
                name="hostd-mdns",
            )
        )

        if not ble_offline:
            import ble_scanner  # noqa: E402

            threads.append(
                threading.Thread(
                    target=ble_scanner.serve_forever,
                    args=(_STOP,),
                    daemon=True,
                    name="hostd-ble",
                )
            )
            log("CoreBluetooth BLE/Mesh2 scanner watcher active (standard BLE default ON; Mesh 2.0 configurable on :18088)")

        if want_ota:
            threads.append(
                threading.Thread(
                    target=_ota_watcher_loop,
                    args=(root, _STOP),
                    daemon=True,
                    name="hostd-ota",
                )
            )

        for t in threads:
            t.start()
        gc.collect()

        while not _STOP.wait(0.5):
            if any(not t.is_alive() for t in threads):
                log("a hostd worker exited unexpectedly; stopping")
                _STOP.set()
                return 1
    except KeyboardInterrupt:
        _STOP.set()
    finally:
        _STOP.set()
        for obj in closables:
            try:
                obj.close()
            except Exception:
                pass
        for t in threads:
            t.join(timeout=3.0)
        apple_bridge.flush_all()
        log("stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
