#!/usr/bin/env python3
"""Pure-Python Linux mDNS auto-negotiator & MiWiFi responder (stdlib only).

Designed for HAOS Add-on and generic ARM/x86 Linux Docker containers running
with host networking (`network_mode: host`): zero Avahi dependency, zero
subprocesses, and <1 MB RAM.

1. Passively listens on 224.0.0.251:5353 and sends periodic RFC 6762 PTR
   queries for `_miot-central._tcp.local.`.
2. Parses incoming PTR/SRV/TXT/A records (with compression pointer loop guard)
   to decode every peer hub's 23-byte Xiaomi `profile=` TXT blob.
3. Auto-negotiates the highest-priority 0x14 primary hub of the same family
   (`mid` match, then priority tuple, then did; never self/loopback; backups
   never win; a failed TCP check reconfirms over mDNS, it never evicts),
   and atomically writes `data/local/live-primary.json`, `live-primary.ip`,
   and refreshes `data/local/production-central.seen`.
4. Answers A / PTR / SRV queries for `<miwifi_hostname>.local.` and
   `_miwifi._tcp.local.` when `lan_plane.miwifi_discovery` is open.
   Answers for the vendor's own `_miot-central._tcp.local.` registration
   only while the vendor holds it (it registers as primary).
"""
from __future__ import annotations

import ipaddress
import os
import selectors
import socket
import struct
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import apple_hostd  # noqa: E402
import hubconf  # noqa: E402
import lanplane  # noqa: E402
import mdns_advertise  # noqa: E402
from net import wake_loop  # noqa: E402
from wire import mdns as mdns_wire  # noqa: E402
from loglimit import write_line  # noqa: E402

USAGE = """usage: linux_mdns.py   (takes no arguments)
Pure-Python Linux mDNS primary-hub auto-negotiator and MiWiFi responder."""
_HELP_WORDS = ("-h", "--help", "help")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_OFFLINE_ENVS = ("XH_OFFLINE", "XH_MDNS_ADVERTISE_OFFLINE")

MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353
CENTRAL_SERVICE = "_miot-central._tcp.local"
MIWIFI_SERVICE = "_miwifi._tcp.local"

TYPE_A = 1
TYPE_PTR = 12
TYPE_TXT = 16
TYPE_SRV = 33
CLASS_IN = 1
CLASS_FLUSH = 0x8001

_MAX_JUMPS = 16
_MAX_PEERS = 64
_QUERY_INTERVAL_S = 30.0
_SEEN_REFRESH_S = 20.0
_ANSWER_MIN_GAP_S = 1.0
# RFC 6762 10.4: a failed connection to a service is a reason to query its
# records again, and to flush them only if nobody answers in ten seconds.
_RECONFIRM_WAIT_S = 10.0
_RECONFIRM_REQUERY_S = 3.0


def log(msg: str) -> None:
    write_line(sys.stderr, f"[linux-mdns] {msg}\n")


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


def encode_name(name: str) -> bytes:
    """Encode a dotted DNS name into UTF-8-safe length-prefixed wire labels."""
    return mdns_wire.encode_name(name)


def decode_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS name with RFC 1035 compression pointer & loop guards."""
    return mdns_wire.decode_name(buf, offset, max_jumps=_MAX_JUMPS, strict=True)


def build_query(name: str, qtype: int) -> bytes:
    """Build a single-question mDNS query packet."""
    header = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)
    question = encode_name(name) + struct.pack("!HH", qtype, CLASS_IN)
    return header + question


def _rr(name: str, rtype: int, rclass: int, ttl: int, rdata: bytes) -> bytes:
    return encode_name(name) + struct.pack("!HHIH", rtype, rclass, ttl, len(rdata)) + rdata


def build_miwifi_response(hostname: str, ip: str, port: int = 80, ttl: int = 120) -> bytes:
    """Build an mDNS response advertising `<hostname>.local.` and `_miwifi._tcp.local.`."""
    fqdn = f"{hostname}.local"
    inst = f"{hostname}.{MIWIFI_SERVICE}"
    ip_bytes = socket.inet_aton(ip)
    ptr_rdata = encode_name(inst)
    srv_rdata = struct.pack("!HHH", 0, 0, port) + encode_name(fqdn)
    txt_rdata = b"\x00"
    answers = (
        _rr(MIWIFI_SERVICE, TYPE_PTR, CLASS_IN, ttl, ptr_rdata)
        + _rr(inst, TYPE_SRV, CLASS_FLUSH, ttl, srv_rdata)
        + _rr(inst, TYPE_TXT, CLASS_FLUSH, ttl, txt_rdata)
        + _rr(fqdn, TYPE_A, CLASS_FLUSH, ttl, ip_bytes)
    )
    return struct.pack("!HHHHHH", 0, 0x8400, 0, 4, 0, 0) + answers


def build_a_response(hostname: str, ip: str, ttl: int = 120) -> bytes:
    fqdn = f"{hostname}.local"
    answer = _rr(fqdn, TYPE_A, CLASS_FLUSH, ttl, socket.inet_aton(ip))
    return struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0) + answer


def build_central_response(
    instance: str,
    hostname: str,
    ip: str,
    port: int = 18883,
    profile_b64: str = "",
    ttl: int = 120,
) -> bytes:
    """Build an mDNS response advertising `<instance>._miot-central._tcp.local.`."""
    fqdn = f"{hostname}.local"
    inst_fqdn = f"{instance}.{CENTRAL_SERVICE}"
    ip_bytes = socket.inet_aton(ip)
    ptr_rdata = encode_name(inst_fqdn)
    srv_rdata = struct.pack("!HHH", 0, 0, port) + encode_name(fqdn)
    if profile_b64:
        kv = f"profile={profile_b64}".encode("ascii")
        txt_rdata = bytes([len(kv)]) + kv
    else:
        txt_rdata = b"\x00"
    answers = (
        _rr(CENTRAL_SERVICE, TYPE_PTR, CLASS_IN, ttl, ptr_rdata)
        + _rr(inst_fqdn, TYPE_SRV, CLASS_FLUSH, ttl, srv_rdata)
        + _rr(inst_fqdn, TYPE_TXT, CLASS_FLUSH, ttl, txt_rdata)
        + _rr(fqdn, TYPE_A, CLASS_FLUSH, ttl, ip_bytes)
    )
    return struct.pack("!HHHHHH", 0, 0x8400, 0, 4, 0, 0) + answers


def parse_packet(buf: bytes) -> tuple[list[tuple[str, int]], list[tuple[str, int, int, bytes]]]:
    """Parse an mDNS packet into `(questions, records)`. Never raises on bad bytes."""
    if len(buf) < 12:
        return [], []
    try:
        _tid, _flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", buf[:12])
        pos = 12
        questions: list[tuple[str, int]] = []
        for _ in range(min(qdcount, 32)):
            name, pos = decode_name(buf, pos)
            if pos + 4 > len(buf):
                return questions, []
            qtype, _qclass = struct.unpack("!HH", buf[pos : pos + 4])
            pos += 4
            questions.append((name.rstrip(".").lower(), qtype))
        records: list[tuple[str, int, int, bytes]] = []
        total_rr = min(ancount + nscount + arcount, 128)
        for _ in range(total_rr):
            name, pos = decode_name(buf, pos)
            if pos + 10 > len(buf):
                break
            rtype, _rclass, ttl, rdlen = struct.unpack("!HHIH", buf[pos : pos + 10])
            pos += 10
            if pos + rdlen > len(buf):
                break
            rdata = buf[pos : pos + rdlen]
            # Keep raw offset context for PTR/SRV name decompression
            if rtype == TYPE_PTR:
                target, _ = decode_name(buf, pos)
                rdata = target.encode("utf-8")
            elif rtype == TYPE_SRV:
                if rdlen < 6:
                    pos += rdlen
                    continue
                _prio, _weight, port = struct.unpack("!HHH", buf[pos : pos + 6])
                target, _ = decode_name(buf, pos + 6)
                rdata = struct.pack("!H", port) + target.encode("utf-8")
            pos += rdlen
            records.append((name.rstrip("."), rtype, ttl, rdata))
        return questions, records
    except (ValueError, struct.error):
        return [], []


def parse_txt_profile(rdata: bytes) -> str:
    """Extract `profile=<b64>` from RFC 6763 length-prefixed TXT rdata."""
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


class NegotiatorState:
    """In-memory mDNS cache for `_miot-central._tcp.local.` peers."""

    def __init__(self, own_mid: bytes, own_inst: str, self_ip: str):
        self.own_mid = own_mid
        self.own_inst = own_inst
        self.self_ip = self_ip
        self._srv: dict[str, tuple[str, int, float]] = {}  # inst -> (host_lower, port, exp)
        self._txt: dict[str, tuple[str, float]] = {}  # inst -> (profile_b64, exp)
        self._ips: dict[str, tuple[str, float]] = {}  # host_lower -> (ip, exp)
        self._inst_ip: dict[str, tuple[str, float]] = {}  # inst -> (sender_ip, exp)
        self._seen_inst: dict[str, float] = {}  # inst -> exp
        self._heard: dict[str, float] = {}  # inst -> when a record for it last arrived

    def ingest_records(
        self,
        records: list[tuple[str, int, int, bytes]],
        now: float,
        *,
        src_ip: str = "",
    ) -> list[tuple[str, int]]:
        """Update cache from mDNS records; return follow-up `(name, qtype)` queries."""
        followups: list[tuple[str, int]] = []
        svc_suffix = "." + CENTRAL_SERVICE
        valid_src = ""
        if src_ip:
            try:
                sa = ipaddress.IPv4Address(src_ip)
                if not (sa.is_loopback or sa.is_unspecified or sa.is_multicast) and src_ip != self.self_ip:
                    valid_src = src_ip
            except ValueError:
                valid_src = ""
        for name, rtype, ttl, rdata in records:
            lname = name.lower()
            exp = now + max(15.0, float(ttl)) if ttl > 0 else now
            if rtype == TYPE_PTR and lname == CENTRAL_SERVICE:
                full = rdata.decode("utf-8", "replace").rstrip(".")
                if full.lower().endswith(svc_suffix):
                    inst = full[: -len(svc_suffix)]
                    if inst and inst != self.own_inst:
                        if ttl == 0:
                            self._drop_instance(inst)
                        else:
                            self._note_heard(inst, now)
                            if len(self._seen_inst) < _MAX_PEERS or inst in self._seen_inst:
                                self._seen_inst[inst] = exp
                            if valid_src and (len(self._inst_ip) < _MAX_PEERS or inst in self._inst_ip):
                                self._inst_ip[inst] = (valid_src, exp)
                            if inst not in self._srv:
                                followups.append((f"{inst}{svc_suffix}", TYPE_SRV))
                            if inst not in self._txt:
                                followups.append((f"{inst}{svc_suffix}", TYPE_TXT))
            elif rtype == TYPE_SRV and lname.endswith(svc_suffix):
                inst = name[: -len(svc_suffix)]
                if inst and inst != self.own_inst and len(rdata) >= 2:
                    if ttl == 0:
                        self._drop_instance(inst)
                    else:
                        self._note_heard(inst, now)
                        port = struct.unpack("!H", rdata[:2])[0]
                        host = rdata[2:].decode("utf-8", "replace").rstrip(".")
                        hkey = host.lower()
                        if port > 0 and host and (len(self._srv) < _MAX_PEERS or inst in self._srv):
                            self._srv[inst] = (host, port, exp)
                            self._seen_inst[inst] = exp
                            if valid_src:
                                self._inst_ip[inst] = (valid_src, exp)
                            if hkey not in self._ips and not valid_src:
                                followups.append((host, TYPE_A))
            elif rtype == TYPE_TXT and lname.endswith(svc_suffix):
                inst = name[: -len(svc_suffix)]
                if inst and inst != self.own_inst:
                    if ttl == 0:
                        self._txt.pop(inst, None)
                    else:
                        self._note_heard(inst, now)
                        prof = parse_txt_profile(rdata)
                        if prof and (len(self._txt) < _MAX_PEERS or inst in self._txt):
                            self._txt[inst] = (prof, exp)
                            if valid_src:
                                self._inst_ip[inst] = (valid_src, exp)
            elif rtype == TYPE_A and len(rdata) == 4:
                if ttl == 0:
                    self._ips.pop(lname, None)
                else:
                    try:
                        ip = socket.inet_ntoa(rdata)
                        addr = ipaddress.IPv4Address(ip)
                        if (
                            not (addr.is_loopback or addr.is_unspecified or addr.is_multicast)
                            and (len(self._ips) < _MAX_PEERS or lname in self._ips)
                        ):
                            self._ips[lname] = (ip, exp)
                    except (OSError, ValueError):
                        pass
        self.prune(now)
        return followups

    def _note_heard(self, inst: str, now: float) -> None:
        if len(self._heard) < _MAX_PEERS or inst in self._heard:
            self._heard[inst] = now

    def heard_since(self, inst: str, since: float) -> bool:
        """True when a record for `inst` arrived at or after `since`."""
        when = self._heard.get(inst)
        return when is not None and when >= since

    def _drop_instance(self, inst: str) -> None:
        self._heard.pop(inst, None)
        self._seen_inst.pop(inst, None)
        self._srv.pop(inst, None)
        self._txt.pop(inst, None)
        self._inst_ip.pop(inst, None)

    def prune(self, now: float) -> None:
        for table in (self._seen_inst, self._srv, self._txt, self._ips, self._inst_ip):
            expired = [k for k, v in table.items() if (v if isinstance(v, float) else v[-1]) <= now]
            for k in expired:
                table.pop(k, None)
        for k in [k for k in self._heard if k not in self._seen_inst and k not in self._srv]:
            self._heard.pop(k, None)

    def peers(self) -> dict[str, apple_hostd.PeerHub]:
        out: dict[str, apple_hostd.PeerHub] = {}
        for inst, (host, port, _) in self._srv.items():
            txt_entry = self._txt.get(inst)
            ip_entry = self._inst_ip.get(inst) or self._ips.get(host.lower())
            if txt_entry is None or ip_entry is None:
                continue
            parsed = apple_hostd.parse_profile_blob(txt_entry[0])
            if parsed is None:
                continue
            role_byte, did, mid, priority = parsed
            out[inst] = apple_hostd.PeerHub(
                instance=inst,
                host=host,
                ip=ip_entry[0],
                port=port,
                role_byte=role_byte,
                did=did,
                mid=mid,
                priority=priority,
                profile_b64=txt_entry[0],
            )
        return out

    def select_primary(self) -> apple_hostd.PeerHub | None:
        return apple_hostd.select_primary(self.peers(), self.own_mid, self.own_inst, self.self_ip)


class LivenessTracker:
    """Failed TCP checks of a primary start a reconfirmation; they never evict.

    A factory hub learns that a peer left from mDNS (goodbye, TTL expiry, or
    a failed reconfirmation, RFC 6762 10.4-10.5), not from one process's
    connect. After `_LIVENESS_FAIL_LIMIT` failures the peer's SRV and the
    service PTR are queried again (twice, 3 s apart); the peer is dropped
    only if no record for it arrives within `_RECONFIRM_WAIT_S`. A peer that
    answers stays, however its TCP check fares; it is reconfirmed again at
    most every `apple_hostd._RECONFIRM_REPEAT_S` while the check keeps failing.
    """

    def __init__(self) -> None:
        self.fail_counts: dict[str, int] = {}
        self.pending: dict[str, float] = {}  # inst -> reconfirmation start
        self.requeried: set[str] = set()
        self.last_start: dict[str, float] = {}
        self.probe_next_at: dict[str, float] = {}

    @staticmethod
    def _query(inst: str, send_query) -> None:
        send_query(f"{inst}.{CENTRAL_SERVICE}", TYPE_SRV)
        send_query(CENTRAL_SERVICE, TYPE_PTR)

    def check(self, state: "NegotiatorState", now: float, probe, send_query) -> None:
        live = state.peers()
        for inst in [k for k in self.fail_counts if k not in live]:
            self.fail_counts.pop(inst, None)
        for inst in [k for k in self.last_start if k not in live]:
            self.last_start.pop(inst, None)
        for inst in [k for k in self.probe_next_at if k not in live]:
            self.probe_next_at.pop(inst, None)
        for inst, peer in live.items():
            if peer.role_byte != 0x14:
                continue
            if now < self.probe_next_at.get(inst, 0.0):
                continue
            if probe(peer.ip, peer.port):
                # Only the failure count: one success must not reset the
                # repeat floor, or a flapping path is reconfirmed every cycle.
                self.fail_counts.pop(inst, None)
                self.probe_next_at.pop(inst, None)
                continue
            fails = self.fail_counts.get(inst, 0) + 1
            self.fail_counts[inst] = fails
            if apple_hostd.last_probe_error(peer.ip, peer.port) == "EHOSTUNREACH" and fails >= apple_hostd._LIVENESS_FAIL_LIMIT:
                self.probe_next_at[inst] = now + min(
                    apple_hostd._LIVENESS_POLL_S * 10.0,
                    apple_hostd._LIVENESS_POLL_S * (2 ** min(4, fails - apple_hostd._LIVENESS_FAIL_LIMIT + 1)),
                )
            if fails < apple_hostd._LIVENESS_FAIL_LIMIT or inst in self.pending:
                continue
            last = self.last_start.get(inst)
            if last is not None and (now - last) < apple_hostd._RECONFIRM_REPEAT_S:
                continue
            self.pending[inst] = now
            self.last_start[inst] = now
            self._query(inst, send_query)
            log(
                f"primary inst={inst} ip={peer.ip}:{peer.port} failed {fails} TCP checks; "
                f"reconfirming its records, it stays while it answers mDNS"
            )

    def expire(self, state: "NegotiatorState", now: float, send_query) -> bool:
        """Finish due reconfirmations; True when a peer was dropped."""
        dropped = False
        for inst, since in list(self.pending.items()):
            if state.heard_since(inst, since):
                self.pending.pop(inst, None)
                self.requeried.discard(inst)
                continue
            if (now - since) >= _RECONFIRM_WAIT_S:
                self.pending.pop(inst, None)
                self.requeried.discard(inst)
                self.fail_counts.pop(inst, None)
                state._drop_instance(inst)
                log(f"peer inst={inst} did not answer its reconfirmation in {_RECONFIRM_WAIT_S:g}s; removed")
                dropped = True
            elif (now - since) >= _RECONFIRM_REQUERY_S and inst not in self.requeried:
                self.requeried.add(inst)
                self._query(inst, send_query)
        return dropped


def _open_mdns_socket(bind_ip: str) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    sock.bind(("", MDNS_PORT))
    group = socket.inet_aton(MDNS_GROUP)
    any_iface = socket.inet_aton("0.0.0.0")
    joined_iface = any_iface
    if bind_ip:
        try:
            cand = socket.inet_aton(bind_ip)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group + cand)
            joined_iface = cand
        except OSError:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group + any_iface)
    else:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group + any_iface)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
    if joined_iface != any_iface:
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, joined_iface)
        except OSError:
            pass
    sock.setblocking(False)
    return sock


def _write_negotiated(root: Path, primary: apple_hostd.PeerHub, prod_host: str = "") -> None:
    apple_hostd._write_negotiated(root, primary, prod_host)


def serve_forever(stop: threading.Event | None = None) -> int:
    """Run the Linux mDNS negotiator + optional MiWiFi responder until `stop` is set."""
    evt = stop if stop is not None else threading.Event()
    offline = _offline_env()
    if offline:
        log(f"offline mode ({offline}); idling")
        return 0
    if not lanplane.enabled():
        log("lan_plane disabled; idling")
        return 0

    root = _repo_root()
    bind_ip = str(hubconf.get("local.host", "") or os.environ.get("SIDECAR_LAN_IP") or "").strip()
    if bind_ip:
        try:
            ipaddress.IPv4Address(bind_ip)
        except ValueError:
            log(f"invalid local.host IPv4 {bind_ip!r}; idling")
            return 1
    miwifi_host = str(hubconf.get("lan_plane.miwifi_hostname", "MiWiFi-RD08-0000") or "MiWiFi-RD08-0000").strip()
    if miwifi_host.lower().startswith("xiaoqiang"):
        miwifi_host = "MiWiFi-RD08-0000"
    want_miwifi = lanplane.open_gate("miwifi_discovery")
    want_sec = lanplane.open_gate("allow_secondary")
    own_inst = mdns_advertise.instance_name()
    own_mid = mdns_advertise.profile_mid()
    prod_host = str(hubconf.get("production.host", "192.168.1.202") or "").strip()
    raw_prod_did = str(hubconf.get("production.did", "100000001") or "").strip()
    prod_did: int | None = int(raw_prod_did) if raw_prod_did.isascii() and raw_prod_did.isdigit() else None

    state = NegotiatorState(own_mid=own_mid, own_inst=own_inst, self_ip=bind_ip)
    try:
        sock = _open_mdns_socket(bind_ip)
    except OSError as exc:
        log(f"cannot bind mDNS multicast socket: {exc}")
        return 1

    log(
        f"started ip={bind_ip or '0.0.0.0'} miwifi={miwifi_host if want_miwifi else 'off'} "
        f"negotiate={'on' if want_sec else 'off'} (no _miot-central._tcp advertised)"
    )

    last_written: tuple[str, int, int, str] | None = None
    last_peers_sig: tuple | None = None
    last_seen_ts = 0.0
    liveness = LivenessTracker()
    last_liveness = 0.0
    probe_lock = threading.Lock()
    probe_inflight: set[tuple[str, int]] = set()
    probe_results: dict[tuple[str, int], tuple[bool, float]] = {}

    def _async_probe(ip: str, port: int) -> bool:
        key = (ip, port)
        now_p = time.monotonic()
        with probe_lock:
            cached = probe_results.get(key)
            if cached is not None and (now_p - cached[1]) <= apple_hostd._LIVENESS_POLL_S * 2.0:
                probe_results.pop(key, None)
                return cached[0]
            if key in probe_inflight or len(probe_inflight) >= 4:
                return True
            probe_inflight.add(key)

        def _worker() -> None:
            ok = False
            try:
                ok = apple_hostd.tcp_reachable(ip, port)
            finally:
                with probe_lock:
                    probe_inflight.discard(key)
                    probe_results[key] = (ok, time.monotonic())
                wake.poke()

        threading.Thread(target=_worker, name="linux-mdns-probe", daemon=True).start()
        return True
    grace = apple_hostd._FailoverGrace(
        grace_s=apple_hostd._FAILOVER_GRACE_S,
        startup_s=apple_hostd._STARTUP_HOLD_S,
    )

    def _send_query(qname: str, qtype: int) -> None:
        try:
            sock.sendto(build_query(qname, qtype), (MDNS_GROUP, MDNS_PORT))
        except OSError:
            pass

    def _peers_sig(cur_peers: dict) -> tuple:
        return tuple(
            (k, cur_peers[k].ip, cur_peers[k].port, cur_peers[k].role_byte, cur_peers[k].priority)
            for k in sorted(cur_peers)
        )

    def _sync_peers_and_primary(
        cur_peers: dict,
        now_ts: float,
        *,
        log_change: bool,
        force_flush: bool = False,
    ) -> None:
        nonlocal own_mid, last_written, last_peers_sig, last_seen_ts
        own_mid = apple_hostd.learn_family_mid(cur_peers, own_mid, prod_did)
        primary = apple_hostd.select_primary(cur_peers, own_mid, own_inst, bind_ip)
        cur_sig = _peers_sig(cur_peers)
        if primary is not None:
            grace.note_winner()
            grace.reset()
            if cur_sig != last_peers_sig:
                last_peers_sig = cur_sig
                apple_hostd.write_live_peers(root, cur_peers)
            key = (primary.ip, primary.port, primary.did, primary.priority_str)
            if key != last_written:
                _write_negotiated(root, primary, prod_host)
                last_written = key
                if prod_host and primary.ip == prod_host:
                    last_seen_ts = now_ts
                if log_change:
                    log(
                        f"negotiated primary={primary.ip}:{primary.port} "
                        f"inst={primary.instance} did={primary.did} "
                        f"priority={primary.priority_str} role={primary.role_name}"
                    )
            return
        if not cur_peers and grace.in_startup_hold(now_ts) and not force_flush:
            return
        flush_empty = True if force_flush else grace.should_flush_empty(
            now_ts, had_winner=(last_written is not None)
        )
        if flush_empty:
            if cur_sig != last_peers_sig or force_flush:
                last_peers_sig = cur_sig
                apple_hostd.write_live_peers(root, cur_peers)
            if last_written is not None:
                last_written = None
                apple_hostd._clear_negotiated(root)

    active_reg: tuple[str, int, str] | None = None
    last_reg_sig: tuple[int, int] | None = None
    reg_file = root / "data" / "local" / "central-register.json"
    last_answer_by_kind: dict[str, float] = {}
    next_query = 0.0
    burst_delays = [0.0, 2.0, 6.0]
    burst_idx = 0
    miwifi_fqdn = f"{miwifi_host}.local".lower()
    start_ts = time.monotonic()
    wake = wake_loop.WakePipe()
    sel = selectors.DefaultSelector()
    sel.register(sock, selectors.EVENT_READ, data="mdns")
    sel.register(wake.r, selectors.EVENT_READ, data="wake")
    if stop is not None:
        def _wake_on_stop() -> None:
            evt.wait()
            wake.poke()

        threading.Thread(target=_wake_on_stop, name="linux-mdns-stop", daemon=True).start()

    try:
        if want_miwifi and bind_ip:
            try:
                sock.sendto(build_miwifi_response(miwifi_host, bind_ip), (MDNS_GROUP, MDNS_PORT))
            except OSError:
                pass

        while not evt.is_set():
            now = time.monotonic()
            if want_sec and bind_ip:
                try:
                    st = reg_file.stat()
                    rsig: tuple[int, int] | None = (st.st_mtime_ns, st.st_size)
                except OSError:
                    rsig = None
                if rsig != last_reg_sig:
                    last_reg_sig = rsig
                    desired = apple_hostd.read_central_register(root) if rsig is not None else None
                    if desired != active_reg:
                        if active_reg is not None and desired is None:
                            try:
                                sock.sendto(
                                    build_central_response(active_reg[0], miwifi_host, bind_ip, active_reg[1], active_reg[2], ttl=0),
                                    (MDNS_GROUP, MDNS_PORT),
                                )
                            except OSError:
                                pass
                        active_reg = desired
                        if active_reg is not None:
                            state._drop_instance(active_reg[0])
                            try:
                                sock.sendto(
                                    build_central_response(active_reg[0], miwifi_host, bind_ip, active_reg[1], active_reg[2], ttl=120),
                                    (MDNS_GROUP, MDNS_PORT),
                                )
                            except OSError:
                                pass
                            log(f"advertised _miot-central._tcp inst={active_reg[0]} -> {bind_ip}:{active_reg[1]}")

            if want_sec:
                if burst_idx < len(burst_delays):
                    if now - start_ts >= burst_delays[burst_idx]:
                        try:
                            sock.sendto(build_query(CENTRAL_SERVICE, TYPE_PTR), (MDNS_GROUP, MDNS_PORT))
                        except OSError:
                            pass
                        burst_idx += 1
                        next_query = now + _QUERY_INTERVAL_S
                elif now >= next_query:
                    try:
                        sock.sendto(build_query(CENTRAL_SERVICE, TYPE_PTR), (MDNS_GROUP, MDNS_PORT))
                    except OSError:
                        pass
                    next_query = now + _QUERY_INTERVAL_S
                if grace.startup_hold_expired(now):
                    _sync_peers_and_primary(state.peers(), now, log_change=False, force_flush=True)
                if grace.empty_since is not None and (now - grace.empty_since) >= grace.grace_s:
                    _sync_peers_and_primary(state.peers(), now, log_change=True)
                if (
                    last_written is not None
                    and prod_host
                    and last_written[0] == prod_host
                    and (now - last_seen_ts) >= apple_hostd._SEEN_REFRESH_S
                ):
                    try:
                        mdns_advertise._write_production_seen(prod_host)
                    except OSError:
                        pass
                    last_seen_ts = now

            wait_s = 5.0
            if want_sec:
                if burst_idx < len(burst_delays):
                    wait_s = min(wait_s, max(0.05, start_ts + burst_delays[burst_idx] - now))
                else:
                    wait_s = min(wait_s, max(0.05, next_query - now))
                wait_s = min(wait_s, max(0.05, last_liveness + apple_hostd._LIVENESS_POLL_S - now))
                if grace.startup_until is not None:
                    wait_s = min(wait_s, max(0.05, grace.startup_until - now))
                if grace.empty_since is not None:
                    wait_s = min(wait_s, max(0.05, grace.empty_since + grace.grace_s - now))
                if last_written is not None and prod_host and last_written[0] == prod_host:
                    wait_s = min(wait_s, max(0.05, last_seen_ts + apple_hostd._SEEN_REFRESH_S - now))
                if liveness.pending:
                    wait_s = min(wait_s, 0.5)

            try:
                events = sel.select(timeout=wait_s)
            except (OSError, ValueError):
                break
            if any(k.data == "wake" for k, _ in events):
                wake.drain()
                continue
            if any(k.data == "mdns" for k, _ in events):
                try:
                    data, src_addr = sock.recvfrom(4096)
                    pkt_src_ip = src_addr[0] if src_addr else ""
                except OSError:
                    data = b""
                    pkt_src_ip = ""
                if data:
                    questions, records = parse_packet(data)
                    if want_sec and records:
                        followups = state.ingest_records(records, now, src_ip=pkt_src_ip)
                        if active_reg is not None:
                            state._drop_instance(active_reg[0])
                            own_fqdn = f"{active_reg[0]}.{CENTRAL_SERVICE}".lower()
                            followups = [(qn, qt) for qn, qt in followups if qn.lower() != own_fqdn]
                        for qname, qtype in followups[:8]:
                            try:
                                sock.sendto(build_query(qname, qtype), (MDNS_GROUP, MDNS_PORT))
                            except OSError:
                                pass
                        _sync_peers_and_primary(state.peers(), now, log_change=True)
                    if bind_ip and questions:
                        for qname, qtype in questions:
                            if active_reg is not None and (now - last_answer_by_kind.get("central", 0.0)) >= _ANSWER_MIN_GAP_S:
                                r_inst_fqdn = f"{active_reg[0]}.{CENTRAL_SERVICE}".lower()
                                if (qname == CENTRAL_SERVICE and qtype in (TYPE_PTR, 255)) or (
                                    qname == r_inst_fqdn and qtype in (TYPE_SRV, TYPE_TXT, 255)
                                ):
                                    try:
                                        sock.sendto(
                                            build_central_response(active_reg[0], miwifi_host, bind_ip, active_reg[1], active_reg[2]),
                                            (MDNS_GROUP, MDNS_PORT),
                                        )
                                        last_answer_by_kind["central"] = now
                                    except OSError:
                                        pass
                                    break
                            if want_miwifi and qname == miwifi_fqdn and qtype in (TYPE_A, 255) and (now - last_answer_by_kind.get("a", 0.0)) >= _ANSWER_MIN_GAP_S:
                                try:
                                    sock.sendto(build_a_response(miwifi_host, bind_ip), (MDNS_GROUP, MDNS_PORT))
                                    last_answer_by_kind["a"] = now
                                except OSError:
                                    pass
                                break
                            if want_miwifi and qname == MIWIFI_SERVICE and qtype in (TYPE_PTR, 255) and (now - last_answer_by_kind.get("miwifi", 0.0)) >= _ANSWER_MIN_GAP_S:
                                try:
                                    sock.sendto(build_miwifi_response(miwifi_host, bind_ip), (MDNS_GROUP, MDNS_PORT))
                                    last_answer_by_kind["miwifi"] = now
                                except OSError:
                                    pass
                                break

            if want_sec and (now - last_liveness) >= apple_hostd._LIVENESS_POLL_S:
                last_liveness = now
                state.prune(now)
                cur_peers = state.peers()
                if _peers_sig(cur_peers) != last_peers_sig:
                    _sync_peers_and_primary(cur_peers, now, log_change=False)
                liveness.check(state, now, _async_probe, _send_query)
            if want_sec and liveness.pending:
                evicted = liveness.expire(state, now, _send_query)
                if evicted:
                    _sync_peers_and_primary(state.peers(), now, log_change=True)
    finally:
        try:
            sel.close()
        except Exception:
            pass
        wake.close()
        if active_reg is not None and bind_ip:
            try:
                sock.sendto(
                    build_central_response(active_reg[0], miwifi_host, bind_ip, active_reg[1], active_reg[2], ttl=0),
                    (MDNS_GROUP, MDNS_PORT),
                )
            except OSError:
                pass
        try:
            sock.close()
        except OSError:
            pass
    return 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args:
        if len(args) == 1 and args[0] in _HELP_WORDS:
            write_line(sys.stdout, USAGE + "\n")
            return 0
        write_line(sys.stderr, f"linux_mdns.py: unexpected argument '{args[0]}'\n")
        write_line(sys.stderr, USAGE + "\n")
        return 2
    return serve_forever()


if __name__ == "__main__":
    raise SystemExit(main())
