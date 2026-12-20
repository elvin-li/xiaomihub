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

import contextlib
import errno
import os
import selectors
import socket
import struct
import sys
import threading
import time
from pathlib import Path

_REAL_SOCKET_TYPE = socket.socket

ROOT = Path(__file__).resolve().parents[2]
for _p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import hubconf
import lanplane
import mdns_common
import safeio
from loglimit import write_line
from mdns_common import parse_txt_profile
from net import wake_loop
from net.tcp_splice import close_sock
from wire import mdns as mdns_wire


def __getattr__(name: str):
    if name in ("apple_hostd", "mdns_advertise"):
        mod = __import__(name)
        globals()[name] = mod
        return mod
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

USAGE = """usage: linux_mdns.py   (takes no arguments)
Pure-Python Linux mDNS primary-hub auto-negotiator and MiWiFi responder."""
_HELP_WORDS = ("-h", "--help", "help")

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
_CENTRAL_REFRESH_S = 75.0
_ANSWER_MIN_GAP_S = 1.0
# RFC 6762 10.4: requery on TCP probe failure and flush only after 10s silence.
_RECONFIRM_WAIT_S = 10.0
_RECONFIRM_REQUERY_S = 3.0


def log(msg: str) -> None:
    write_line(sys.stderr, f"[linux-mdns] {msg}\n")


def encode_name(name: str) -> bytes:
    """Encode a dotted DNS name into UTF-8-safe length-prefixed wire labels."""
    return mdns_wire.encode_name(name)


def decode_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS name with RFC 1035 compression pointer & loop guards."""
    return mdns_wire.decode_name(buf, offset, max_jumps=_MAX_JUMPS, strict=True)


def build_query(name: str, qtype: int) -> bytes:
    """Build a single-question mDNS query packet."""
    return struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + encode_name(name) + struct.pack("!HH", qtype, CLASS_IN)


def _rr(name: str, rtype: int, rclass: int, ttl: int, rdata: bytes) -> bytes:
    return encode_name(name) + struct.pack("!HHIH", rtype, rclass, ttl, len(rdata)) + rdata


def _response(answers: bytes, ancount: int) -> bytes:
    return struct.pack("!HHHHHH", 0, 0x8400, 0, ancount, 0, 0) + answers


def _service_response(svc: str, inst_fqdn: str, hostname: str, ip: str, port: int, txt_rdata: bytes, ttl: int) -> bytes:
    fqdn = f"{hostname}.local"
    answers = (
        _rr(svc, TYPE_PTR, CLASS_IN, ttl, encode_name(inst_fqdn))
        + _rr(inst_fqdn, TYPE_SRV, CLASS_FLUSH, ttl, struct.pack("!HHH", 0, 0, port) + encode_name(fqdn))
        + _rr(inst_fqdn, TYPE_TXT, CLASS_FLUSH, ttl, txt_rdata)
        + _rr(fqdn, TYPE_A, CLASS_FLUSH, ttl, socket.inet_aton(ip))
    )
    return _response(answers, 4)


def build_miwifi_response(hostname: str, ip: str, port: int = 80, ttl: int = 120) -> bytes:
    """Build mDNS response advertising `<hostname>.local.` and `_miwifi._tcp.local.`."""
    return _service_response(MIWIFI_SERVICE, f"{hostname}.{MIWIFI_SERVICE}", hostname, ip, port, b"\x00", ttl)


def build_a_response(hostname: str, ip: str, ttl: int = 120) -> bytes:
    return _response(_rr(f"{hostname}.local", TYPE_A, CLASS_FLUSH, ttl, socket.inet_aton(ip)), 1)


def build_central_response(
    instance: str,
    hostname: str,
    ip: str,
    port: int = 18883,
    profile_b64: str = "",
    ttl: int = 120,
) -> bytes:
    """Build mDNS response advertising `<instance>._miot-central._tcp.local.`."""
    if profile_b64:
        kv = f"profile={profile_b64}".encode("ascii")
        txt_rdata = bytes([len(kv)]) + kv
    else:
        txt_rdata = b"\x00"
    return _service_response(CENTRAL_SERVICE, f"{instance}.{CENTRAL_SERVICE}", hostname, ip, port, txt_rdata, ttl)


_PKT_HDR_STRUCT = struct.Struct("!HHHHHH")


def parse_packet(buf: bytes) -> tuple[list[tuple[str, int]], list[tuple[str, int, int, bytes]]]:
    """Parse an mDNS packet into `(questions, records)`. Never raises on bad bytes."""
    if len(buf) < 12:
        return [], []
    try:
        _tid, _flags, qdcount, ancount, nscount, arcount = _PKT_HDR_STRUCT.unpack_from(buf, 0)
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


_MIN_MDNS_TTL_S = 15.0
_MAX_MDNS_TTL_S = 300.0


def _clamp_ttl(ttl: int) -> float:
    return min(_MAX_MDNS_TTL_S, max(_MIN_MDNS_TTL_S, float(ttl)))


class NegotiatorState:
    """In-memory mDNS cache for `_miot-central._tcp.local.` peers."""

    def __init__(self, own_mid: bytes, own_inst: str, self_ip: str):
        self.own_mid = own_mid
        self.own_inst = own_inst.lower()
        self.self_ip = self_ip
        self._srv: dict[str, tuple[str, int, float]] = {}  # inst -> (host, port, exp)
        self._txt: dict[str, tuple[str, float]] = {}  # inst -> (profile_b64, exp)
        self._ips: dict[str, tuple[str, float]] = {}  # host_lower -> (ip, exp)
        self._inst_a_ip: dict[str, tuple[str, float]] = {}  # inst -> (pkt TYPE_A ip, exp)
        self._inst_ip: dict[str, tuple[str, float]] = {}  # inst -> (sender_ip, exp)
        self._srv_src: dict[str, tuple[str, float]] = {}  # inst -> (sender_ip, exp)
        self._txt_src: dict[str, tuple[str, float]] = {}  # inst -> (sender_ip, exp)
        self._seen_inst: dict[str, float] = {}  # inst -> exp
        self._heard: dict[str, float] = {}  # inst -> when a record for it last arrived

    def _same_src_allowed(self, inst: str, valid_src: str, now: float) -> bool:
        """Return True if ``valid_src`` matches the active peer source (or none is pinned)."""
        if not valid_src:
            return True
        for table in (self._srv_src, self._txt_src, self._inst_ip):
            cur = table.get(inst)
            if cur is not None and cur[1] > now and cur[0] != valid_src:
                return False
        return True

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
        valid_src = src_ip if (src_ip and mdns_common._valid_lan_ip(src_ip, self.self_ip)) else ""
        pkt_a: dict[str, tuple[str, float]] = {}
        pkt_srv_insts: set[str] = set()
        pkt_txt_insts: set[str] = set()
        for name, rtype, ttl, rdata in records:
            if rtype == TYPE_A and len(rdata) == 4:
                lname = name.lower()
                if ttl == 0:
                    if not valid_src:
                        self._ips.pop(lname, None)
                    else:
                        cur = self._ips.get(lname)
                        if cur is not None and cur[0] == valid_src:
                            self._ips.pop(lname, None)
                else:
                    exp = now + _clamp_ttl(ttl)
                    with contextlib.suppress(OSError):
                        ip = socket.inet_ntoa(rdata)
                        if not mdns_common._valid_lan_ip(ip):
                            continue
                        # Always record same-packet TYPE_A for SRV/TXT/A correlation;
                        # only update the shared hostname cache when sender matches IP.
                        pkt_a[lname] = (ip, exp)
                        if (not valid_src or ip == valid_src) and (len(self._ips) < _MAX_PEERS or lname in self._ips):
                            self._ips[lname] = (ip, exp)
        for name, rtype, ttl, rdata in records:
            lname = name.lower()
            exp = now + _clamp_ttl(ttl) if ttl > 0 else now
            if rtype == TYPE_PTR and lname == CENTRAL_SERVICE:
                full = rdata.decode("utf-8", "replace").rstrip(".")
                if full.lower().endswith(svc_suffix):
                    inst = full[: -len(svc_suffix)].lower()
                    if inst and inst != self.own_inst:
                        if ttl == 0:
                            if self._same_src_allowed(inst, valid_src, now):
                                self._drop_instance(inst)
                        else:
                            if not self._same_src_allowed(inst, valid_src, now):
                                continue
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
                inst = lname[: -len(svc_suffix)]
                if inst and inst != self.own_inst and len(rdata) >= 2:
                    if ttl == 0:
                        if self._same_src_allowed(inst, valid_src, now):
                            self._drop_instance(inst)
                    else:
                        if not self._same_src_allowed(inst, valid_src, now):
                            continue
                        port = struct.unpack("!H", rdata[:2])[0]
                        host = rdata[2:].decode("utf-8", "replace").rstrip(".")
                        hkey = host.lower()
                        if port > 0 and host and (len(self._srv) < _MAX_PEERS or inst in self._srv):
                            self._note_heard(inst, now)
                            self._srv[inst] = (host, port, exp)
                            self._seen_inst[inst] = exp
                            pkt_srv_insts.add(inst)
                            if valid_src:
                                self._srv_src[inst] = (valid_src, exp)
                                self._inst_ip[inst] = (valid_src, exp)
                            if hkey in pkt_a and (len(self._inst_a_ip) < _MAX_PEERS or inst in self._inst_a_ip):
                                self._inst_a_ip[inst] = pkt_a[hkey]
                            if hkey not in self._ips:
                                followups.append((host, TYPE_A))
            elif rtype == TYPE_TXT and lname.endswith(svc_suffix):
                inst = lname[: -len(svc_suffix)]
                if inst and inst != self.own_inst:
                    if ttl == 0:
                        if self._same_src_allowed(inst, valid_src, now):
                            self._txt.pop(inst, None)
                            self._txt_src.pop(inst, None)
                    else:
                        if not self._same_src_allowed(inst, valid_src, now):
                            continue
                        prof = parse_txt_profile(rdata)
                        if prof and (len(self._txt) < _MAX_PEERS or inst in self._txt):
                            self._note_heard(inst, now)
                            self._txt[inst] = (prof, exp)
                            pkt_txt_insts.add(inst)
                            if valid_src:
                                self._txt_src[inst] = (valid_src, exp)
                                self._inst_ip[inst] = (valid_src, exp)
                            srv_entry = self._srv.get(inst)
                            if srv_entry is not None:
                                hkey = srv_entry[0].lower()
                                if hkey in pkt_a and (len(self._inst_a_ip) < _MAX_PEERS or inst in self._inst_a_ip):
                                    self._inst_a_ip[inst] = pkt_a[hkey]
        # Ensure SRV/TXT/A correlation when an instance arrived with A in the same packet
        for inst in pkt_srv_insts & pkt_txt_insts:
            srv_entry = self._srv.get(inst)
            if srv_entry is not None:
                hkey = srv_entry[0].lower()
                if hkey in pkt_a and (len(self._inst_a_ip) < _MAX_PEERS or inst in self._inst_a_ip):
                    self._inst_a_ip[inst] = pkt_a[hkey]
        self.prune(now)
        return followups

    def _note_heard(self, inst: str, now: float) -> None:
        inst = inst.lower()
        if len(self._heard) < _MAX_PEERS or inst in self._heard:
            self._heard[inst] = now

    def heard_since(self, inst: str, since: float) -> bool:
        """True when a record for `inst` arrived at or after `since`."""
        when = self._heard.get(inst.lower())
        return when is not None and when >= since

    def _drop_instance(self, inst: str) -> None:
        inst = inst.lower()
        self._heard.pop(inst, None)
        self._seen_inst.pop(inst, None)
        self._srv.pop(inst, None)
        self._txt.pop(inst, None)
        self._inst_a_ip.pop(inst, None)
        self._inst_ip.pop(inst, None)
        self._srv_src.pop(inst, None)
        self._txt_src.pop(inst, None)

    def prune(self, now: float) -> None:
        for table in (
            self._seen_inst,
            self._srv,
            self._txt,
            self._ips,
            self._inst_a_ip,
            self._inst_ip,
            self._srv_src,
            self._txt_src,
        ):
            expired = [k for k, v in table.items() if (v if isinstance(v, float) else v[-1]) <= now]
            for k in expired:
                table.pop(k, None)
        for k in [k for k in self._heard if k not in self._seen_inst and k not in self._srv]:
            self._heard.pop(k, None)

    def peers(self) -> dict[str, mdns_common.PeerHub]:
        out: dict[str, mdns_common.PeerHub] = {}
        for inst, (host, port, _) in self._srv.items():
            txt_entry = self._txt.get(inst)
            if txt_entry is None:
                continue
            srv_src = self._srv_src.get(inst)
            txt_src = self._txt_src.get(inst)
            if srv_src is not None and txt_src is not None and srv_src[0] != txt_src[0]:
                continue
            ip_entry = self._inst_a_ip.get(inst) or self._inst_ip.get(inst)
            if ip_entry is None:
                continue
            if srv_src is not None and self._inst_a_ip.get(inst) is None and ip_entry[0] != srv_src[0]:
                continue
            parsed = mdns_common.parse_profile_blob(txt_entry[0])
            if parsed is None:
                continue
            role_byte, did, mid, priority = parsed
            out[inst] = mdns_common.PeerHub(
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

    def select_primary(self) -> mdns_common.PeerHub | None:
        return mdns_common.select_primary(self.peers(), self.own_mid, self.own_inst, self.self_ip)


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

    def check(
        self,
        state: "NegotiatorState",
        now: float,
        probe,
        send_query,
        *,
        only_addrs: set[tuple[str, int]] | None = None,
    ) -> None:
        live = state.peers()
        for table in (self.fail_counts, self.last_start, self.probe_next_at):
            for inst in [k for k in table if k not in live]:
                table.pop(inst, None)
        for inst, peer in live.items():
            if peer.role_byte != 0x14:
                continue
            if only_addrs is not None and (peer.ip, peer.port) not in only_addrs:
                continue
            if only_addrs is None and now < self.probe_next_at.get(inst, 0.0):
                continue
            res = probe(peer.ip, peer.port)
            if res is None:
                # Async TCP connect still in flight: neither clear previous
                # failure count nor record a new failure yet.
                continue
            if res:
                # Only the failure count: one success must not reset the
                # repeat floor, or a flapping path is reconfirmed every cycle.
                self.fail_counts.pop(inst, None)
                self.probe_next_at.pop(inst, None)
                continue
            fails = self.fail_counts.get(inst, 0) + 1
            self.fail_counts[inst] = fails
            if mdns_common.last_probe_error(peer.ip, peer.port) == "EHOSTUNREACH" and fails >= mdns_common._LIVENESS_FAIL_LIMIT:
                self.probe_next_at[inst] = now + min(
                    mdns_common._LIVENESS_POLL_S * 10.0,
                    mdns_common._LIVENESS_POLL_S * (2 ** min(4, fails - mdns_common._LIVENESS_FAIL_LIMIT + 1)),
                )
            if fails < mdns_common._LIVENESS_FAIL_LIMIT or inst in self.pending:
                continue
            last = self.last_start.get(inst)
            if last is not None and (now - last) < mdns_common._RECONFIRM_REPEAT_S:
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


def _write_negotiated(root: Path, primary: mdns_common.PeerHub, prod_host: str = "") -> None:
    ma = globals().get("mdns_advertise") or sys.modules.get("mdns_advertise")
    seen_fn = getattr(ma, "_write_production_seen", None) if ma is not None else None
    mdns_common._write_negotiated(root, primary, prod_host, seen_writer=seen_fn)


def _detect_lan_ip() -> str:
    """Return the kernel-selected outbound non-loopback IPv4, or ``""``."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))
            ip = str(probe.getsockname()[0] or "").strip()
        return ip if mdns_common._valid_lan_ip(ip) else ""
    except OSError:
        return ""


def serve_forever(
    stop: threading.Event | None = None,
    *,
    verify_primary_mtls=None,
) -> int:
    """Run the Linux mDNS negotiator + optional MiWiFi responder until `stop` is set.

    mDNS is discovery-only. Pass ``verify_primary_mtls(peer) -> bool`` to verify
    the candidate primary's mTLS certificate UID/DID against local CA before
    updating ``live-primary.*``; on failure the previously authenticated primary
    is retained.
    """
    evt = stop if stop is not None else _CLOSE_EVT
    offline = mdns_common.offline_env()
    if offline:
        log(f"offline mode ({offline}); idling")
        return 0
    if not lanplane.enabled():
        log("lan_plane disabled; idling")
        return 0

    root = safeio.repo_root(ROOT)
    bind_ip = str(hubconf.get("local.host", "") or os.environ.get("SIDECAR_LAN_IP") or "").strip()
    if bind_ip:
        try:
            socket.inet_pton(socket.AF_INET, bind_ip)
        except OSError:
            log(f"invalid local.host IPv4 {bind_ip!r}; idling")
            return 1
        if not mdns_common._valid_lan_ip(bind_ip):
            bind_ip = _detect_lan_ip()
    else:
        bind_ip = _detect_lan_ip()
    miwifi_host = mdns_common.miwifi_hostname("MiWiFi-RD08-0000")
    want_miwifi = lanplane.open_gate("miwifi_discovery")
    want_sec = lanplane.open_gate("allow_secondary")
    own_inst = mdns_common.instance_name(root)
    own_mid = mdns_common.profile_mid()
    prod_host, prod_did = mdns_common.prod_config("100000001", fallback_host="")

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
    probe_socks: dict[tuple[str, int], tuple[socket.socket, float]] = {}
    probe_results: dict[tuple[str, int], tuple[bool, float]] = {}

    wake = wake_loop.WakePipe()
    sel = selectors.DefaultSelector()

    def _close_probe(key: tuple[str, int], psock: socket.socket) -> None:
        probe_socks.pop(key, None)
        with contextlib.suppress(Exception):
            sel.unregister(psock)
        close_sock(psock)

    def _async_probe(ip: str, port: int) -> bool | None:
        key = (ip, port)
        now_p = time.monotonic()
        cached = probe_results.get(key)
        if cached is not None and (now_p - cached[1]) <= mdns_common._LIVENESS_POLL_S * 2.0:
            probe_results.pop(key, None)
            return cached[0]
        if len(probe_results) > 64:
            cutoff_pr = now_p - mdns_common._LIVENESS_POLL_S * 4.0
            for pk in [k for k, v in probe_results.items() if v[1] < cutoff_pr]:
                probe_results.pop(pk, None)
            while len(probe_results) > 64:
                probe_results.pop(next(iter(probe_results)), None)
        if key in probe_socks or len(probe_socks) >= 4:
            return None
        psock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        err = 0
        try:
            psock.setblocking(False)
            err = psock.connect_ex((ip, port))
            if err == 0:
                close_sock(psock)
                mdns_common.record_probe_errno(key, 0)
                return True
            if err in (errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK):
                sel.register(psock, selectors.EVENT_WRITE, data=("probe", key))
                probe_socks[key] = (psock, now_p + mdns_common._TCP_PROBE_TIMEOUT_S)
                return None
        except OSError as exc:
            err = exc.errno or errno.EIO
        close_sock(psock)
        mdns_common.record_probe_errno(key, err or errno.ECONNREFUSED)
        return False

    grace = mdns_common._FailoverGrace(
        grace_s=mdns_common._FAILOVER_GRACE_S,
        startup_s=mdns_common._STARTUP_HOLD_S,
    )

    def _sendto(pkt: bytes) -> bool:
        return mdns_common.udp_send(sock, pkt, (MDNS_GROUP, MDNS_PORT))

    def _send_query(qname: str, qtype: int) -> None:
        _sendto(build_query(qname, qtype))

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
        learned = mdns_common.learn_family_mid(cur_peers, own_mid, prod_did, prod_host=prod_host)
        if learned != own_mid:
            own_mid = learned
            state.own_mid = learned
        primary = mdns_common.select_primary(
            cur_peers,
            own_mid,
            own_inst,
            bind_ip,
            prod_did=prod_did,
            prod_host=prod_host,
        )
        cur_sig = _peers_sig(cur_peers)
        if primary is not None:
            key = (primary.ip, primary.port, primary.did, primary.priority_str)
            if key != last_written and verify_primary_mtls is not None:
                try:
                    verified = bool(verify_primary_mtls(primary))
                except Exception as exc:
                    log(f"mTLS verification failed for candidate {primary.ip}:{primary.port}: {type(exc).__name__}")
                    verified = False
                if not verified:
                    log(f"rejecting unverified mDNS primary {primary.ip}:{primary.port} did={primary.did}")
                    return
            grace.note_winner()
            grace.reset()
            if cur_sig != last_peers_sig:
                last_peers_sig = cur_sig
                mdns_common.write_live_peers(root, cur_peers)
            if key != last_written:
                if prod_did and prod_host and primary.did == prod_did and primary.ip != prod_host:
                    log(f"rejecting spoofed production DID {primary.did} from {primary.ip}")
                    return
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
        if grace.in_startup_hold(now_ts) and not force_flush:
            return
        flush_empty = True if force_flush else grace.should_flush_empty(
            now_ts, had_winner=(last_written is not None)
        )
        if flush_empty:
            if cur_sig != last_peers_sig or force_flush:
                last_peers_sig = cur_sig
                mdns_common.write_live_peers(root, cur_peers)
            if last_written is not None or force_flush:
                last_written = None
                mdns_common._clear_negotiated(root)

    active_reg: tuple[str, int, str] | None = None
    active_reg_pkt: bytes = b""
    active_reg_bye: bytes = b""
    last_reg_sig: tuple[int, int] | None = None
    last_reg_poll = -1e9
    last_central_bcast = 0.0
    start_reg_sig: tuple[int, int] | None = None
    start_reg_checked = False
    start_reg_probe_ts = -1e9
    start_reg_logged = False
    reg_file = root / "data" / "local" / "central-register.json"
    last_answer_by_kind: dict[str, float] = {}
    next_query = 0.0
    burst_delays = [0.0, 2.0, 6.0]
    burst_idx = 0
    miwifi_fqdn = f"{miwifi_host}.local".lower()
    pkt_query_central = build_query(CENTRAL_SERVICE, TYPE_PTR)
    pkt_miwifi_resp = build_miwifi_response(miwifi_host, bind_ip) if (want_miwifi and bind_ip) else b""
    pkt_a_resp = build_a_response(miwifi_host, bind_ip) if (want_miwifi and bind_ip) else b""
    start_ts = time.monotonic()
    rx_buf = bytearray(4096)
    rx_view = memoryview(rx_buf)
    use_recv_into = isinstance(sock, _REAL_SOCKET_TYPE)
    sel.register(sock, selectors.EVENT_READ, data="mdns")
    sel.register(wake.r, selectors.EVENT_READ, data="wake")
    unbind_stop = wake_loop.bind_stop_wake(evt if stop is not None else None, wake.poke, name="linux-mdns-stop")

    try:
        if pkt_miwifi_resp:
            _sendto(pkt_miwifi_resp)

        while not evt.is_set():
            now = time.monotonic()
            completed_probes: set[tuple[str, int]] = set()
            if probe_socks:
                for pkey, (psock, pdead) in list(probe_socks.items()):
                    if now >= pdead:
                        _close_probe(pkey, psock)
                        mdns_common.record_probe_errno(pkey, errno.ETIMEDOUT)
                        probe_results[pkey] = (False, now)
                        completed_probes.add(pkey)
            if want_sec and completed_probes:
                liveness.check(state, now, _async_probe, _send_query, only_addrs=completed_probes)
                completed_probes.clear()
            if want_sec and bind_ip and (now - last_reg_poll) >= 3.0:
                last_reg_poll = now
                rsig = mdns_common.file_sig(reg_file)
                if not start_reg_checked:
                    start_reg_checked = True
                    start_reg_sig = rsig
                skip_reg = False
                if start_reg_sig is not None and rsig == start_reg_sig:
                    pre = mdns_common.read_central_register(root)
                    parsed = mdns_common.parse_profile_blob(pre[2]) if pre is not None else None
                    if parsed is not None and parsed[0] == 0x14:
                        if (now - start_reg_probe_ts) < mdns_common._LIVENESS_POLL_S:
                            skip_reg = True
                        else:
                            start_reg_probe_ts = now
                            local_port = pre[1]
                            if not (
                                mdns_common.tcp_reachable("127.0.0.1", local_port, timeout=1.0)
                                or mdns_common.tcp_reachable(bind_ip, local_port, timeout=1.0)
                            ):
                                if not start_reg_logged:
                                    start_reg_logged = True
                                    log(
                                        f"central-register.json (0x14) predates this daemon and local :{local_port} "
                                        "does not answer; waiting before multicast"
                                    )
                                skip_reg = True
                if not skip_reg:
                    start_reg_sig = None
                    if rsig != last_reg_sig:
                        last_reg_sig = rsig
                        desired = mdns_common.read_central_register(root) if rsig is not None else None
                        if desired != active_reg:
                            if (
                                active_reg is not None
                                and active_reg_bye
                                and (desired is None or desired[0].lower() != active_reg[0].lower())
                            ):
                                _sendto(active_reg_bye)
                            active_reg = desired
                            if active_reg is not None:
                                active_reg_pkt = build_central_response(active_reg[0], miwifi_host, bind_ip, active_reg[1], active_reg[2], ttl=120)
                                active_reg_bye = build_central_response(active_reg[0], miwifi_host, bind_ip, active_reg[1], active_reg[2], ttl=0)
                                state._drop_instance(active_reg[0])
                                _sendto(active_reg_pkt)
                                last_central_bcast = now
                                log(f"advertised _miot-central._tcp inst={active_reg[0]} -> {bind_ip}:{active_reg[1]}")
                            else:
                                active_reg_pkt = b""
                                active_reg_bye = b""
                                last_central_bcast = 0.0
            if (
                want_sec
                and active_reg is not None
                and active_reg_pkt
                and (now - last_central_bcast) >= _CENTRAL_REFRESH_S
            ):
                _sendto(active_reg_pkt)
                last_central_bcast = now

            if want_sec:
                if burst_idx < len(burst_delays):
                    if now - start_ts >= burst_delays[burst_idx]:
                        _sendto(pkt_query_central)
                        burst_idx += 1
                        next_query = now + _QUERY_INTERVAL_S
                elif now >= next_query:
                    _sendto(pkt_query_central)
                    next_query = now + _QUERY_INTERVAL_S
                if grace.startup_hold_expired(now):
                    _sync_peers_and_primary(state.peers(), now, log_change=False, force_flush=True)
                if grace.empty_since is not None and (now - grace.empty_since) >= grace.grace_s:
                    _sync_peers_and_primary(state.peers(), now, log_change=True)
                if (
                    last_written is not None
                    and prod_host
                    and last_written[0] == prod_host
                    and (now - last_seen_ts) >= mdns_common._SEEN_REFRESH_S
                ):
                    with contextlib.suppress(OSError):
                        mdns_common.write_production_seen(prod_host, root=root)
                    last_seen_ts = now

            wait_s = 5.0
            if want_sec:
                if burst_idx < len(burst_delays):
                    wait_s = min(wait_s, max(0.05, start_ts + burst_delays[burst_idx] - now))
                else:
                    wait_s = min(wait_s, max(0.05, next_query - now))
                wait_s = min(wait_s, max(0.05, last_liveness + mdns_common._LIVENESS_POLL_S - now))
                if grace.startup_until is not None:
                    wait_s = min(wait_s, max(0.05, grace.startup_until - now))
                if grace.empty_since is not None:
                    wait_s = min(wait_s, max(0.05, grace.empty_since + grace.grace_s - now))
                if last_written is not None and prod_host and last_written[0] == prod_host:
                    wait_s = min(wait_s, max(0.05, last_seen_ts + mdns_common._SEEN_REFRESH_S - now))
                if liveness.pending:
                    wait_s = min(wait_s, 0.5)
                if probe_socks:
                    earliest_probe = min(pdead for _, pdead in probe_socks.values())
                    wait_s = min(wait_s, max(0.05, earliest_probe - now))
                if active_reg is not None and active_reg_pkt:
                    wait_s = min(wait_s, max(0.05, last_central_bcast + _CENTRAL_REFRESH_S - now))

            try:
                events = sel.select(timeout=wait_s)
            except (OSError, ValueError):
                break
            now_ev = time.monotonic()
            ev_completed_probes: set[tuple[str, int]] = set()
            for k, _ in events:
                if isinstance(k.data, tuple) and k.data[0] == "probe":
                    pkey = k.data[1]
                    entry = probe_socks.get(pkey)
                    if entry is not None:
                        psock = entry[0]
                        try:
                            so_err = psock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                        except OSError as exc:
                            so_err = exc.errno or errno.EIO
                        _close_probe(pkey, psock)
                        mdns_common.record_probe_errno(pkey, so_err)
                        probe_results[pkey] = (so_err == 0, now_ev)
                        ev_completed_probes.add(pkey)
            if want_sec and ev_completed_probes:
                liveness.check(state, now_ev, _async_probe, _send_query, only_addrs=ev_completed_probes)
            if any(k.data == "wake" for k, _ in events):
                wake.drain()
                continue
            if any(k.data == "mdns" for k, _ in events):
                records_changed = False
                for _ in range(32):
                    try:
                        if use_recv_into:
                            nbytes, src_addr = sock.recvfrom_into(rx_buf)
                            data = bytes(rx_view[:nbytes])
                        else:
                            data, src_addr = sock.recvfrom(4096)
                        pkt_src_ip = src_addr[0] if src_addr else ""
                    except OSError:
                        break
                    if not data:
                        continue
                    if len(data) < 12:
                        continue
                    _tid, _flags, _qd, an_n, ns_n, ar_n = _PKT_HDR_STRUCT.unpack_from(data, 0)
                    if (an_n + ns_n + ar_n) == 0:
                        if not bind_ip:
                            continue
                        low_pkt = data.lower()
                        if (
                            b"_miot-central" not in low_pkt
                            and b"_miwifi" not in low_pkt
                            and miwifi_host.lower().encode("ascii", "ignore") not in low_pkt
                        ):
                            continue
                    questions, records = parse_packet(data)
                    if want_sec and records:
                        followups = state.ingest_records(records, now_ev, src_ip=pkt_src_ip)
                        if active_reg is not None:
                            state._drop_instance(active_reg[0])
                            own_fqdn = f"{active_reg[0]}.{CENTRAL_SERVICE}".lower()
                            followups = [(qn, qt) for qn, qt in followups if qn.lower() != own_fqdn]
                        for qname, qtype in followups[:8]:
                            _send_query(qname, qtype)
                        records_changed = True
                    if bind_ip and questions:
                        for qname, qtype in questions:
                            if active_reg is not None and active_reg_pkt and (now_ev - last_answer_by_kind.get("central", 0.0)) >= _ANSWER_MIN_GAP_S:
                                r_inst_fqdn = f"{active_reg[0]}.{CENTRAL_SERVICE}".lower()
                                if (qname == CENTRAL_SERVICE and qtype in (TYPE_PTR, 255)) or (
                                    qname == r_inst_fqdn and qtype in (TYPE_SRV, TYPE_TXT, 255)
                                ):
                                    if _sendto(active_reg_pkt):
                                        last_answer_by_kind["central"] = now_ev
                                    break
                            if pkt_a_resp and qname == miwifi_fqdn and qtype in (TYPE_A, 255) and (now_ev - last_answer_by_kind.get("a", 0.0)) >= _ANSWER_MIN_GAP_S:
                                if _sendto(pkt_a_resp):
                                    last_answer_by_kind["a"] = now_ev
                                break
                            if pkt_miwifi_resp and qname == MIWIFI_SERVICE and qtype in (TYPE_PTR, 255) and (now_ev - last_answer_by_kind.get("miwifi", 0.0)) >= _ANSWER_MIN_GAP_S:
                                if _sendto(pkt_miwifi_resp):
                                    last_answer_by_kind["miwifi"] = now_ev
                                break
                if records_changed:
                    _sync_peers_and_primary(state.peers(), now_ev, log_change=True)

            if want_sec and (now - last_liveness) >= mdns_common._LIVENESS_POLL_S:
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
        unbind_stop()
        for pkey, (psock, _) in list(probe_socks.items()):
            _close_probe(pkey, psock)
        with contextlib.suppress(Exception):
            sel.close()
        wake.close()
        if active_reg_bye:
            _sendto(active_reg_bye)
        close_sock(sock)
    return 0


_CLOSE_EVT = threading.Event()


def close() -> None:
    _CLOSE_EVT.set()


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
