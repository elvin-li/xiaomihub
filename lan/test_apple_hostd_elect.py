"""apple_hostd's peer set follows mDNS presence, the way a factory hub's does.

A factory hub learns that another hub left from mDNS: a goodbye, TTL expiry,
or a failed reconfirmation (RFC 6762 10.4-10.5). hostd used to evict a primary
after two failed TCP connects made by its own process, and then told the
container that every hub had left; on 2026-12-01 16:17-17:07 that happened
while .202 was up and listed by mDNS. These cases run the real negotiator loop
against a fake `dns-sd -B` (it tails an event file the test appends to), a fake
resolver and a fake `DNSServiceReconfirmRecord`. Nothing reaches the LAN or the
real mDNSResponder; every address is in 192.0.2.0/24.
"""
from __future__ import annotations

import errno
import json
import os
import socket
import stat
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import apple_hostd as hd  # noqa: E402

SELF_IP = "192.0.2.10"
PRIMARY_IP = "192.0.2.20"
PRIMARY_INST = "xiaomi-gateway-hub1-0001"
HOST = "XiaoQiang.local."
GRACE_S = 1.5
MID = b"\x01\x02\x03\x04\x05\x06\x07\x08"

FAKE_DNSSD = """#!/bin/sh
# -B: replay and follow the event file; a restart counter lets a test end one
# browse and start the next (the loop restarts dns-sd -B when it exits).
if [ "$1" = "-B" ]; then
  n=$(cat "{state}/count" 2>/dev/null || echo 0)
  n=$((n + 1))
  echo "$n" > "{state}/count"
  ev="{state}/events.$n"
  [ -f "$ev" ] || ev="{state}/events"
  touch "$ev"
  printf '%s\\n' 'Browsing for _miot-central._tcp.local.'
  if [ -f "{state}/exit.$n" ]; then
    cat "$ev"
    exit 0
  fi
  exec tail -n +1 -f "$ev"
fi
if [ "$1" = "-P" ]; then
  echo "$*" >> "{state}/published"
fi
exec sleep 60
"""


def _line(action: str, inst: str, ifi="4", flags: int = 2) -> str:
    return f"12:00:00.000  {action}        {flags}  {ifi} local.   _miot-central._tcp.   {inst}\n"


def _peer(inst: str = PRIMARY_INST, ip: str = PRIMARY_IP, role: int = 0x14, did: int = 100000001,
          prio=(192, 0, 0), mid: bytes = MID) -> "hd.PeerHub":
    return hd.PeerHub(instance=inst, host=HOST, ip=ip, port=18883, role_byte=role, did=did, mid=mid, priority=prio)


class _Harness:
    def __init__(self, case: unittest.TestCase, resolve, tcp_ok, reconfirm=None, prepare=None) -> None:
        td = tempfile.TemporaryDirectory()
        case.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.local = self.root / "data" / "local"
        self.local.mkdir(parents=True)
        self.state = self.root / "dnssd-state"
        self.state.mkdir()
        self.events = self.state / "events"
        self.events.write_text("", encoding="ascii")
        dnssd = self.root / "fake-dns-sd"
        dnssd.write_text(FAKE_DNSSD.replace("{state}", str(self.state)), encoding="ascii")
        os.chmod(dnssd, stat.S_IRWXU)
        self.logs: list[str] = []
        self.reconfirms: list[tuple] = []
        self.resolved: list[str] = []
        self._reconfirm_hook = reconfirm

        def fake_reconfirm(flags, ifi, fullname, rrtype, rrclass, rdlen, rdata):
            self.reconfirms.append((flags, ifi, fullname, rrtype, rrclass, rdlen, rdata))
            if self._reconfirm_hook is not None:
                self._reconfirm_hook(self, fullname, rrtype, ifi)
            return 0

        def fake_resolve(inst, *_a, **_k):
            self.resolved.append(inst)
            return resolve(inst)

        patches = [
            mock.patch.object(hd, "_DNSSD", str(dnssd)),
            mock.patch.object(hd, "_STARTUP_HOLD_S", 30.0),
            mock.patch.object(hd, "_FAILOVER_GRACE_S", GRACE_S),
            mock.patch.object(hd, "_LIVENESS_POLL_S", 0.2),
            mock.patch.object(hd, "_RELIST_S", 0.5),
            mock.patch.object(hd, "resolve_peer", side_effect=fake_resolve),
            mock.patch.object(hd, "tcp_reachable", side_effect=lambda ip, port, *a, **k: tcp_ok(ip)),
            mock.patch.object(hd, "_load_dnssd", return_value=fake_reconfirm),
            mock.patch.object(hd, "log", self.logs.append),
        ]
        for p in patches:
            p.start()
            case.addCleanup(p.stop)
        self.stop = threading.Event()
        self.errors: list[BaseException] = []
        if prepare is not None:
            prepare(self)

        def target() -> None:
            try:
                hd._mdns_negotiator_loop(
                    self.root, SELF_IP, "", "own-inst", MID, "MiWiFi-RD08-0000", False, True, self.stop
                )
            except BaseException as exc:  # noqa: BLE001
                self.errors.append(exc)

        self.thread = threading.Thread(target=target, daemon=True)
        self.thread.start()
        case.addCleanup(self.finish)

    def finish(self) -> None:
        self.stop.set()
        self.thread.join(10)

    def emit(self, text: str, path: Path | None = None) -> None:
        with open(path or self.events, "a", encoding="ascii") as fh:
            fh.write(text)

    def peers(self) -> list[str] | None:
        try:
            doc = json.loads((self.local / "live-peers.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return sorted(p["instance"] for p in doc["peers"])

    def primary(self) -> str | None:
        try:
            return json.loads((self.local / "live-primary.json").read_text(encoding="utf-8"))["instance"]
        except (OSError, ValueError, KeyError):
            return None

    @staticmethod
    def wait_for(cond, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if cond():
                return True
            time.sleep(0.02)
        return bool(cond())


class PeerSetFollowsMdnsTests(unittest.TestCase):
    def test_failed_tcp_checks_keep_a_primary_mdns_still_lists(self) -> None:
        # (i) The 16:17 incident: the TCP check from hostd fails, mDNS lists the hub.
        h = _Harness(self, resolve=lambda inst: _peer(), tcp_ok=lambda ip: False)
        h.emit(_line("Add", PRIMARY_INST))
        self.assertTrue(h.wait_for(lambda: h.primary() == PRIMARY_INST, 5.0), h.logs)
        self.assertTrue(h.wait_for(lambda: bool(h.reconfirms), 5.0), h.logs)
        time.sleep(GRACE_S + 1.0)  # longer than probe limit + grace together
        self.assertEqual(h.peers(), [PRIMARY_INST], h.logs)
        self.assertEqual(h.primary(), PRIMARY_INST)
        self.assertFalse([m for m in h.logs if "departed" in m or "evicted" in m], h.logs)
        # Reconfirmation is asked once, not on every failed check.
        n = len(h.reconfirms)
        time.sleep(1.0)
        self.assertEqual(len(h.reconfirms), n, h.reconfirms)
        h.finish()
        self.assertEqual(h.errors, [])

    def test_rmv_of_the_only_primary_keeps_the_grace_then_empties(self) -> None:
        # (ii) a real goodbye: 12 s grace in production (GRACE_S here), then empty;
        # (iv) a new Add puts it back within one resolve.
        h = _Harness(self, resolve=lambda inst: _peer(), tcp_ok=lambda ip: True)
        h.emit(_line("Add", PRIMARY_INST))
        self.assertTrue(h.wait_for(lambda: h.primary() == PRIMARY_INST, 5.0), h.logs)
        t0 = time.monotonic()
        h.emit(_line("Rmv", PRIMARY_INST))
        self.assertTrue(h.wait_for(lambda: any("temporarily absent" in m for m in h.logs), 3.0), h.logs)
        self.assertEqual(h.peers(), [PRIMARY_INST], "the grace keeps the old file")
        self.assertTrue(h.wait_for(lambda: h.peers() == [], GRACE_S + 3.0), h.logs)
        self.assertGreaterEqual(time.monotonic() - t0, GRACE_S - 0.1)
        self.assertIsNone(h.primary())
        self.assertTrue(any("departed" in m for m in h.logs), h.logs)
        self.assertEqual(h.reconfirms, [])

        before = len(h.resolved)
        h.emit(_line("Add", PRIMARY_INST))
        # live-peers.json is written just before live-primary.*: wait for both.
        self.assertTrue(h.wait_for(lambda: h.peers() == [PRIMARY_INST] and h.primary() == PRIMARY_INST, 3.0), h.logs)
        self.assertEqual(len(h.resolved), before + 1, h.resolved)
        h.finish()
        self.assertEqual(h.errors, [])

    def test_a_stale_primary_that_does_not_answer_is_reconfirmed_away(self) -> None:
        # (iii) a cached 0x14 of an unplugged router: reconfirm, mDNSResponder
        # flushes it and the browse reports Rmv (the fake does that here).
        def flushed(harness: _Harness, fullname: bytes, rrtype: int, ifi: int) -> None:
            if rrtype == hd._DNS_TYPE_PTR:
                harness.emit(_line("Rmv", PRIMARY_INST, ifi=ifi))

        h = _Harness(self, resolve=lambda inst: _peer(), tcp_ok=lambda ip: False, reconfirm=flushed)
        h.emit(_line("Add", PRIMARY_INST, ifi=7))
        self.assertTrue(h.wait_for(lambda: h.primary() == PRIMARY_INST, 5.0), h.logs)
        self.assertTrue(h.wait_for(lambda: h.peers() == [], GRACE_S + 5.0), h.logs)
        ptr = [r for r in h.reconfirms if r[3] == hd._DNS_TYPE_PTR]
        a = [r for r in h.reconfirms if r[3] == hd._DNS_TYPE_A]
        wire = b"\x18xiaomi-gateway-hub1-0001\x0d_miot-central\x04_tcp\x05local\x00"
        self.assertEqual(ptr[0], (0, 7, b"_miot-central._tcp.local.", 12, 1, len(wire), wire))
        self.assertEqual(a[0], (0, 7, b"XiaoQiang.local.", 1, 1, 4, socket.inet_aton(PRIMARY_IP)))
        h.finish()
        self.assertEqual(h.errors, [])

    def test_rmv_on_one_of_two_interfaces_keeps_the_peer(self) -> None:
        h = _Harness(self, resolve=lambda inst: _peer(), tcp_ok=lambda ip: True)
        h.emit(_line("Add", PRIMARY_INST, ifi=4) + _line("Add", PRIMARY_INST, ifi=5))
        self.assertTrue(h.wait_for(lambda: h.primary() == PRIMARY_INST and len(h.resolved) >= 2, 5.0), h.logs)
        h.emit(_line("Rmv", PRIMARY_INST, ifi=4))
        time.sleep(GRACE_S + 0.8)
        self.assertEqual(h.peers(), [PRIMARY_INST], h.logs)
        self.assertFalse([m for m in h.logs if "absent" in m or "departed" in m], h.logs)
        h.emit(_line("Rmv", PRIMARY_INST, ifi=5))
        self.assertTrue(h.wait_for(lambda: h.peers() == [], GRACE_S + 3.0), h.logs)
        h.finish()
        self.assertEqual(h.errors, [])

    def test_known_peer_survives_a_failed_re_resolve_on_add(self) -> None:
        answers = {"n": 0}

        def resolve(inst):
            answers["n"] += 1
            return _peer() if answers["n"] == 1 else None

        h = _Harness(self, resolve=resolve, tcp_ok=lambda ip: True)
        h.emit(_line("Add", PRIMARY_INST, ifi=4))
        self.assertTrue(h.wait_for(lambda: h.primary() == PRIMARY_INST, 5.0), h.logs)
        h.emit(_line("Add", PRIMARY_INST, ifi=5))  # resolve times out this time
        self.assertTrue(h.wait_for(lambda: answers["n"] >= 2, 3.0))
        time.sleep(GRACE_S + 0.5)
        self.assertEqual(h.peers(), [PRIMARY_INST], h.logs)
        h.finish()
        self.assertEqual(h.errors, [])

    def test_an_instance_not_relisted_after_a_browse_restart_is_removed(self) -> None:
        backup = "xiaomi-gateway-hub1-0009"

        def resolve(inst):
            if inst == backup:
                return _peer(inst=backup, ip="192.0.2.30", role=0x04, did=100000002, prio=(209, 0, 0))
            return _peer()

        h = _Harness(self, resolve=resolve, tcp_ok=lambda ip: True)
        # Browse 1 lists both and exits; browse 2 lists only the primary.
        (h.state / "exit.1").write_text("", encoding="ascii")
        (h.state / "events.1").write_text(_line("Add", backup, flags=3) + _line("Add", PRIMARY_INST), encoding="ascii")
        (h.state / "events.2").write_text(_line("Add", PRIMARY_INST), encoding="ascii")
        self.assertTrue(h.wait_for(lambda: h.peers() == sorted([backup, PRIMARY_INST]), 5.0), h.logs)
        self.assertTrue(h.wait_for(lambda: h.peers() == [PRIMARY_INST], 8.0), (h.peers(), h.logs))
        self.assertTrue(any("not listed again" in m and backup in m for m in h.logs), h.logs)
        self.assertEqual(h.primary(), PRIMARY_INST)
        h.finish()
        self.assertEqual(h.errors, [])


class ProbeDiagnosticsTests(unittest.TestCase):
    def test_tcp_reachable_keeps_the_errno_name_of_a_failure(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)
        self.assertTrue(hd.tcp_reachable("127.0.0.1", port, timeout=1.0))
        self.assertEqual(hd.last_probe_error("127.0.0.1", port), "")
        srv.close()  # nothing listens there now: refused
        self.assertFalse(hd.tcp_reachable("127.0.0.1", port, timeout=1.0))
        self.assertEqual(hd.last_probe_error("127.0.0.1", port), "ECONNREFUSED")
        self.assertEqual(hd._probe_reason(socket.timeout("timed out")), "timeout")
        self.assertEqual(hd._probe_reason(OSError(errno.EHOSTUNREACH, "No route to host")), "EHOSTUNREACH")

    def test_a_failing_check_is_logged_once_with_its_meaning_and_once_on_recovery(self) -> None:
        state = {"ok": False}

        def tcp_ok(ip: str) -> bool:
            if not state["ok"]:
                hd._PROBE_ERRORS[(ip, 18883)] = "EHOSTUNREACH"
                return False
            hd._PROBE_ERRORS.pop((ip, 18883), None)
            return True

        h = _Harness(self, resolve=lambda inst: _peer(), tcp_ok=tcp_ok)
        h.emit(_line("Add", PRIMARY_INST))
        self.assertTrue(h.wait_for(lambda: h.primary() == PRIMARY_INST, 5.0), h.logs)
        self.assertTrue(h.wait_for(lambda: bool(h.reconfirms), 5.0), h.logs)
        time.sleep(1.0)  # several more failed checks
        failed = [m for m in h.logs if "TCP check" in m and "failed: EHOSTUNREACH" in m]
        self.assertEqual(len(failed), 1, h.logs)
        self.assertIn("macOS is blocking this process", failed[0])
        state["ok"] = True
        self.assertTrue(h.wait_for(lambda: any("succeeds again" in m for m in h.logs), 3.0), h.logs)
        time.sleep(0.6)
        self.assertEqual(len([m for m in h.logs if "succeeds again" in m]), 1, h.logs)
        h.finish()
        self.assertEqual(h.errors, [])

    def test_a_revive_that_keeps_failing_names_the_failed_step_once(self) -> None:
        lone = "xiaomi-gateway-hub1-0007"

        def resolve(inst):
            hd._RESOLVE_FAIL[inst] = "dns-sd -L found no SRV within 2s"
            return None

        with mock.patch.object(hd, "_REVIVE_POLL_S", 0.1):
            h = _Harness(self, resolve=resolve, tcp_ok=lambda ip: True)
            h.emit(_line("Add", lone))
            self.assertTrue(h.wait_for(lambda: any("revive of inst=" + lone in m for m in h.logs), 5.0), h.logs)
            time.sleep(0.8)
            h.finish()
        revive = [m for m in h.logs if "revive of inst=" in m]
        self.assertEqual(len(revive), 1, h.logs)
        self.assertIn("failed 3 times; last failed step: dns-sd -L found no SRV", revive[0])
        self.assertEqual(len([m for m in h.logs if "resolve of listed inst=" + lone in m]), 1, h.logs)
        self.assertEqual(h.errors, [])


OTHA = "xiaomi-gateway-hub1-4801"  # hub1-OTHA of P1d section 5 (masked)
FOREIGN = "xiaomi-gateway-hub1-9999"
OTHER_MID = b"\x00\x11\x22\x33\x44\x55\x66\x77"


class SameFamilyPrimaryTests(unittest.TestCase):
    def test_select_primary_takes_only_a_same_family_0x14(self) -> None:
        peers = {
            OTHA: _peer(inst=OTHA, ip="192.0.2.31", role=0x04, did=100000004, prio=(209, 0, 0)),
            FOREIGN: _peer(inst=FOREIGN, ip="192.0.2.99", role=0x14, did=100000009, prio=(250, 0, 0), mid=OTHER_MID),
        }
        # P1d E1: production gone, a same-family backup and another family's
        # primary left. Old code made the backup "negotiated primary".
        self.assertIsNone(hd.select_primary(peers, MID, "own-inst", SELF_IP))
        # E2: the same hub now advertises 0x14 (it won its election): followed.
        peers[OTHA] = _peer(inst=OTHA, ip="192.0.2.31", role=0x14, did=100000004, prio=(209, 0, 0))
        self.assertEqual(hd.select_primary(peers, MID, "own-inst", SELF_IP).instance, OTHA)
        # Unknown family (empty own mid): any 0x14, best priority.
        self.assertEqual(hd.select_primary(peers, b"", "own-inst", SELF_IP).instance, FOREIGN)

    def test_the_production_hubs_mid_is_the_family(self) -> None:
        prod = _peer(mid=OTHER_MID)
        self.assertEqual(hd.learn_family_mid({PRIMARY_INST: prod}, MID, 100000001), OTHER_MID)
        self.assertEqual(hd.learn_family_mid({PRIMARY_INST: prod}, MID, 0), MID)
        self.assertEqual(hd.learn_family_mid({}, MID, 100000001), MID)

    def test_production_leaving_a_backup_and_a_foreign_primary_writes_no_live_primary(self) -> None:
        def resolve(inst):
            if inst == OTHA:
                return _peer(inst=OTHA, ip="192.0.2.31", role=0x04, did=100000004, prio=(209, 0, 0))
            if inst == FOREIGN:
                return _peer(inst=FOREIGN, ip="192.0.2.99", role=0x14, did=100000009, prio=(250, 0, 0), mid=OTHER_MID)
            return _peer()

        h = _Harness(self, resolve=resolve, tcp_ok=lambda ip: ip != "192.0.2.31")
        h.emit(_line("Add", PRIMARY_INST, flags=3) + _line("Add", OTHA, flags=3) + _line("Add", FOREIGN))
        self.assertTrue(h.wait_for(lambda: h.peers() == sorted([PRIMARY_INST, OTHA, FOREIGN]), 5.0), h.logs)
        self.assertEqual(h.primary(), PRIMARY_INST)
        h.emit(_line("Rmv", PRIMARY_INST))
        # Held like an empty set for the grace, then written without a primary.
        self.assertTrue(h.wait_for(lambda: h.peers() == sorted([OTHA, FOREIGN]), GRACE_S + 3.0), h.logs)
        self.assertIsNone(h.primary())
        self.assertFalse(any("negotiated primary" in m and (OTHA in m or FOREIGN in m) for m in h.logs), h.logs)
        self.assertTrue(any("not followed (other family)" in m and FOREIGN in m for m in h.logs), h.logs)
        h.finish()
        self.assertEqual(h.errors, [])


class HandBackTests(unittest.TestCase):
    """While this hub is primary, a returning hub reaches the vendor within seconds.

    The vendor steps down by itself once it sees the higher-priority
    production 0x14 again (P1d section 3, live E3). Our side must show it at
    once: dns-sd Add -> resolve -> live-peers.json -> dnssd_bridge browse
    reply to central_service. Same for a lower-priority same-family 0x14:
    shown, and the vendor decides. Real hostd loop and real bridge, fakes
    for dns-sd and the resolver.
    """

    def _browse(self, h: "_Harness"):
        sys.path.insert(0, str(ROOT / "ot"))
        import dnssd_bridge as db  # noqa: E402

        uds = h.root / "m"
        if len(str(uds).encode()) > 100:
            self.skipTest(f"TMPDIR too long for an AF_UNIX socket path: {uds}")
        srv = db.DnssdBridgeServer(uds_path=uds, data_dir=h.root / "data")
        stop = threading.Event()
        th = threading.Thread(target=srv.serve, args=(stop,), daemon=True)
        th.start()

        def finish() -> None:
            stop.set()
            srv.close()
            th.join(5.0)

        self.addCleanup(finish)
        self.assertTrue(h.wait_for(lambda: srv._srv is not None, 5.0), "bridge did not listen")
        cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(cli.close)
        cli.connect(str(uds))
        cli.sendall(struct.pack(db.HDR_FMT, 1, 0, 0, db.OP_CONNECTION, b"MAINCONN", 0))
        self.assertEqual(cli.recv(4), b"\x00\x00\x00\x00")
        body = b"\x00" + struct.pack(">II", 0, 0) + b"_miot-central._tcp\x00local.\x00"
        full = struct.pack(db.HDR_FMT, db.IPC_VERSION, len(body), 0, db.OP_BROWSE, b"BROWSE01", 0) + body
        sp0, sp1 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        cli.sendall(full[:-1])
        socket.send_fds(cli, [full[-1:]], [sp1.fileno()])
        sp1.close()
        sp0.settimeout(2.0)
        self.assertEqual(struct.unpack(">i", sp0.recv(4))[0], 0)
        sp0.close()
        return db, cli

    @staticmethod
    def _next_browse_event(db, cli: socket.socket, timeout: float):
        cli.settimeout(timeout)
        hdr = b""
        while len(hdr) < db.HDR_LEN:
            hdr += cli.recv(db.HDR_LEN - len(hdr))
        _ver, datalen, _f, op, _ctx, _r = struct.unpack(db.HDR_FMT, hdr)
        payload = b""
        while len(payload) < datalen:
            payload += cli.recv(datalen - len(payload))
        cb_flags = struct.unpack_from(">I", payload, 0)[0]
        name = payload[12:].split(b"\x00", 1)[0].decode()
        return op, bool(cb_flags & db.FLAGS_ADD), name

    def test_the_returning_production_hub_reaches_the_vendor_within_seconds(self) -> None:
        low = "xiaomi-gateway-hub1-0003"

        def resolve(inst):
            if inst == low:
                return _peer(inst=low, ip="192.0.2.33", did=100000003, prio=(150, 0, 0))
            return _peer()

        def as_primary(harness: "_Harness") -> None:
            (harness.local / "gw_role").write_text("primary\n", encoding="ascii")
            (harness.local / "live-peers.json").write_text('{"peers":[]}\n', encoding="utf-8")

        h = _Harness(self, resolve=resolve, tcp_ok=lambda ip: True, prepare=as_primary)
        db, cli = self._browse(h)
        # Production (192.0.0) comes back while this hub is primary.
        t0 = time.monotonic()
        h.emit(_line("Add", PRIMARY_INST))
        op, added, name = self._next_browse_event(db, cli, 5.0)
        elapsed = time.monotonic() - t0
        self.assertEqual((op, added, name), (db.REPLY_BROWSE, True, PRIMARY_INST))
        self.assertLess(elapsed, 3.0, f"the vendor saw the production hub after {elapsed:.2f}s")
        # A lower-priority same-family primary appears: shown as well; the
        # vendor decides what to do with it.
        t1 = time.monotonic()
        h.emit(_line("Add", low))
        op, added, name = self._next_browse_event(db, cli, 5.0)
        self.assertEqual((op, added, name), (db.REPLY_BROWSE, True, low))
        self.assertLess(time.monotonic() - t1, 3.0)
        self.assertEqual(h.primary(), PRIMARY_INST, "live-primary follows the higher priority")
        h.finish()
        self.assertEqual(h.errors, [])


class StaleRegistrationTests(unittest.TestCase):
    """P1d F7: a 0x14 registration left by a killed container is not republished."""

    PROFILE_0X14 = "FAAAAAAL68IDAQIDBAUGBwjRAAAQAAI="
    OWN = "xiaomi-gateway-hub1-0002"

    def _published(self, h: "_Harness") -> list[str]:
        try:
            return [ln for ln in (h.state / "published").read_text(encoding="ascii").splitlines() if "_miot-central" in ln]
        except OSError:
            return []

    def _write_reg(self, local: Path) -> None:
        (local / "central-register.json").write_text(
            json.dumps({"instance": self.OWN, "port": 18883, "profile": self.PROFILE_0X14}) + "\n", encoding="utf-8"
        )

    def test_a_file_older_than_hostd_waits_for_the_local_broker(self) -> None:
        broker = {"up": False}

        def tcp_ok(ip: str) -> bool:
            return broker["up"] if ip == "127.0.0.1" else True

        h = _Harness(self, resolve=lambda inst: _peer(), tcp_ok=tcp_ok,
                     prepare=lambda harness: self._write_reg(harness.local))
        time.sleep(1.0)
        self.assertEqual(self._published(h), [], "a stale 0x14 registration must not be published")
        self.assertTrue(any("predates this hostd" in m for m in h.logs), h.logs)
        broker["up"] = True
        self.assertTrue(h.wait_for(lambda: bool(self._published(h)), 3.0), h.logs)
        self.assertIn(f"-P {self.OWN} _miot-central._tcp local. 18883", self._published(h)[0])
        h.finish()
        self.assertEqual(h.errors, [])

    def test_a_registration_made_while_hostd_runs_is_published_at_once(self) -> None:
        h = _Harness(self, resolve=lambda inst: _peer(), tcp_ok=lambda ip: ip != "127.0.0.1")
        time.sleep(0.3)
        self._write_reg(h.local)
        self.assertTrue(h.wait_for(lambda: bool(self._published(h)), 3.0), h.logs)
        self.assertFalse(any("predates this hostd" in m for m in h.logs), h.logs)
        h.finish()
        self.assertEqual(h.errors, [])


class PrimaryBrokerListenerTests(unittest.TestCase):
    """LAN :18883 as a factory hub has it: open as primary, refusing as backup (P1d F4)."""

    def test_listens_only_while_gw_role_is_primary(self) -> None:
        import apple_bridge  # noqa: E402

        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        (root / "data" / "local").mkdir(parents=True)
        role = root / "data" / "local" / "gw_role"
        role.write_text("secondary\n", encoding="ascii")

        upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        upstream.bind(("127.0.0.1", 0))
        upstream.listen(4)
        self.addCleanup(upstream.close)
        up_port = upstream.getsockname()[1]

        def echo_once() -> None:
            try:
                conn, _ = upstream.accept()
            except OSError:
                return
            with conn:
                data = conn.recv(16)
                conn.sendall(data)

        echo = threading.Thread(target=echo_once, daemon=True)
        echo.start()

        with mock.patch.object(hd, "log", lambda _m: None):
            lst = hd.PrimaryBrokerListener(
                root, "127.0.0.1", 0, poll_s=0.05,
                factory=lambda: apple_bridge.TcpBridge("127.0.0.1", 0, up_port),
            )
            stop = threading.Event()
            th = threading.Thread(target=lst.serve, args=(stop,), daemon=True)
            th.start()
            self.addCleanup(th.join, 3.0)
            self.addCleanup(stop.set)
            time.sleep(0.3)
            self.assertIsNone(lst.bridge, "a backup's :18883 does not listen")

            role.write_text("primary\n", encoding="ascii")
            self.assertTrue(_Harness.wait_for(lambda: lst.bridge is not None, 3.0))
            port = lst.bridge.port
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as cli:
                cli.sendall(b"ping")
                cli.settimeout(2.0)
                self.assertEqual(cli.recv(16), b"ping")
            echo.join(3.0)

            role.write_text("secondary\n", encoding="ascii")
            self.assertTrue(_Harness.wait_for(lambda: lst.bridge is None, 3.0))
            with self.assertRaises(ConnectionRefusedError):
                socket.create_connection(("127.0.0.1", port), timeout=2.0).close()

            role.write_text("primary\n", encoding="ascii")
            self.assertTrue(_Harness.wait_for(lambda: lst.bridge is not None, 3.0))
            stop.set()
            th.join(3.0)
            self.assertFalse(th.is_alive())
            self.assertIsNone(lst.bridge, "stopping closes the listener")

    def test_a_failed_bind_is_retried_and_logged_once(self) -> None:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        logs: list[str] = []
        calls = {"n": 0}

        def factory():
            calls["n"] += 1
            raise OSError(48, "Address already in use")

        with mock.patch.object(hd, "log", logs.append):
            lst = hd.PrimaryBrokerListener(Path(td.name), "127.0.0.1", 18883, factory=factory)
            for _ in range(3):
                lst.sync("primary")
        self.assertEqual(calls["n"], 3)
        self.assertEqual(len([m for m in logs if "cannot listen" in m]), 1, logs)
        self.assertIsNone(lst.bridge)


NO_SRV = "dns-sd -L found no SRV within 2s"


class ReconfirmBackstopTests(unittest.TestCase):
    """R-elect-b fix A: when a reconfirm does not take, -L finding no SRV is the Rmv."""

    def _gone_after_first(self):
        calls = {"n": 0}

        def resolve(inst):
            calls["n"] += 1
            if calls["n"] <= 2:  # the Add, then the first re-resolve while failing
                hd._RESOLVE_FAIL.pop(inst, None)
                return _peer()
            hd._RESOLVE_FAIL[inst] = NO_SRV  # its records left the cache
            return None

        return resolve

    def _start(self, resolve, reconfirm_rc: int = -65540, ifi="4"):
        patches = [
            mock.patch.object(hd, "_RERESOLVE_FAILING_S", 0.5, create=True),
            mock.patch.object(hd, "_RECONFIRM_RC_LOGGED", set(), create=True),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        h = _Harness(self, resolve=resolve, tcp_ok=lambda ip: False)
        h._reconfirm_rc = reconfirm_rc
        h.emit(_line("Add", PRIMARY_INST, ifi=ifi))
        return h

    def _patch_rc(self, rc: int) -> None:
        def fake(flags, ifi, fullname, rrtype, rrclass, rdlen, rdata):
            return rc

        p = mock.patch.object(hd, "_load_dnssd", return_value=fake)
        # applied after the harness patched _load_dnssd: last patch wins
        p.start()
        self.addCleanup(p.stop)

    def test_reconfirm_error_and_no_srv_removes_the_hub_after_the_grace(self) -> None:
        h = self._start(self._gone_after_first())
        self._patch_rc(-65540)
        self.assertTrue(h.wait_for(lambda: h.primary() == PRIMARY_INST, 5.0), h.logs)
        self.assertTrue(h.wait_for(lambda: h.peers() == [], GRACE_S + 6.0), h.logs)
        self.assertTrue(any("treated as Rmv" in m and "no SRV" in m for m in h.logs), h.logs)
        self.assertTrue(any("temporarily absent" in m for m in h.logs), "the 12 s grace applies")
        self.assertEqual(len([m for m in h.logs if "rc=-65540" in m]), 1, h.logs)
        h.finish()
        self.assertEqual(h.errors, [])

    def test_no_interface_known_and_no_srv_removes_the_hub(self) -> None:
        h = self._start(self._gone_after_first(), ifi="x")
        self.assertTrue(h.wait_for(lambda: h.primary() == PRIMARY_INST, 5.0), h.logs)
        self.assertTrue(h.wait_for(lambda: h.peers() == [], GRACE_S + 6.0), h.logs)
        self.assertEqual(h.reconfirms, [], "no interface: nothing can be reconfirmed")
        self.assertEqual(len([m for m in h.logs if "no interface index known" in m]), 1, h.logs)
        h.finish()
        self.assertEqual(h.errors, [])

    def test_reconfirm_error_but_srv_still_answers_keeps_the_hub(self) -> None:
        # Today's 16:17 case with a reconfirm that fails: mDNS still has it.
        h = self._start(lambda inst: _peer())
        self._patch_rc(-65540)
        self.assertTrue(h.wait_for(lambda: h.primary() == PRIMARY_INST, 5.0), h.logs)
        self.assertTrue(h.wait_for(lambda: len(h.resolved) >= 4, 6.0), (h.resolved, h.logs))
        time.sleep(GRACE_S + 0.5)
        self.assertEqual(h.peers(), [PRIMARY_INST], h.logs)
        self.assertEqual(h.primary(), PRIMARY_INST)
        self.assertFalse([m for m in h.logs if "Rmv" in m or "departed" in m or "absent" in m], h.logs)
        h.finish()
        self.assertEqual(h.errors, [])

    BACKUP = "xiaomi-gateway-hub1-0009"

    def _with_backup(self, primary_answers):
        """A backup 0x04 is listed too, so no forced revive runs when the primary goes."""
        calls = {"n": 0}

        def resolve(inst):
            if inst == self.BACKUP:
                hd._RESOLVE_FAIL.pop(inst, None)
                return _peer(inst=inst, ip="192.0.2.30", role=0x04, did=100000002, prio=(160, 0, 0))
            calls["n"] += 1
            if primary_answers(calls["n"]):
                hd._RESOLVE_FAIL.pop(inst, None)
                return _peer()
            hd._RESOLVE_FAIL[inst] = NO_SRV
            return None

        h = self._start(resolve)
        self._patch_rc(-65540)
        h.emit(_line("Add", self.BACKUP))
        self.assertTrue(h.wait_for(lambda: h.peers() == sorted([PRIMARY_INST, self.BACKUP])
                                   and h.primary() == PRIMARY_INST, 5.0), h.logs)
        return h, calls

    def test_one_lost_lookup_while_the_hub_is_up_keeps_it(self) -> None:
        # The 16:17 case plus one -L lost to host load: the first re-resolve
        # while failing finds no SRV, every other lookup answers.
        h, calls = self._with_backup(lambda n: n != 2)
        departed = lambda: any("departed" in m or "temporarily absent" in m for m in h.logs)  # noqa: E731
        # Five more re-resolves at 0.5 s span well over the 1.5 s grace.
        self.assertTrue(h.wait_for(lambda: departed() or calls["n"] >= 7, 10.0), h.logs)
        self.assertFalse(departed(), h.logs)
        self.assertEqual(h.peers(), sorted([PRIMARY_INST, self.BACKUP]), h.logs)
        self.assertEqual(h.primary(), PRIMARY_INST)
        self.assertTrue(any("1 of 3 in a row" in m for m in h.logs), h.logs)
        h.finish()
        self.assertEqual(h.errors, [])

    def test_lookups_missing_in_a_row_remove_the_hub_with_a_backup_listed(self) -> None:
        h, calls = self._with_backup(lambda n: n <= 1)
        self.assertTrue(h.wait_for(lambda: h.peers() == [self.BACKUP], GRACE_S + 8.0), h.logs)
        self.assertIsNone(h.primary())
        self.assertTrue(any("3 times in a row" in m and "treated as Rmv" in m for m in h.logs), h.logs)
        self.assertGreaterEqual(calls["n"], 4)  # the Add, then three misses
        h.finish()
        self.assertEqual(h.errors, [])


class NoSrvStringTests(unittest.TestCase):
    def test_real_resolve_peer_failure_matches_the_backstop_prefix(self) -> None:
        # The backstop keys on this text; a fake resolver cannot catch a rename.
        with mock.patch.object(hd, "_run_dnssd_brief", return_value="Lookup started\n"):
            self.assertIsNone(hd.resolve_peer("xiaomi-gateway-hub1-0001", SELF_IP))
        self.assertTrue(hd.last_resolve_failure("xiaomi-gateway-hub1-0001").startswith(hd._NO_SRV_PREFIX))
        self.assertEqual(NO_SRV, hd.last_resolve_failure("xiaomi-gateway-hub1-0001"))


class FlappingPathTests(unittest.TestCase):
    """R-elect-b fix B: one TCP success does not reset the 300 s reconfirm floor or the log limit."""

    def test_fail_fail_ok_cycles_reconfirm_once_and_log_once(self) -> None:
        seq = {"n": 0}

        def tcp_ok(ip: str) -> bool:
            seq["n"] += 1
            ok = seq["n"] % 3 == 0
            if ok:
                hd._PROBE_ERRORS.pop((ip, 18883), None)
            else:
                hd._PROBE_ERRORS[(ip, 18883)] = "timeout"
            return ok

        h = _Harness(self, resolve=lambda inst: _peer(), tcp_ok=tcp_ok)
        h.emit(_line("Add", PRIMARY_INST))
        self.assertTrue(h.wait_for(lambda: h.primary() == PRIMARY_INST, 5.0), h.logs)
        # The loop runs one liveness pass per wake-up; browse output that is not
        # an event wakes it, so the 0.2 s poll really runs every 0.2 s.
        done = threading.Event()

        def wake() -> None:
            while not done.is_set():
                h.emit("noise\n")
                done.wait(0.05)

        waker = threading.Thread(target=wake, daemon=True)
        waker.start()
        self.assertTrue(h.wait_for(lambda: seq["n"] >= 30, 20.0), seq)  # 10 fail/fail/ok cycles
        done.set()
        waker.join(2.0)
        h.finish()
        ptr = [r for r in h.reconfirms if r[3] == hd._DNS_TYPE_PTR]
        self.assertEqual(len(ptr), 1, (len(ptr), h.logs[-6:]))
        self.assertEqual(len([m for m in h.logs if "failed: timeout" in m]), 1, h.logs)
        self.assertEqual(len([m for m in h.logs if "succeeds again" in m]), 1, h.logs)
        self.assertEqual(h.peers(), [PRIMARY_INST])
        self.assertEqual(h.errors, [])


class OfflineTripwireTests(unittest.TestCase):
    def test_load_dnssd_is_none_under_xh_offline(self) -> None:
        sentinel = object()
        with mock.patch.dict(os.environ, {"XH_OFFLINE": "1"}), \
                mock.patch.object(hd, "_dnssd_load_tried", True), \
                mock.patch.object(hd, "_dnssd_reconfirm_fn", sentinel):
            self.assertIsNone(hd._load_dnssd())
        with mock.patch.dict(os.environ, {"XH_OFFLINE": ""}), \
                mock.patch.object(hd, "_dnssd_load_tried", True), \
                mock.patch.object(hd, "_dnssd_reconfirm_fn", sentinel):
            self.assertIs(hd._load_dnssd(), sentinel)


class PlaceholderMidTests(unittest.TestCase):
    def test_placeholder_mid_and_unseen_production_is_logged_once(self) -> None:
        self.assertEqual(MID, hd.mdns_advertise.DEFAULT_PROFILE_MID)
        other = b"\x10\x20\x30\x40\x50\x60\x70\x80"

        def resolve(inst):
            return _peer(inst=inst, ip="192.0.2.4" + inst[-1], did=100000009, mid=other)

        h = _Harness(self, resolve=resolve, tcp_ok=lambda ip: True)
        h.emit(_line("Add", "xiaomi-gateway-hub1-0007") + _line("Add", "xiaomi-gateway-hub1-0008"))
        self.assertTrue(h.wait_for(lambda: len(h.resolved) >= 2, 5.0), h.logs)
        self.assertTrue(h.wait_for(lambda: any("the family mid is the placeholder" in m for m in h.logs), 3.0), h.logs)
        time.sleep(0.5)
        h.finish()
        self.assertEqual(len([m for m in h.logs if "the family mid is the placeholder" in m]), 1, h.logs)
        self.assertIsNone(h.primary())
        self.assertEqual(h.errors, [])


class ReconfirmApiTests(unittest.TestCase):
    def test_reconfirm_peer_without_the_api_reports_minus_one(self) -> None:
        with mock.patch.object(hd, "_load_dnssd", return_value=None):
            self.assertEqual(hd.reconfirm_peer(_peer(), {4}), -1)

    def test_reconfirm_peer_needs_an_interface_and_safe_names(self) -> None:
        calls: list = []
        fn = lambda *a: calls.append(a) or 0  # noqa: E731
        with mock.patch.object(hd, "_load_dnssd", return_value=fn):
            self.assertEqual(hd.reconfirm_peer(_peer(), set()), 0)
            self.assertEqual(calls, [])
            odd = hd.PeerHub("bad name!", "bad host!", PRIMARY_IP, 18883, 0x14, 1, MID, (1, 0, 0))
            self.assertEqual(hd.reconfirm_peer(odd, {4}), 0)
            self.assertEqual(calls, [])
            self.assertEqual(hd.reconfirm_peer(_peer(), {4, 9}), 4)
            self.assertEqual(sorted({c[1] for c in calls}), [4, 9])

    def test_load_dnssd_is_none_off_macos(self) -> None:
        with mock.patch.object(hd, "_dnssd_load_tried", False), mock.patch.object(hd, "_dnssd_reconfirm_fn", None), \
                mock.patch.object(hd.sys, "platform", "linux"):
            self.assertIsNone(hd._load_dnssd())


class LivenessBackoffAndCoHostedBackupTests(unittest.TestCase):
    def test_ehostunreach_probe_backoff_limits_probe_rate(self) -> None:
        tcp_calls: list[str] = []
        self.addCleanup(hd._PROBE_ERRORS.pop, (PRIMARY_IP, 18883), None)

        def tcp_ok(ip: str) -> bool:
            tcp_calls.append(ip)
            hd._PROBE_ERRORS[(ip, 18883)] = "EHOSTUNREACH"
            return False

        h = _Harness(self, resolve=lambda inst: _peer(), tcp_ok=tcp_ok)
        h.emit(_line("Add", PRIMARY_INST))
        self.assertTrue(h.wait_for(lambda: len(tcp_calls) >= 2, 5.0), h.logs)
        base = len(tcp_calls)
        time.sleep(1.5)
        extra = len(tcp_calls) - base
        # At _LIVENESS_POLL_S=0.2 without backoff, 1.5s would trigger ~7 probes;
        # exponential EHOSTUNREACH backoff (0.4s, 0.8s, 1.6s...) keeps extra <= 4.
        self.assertLessEqual(extra, 4, f"too many EHOSTUNREACH probes: extra={extra}, logs={h.logs}")
        h.finish()
        self.assertEqual(h.errors, [])

    def test_cohosted_backup_skips_promotion_probe(self) -> None:
        backup = "xiaomi-gateway-hub1-0009"
        resolve_calls = {PRIMARY_INST: 0, backup: 0}

        def resolve(inst: str):
            resolve_calls[inst] = resolve_calls.get(inst, 0) + 1
            if inst == backup:
                return _peer(inst=backup, ip=PRIMARY_IP, role=0x04, did=100000002, prio=(160, 0, 0))
            return _peer()

        h = _Harness(self, resolve=resolve, tcp_ok=lambda ip: True)
        h.emit(_line("Add", PRIMARY_INST))
        self.assertTrue(h.wait_for(lambda: h.primary() == PRIMARY_INST, 5.0), h.logs)
        h.emit(_line("Add", backup))
        self.assertTrue(h.wait_for(lambda: resolve_calls[backup] >= 1 and backup in (h.peers() or []), 5.0), h.logs)
        after_add = resolve_calls[backup]
        time.sleep(0.8)
        self.assertEqual(resolve_calls[backup], after_add, f"co-hosted backup was re-probed: {resolve_calls}")
        h.finish()
        self.assertEqual(h.errors, [])


if __name__ == "__main__":
    unittest.main()
