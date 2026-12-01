"""A (re)started apple_hostd keeps the peer file until it has looked.

`_mdns_negotiator_loop` used to write its empty peer set to
data/local/live-peers.json the moment it started, before `dns-sd -B` had
reported anything, and again on the first browse event that did not yield a
primary. The container's dnssd_bridge follows that file: an empty one reads as
"every central hub left", which is the signal its election acts on. These
cases run the real loop against a fake `dns-sd` and a fake resolver, with the
documentation range 192.0.2.0/24 for every address.
"""
from __future__ import annotations

import json
import os
import stat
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
PEER_IP = "192.0.2.20"
PEER_INST = "xiaomi-gateway-hub1-0001"
OLD_PEERS = (
    '{"peers":[{"did":100000001,"host":"XiaoQiang.local.","instance":"%s",'
    '"ip":"%s","mid":"0000000000000000","port":18883,"priority":"192.0.0",'
    '"role":"primary","role_byte":20}]}\n' % (PEER_INST, PEER_IP)
)

SILENT_DNSSD = "#!/bin/sh\nexec sleep 60\n"
BACKUP_INST = "xiaomi-gateway-hub1-0009"
BACKUP_FIRST_DNSSD = (
    "#!/bin/sh\n"
    "printf '%s\\n' 'Browsing for _miot-central._tcp.local.'\n"
    "printf '%s\\n' '12:00:00.000  Add        3  15 local.   _miot-central._tcp.   " + BACKUP_INST + "'\n"
    "printf '%s\\n' '12:00:00.000  Add        2  15 local.   _miot-central._tcp.   " + PEER_INST + "'\n"
    "exec sleep 60\n"
)
ADD_DNSSD = (
    "#!/bin/sh\n"
    "printf '%s\\n' 'Browsing for _miot-central._tcp.local.'\n"
    "printf '%s\\n' 'Timestamp     A/R    Flags  if Domain   Service Type   Instance Name'\n"
    "printf '%s\\n' '12:00:00.000  Add        2  15 local.   _miot-central._tcp.   " + PEER_INST + "'\n"
    "exec sleep 60\n"
)


def _primary_peer() -> "hd.PeerHub":
    return hd.PeerHub(
        instance=PEER_INST,
        host="XiaoQiang.local.",
        ip=PEER_IP,
        port=18883,
        role_byte=0x14,
        did=100000001,
        mid=b"\x00" * 8,
        priority=(192, 0, 0),
    )


class StartupHoldGraceTests(unittest.TestCase):
    def test_hold_lasts_until_its_deadline(self) -> None:
        g = hd._FailoverGrace(grace_s=12.0, startup_s=30.0, now=100.0)
        self.assertTrue(g.in_startup_hold(100.0))
        self.assertTrue(g.in_startup_hold(129.9))
        self.assertFalse(g.startup_hold_expired(129.9))
        self.assertTrue(g.startup_hold_expired(130.0))
        self.assertFalse(g.startup_hold_expired(131.0), "expiry is reported once")
        self.assertFalse(g.in_startup_hold(131.0))

    def test_a_winner_ends_the_hold_for_good(self) -> None:
        g = hd._FailoverGrace(grace_s=12.0, startup_s=30.0, now=0.0)
        g.note_winner()
        self.assertFalse(g.in_startup_hold(1.0))
        self.assertFalse(g.startup_hold_expired(31.0))

    def test_no_startup_hold_by_default(self) -> None:
        g = hd._FailoverGrace(grace_s=12.0)
        self.assertFalse(g.in_startup_hold(0.0))
        self.assertFalse(g.startup_hold_expired(1e9))
        # The handover grace itself is unchanged.
        self.assertFalse(g.should_flush_empty(10.0, had_winner=True))
        self.assertTrue(g.should_flush_empty(22.0, had_winner=True))


class NegotiatorStartupTests(unittest.TestCase):
    def _root(self) -> Path:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        (root / "data" / "local").mkdir(parents=True)
        return root

    def _dnssd(self, root: Path, script: str) -> str:
        path = root / "fake-dns-sd"
        path.write_text(script, encoding="ascii")
        os.chmod(path, stat.S_IRWXU)
        return str(path)

    def _run(self, root: Path, dnssd: str, hold_s: float, resolve):
        stop = threading.Event()
        errors: list[BaseException] = []
        patches = [
            mock.patch.object(hd, "_DNSSD", dnssd),
            mock.patch.object(hd, "_STARTUP_HOLD_S", hold_s),
            mock.patch.object(hd, "resolve_peer", side_effect=resolve),
            mock.patch.object(hd, "tcp_reachable", return_value=True),
            mock.patch.object(hd, "log", lambda _msg: None),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

        def target() -> None:
            try:
                hd._mdns_negotiator_loop(
                    root, SELF_IP, "", "own-inst", b"", "MiWiFi-RD08-0000", False, True, stop
                )
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        th = threading.Thread(target=target, daemon=True)
        th.start()

        def finish() -> None:
            stop.set()
            th.join(10)

        self.addCleanup(finish)
        return th, finish, errors

    @staticmethod
    def _wait_for(cond, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if cond():
                return True
            time.sleep(0.05)
        return cond()

    def test_the_old_peer_file_survives_a_start_that_has_seen_nothing(self) -> None:
        root = self._root()
        peers_file = root / "data" / "local" / "live-peers.json"
        peers_file.write_text(OLD_PEERS, encoding="utf-8")
        th, finish, errors = self._run(root, self._dnssd(root, SILENT_DNSSD), 5.0, lambda *a, **k: None)
        time.sleep(1.5)
        # Old code: {"peers":[]} at once, before dns-sd -B said anything.
        self.assertEqual(peers_file.read_text(encoding="utf-8"), OLD_PEERS)
        # Still nothing seen when the hold runs out: the empty set is written,
        # exactly what a start used to write at once.
        self.assertTrue(
            self._wait_for(lambda: json.loads(peers_file.read_text(encoding="utf-8")) == {"peers": []}, 8.0),
            peers_file.read_text(encoding="utf-8"),
        )
        finish()
        self.assertEqual(errors, [])
        self.assertFalse(th.is_alive())

    def test_a_primary_found_during_the_hold_is_written_at_once(self) -> None:
        root = self._root()
        local = root / "data" / "local"
        (local / "live-peers.json").write_text('{"peers":[]}\n', encoding="utf-8")
        resolved: list[str] = []

        def resolve(inst, *_a, **_k):
            resolved.append(inst)
            return _primary_peer() if inst == PEER_INST else None

        th, finish, errors = self._run(root, self._dnssd(root, ADD_DNSSD), 30.0, resolve)
        ok = self._wait_for(lambda: (local / "live-primary.json").exists(), 5.0)
        self.assertTrue(ok, "the negotiated primary was not written inside the hold")
        peers = json.loads((local / "live-peers.json").read_text(encoding="utf-8"))["peers"]
        self.assertEqual([p["ip"] for p in peers], [PEER_IP])
        self.assertEqual(json.loads((local / "live-primary.json").read_text(encoding="utf-8"))["ip"], PEER_IP)
        self.assertEqual((local / "live-primary.ip").read_text(encoding="utf-8"), PEER_IP + "\n")
        self.assertEqual(resolved[:1], [PEER_INST])
        finish()
        self.assertEqual(errors, [])

    def test_a_backup_seen_first_does_not_replace_the_file_during_the_hold(self) -> None:
        # dns-sd -B lists every cached instance at start, in any order.
        # select_primary() ranks a lone backup as the winner, so when a
        # backup's Add was handled before the primary's resolve finished, the
        # hold ended there and {backup} replaced the file: the container saw
        # its primary leave for the 1-4 s the resolve took (R-elect review).
        root = self._root()
        local = root / "data" / "local"
        peers_file = local / "live-peers.json"
        peers_file.write_text(OLD_PEERS, encoding="utf-8")

        def resolve(inst, *_a, **_k):
            if inst == BACKUP_INST:
                return hd.PeerHub(**{**_primary_peer().__dict__, "instance": BACKUP_INST,
                                     "ip": "192.0.2.30", "role_byte": 0x04, "did": 100000002,
                                     "priority": (209, 0, 0)})
            time.sleep(1.0)  # the primary's resolve is the slow one
            return _primary_peer() if inst == PEER_INST else None

        states: list = []
        watching = threading.Event()

        def watch() -> None:
            last = None
            while not watching.is_set():
                try:
                    text = peers_file.read_text(encoding="utf-8")
                except OSError:
                    text = None
                if text != last:
                    states.append(None if text is None else sorted(p["instance"] for p in json.loads(text)["peers"]))
                    last = text
                time.sleep(0.01)

        w = threading.Thread(target=watch, daemon=True)
        w.start()
        self.addCleanup(w.join, 2.0)
        self.addCleanup(watching.set)
        th, finish, errors = self._run(root, self._dnssd(root, BACKUP_FIRST_DNSSD), 30.0, resolve)
        self.assertTrue(self._wait_for(lambda: (local / "live-primary.json").exists(), 8.0), states)
        time.sleep(0.3)
        watching.set()
        w.join(2.0)
        self.assertEqual(states[-1], sorted([BACKUP_INST, PEER_INST]), states)
        for state in states:
            self.assertIn(PEER_INST, state or [], states)
        finish()
        self.assertEqual(errors, [])

    def test_a_browse_event_without_a_winner_keeps_the_file_during_the_hold(self) -> None:
        # The only peer the first browse round yields is one select_primary()
        # must skip (it answers from this box's own address), so the set
        # changes but has no winner. Old code wrote that set at once, and with
        # it told the container the hub it follows had gone.
        root = self._root()
        local = root / "data" / "local"
        peers_file = local / "live-peers.json"
        peers_file.write_text(OLD_PEERS, encoding="utf-8")
        resolved: list[str] = []

        def resolve(inst, *_a, **_k):
            resolved.append(inst)
            return hd.PeerHub(**{**_primary_peer().__dict__, "ip": SELF_IP})

        th, finish, errors = self._run(root, self._dnssd(root, ADD_DNSSD), 30.0, resolve)
        self.assertTrue(self._wait_for(lambda: bool(resolved), 5.0), "the fake browse event never arrived")
        time.sleep(1.2)
        self.assertEqual(peers_file.read_text(encoding="utf-8"), OLD_PEERS)
        self.assertFalse((local / "live-primary.json").exists())
        finish()
        self.assertEqual(errors, [])

if __name__ == "__main__":
    unittest.main()
