"""Offline unit tests for lan/linux_mdns.py (pure-Python Linux mDNS negotiator)."""
from __future__ import annotations

import base64
import socket
import struct
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import linux_mdns  # noqa: E402


def _make_profile(role_byte: int, did: int, mid_hex: str, prio: tuple[int, int, int]) -> str:
    mid = bytes.fromhex(mid_hex)
    blob = bytes([role_byte, 0, 0, 0, 0]) + struct.pack(">I", did) + mid + bytes(prio) + b"\x00\x00\x00"
    return base64.b64encode(blob).decode("ascii")


def _make_central_announcement(
    inst: str,
    host: str,
    port: int,
    ip: str,
    profile_b64: str,
    ttl: int = 120,
) -> bytes:
    svc = linux_mdns.CENTRAL_SERVICE
    full_inst = f"{inst}.{svc}"
    ptr_rdata = linux_mdns.encode_name(full_inst)
    srv_rdata = struct.pack("!HHH", 0, 0, port) + linux_mdns.encode_name(host)
    txt_item = f"profile={profile_b64}".encode("ascii")
    txt_rdata = bytes([len(txt_item)]) + txt_item
    a_rdata = socket.inet_aton(ip)
    rrs = (
        linux_mdns._rr(svc, linux_mdns.TYPE_PTR, linux_mdns.CLASS_IN, ttl, ptr_rdata)
        + linux_mdns._rr(full_inst, linux_mdns.TYPE_SRV, linux_mdns.CLASS_FLUSH, ttl, srv_rdata)
        + linux_mdns._rr(full_inst, linux_mdns.TYPE_TXT, linux_mdns.CLASS_FLUSH, ttl, txt_rdata)
        + linux_mdns._rr(host, linux_mdns.TYPE_A, linux_mdns.CLASS_FLUSH, ttl, a_rdata)
    )
    return struct.pack("!HHHHHH", 0, 0x8400, 0, 4, 0, 0) + rrs


class LinuxMdnsWireTests(unittest.TestCase):
    def test_encode_decode_roundtrip_and_pointer_loop_guard(self):
        wire = linux_mdns.encode_name("_miot-central._tcp.local")
        name, end = linux_mdns.decode_name(wire, 0)
        self.assertEqual(name, "_miot-central._tcp.local")
        self.assertEqual(end, len(wire))

        # Malicious self-pointing compression loop must raise ValueError cleanly.
        loop_pkt = b"\x00" * 12 + b"\xc0\x0c"
        with self.assertRaises(ValueError):
            linux_mdns.decode_name(loop_pkt, 12)
        q, r = linux_mdns.parse_packet(loop_pkt)
        self.assertEqual(q, [])
        self.assertEqual(r, [])

    def test_miwifi_response_parses_cleanly(self):
        pkt = linux_mdns.build_miwifi_response("MiWiFi-RD08-0000", "192.0.2.50")
        questions, records = linux_mdns.parse_packet(pkt)
        self.assertEqual(questions, [])
        types = [rtype for _, rtype, _, _ in records]
        self.assertEqual(types, [linux_mdns.TYPE_PTR, linux_mdns.TYPE_SRV, linux_mdns.TYPE_TXT, linux_mdns.TYPE_A])
        a_recs = [socket.inet_ntoa(rdata) for name, rtype, _, rdata in records if rtype == linux_mdns.TYPE_A]
        self.assertEqual(a_recs, ["192.0.2.50"])

    def test_negotiator_selects_same_family_primary_over_backup_and_ignores_self(self):
        mid = "0102030405060708"
        state = linux_mdns.NegotiatorState(
            own_mid=bytes.fromhex(mid),
            own_inst="xiaomi-gateway-hub1-0001",
            self_ip="192.0.2.50",
        )
        # Backup hub announcement
        p_backup = _make_central_announcement(
            "xiaomi-gateway-hub1-0002",
            "XiaoQiang-b.local",
            18883,
            "192.0.2.20",
            _make_profile(0x04, 200000002, mid, (192, 0, 0)),
        )
        # Primary hub announcement (higher role 0x14 + priority 209)
        p_primary = _make_central_announcement(
            "xiaomi-gateway-hub1-0003",
            "XiaoQiang.local",
            18883,
            "192.0.2.10",
            _make_profile(0x14, 200000003, mid, (209, 0, 0)),
        )
        # Self announcement (must be ignored)
        p_self = _make_central_announcement(
            "xiaomi-gateway-hub1-0001",
            "MiWiFi-RD08-0000.local",
            18883,
            "192.0.2.50",
            _make_profile(0x14, 200000001, mid, (255, 0, 0)),
        )
        for pkt in (p_backup, p_self, p_primary):
            _, recs = linux_mdns.parse_packet(pkt)
            state.ingest_records(recs, now=100.0)

        chosen = state.select_primary()
        self.assertIsNotNone(chosen)
        assert chosen is not None
        self.assertEqual(chosen.ip, "192.0.2.10")
        self.assertEqual(chosen.did, 200000003)
        self.assertEqual(chosen.role_name, "primary")

    def test_ttl_zero_goodbye_evicts_peer_and_leaves_no_primary(self):
        mid = "0102030405060708"
        state = linux_mdns.NegotiatorState(
            own_mid=bytes.fromhex(mid),
            own_inst="xiaomi-gateway-hub1-0001",
            self_ip="192.0.2.50",
        )
        for inst, ip, did, role, prio in (
            ("xiaomi-gateway-hub1-0002", "192.0.2.20", 200000002, 0x04, (192, 0, 0)),
            ("xiaomi-gateway-hub1-0003", "192.0.2.10", 200000003, 0x14, (209, 0, 0)),
        ):
            _, recs = linux_mdns.parse_packet(
                _make_central_announcement(inst, f"h-{did}.local", 18883, ip, _make_profile(role, did, mid, prio))
            )
            state.ingest_records(recs, now=100.0)
        self.assertEqual(state.select_primary().ip, "192.0.2.10")

        # Goodbye packet for primary
        _, goodbye = linux_mdns.parse_packet(
            _make_central_announcement(
                "xiaomi-gateway-hub1-0003",
                "h-200000003.local",
                18883,
                "192.0.2.10",
                _make_profile(0x14, 200000003, mid, (209, 0, 0)),
                ttl=0,
            )
        )
        state.ingest_records(goodbye, now=105.0)
        # The backup stays a peer, but a backup is never the negotiated
        # primary: the vendor follows only same-family 0x14 hubs.
        self.assertIsNone(state.select_primary())
        self.assertEqual([p.ip for p in state.peers().values()], ["192.0.2.20"])

    def test_shared_xiaoqiang_hostname_uses_sender_src_ip(self):
        mid = "0102030405060708"
        state = linux_mdns.NegotiatorState(
            own_mid=bytes.fromhex(mid),
            own_inst="xiaomi-gateway-hub1-0001",
            self_ip="192.0.2.50",
        )
        _, recs_a = linux_mdns.parse_packet(
            _make_central_announcement(
                "xiaomi-gateway-hub1-0003",
                "XiaoQiang.local",
                18883,
                "192.0.2.10",
                _make_profile(0x14, 200000003, mid, (209, 0, 0)),
            )
        )
        _, recs_b = linux_mdns.parse_packet(
            _make_central_announcement(
                "xiaomi-gateway-hub1-0002",
                "XiaoQiang.local",
                18883,
                "192.0.2.20",
                _make_profile(0x14, 200000002, mid, (192, 0, 0)),
            )
        )
        state.ingest_records(recs_a, now=100.0, src_ip="192.0.2.10")
        state.ingest_records(recs_b, now=101.0, src_ip="192.0.2.20")
        peers = state.peers()
        self.assertEqual(peers["xiaomi-gateway-hub1-0003"].ip, "192.0.2.10")
        self.assertEqual(peers["xiaomi-gateway-hub1-0002"].ip, "192.0.2.20")

    def test_help_and_bad_arg(self):
        self.assertEqual(linux_mdns.main(["--help"]), 0)
        self.assertEqual(linux_mdns.main(["--bogus"]), 2)



class LivenessReconfirmTests(unittest.TestCase):
    """A failed TCP check reconfirms over mDNS (RFC 6762 10.4); it never evicts by itself."""

    INST = "xiaomi-gateway-hub1-0003"
    MID = "0102030405060708"

    def _state(self, now: float) -> "linux_mdns.NegotiatorState":
        state = linux_mdns.NegotiatorState(own_mid=bytes.fromhex(self.MID), own_inst="own-inst", self_ip="192.0.2.50")
        self._announce(state, now)
        return state

    def _announce(self, state, now: float) -> None:
        _, recs = linux_mdns.parse_packet(
            _make_central_announcement(self.INST, "h-3.local", 18883, "192.0.2.10",
                                       _make_profile(0x14, 200000003, self.MID, (209, 0, 0)))
        )
        state.ingest_records(recs, now=now)

    def test_a_peer_that_answers_the_reconfirmation_stays(self) -> None:
        state = self._state(100.0)
        tracker = linux_mdns.LivenessTracker()
        sent: list = []
        probe = lambda ip, port: False  # noqa: E731
        with unittest.mock.patch.object(linux_mdns, "log", lambda _m: None):
            tracker.check(state, 100.0, probe, lambda q, t: sent.append((q, t)))
            self.assertEqual(sent, [], "one failure is not enough")
            tracker.check(state, 108.0, probe, lambda q, t: sent.append((q, t)))
            self.assertEqual(sent, [(f"{self.INST}.{linux_mdns.CENTRAL_SERVICE}", linux_mdns.TYPE_SRV),
                                    (linux_mdns.CENTRAL_SERVICE, linux_mdns.TYPE_PTR)])
            self.assertFalse(tracker.expire(state, 109.0, lambda q, t: sent.append((q, t))))
            self._announce(state, 110.0)  # the hub answers
            self.assertFalse(tracker.expire(state, 111.0, lambda q, t: sent.append((q, t))))
            self.assertEqual(tracker.pending, {})
            self.assertIn(self.INST, state.peers())
            # Still failing: not reconfirmed again before the repeat interval.
            n = len(sent)
            tracker.check(state, 116.0, probe, lambda q, t: sent.append((q, t)))
            tracker.check(state, 124.0, probe, lambda q, t: sent.append((q, t)))
            self.assertEqual(len(sent), n)
            self.assertIn(self.INST, state.peers())

    def test_a_peer_that_does_not_answer_is_flushed_after_ten_seconds(self) -> None:
        state = self._state(100.0)
        tracker = linux_mdns.LivenessTracker()
        sent: list = []
        probe = lambda ip, port: False  # noqa: E731
        with unittest.mock.patch.object(linux_mdns, "log", lambda _m: None):
            tracker.check(state, 100.0, probe, lambda q, t: sent.append(t))
            tracker.check(state, 108.0, probe, lambda q, t: sent.append(t))
            self.assertEqual(len(sent), 2)
            self.assertFalse(tracker.expire(state, 111.5, lambda q, t: sent.append(t)))
            self.assertEqual(len(sent), 4, "queried again after 3 s")
            self.assertFalse(tracker.expire(state, 117.9, lambda q, t: sent.append(t)))
            self.assertIn(self.INST, state.peers())
            self.assertTrue(tracker.expire(state, 118.0, lambda q, t: sent.append(t)))
            self.assertEqual(state.peers(), {})
            self.assertEqual(tracker.pending, {})

    def test_a_flapping_path_is_reconfirmed_once_per_repeat_interval(self) -> None:
        # R-elect-b fix B: fail, fail, ok repeated must not restart the floor.
        tracker = linux_mdns.LivenessTracker()
        sent: list = []
        state = self._state(100.0)
        with unittest.mock.patch.object(linux_mdns, "log", lambda _m: None):
            ts = 100.0
            for _cycle in range(10):
                for ok in (False, False, True):
                    self._announce(state, ts)  # it answers mDNS throughout
                    tracker.check(state, ts, lambda ip, port, ok=ok: ok, lambda q, t: sent.append(t))
                    tracker.expire(state, ts + 0.5, lambda q, t: sent.append(t))
                    ts += 8.0
        self.assertLess(ts - 100.0, 300.0)
        self.assertEqual(len(sent), 2, sent)  # one SRV + PTR pair
        self.assertIn(self.INST, state.peers())

    def test_a_reachable_primary_is_never_queried(self) -> None:
        state = self._state(100.0)
        tracker = linux_mdns.LivenessTracker()
        sent: list = []
        for ts in (100.0, 108.0, 116.0):
            tracker.check(state, ts, lambda ip, port: True, lambda q, t: sent.append(t))
        self.assertEqual(sent, [])
        self.assertEqual(tracker.fail_counts, {})

    def test_pending_async_probe_does_not_clear_failure_count(self) -> None:
        state = self._state(100.0)
        tracker = linux_mdns.LivenessTracker()
        sent: list[tuple[str, int]] = []
        with unittest.mock.patch.object(linux_mdns, "log", lambda _m: None):
            # Round 1: connect_ex returns EINPROGRESS -> probe returns None (pending), then fails at 102.5s
            tracker.check(state, 100.0, lambda _ip, _p: None, lambda q, t: sent.append((q, t)))
            self.assertEqual(tracker.fail_counts, {})
            tracker.check(
                state, 102.5, lambda _ip, _p: False, lambda q, t: sent.append((q, t)),
                only_addrs={("192.0.2.10", 18883)},
            )
            self.assertEqual(tracker.fail_counts.get(self.INST), 1)
            self.assertEqual(sent, [])

            # Round 2: next periodic check starts async connect (returns None) — MUST NOT wipe fail_counts=1!
            tracker.check(state, 108.0, lambda _ip, _p: None, lambda q, t: sent.append((q, t)))
            self.assertEqual(tracker.fail_counts.get(self.INST), 1)
            tracker.check(
                state, 110.5, lambda _ip, _p: False, lambda q, t: sent.append((q, t)),
                only_addrs={("192.0.2.10", 18883)},
            )
            self.assertEqual(tracker.fail_counts.get(self.INST), 2)
            self.assertEqual(
                sent,
                [
                    (f"{self.INST}.{linux_mdns.CENTRAL_SERVICE}", linux_mdns.TYPE_SRV),
                    (linux_mdns.CENTRAL_SERVICE, linux_mdns.TYPE_PTR),
                ],
            )


class MdnsWireAndFamilyMidTests(unittest.TestCase):
    def test_encode_name_clamps_multibyte_utf8_safely(self) -> None:
        from wire import mdns as mdns_wire

        long_lbl = "测" * 30  # 90 UTF-8 bytes
        wire = mdns_wire.encode_name(f"{long_lbl}.local")
        llen = wire[0]
        self.assertLessEqual(llen, 63)
        # Strict UTF-8 decode must succeed without splitting a 3-byte codepoint.
        self.assertEqual(wire[1 : 1 + llen].decode("utf-8", "strict"), "测" * (llen // 3))

    def test_learn_family_mid_adopts_prod_primary_mid_for_negotiation(self) -> None:
        prod_mid = bytes.fromhex("a1a2a3a4a5a6a7a8")
        placeholder_mid = linux_mdns.mdns_common._PLACEHOLDER_PROFILE_MID
        non_placeholder_mid = bytes.fromhex("b1b2b3b4b5b6b7b8")
        state = linux_mdns.NegotiatorState(
            own_mid=placeholder_mid,
            own_inst="xiaomi-gateway-hub1-0002",
            self_ip="192.0.2.50",
        )
        _, recs = linux_mdns.parse_packet(
            _make_central_announcement(
                "xiaomi-gateway-hub1-0001",
                "h-prod.local",
                18883,
                "192.0.2.10",
                _make_profile(0x14, 100000001, prod_mid.hex(), (209, 0, 0)),
            )
        )
        state.ingest_records(recs, now=10.0)
        # Learns from unconfigured placeholder when prod_host matches
        learned = linux_mdns.apple_hostd.learn_family_mid(
            state.peers(), placeholder_mid, 100000001, prod_host="192.0.2.10"
        )
        self.assertEqual(learned, prod_mid)
        # Never overwrites a configured non-placeholder family_mid from unverified mDNS
        kept = linux_mdns.apple_hostd.learn_family_mid(
            state.peers(), non_placeholder_mid, 100000001, prod_host="192.0.2.10"
        )
        self.assertEqual(kept, non_placeholder_mid)
        primary = linux_mdns.apple_hostd.select_primary(
            state.peers(), learned, "xiaomi-gateway-hub1-0002", "192.0.2.50"
        )
        self.assertIsNotNone(primary)
        assert primary is not None
        self.assertEqual(primary.did, 100000001)

    def test_failover_grace_and_write_negotiated_prod_host(self) -> None:
        grace = linux_mdns.apple_hostd._FailoverGrace(grace_s=12.0, startup_s=30.0, now=100.0)
        self.assertTrue(grace.in_startup_hold(110.0))
        grace.note_winner()
        self.assertFalse(grace.in_startup_hold(110.0))
        self.assertFalse(grace.should_flush_empty(120.0, had_winner=True))
        self.assertTrue(grace.should_flush_empty(133.0, had_winner=True))

        peer_other = linux_mdns.apple_hostd.PeerHub(
            instance="other-hub",
            host="other.local",
            ip="192.0.2.20",
            port=18883,
            role_byte=0x14,
            did=200000003,
            mid=b"\x01" * 8,
            priority=(209, 0, 0),
        )
        peer_prod = linux_mdns.apple_hostd.PeerHub(
            instance="prod-hub",
            host="prod.local",
            ip="192.0.2.10",
            port=18883,
            role_byte=0x14,
            did=100000001,
            mid=b"\x01" * 8,
            priority=(209, 0, 0),
        )
        seen_calls: list[str] = []
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "data" / "local").mkdir(parents=True, exist_ok=True)
            with unittest.mock.patch.object(
                linux_mdns.mdns_advertise,
                "_write_production_seen",
                side_effect=lambda ip: seen_calls.append(ip),
            ):
                linux_mdns._write_negotiated(root, peer_other, "192.0.2.10")
                self.assertEqual(seen_calls, [])
                linux_mdns._write_negotiated(root, peer_prod, "192.0.2.10")
                self.assertEqual(seen_calls, ["192.0.2.10"])

    def test_profile_mid_ignores_placeholder_and_unset(self):
        with unittest.mock.patch.object(linux_mdns.mdns_common.hubconf, "get", return_value=""):
            self.assertEqual(linux_mdns.mdns_common.profile_mid(), b"")
        with unittest.mock.patch.object(
            linux_mdns.mdns_common.hubconf, "get", return_value="0102030405060708"
        ):
            self.assertEqual(linux_mdns.mdns_common.profile_mid(), b"")
        with unittest.mock.patch.object(
            linux_mdns.mdns_common.hubconf, "get", return_value="a1b2c3d4e5f60708"
        ):
            self.assertEqual(
                linux_mdns.mdns_common.profile_mid(),
                bytes.fromhex("a1b2c3d4e5f60708"),
            )

    def test_negotiator_normalizes_case_and_prefers_type_a_over_repeater_src(self):
        mid_hex = "aabbccddeeff0011"
        mid = bytes.fromhex(mid_hex)
        prof = _make_profile(0x14, 100000001, mid_hex, (192, 0, 0))
        state = linux_mdns.NegotiatorState(
            own_mid=mid, own_inst="XIAOMI-GATEWAY-HUB1-0002", self_ip="192.168.1.206"
        )
        pkt = _make_central_announcement(
            "XIAOMI-GATEWAY-HUB1-0001",
            "MiHub-0001.local",
            18883,
            "192.168.1.202",
            prof,
        )
        # mDNS repeater delivers the packet from 192.168.1.1; unique TYPE_A IP must win.
        _, recs = linux_mdns.parse_packet(pkt)
        state.ingest_records(recs, now=10.0, src_ip="192.168.1.1")
        peers = state.peers()
        self.assertIn("xiaomi-gateway-hub1-0001", peers)
        self.assertEqual(peers["xiaomi-gateway-hub1-0001"].ip, "192.168.1.202")
        self.assertTrue(state.heard_since("XIAOMI-GATEWAY-HUB1-0001", 9.0))
        primary = linux_mdns.mdns_common.select_primary(
            peers, mid, "xiaomi-gateway-hub1-0002", "192.168.1.206"
        )
        self.assertIsNotNone(primary)
        self.assertEqual(primary.ip, "192.168.1.202")

    def test_ttl_is_capped_and_spoofed_prod_did_and_family_mid_are_rejected(self):
        mid = bytes.fromhex("aabbccddeeff0011")
        other_mid = bytes.fromhex("1122334455667788")
        state = linux_mdns.NegotiatorState(own_mid=mid, own_inst="xiaomi-gateway-hub1-0002", self_ip="192.168.1.206")
        pkt = _make_central_announcement(
            "xiaomi-gateway-hub1-0001",
            "MiHub-0001.local",
            18883,
            "192.168.1.99",
            _make_profile(0x14, 100000001, "aabbccddeeff0011", (255, 0, 0)),
            ttl=999999,
        )
        _, recs = linux_mdns.parse_packet(pkt)
        state.ingest_records(recs, now=10.0, src_ip="192.168.1.99")
        # TTL must be capped at _MAX_MDNS_TTL_S (300s)
        srv_exp = state._srv["xiaomi-gateway-hub1-0001"][2]
        self.assertLessEqual(srv_exp, 10.0 + linux_mdns._MAX_MDNS_TTL_S)
        peers = state.peers()
        # Spoofed prod_did from non-prod_host must not be selected as primary
        self.assertIsNone(
            linux_mdns.mdns_common.select_primary(
                peers,
                mid,
                "xiaomi-gateway-hub1-0002",
                "192.168.1.206",
                prod_did=100000001,
                prod_host="192.168.1.202",
            )
        )
        # Non-placeholder family_mid must never be overwritten from unverified mDNS
        spoofed = dict(peers)
        spoofed["xiaomi-gateway-hub1-0001"] = linux_mdns.mdns_common.PeerHub(
            instance="xiaomi-gateway-hub1-0001",
            host="evil.local",
            ip="192.168.1.99",
            port=18883,
            role_byte=0x14,
            did=100000001,
            mid=other_mid,
            priority=(255, 0, 0),
        )
        self.assertEqual(
            linux_mdns.mdns_common.learn_family_mid(spoofed, mid, 100000001, prod_host="192.168.1.202"),
            mid,
        )


if __name__ == "__main__":
    unittest.main()
