"""Offline unit tests for lan/mdns_common.py."""
from __future__ import annotations

import base64
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
for _p in (str(REPO / "lib"), str(REPO / "lan"), str(REPO)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import mdns_common as mc  # noqa: E402


def _make_profile(role_byte: int, did: int, mid: bytes, priority: tuple[int, int, int]) -> str:
    raw = bytearray(23)
    raw[0] = role_byte
    raw[5:9] = struct.pack(">I", did)
    raw[9:17] = mid
    raw[17:20] = bytes(priority)
    return base64.b64encode(bytes(raw)).decode("ascii")


class PeerHubTests(unittest.TestCase):
    def test_properties_and_to_json_dict(self):
        mid = bytes.fromhex("1122334455667788")
        prim = mc.PeerHub(
            instance="xiaomi-gateway-hub1-0001",
            host="hub1.local",
            ip="192.168.1.202",
            port=18883,
            role_byte=0x14,
            did=100000001,
            mid=mid,
            priority=(3, 4, 5),
            profile_b64="AAAA",
        )
        self.assertEqual(prim.priority_str, "3.4.5")
        self.assertEqual(prim.role_name, "primary")
        self.assertEqual(
            prim.to_json_dict(),
            {
                "ip": "192.168.1.202",
                "port": 18883,
                "did": 100000001,
                "priority": "3.4.5",
                "role": "primary",
                "role_byte": 0x14,
                "instance": "xiaomi-gateway-hub1-0001",
                "host": "hub1.local",
                "mid": "1122334455667788",
                "profile": "AAAA",
            },
        )
        backup = mc.PeerHub(
            instance="xiaomi-gateway-hub1-0002",
            host="hub2.local",
            ip="192.168.1.206",
            port=18883,
            role_byte=0x00,
            did=200000002,
            mid=mid,
            priority=(1, 0, 0),
        )
        self.assertEqual(backup.role_name, "backup")
        self.assertNotIn("profile", backup.to_json_dict())


class ProfileAndSelectionTests(unittest.TestCase):
    def test_parse_profile_blob_valid_and_invalid(self):
        mid = b"\xaa\xbb\xcc\xdd\xee\xff\x01\x02"
        blob = _make_profile(0x14, 100000001, mid, (2, 1, 9))
        self.assertEqual(mc.parse_profile_blob(f" {blob} "), (0x14, 100000001, mid, (2, 1, 9)))

        short = base64.b64encode(b"\x14" * 19).decode("ascii")
        for bad in ("", "   ", "not!base64", short, "A" * 129):
            with self.subTest(bad=bad):
                self.assertIsNone(mc.parse_profile_blob(bad))

    def test_select_primary_filters_and_ranks(self):
        mid = b"\x01\x02\x03\x04\x05\x06\x07\x09"
        other_mid = b"\x99" * 8
        peers = {
            "self-inst": mc.PeerHub("self-inst", "self.local", "192.168.1.206", 18883, 0x14, 999, mid, (9, 9, 9)),
            "same-ip": mc.PeerHub("same-ip", "s.local", "192.168.1.206", 18883, 0x14, 998, mid, (9, 9, 8)),
            "loopback": mc.PeerHub("loopback", "lo.local", "127.0.0.1", 18883, 0x14, 997, mid, (9, 9, 7)),
            "multicast": mc.PeerHub("multicast", "mc.local", "224.0.0.1", 18883, 0x14, 996, mid, (9, 9, 6)),
            "backup": mc.PeerHub("backup", "b.local", "192.168.1.10", 18883, 0x00, 995, mid, (9, 9, 5)),
            "other-fam": mc.PeerHub("other-fam", "o.local", "192.168.1.11", 18883, 0x14, 994, other_mid, (9, 9, 4)),
            "low-prio": mc.PeerHub("low-prio", "p1.local", "192.168.1.20", 18883, 0x14, 100, mid, (1, 0, 0)),
            "tie-lo-did": mc.PeerHub("tie-lo-did", "p2.local", "192.168.1.21", 18883, 0x14, 200, mid, (2, 0, 0)),
            "winner": mc.PeerHub("winner", "p3.local", "192.168.1.22", 18883, 0x14, 300, mid, (2, 0, 0)),
        }
        chosen = mc.select_primary(peers, mid, "SELF-INST", "192.168.1.206")
        self.assertIsNotNone(chosen)
        self.assertEqual(chosen.instance, "winner")
        self.assertIsNone(mc.select_primary({}, mid, "self-inst", "192.168.1.206"))


class FailoverGraceAndWriteTests(unittest.TestCase):
    def test_failover_grace_startup_and_empty_flush(self):
        fg = mc._FailoverGrace(grace_s=10.0, startup_s=5.0, now=100.0)
        self.assertTrue(fg.in_startup_hold(104.0))
        self.assertFalse(fg.startup_hold_expired(104.0))
        self.assertTrue(fg.startup_hold_expired(105.0))
        self.assertFalse(fg.in_startup_hold(105.0))

        fg2 = mc._FailoverGrace(grace_s=10.0, startup_s=5.0, now=100.0)
        fg2.note_winner()
        self.assertFalse(fg2.in_startup_hold(101.0))

        self.assertTrue(fg.should_flush_empty(200.0, had_winner=False))
        self.assertFalse(fg.should_flush_empty(201.0, had_winner=True))
        self.assertFalse(fg.should_flush_empty(210.9, had_winner=True))
        self.assertTrue(fg.should_flush_empty(211.0, had_winner=True))

        self.assertFalse(fg.should_flush_empty(220.0, had_winner=True))
        fg.reset()
        self.assertFalse(fg.should_flush_empty(225.0, had_winner=True))
        self.assertTrue(fg.should_flush_empty(235.0, had_winner=True))

    def test_write_live_peers_writes_sorted_json(self):
        mid = b"\x01\x02\x03\x04\x05\x06\x07\x08"
        peers = {
            "b-peer": mc.PeerHub("b-peer", "b.local", "192.168.1.20", 18883, 0x14, 2, mid, (1, 0, 2)),
            "a-peer": mc.PeerHub("a-peer", "a.local", "192.168.1.10", 18883, 0x00, 1, mid, (1, 0, 1)),
        }
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "data" / "local").mkdir(parents=True)
            mc.write_live_peers(root, peers)
            out_path = root / "data" / "local" / "live-peers.json"
            self.assertTrue(out_path.is_file())
            doc = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual([p["instance"] for p in doc["peers"]], ["a-peer", "b-peer"])


if __name__ == "__main__":
    unittest.main()
