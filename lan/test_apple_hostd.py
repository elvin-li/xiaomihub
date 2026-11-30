"""Unit tests for lan/apple_hostd.py."""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "lib", ROOT / "lan", ROOT / "ot", ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import apple_hostd as hd  # noqa: E402


class AppleHostdTests(unittest.TestCase):
    def test_help_and_bad_args(self):
        self.assertEqual(hd.main(["--help"]), 0)
        self.assertEqual(hd.main(["bogus"]), 2)

    def test_offline_env_refuses(self):
        with mock.patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            self.assertEqual(hd.main([]), 0)

    def test_parse_profile_blob_live_samples(self):
        # Sample primary hub (192.168.1.129): role 0x14, did 200000003, priority 209.0.0
        parsed = hd.parse_profile_blob("FAAAAAAL68IDAQIDBAUGBwjRAAAQAAI=")
        self.assertIsNotNone(parsed)
        role_byte, did, mid, prio = parsed
        self.assertEqual(role_byte, 0x14)
        self.assertEqual(did, 200000003)
        self.assertEqual(mid.hex(), "0102030405060708")
        self.assertEqual(prio, (209, 0, 0))

        # Spare RD08 backup (192.168.1.206): role 0x04, did 200000002, priority 160.0.0
        parsed2 = hd.parse_profile_blob("BAAAAAAL68ICAQIDBAUGBwigAAAQAAI=")
        self.assertIsNotNone(parsed2)
        self.assertEqual(parsed2[0], 0x04)
        self.assertEqual(parsed2[1], 200000002)
        self.assertEqual(parsed2[3], (160, 0, 0))

        self.assertIsNone(hd.parse_profile_blob("not-valid-base64!!!"))
        self.assertIsNone(hd.parse_profile_blob("AAAA"))

    def test_select_primary_auto_negotiation_ranking(self):
        mid_home = bytes.fromhex("0102030405060708")
        mid_other = bytes.fromhex("0011223344556677")

        p_self = hd.PeerHub("xiaomi-gateway-hub1-0002", "MiWiFi-RD08-0206.local.", "192.168.1.206", 18883, 0x14, 200000002, mid_home, (255, 0, 0))
        p_foreign = hd.PeerHub("xiaomi-gateway-hub1-9999", "Other.local.", "192.168.1.99", 18883, 0x14, 999999999, mid_other, (250, 0, 0))
        p_cap_bak = hd.PeerHub("xiaomi-gateway-hub1-0001", "XiaoQiang.local.", "192.168.1.202", 18883, 0x04, 100000001, mid_home, (192, 0, 0))
        p_cap_pri = hd.PeerHub("xiaomi-gateway-hub1-0001", "XiaoQiang.local.", "192.168.1.202", 18883, 0x14, 100000001, mid_home, (192, 0, 0))
        p_rp02_pri = hd.PeerHub("xiaomi-gateway-hub1-0003", "XiaoQiang.local.", "192.168.1.129", 18883, 0x14, 200000003, mid_home, (209, 0, 0))

        # 1. RP02 (same family, 0x14, 209.0.0) beats CAP (192.0.0), foreign (250.0.0), and self
        peers = {
            p_self.instance: p_self,
            p_foreign.instance: p_foreign,
            p_cap_pri.instance: p_cap_pri,
            p_rp02_pri.instance: p_rp02_pri,
        }
        winner = hd.select_primary(peers, mid_home, "xiaomi-gateway-hub1-0002", "192.168.1.206")
        self.assertEqual(winner, p_rp02_pri)

        # 2. If RP02 leaves (reboot/OTA), auto-fails over to CAP 202
        del peers[p_rp02_pri.instance]
        winner2 = hd.select_primary(peers, mid_home, "xiaomi-gateway-hub1-0002", "192.168.1.206")
        self.assertEqual(winner2, p_cap_pri)

        # 3. Same family 0x04 backup still beats foreign 0x14
        peers[p_cap_bak.instance] = p_cap_bak
        winner3 = hd.select_primary(peers, mid_home, "xiaomi-gateway-hub1-0002", "192.168.1.206")
        self.assertEqual(winner3, p_cap_bak)


if __name__ == "__main__":
    unittest.main()
