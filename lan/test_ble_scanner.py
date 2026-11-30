"""Offline unit tests for lan/ble_scanner.py."""
from __future__ import annotations

import json
import os
import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ble_scanner as bs  # noqa: E402


class BleScannerTests(unittest.TestCase):
    def test_extract_mibeacon_datagram_from_fe95_payload(self):
        mac_le = bytes.fromhex("AA0000000002")
        fctrl = (5 << 12) | 0x0010 | 0x0040
        raw = struct.pack("<HHB", fctrl, 2038, 12) + mac_le + b"\x0f\x00\x01\x01"
        item = bs.extract_mibeacon_datagram(
            {"0000fe95-0000-1000-8000-00805f9b34fb": raw},
            rssi=-63,
        )
        self.assertIsNotNone(item)
        assert item is not None
        mac, cnt, dgram = item
        self.assertEqual(mac, "02:00:00:00:00:AA")
        self.assertEqual(cnt, 12)
        obj = json.loads(dgram.decode("utf-8"))
        self.assertEqual(obj["p"], 2038)
        self.assertEqual(obj["r"], -63)
        self.assertEqual(obj["d"], raw.hex())

        # Non-Xiaomi service UUID ignored
        self.assertIsNone(bs.extract_mibeacon_datagram({"0000180f-0000-1000-8000-00805f9b34fb": raw}, -60))

    def test_deduplicator_suppresses_burst_and_allows_next_counter(self):
        dedup = bs.FrameDeduplicator(window_s=2.0)
        self.assertTrue(dedup.allow("02:00:00:00:00:AA", 1, now=10.0))
        self.assertFalse(dedup.allow("02:00:00:00:00:AA", 1, now=10.5))
        self.assertTrue(dedup.allow("02:00:00:00:00:AA", 2, now=10.6))
        self.assertTrue(dedup.allow("02:00:00:00:00:AA", 1, now=12.5))

    def test_mesh_proxy_service_data_match_and_best_picker(self):
        net_id = bytes.fromhex("ff046958233db014")
        raw_ok = b"\x00" + net_id
        raw_other = b"\x00" + b"\x22" * 8
        svc = bs.extract_mesh_proxy_service_data({"00001828-0000-1000-8000-00805f9b34fb": raw_ok})
        self.assertEqual(svc, raw_ok)
        self.assertTrue(bs.match_network_id(svc, net_id))
        self.assertFalse(bs.match_network_id(raw_other, net_id))

        proxies = {
            "weak": ("dev-weak", "lamp-far", -96, 100.0),
            "stale": ("dev-stale", "lamp-old", -50, 10.0),
            "mid": ("dev-mid", "yeelink-mid", -74, 100.0),
            "strong": ("dev-strong", "mi-plug-near", -62, 100.0),
        }
        picked = bs._pick_best_proxy(proxies, rssi_min=-85, name_filter="", now=105.0)
        self.assertIsNotNone(picked)
        assert picked is not None
        self.assertEqual(picked[0], "strong")

        picked_filt = bs._pick_best_proxy(proxies, rssi_min=-85, name_filter="yeelink", now=105.0)
        self.assertIsNotNone(picked_filt)
        assert picked_filt is not None
        self.assertEqual(picked_filt[0], "mid")

    def test_help_bad_arg_and_offline(self):
        self.assertEqual(bs.main(["--help"]), 0)
        self.assertEqual(bs.main(["--bogus"]), 2)
        with mock.patch.dict(os.environ, {"XH_BLE_GATEWAY_OFFLINE": "1"}, clear=False):
            self.assertEqual(bs.serve_forever(), 0)


if __name__ == "__main__":
    unittest.main()
