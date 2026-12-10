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

    def test_cb_service_data_filter_and_autorelease_loop(self):
        import asyncio as _aio

        seen: list[object] = []

        class _Mgr:
            def __init__(self):
                self.callbacks = {1: lambda p, a, r: seen.append((p, r))}

        class _Backend:
            def __init__(self):
                self._manager = _Mgr()

        class _Scanner:
            def __init__(self):
                self._backend = _Backend()

        sc = _Scanner()
        bs._install_cb_service_data_filter(sc)
        cb = sc._backend._manager.callbacks[1]
        cb("p0", {"kCBAdvDataLocalName": "watch"}, -60)
        self.assertEqual(seen, [])
        cb("p1", {"kCBAdvDataServiceData": {"FE95": b"\x00"}}, -55)
        self.assertEqual(seen, [("p1", -55)])

        if sys.platform == "darwin":
            try:
                from CoreBluetooth import CBUUID  # type: ignore[import-not-found]
                from Foundation import NSData, NSDictionary  # type: ignore[import-not-found]

                seen.clear()
                other_sd = NSDictionary.dictionaryWithObject_forKey_(
                    NSData.dataWithBytes_length_(b"\x01", 1),
                    CBUUID.UUIDWithString_("FD6F"),
                )
                cb("p2", NSDictionary.dictionaryWithObject_forKey_(other_sd, "kCBAdvDataServiceData"), -50)
                self.assertEqual(seen, [])
                mi_sd = NSDictionary.dictionaryWithObject_forKey_(
                    NSData.dataWithBytes_length_(b"\x10\x00\x96\x07\x01", 5),
                    CBUUID.UUIDWithString_("FE95"),
                )
                cb("p3", NSDictionary.dictionaryWithObject_forKey_(mi_sd, "kCBAdvDataServiceData"), -48)
                self.assertEqual(seen, [("p3", -48)])
            except ImportError:
                pass

        loop = _aio.new_event_loop()
        try:
            bs._install_macos_autorelease_loop(loop)
            loop.run_until_complete(_aio.sleep(0))
        finally:
            loop.close()

    def test_extract_network_pdus_and_wait_event_wake(self) -> None:
        import asyncio as _aio

        # Proxy PDU packing: SAR=00 (complete), SAR=01/11 (segmented), msg_type=0x00 (Network PDU >= 14B)
        pdu1 = bytes(range(1, 16))
        pdu2 = bytes(range(20, 36))
        chunks = [
            b"\x00" + pdu1,
            b"\x40" + pdu2[:8],
            b"\xC0" + pdu2[8:],
            b"\x02\xAA\xBB\xCC",  # non-network proxy configuration PDU ignored
        ]
        self.assertEqual(bs._extract_network_pdus_from_proxy_chunks(chunks), [pdu1, pdu2])

        async def _check_wake() -> None:
            ev = _aio.Event()
            loop = _aio.get_running_loop()
            loop.call_later(0.03, ev.set)
            t0 = loop.time()
            await bs._wait_event_or_sleep(ev, 5.0)
            self.assertLess(loop.time() - t0, 1.0)

        _aio.run(_check_wake())


if __name__ == "__main__":
    unittest.main()
