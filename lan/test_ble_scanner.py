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

    def test_corebluetooth_uuid_mac_fallback_recovery_and_cleanup(self) -> None:
        import asyncio as _aio
        import socket
        import tempfile
        import threading
        import ble_config

        cb_uuid = "11112222-3333-4444-5555-666677778888"
        mac_le = bytes.fromhex("AA0000000002")
        # Frame 1: contains embedded MAC (fctrl bit 0x0010 set)
        f1 = struct.pack("<HHB", 0x0010, 2038, 1) + mac_le + b"\x0f\x00\x01\x01"
        # Frame 2: omits embedded MAC (fctrl bit 0x0010 clear), new counter=2
        f2 = struct.pack("<HHB", 0x0000, 2038, 2) + b"\x0f\x00\x01\x02"

        class _Dev:
            def __init__(self, address: str) -> None:
                self.address = address
                self.name = "mi-sensor"

        class _Adv:
            def __init__(self, raw: bytes) -> None:
                self.service_data = {bs.FE95_SERVICE_UUID: raw}
                self.rssi = -58
                self.local_name = "mi-sensor"

        class _FakeBackend:
            def __init__(self) -> None:
                self.seen_devices = {cb_uuid: ("dev", "adv")}

        holder: dict = {}

        class _FakeScanner:
            def __init__(self, detection_callback) -> None:
                self._cb = detection_callback
                self._backend = _FakeBackend()
                holder["scanner"] = self

            async def __aenter__(self):
                self._cb(_Dev(cb_uuid), _Adv(f1))
                self._cb(_Dev(cb_uuid), _Adv(f2))
                return self

            async def __aexit__(self, *_exc):
                return None

        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rx.bind(("127.0.0.1", 0))
        rx.setblocking(False)
        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tx.setblocking(False)
        stop = threading.Event()
        try:
            with tempfile.TemporaryDirectory() as td:
                env = {"XH_BLE_CONFIG_PATH": str(Path(td) / "ble-gateway.json"), "XH_DATA_DIR": td}
                with mock.patch.dict(os.environ, env):
                    ble_config.save_config({"enabled": True, "mesh_enabled": False})

                    async def _run_and_stop() -> None:
                        t = _aio.create_task(
                            bs._scan_once_with_sock(tx, stop, rx.getsockname(), ("127.0.0.1", 9), None, _FakeScanner)
                        )
                        await _aio.sleep(0.05)
                        stop.set()
                        await t

                    with mock.patch.object(bs, "log", lambda _m: None), mock.patch.object(bs, "_scan_log", lambda _m: None):
                        _aio.run(_run_and_stop())

            packets: list[bytes] = []
            while True:
                try:
                    packets.append(rx.recv(4096))
                except BlockingIOError:
                    break
            self.assertEqual(len(packets), 2)
            # Binary header: 0x95 0x01 <rssi:i8> <pdid:u16le> <mac:6B>
            expected_mac_bytes = bytes.fromhex("0200000000AA")
            self.assertEqual(packets[0][5:11], expected_mac_bytes)
            self.assertEqual(packets[1][5:11], expected_mac_bytes)
            self.assertEqual(holder["scanner"]._backend.seen_devices, {})
        finally:
            tx.close()
            rx.close()

    def test_cb_service_data_filter_fast_fe95_bypasses_bleak_callback(self) -> None:
        orig_seen: list[object] = []
        fast_seen: list[tuple[str, int, bytes]] = []

        class _ObjDict(dict):
            def objectForKey_(self, key):
                return self.get(key)

        class _Mgr:
            def __init__(self):
                self.callbacks = {1: lambda p, a, r: orig_seen.append((p, r))}

        class _Backend:
            def __init__(self):
                self._manager = _Mgr()
                self.seen_devices = {"k1": 1}

        class _Scanner:
            def __init__(self):
                self._backend = _Backend()

        class _Id:
            def UUIDString(self):
                return "AABBCCDD-0000-0000-0000-000000000001"

        class _Periph:
            def identifier(self):
                return _Id()

        def _fast(uuid_str: str, rssi_i: int, raw: bytes) -> bool:
            fast_seen.append((uuid_str, rssi_i, raw))
            return raw != b"\x00\x00"

        sc = _Scanner()
        with mock.patch.object(bs, "_cb_target_uuids", return_value=("FE95", "1828")), \
                mock.patch.object(bs, "_macos_autorelease_pool", return_value=None):
            bs._install_cb_service_data_filter(sc, fast_fe95=_fast)
        cb = sc._backend._manager.callbacks[1]

        # 1. Pure FE95 with embedded MAC bit 0x10 skips identifier() and _orig
        mac_frame = struct.pack("<HHB", 0x0010, 2038, 1) + b"\xAA\x00\x00\x00\x00\x02"
        cb(_Periph(), _ObjDict({"kCBAdvDataServiceData": _ObjDict({"FE95": mac_frame})}), -52)
        self.assertEqual(orig_seen, [])
        self.assertEqual(fast_seen, [("", -52, mac_frame)])

        # 2. FE95 without MAC extracts UUIDString() and still bypasses _orig
        fast_seen.clear()
        cb(_Periph(), _ObjDict({"kCBAdvDataServiceData": _ObjDict({"FE95": b"\x00\x01\x02"})}), -61)
        self.assertEqual(orig_seen, [])
        self.assertEqual(fast_seen, [("AABBCCDD-0000-0000-0000-000000000001", -61, b"\x00\x01\x02")])

        # 3. Provisioning opt-out (fast returns False) or 1828 delegates to _orig
        fast_seen.clear()
        cb(_Periph(), _ObjDict({"kCBAdvDataServiceData": _ObjDict({"FE95": b"\x00\x00"})}), -65)
        cb(_Periph(), _ObjDict({"kCBAdvDataServiceData": _ObjDict({"1828": b"\x00" * 9})}), -70)
        self.assertEqual(len(orig_seen), 2)

        # 4. _trim_seen_devices(force=True) clears even when below _SEEN_DEVICES_MAX
        self.assertEqual(bs._trim_seen_devices(sc, force=False), 0)
        self.assertEqual(bs._trim_seen_devices(sc, force=True), 1)
        self.assertEqual(sc._backend.seen_devices, {})

    def test_wake_gate_monotonic_sequence_and_get_or_wake_disable_guard(self) -> None:
        import asyncio as _aio
        import threading

        async def _check() -> None:
            gate = bs._AsyncWakeGate()
            seq0 = gate.snapshot()
            # Simulate wake occurring between snapshot and prepare_wait
            gate.set()
            self.assertFalse(gate.prepare_wait(seq0))
            seq1 = gate.snapshot()
            self.assertTrue(gate.prepare_wait(seq1))

            # Thread wake gate does not lose wakeup between snapshot and wait
            tgate = bs._ThreadWakeGate()
            tseq0 = tgate.snapshot()
            tgate.set()
            self.assertTrue(tgate.wait_if_unchanged(tseq0, 0.5))

            # _get_or_wake returns None immediately when disabled, without consuming queue item
            lock = threading.Lock()
            seq = [0]
            q: _aio.Queue[str] = _aio.Queue()
            ev = _aio.Event()
            q.put_nowait("stale")
            res_disabled = await bs._get_or_wake(
                q,
                ev,
                wake_lock=lock,
                get_seq=lambda: seq[0],
                should_wake=lambda: True,
            )
            self.assertIsNone(res_disabled)
            self.assertEqual(q.qsize(), 1)

            # Sequence bump between lock snapshot and wait does not block
            def _bump_on_read() -> int:
                seq[0] += 1
                return seq[0]

            empty_q: _aio.Queue[str] = _aio.Queue()
            res_bumped = await _aio.wait_for(
                bs._get_or_wake(empty_q, ev, wake_lock=lock, get_seq=_bump_on_read, should_wake=lambda: False),
                timeout=0.5,
            )
            self.assertIsNone(res_bumped)

        _aio.run(_check())


if __name__ == "__main__":
    unittest.main()
