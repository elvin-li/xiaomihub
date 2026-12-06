"""Offline tests for lan/ble_scanner.py: bounded memory and idle behaviour of the scan loop (P4-hostd).

Runs the real `_scan_once()` with a fake `bleak` on a fake clock: every
asyncio.sleep() advances the clock by its argument and returns at once. The
fake scanner backend keeps `seen_devices` exactly as bleak's
`BaseBleakScanner.create_or_update_device()` does (one entry per address, never
dropped while scanning). Nothing leaves 127.0.0.1 and no radio is touched.
"""
from __future__ import annotations

import asyncio
import gc
import os
import random
import socket
import struct
import sys
import tempfile
import threading
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ble_config  # noqa: E402
import ble_scanner as bs  # noqa: E402

_REAL_SLEEP = asyncio.sleep


class _Dev:
    def __init__(self, address, name, details):
        self.address = address
        self.name = name
        self.details = details


class _Adv:
    def __init__(self, service_data, rssi):
        self.service_data = service_data
        self.rssi = rssi
        self.local_name = None
        # bleak's CoreBluetooth backend keeps the raw advertisement dict here
        self.platform_data = (object(), {"kCBAdvDataLocalName": "x" * 12, "kCBAdvDataTxPowerLevel": 7}, -60)


class _FakeBackend:
    """Same bookkeeping as bleak.backends.scanner.BaseBleakScanner."""

    def __init__(self):
        self.seen_devices = {}

    def create_or_update_device(self, key, address, name, details, adv):
        try:
            device, _ = self.seen_devices[key]
            device.name = name
        except KeyError:
            device = _Dev(address, name, details)
        self.seen_devices[key] = (device, adv)
        return device


def _fe95_frame(counter: int, mac_tail: int) -> bytes:
    # frame control 0x0010 = "MAC present", product id 0x0001, then the MAC in reverse order
    return struct.pack("<HHB", 0x0010, 0x0001, counter & 0xFF) + bytes([mac_tail & 0xFF, 2, 0, 0, 0, 0x7A])


def run_scan(*, per_tick: int, stop_at: float, with_seen: bool = True, tick_hook=None) -> dict:
    """Feed `per_tick` fresh random addresses per fake second; return what the scan loop did."""
    clock = [0.0]
    stop = threading.Event()
    rng = random.Random(7)
    out: dict = {"fed": 0, "fe95_fed": 0, "peak_seen": 0, "seen": None, "sleeps": []}
    holder: dict = {}

    async def fake_sleep(delay, result=None):
        clock[0] += float(delay)
        out["sleeps"].append(float(delay))
        if clock[0] >= stop_at:
            stop.set()
        await _REAL_SLEEP(0)
        return result

    class FakeScanner:
        def __init__(self, detection_callback):
            self.cb = detection_callback
            if with_seen:
                self._backend = _FakeBackend()
            self.feeder = None
            holder["scanner"] = self

        async def __aenter__(self):
            async def feed():
                while True:
                    for _i in range(per_tick):
                        key = "%032x" % rng.getrandbits(128)
                        sdata = {}
                        if out["fed"] % 20 == 0:
                            out["fe95_fed"] += 1
                            sdata = {bs.FE95_SERVICE_UUID: _fe95_frame(out["fe95_fed"], out["fe95_fed"] >> 8)}
                        adv = _Adv(sdata, -70)
                        if with_seen:
                            dev = self._backend.create_or_update_device(key, key[:17], None, object(), adv)
                        else:
                            dev = _Dev(key[:17], None, None)
                        self.cb(dev, adv)
                        out["fed"] += 1
                    if with_seen:
                        out["peak_seen"] = max(out["peak_seen"], len(self._backend.seen_devices))
                    if tick_hook is not None:
                        tick_hook(clock[0])
                    await asyncio.sleep(1.0)

            self.feeder = asyncio.create_task(feed())
            return self

        async def __aexit__(self, *exc):
            self.feeder.cancel()
            try:
                await self.feeder
            except asyncio.CancelledError:
                pass

    class FakeClient:
        def __init__(self, *a, **kw):
            raise AssertionError("no GATT client expected")

    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    rx.bind(("127.0.0.1", 0))
    rx.setblocking(False)
    fake_bleak = mock.Mock(BleakClient=FakeClient, BleakScanner=FakeScanner)
    status: list[dict] = []

    def record_status(**kw):
        status.append(dict(kw, at=clock[0]))

    try:
        with tempfile.TemporaryDirectory() as td:
            env = {"XH_BLE_CONFIG_PATH": str(Path(td) / "ble-gateway.json"), "XH_DATA_DIR": td}
            with mock.patch.dict(os.environ, env), mock.patch.dict(sys.modules, {"bleak": fake_bleak}):
                ble_config.save_config({"enabled": True, "mesh_enabled": False})
                with mock.patch.object(bs.asyncio, "sleep", fake_sleep), \
                        mock.patch.object(bs, "log", lambda m: None), \
                        mock.patch.object(bs, "_scan_log", lambda m: None), \
                        mock.patch.object(bs.ble_config, "write_scanner_status", record_status):
                    asyncio.run(asyncio.wait_for(bs._scan_once(stop, rx.getsockname(), ("127.0.0.1", 9)), 120.0))
        got = 0
        while True:
            try:
                rx.recv(4096)
                got += 1
            except BlockingIOError:
                break
        out["datagrams"] = got
    finally:
        rx.close()
    scanner = holder["scanner"]
    if with_seen:
        out["seen"] = len(scanner._backend.seen_devices)
    out["status"] = status
    return out


class SeenDevicesBoundTests(unittest.TestCase):
    def test_seen_devices_stay_bounded_while_scanning_forever(self) -> None:
        # 20000 never-repeating random addresses (both sleepers advance the fake clock, so 200 clock s = 100 ticks),
        # like neighbours' rotating phone addresses. The map may overshoot the cap by what arrives between two ticks.
        res = run_scan(per_tick=200, stop_at=200.0)
        self.assertGreaterEqual(res["fed"], 15000, res["fed"])
        self.assertLessEqual(res["peak_seen"], bs._SEEN_DEVICES_MAX + 2 * 200, res["peak_seen"])
        self.assertLessEqual(res["seen"], bs._SEEN_DEVICES_MAX + 2 * 200, res["seen"])

    def test_pruning_changes_nothing_that_is_forwarded(self) -> None:
        # Every 20th advert is a MiBeacon frame with its own MAC and counter: all of them must reach the UDP target.
        res = run_scan(per_tick=200, stop_at=40.0)
        self.assertGreater(res["fe95_fed"], 100)
        self.assertEqual(res["datagrams"], res["fe95_fed"])

    def test_missing_private_attribute_is_tolerated(self) -> None:
        res = run_scan(per_tick=50, stop_at=20.0, with_seen=False)
        self.assertGreater(res["datagrams"], 0)
        self.assertEqual(res["datagrams"], res["fe95_fed"])

    def test_trim_helper_ignores_foreign_shapes(self) -> None:
        class NoBackend:
            pass

        class OddBackend:
            seen_devices = ["not", "a", "dict"]

        self.assertEqual(bs._trim_seen_devices(NoBackend()), 0)
        odd = mock.Mock()
        odd._backend = OddBackend()
        self.assertEqual(bs._trim_seen_devices(odd), 0)
        small = mock.Mock()
        small._backend = _FakeBackend()
        small._backend.seen_devices.update({str(i): (i, i) for i in range(bs._SEEN_DEVICES_MAX)})
        self.assertEqual(bs._trim_seen_devices(small), 0)
        self.assertEqual(len(small._backend.seen_devices), bs._SEEN_DEVICES_MAX)
        small._backend.seen_devices["extra"] = (0, 0)
        self.assertEqual(bs._trim_seen_devices(small), bs._SEEN_DEVICES_MAX + 1)
        self.assertEqual(small._backend.seen_devices, {})


def measure_growth(per_tick: int, stop_at: float) -> dict:
    """Used by hand (scratch script) to put numbers on the report: entries and traced KiB after the run."""
    gc.collect()
    tracemalloc.start()
    base = tracemalloc.get_traced_memory()[0]
    holder: dict = {}

    def hook(_t):
        holder["peak"] = max(holder.get("peak", 0), tracemalloc.get_traced_memory()[0] - base)

    res = run_scan(per_tick=per_tick, stop_at=stop_at, tick_hook=hook)
    gc.collect()
    res["kib_after"] = (tracemalloc.get_traced_memory()[0] - base) / 1024.0
    res["kib_peak"] = holder.get("peak", 0) / 1024.0
    tracemalloc.stop()
    return res


if __name__ == "__main__":
    unittest.main()
