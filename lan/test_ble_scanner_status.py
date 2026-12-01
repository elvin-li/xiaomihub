"""Offline tests for lan/ble_scanner.py: how often ble-scanner-status.json is rewritten (P4-hostd).

The scan loop used to rewrite the file every 30 s for as long as frames were
forwarded (the `frames_tx` counter changes the bytes every time). The counter now
moves on at most every 120 s; any other change is written at once. The loop runs
on a fake clock; nothing leaves 127.0.0.1 and no radio is touched.
"""
from __future__ import annotations

import asyncio
import os
import socket
import struct
import sys
import tempfile
import threading
import types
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
_REAL_REPLACE = os.replace


class _Dev:
    def __init__(self, address):
        self.address = address
        self.name = None


class _Adv:
    def __init__(self, service_data):
        self.service_data = service_data
        self.rssi = -60
        self.local_name = None


def _frame(counter: int) -> bytes:
    # frame control 0x0010 = "MAC present"; unique MAC per counter so the de-duplicator forwards every frame
    return struct.pack("<HHB", 0x0010, 0x0001, counter & 0xFF) + bytes([counter >> 8, 2, 0, 0, 0, 0x7A])


def run_scan(*, stop_at: float, hook=None, per_tick: int = 1, scan_log=None) -> dict:
    """`per_tick` MiBeacon frames per fake second for `stop_at` fake seconds; returns write counts.

    `scan_log` replaces the scanner's "forwarded N frames" logger (default: dropped).
    """
    clock = [0.0]
    stop = threading.Event()
    out: dict = {"replaces": [], "sent": 0}
    holder: dict = {}

    async def fake_sleep(delay, result=None):
        clock[0] += float(delay)
        if "cb" in holder:
            for _ in range(per_tick):
                out["sent"] += 1
                holder["cb"](_Dev("02:00:00:00:00:01"), _Adv({bs.FE95_SERVICE_UUID: _frame(out["sent"])}))
        if hook is not None:
            hook(clock[0], out)
        if clock[0] >= stop_at:
            stop.set()
        await _REAL_SLEEP(0)
        return result

    class FakeScanner:
        def __init__(self, detection_callback):
            holder["cb"] = detection_callback

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

    def counting_replace(src, dst, *a, **kw):
        if str(dst).endswith("ble-scanner-status.json"):
            out["replaces"].append(clock[0])
        return _REAL_REPLACE(src, dst, *a, **kw)

    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    rx.bind(("127.0.0.1", 0))
    fake_time = types.SimpleNamespace(monotonic=lambda: clock[0], time=lambda: clock[0])
    fake_bleak = mock.Mock(BleakClient=mock.Mock(), BleakScanner=FakeScanner)
    try:
        with tempfile.TemporaryDirectory() as td:
            env = {"XH_BLE_CONFIG_PATH": str(Path(td) / "ble-gateway.json"), "XH_DATA_DIR": td}
            with mock.patch.dict(os.environ, env), mock.patch.dict(sys.modules, {"bleak": fake_bleak}):
                ble_config.save_config({"enabled": True, "mesh_enabled": False})
                out["status_path"] = ble_config.scanner_status_path()
                with mock.patch.object(bs.asyncio, "sleep", fake_sleep), mock.patch.object(bs, "time", fake_time), \
                        mock.patch.object(bs, "log", lambda m: None), mock.patch.object(bs, "_scan_log", scan_log or (lambda m: None)), \
                        mock.patch.object(ble_config.os, "replace", counting_replace):
                    asyncio.run(asyncio.wait_for(bs._scan_once(stop, rx.getsockname(), ("127.0.0.1", 9)), 120.0))
                out["final"] = ble_config.read_status()
    finally:
        rx.close()
    return out


class StatusWriteRateTests(unittest.TestCase):
    def test_frames_only_changes_are_written_every_two_minutes(self) -> None:
        worst = {"stale": 0, "seen": 0}

        def hook(now, out):
            got = ble_config.read_status()["scanner_frames_tx"]
            self.assertGreaterEqual(got, worst["seen"], "frames_tx went backwards")
            worst["seen"] = got
            worst["stale"] = max(worst["stale"], out["sent"] - got)

        res = run_scan(stop_at=600.0, hook=hook)
        self.assertGreaterEqual(res["sent"], 590)
        # 600 s: 1 write at start + one every 120 s = 6 (it was 21, one every 30 s)
        self.assertLessEqual(len(res["replaces"]), 7, res["replaces"])
        self.assertGreaterEqual(len(res["replaces"]), 4, res["replaces"])
        # one frame per second, so the counter is never more than ~120 frames behind
        self.assertLessEqual(worst["stale"], 125, worst)
        self.assertTrue(res["final"]["scanner_active"])
        self.assertGreater(res["final"]["scanner_frames_tx"], 400)

    def test_deleted_status_file_comes_back_within_the_old_flush_interval(self) -> None:
        seen: dict = {}

        def hook(now, out):
            path = out["status_path"] if "status_path" in out else ble_config.scanner_status_path()
            if now == 305.0:
                os.unlink(path)
                seen["deleted"] = now
            elif "deleted" in seen and "back" not in seen and path.exists():
                seen["back"] = now

        res = run_scan(stop_at=400.0, hook=hook)
        self.assertIn("back", seen, res["replaces"])
        self.assertLessEqual(seen["back"] - seen["deleted"], bs._STATUS_FLUSH_S + 2.0, seen)


class StatusGateTests(unittest.TestCase):
    def test_first_call_writes_then_quiet_until_flush(self) -> None:
        g = bs._StatusGate()
        self.assertEqual(g.due(1000.0, 5, ("", False), True), 5)
        self.assertIsNone(g.due(1001.0, 6, ("", False)))
        self.assertIsNone(g.due(1029.0, 60, ("", False)))

    def test_flush_keeps_old_counter_until_two_minutes(self) -> None:
        g = bs._StatusGate()
        self.assertEqual(g.due(0.0, 5, ("", False), True), 5)
        self.assertEqual(g.due(30.0, 50, ("", False)), 5)
        self.assertEqual(g.due(60.0, 90, ("", False)), 5)
        self.assertEqual(g.due(90.0, 130, ("", False)), 5)
        self.assertEqual(g.due(120.0, 170, ("", False)), 170)
        self.assertIsNone(g.due(121.0, 171, ("", False)))
        self.assertEqual(g.due(150.0, 210, ("", False)), 170)

    def test_state_change_is_written_within_five_seconds_with_fresh_counter(self) -> None:
        g = bs._StatusGate()
        g.due(0.0, 5, ("", False), True)
        self.assertEqual(g.due(7.0, 9, ("", True)), 9)  # proxy connected, 7 s after the last write: at once
        self.assertIsNone(g.due(8.0, 10, ("", True)))
        self.assertIsNone(g.due(9.0, 12, ("OSError: x", False)))  # error text changed 2 s after a write: held
        self.assertEqual(g.due(12.0, 15, ("OSError: x", False)), 15)  # written 5 s after the last write
        self.assertEqual(g.due(13.0, 16, ("OSError: x", False), True), 16)  # dirty flag (mesh toggled): at once
        self.assertIsNone(g.due(14.0, 17, ("OSError: x", False)))

    def test_a_flapping_proxy_link_is_not_one_write_per_flip(self) -> None:
        # R-p4hostd Q3: the proxy link flipping on every scan-loop tick (1 s) for a
        # minute. Before the 5 s floor every flip was a file replacement (61).
        g = bs._StatusGate()
        writes = sum(
            g.due(float(t), t, ("", t % 2 == 1), t == 0) is not None for t in range(61)
        )
        self.assertLessEqual(writes, 13)
        self.assertGreaterEqual(writes, 12)  # still written every 5 s while it keeps changing


if __name__ == "__main__":
    unittest.main()
