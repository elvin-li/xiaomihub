"""Offline test for lan/ble_scanner.py log volume (P1b F13).

Runs the real `_scan_once()` with a fake `bleak` and a fake gateway on loopback,
on a fake clock: every asyncio.sleep() advances the clock by its argument and
returns at once. Nothing leaves 127.0.0.1 and no radio is touched.
"""
from __future__ import annotations

import asyncio
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ble_config  # noqa: E402
import ble_scanner as bs  # noqa: E402
import loglimit  # noqa: E402

NET_ID = bytes.fromhex("ff046958233db014")
_REAL_SLEEP = asyncio.sleep


class _Dev:
    address = "02:00:00:00:00:BB"
    name = "proxy-lamp"


class _Adv:
    rssi = -50
    local_name = "proxy-lamp"
    service_data = {bs.MESH_PROXY_SERVICE_UUID: b"\x00" + NET_ID}


class ProxyReconnectLogTests(unittest.TestCase):
    def _run_scanner(self, *, heal_at: float, stop_at: float) -> list[str]:
        lines: list[str] = []
        clock = [0.0]
        stop = threading.Event()
        state = {"fail": True}

        async def fake_sleep(delay, result=None):
            clock[0] += float(delay)
            if clock[0] >= heal_at:
                state["fail"] = False
            if clock[0] >= stop_at:
                stop.set()
            await _REAL_SLEEP(0.0005)
            return result

        class FakeScanner:
            def __init__(self, detection_callback):
                self.cb = detection_callback
                self.feeder = None

            async def __aenter__(self):
                async def feed():
                    while True:
                        self.cb(_Dev(), _Adv())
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
            mtu_size = 23

            def __init__(self, dev, disconnected_callback=None, timeout=0.0):
                pass

            async def __aenter__(self):
                if state["fail"]:
                    raise OSError("device unreachable")
                return self

            async def __aexit__(self, *exc):
                return False

            async def start_notify(self, *a):
                return None

            async def write_gatt_char(self, *a, **kw):
                return None

        gw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        gw.bind(("127.0.0.1", 0))
        gw.listen(2)
        gw.settimeout(20.0)
        served: list[socket.socket] = []

        def gateway() -> None:
            try:
                conn, _ = gw.accept()
            except OSError:
                return
            served.append(conn)
            line = b'{"op":"mesh_cfg","enabled":true,"reconnect_s":5,"network_id":"%s"}\n' % NET_ID.hex().encode()
            conn.sendall(line)
            conn.settimeout(0.2)
            while not stop.is_set():
                try:
                    if conn.recv(4096) == b"":
                        return
                except socket.timeout:
                    continue
                except OSError:
                    return

        gthread = threading.Thread(target=gateway, daemon=True)
        gthread.start()

        def fresh(_unused=None):
            return loglimit.RateLimitedLog(lines.append, burst=1, window=60.0, time_fn=lambda: clock[0])

        fake_bleak = mock.Mock(BleakClient=FakeClient, BleakScanner=FakeScanner)
        with tempfile.TemporaryDirectory() as td:
            env = {"XH_BLE_CONFIG_PATH": str(Path(td) / "ble-gateway.json"), "XH_DATA_DIR": td}
            with mock.patch.dict(os.environ, env), mock.patch.dict(sys.modules, {"bleak": fake_bleak}):
                ble_config.save_config({"enabled": True, "mesh_enabled": True})
                with mock.patch.object(bs.asyncio, "sleep", fake_sleep), mock.patch.object(bs, "log", lines.append), \
                        mock.patch.object(bs, "_scan_log", fresh(None)), \
                        mock.patch.object(bs, "_proxy_try_log", fresh(None), create=True), \
                        mock.patch.object(bs, "_proxy_end_log", fresh(None), create=True), \
                        mock.patch.object(bs, "_prov_try_log", fresh(None), create=True), \
                        mock.patch.object(bs, "_prov_end_log", fresh(None), create=True):
                    asyncio.run(asyncio.wait_for(bs._scan_once(stop, ("127.0.0.1", 9), gw.getsockname()), 60.0))
        stop.set()
        gw.close()
        for c in served:
            c.close()
        gthread.join(5.0)
        return lines

    def test_failing_proxy_logs_once_a_minute_and_reports_recovery(self) -> None:
        lines = self._run_scanner(heal_at=100.0, stop_at=130.0)
        ended = [x for x in lines if "GATT Proxy session ended" in x]
        trying = [x for x in lines if "connecting verified 0x1828" in x]
        # 100 fake seconds of retries every 5 s: one 'connecting' and one 'ended' line per try before the fix, one per window after.
        self.assertGreaterEqual(len(ended) + len(trying), 2, lines)
        self.assertLessEqual(len(ended), 3, lines)
        self.assertLessEqual(len(trying), 4, lines)
        self.assertTrue(any("device unreachable" in x for x in ended), lines)
        back = [x for x in lines if "GATT Proxy connected again after" in x]
        self.assertEqual(len(back), 1, lines)
        self.assertGreaterEqual(int(back[0].split("after ")[1].split()[0]), 4, "too few retries to prove anything")


if __name__ == "__main__":
    unittest.main()
