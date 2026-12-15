"""Offline tests for lan/ble_scanner.py: the Mesh tasks must not poll (P4-hostd).

The writer, reader, GATT-tx and provisioning loops used to wake once a second
(`wait_for(..., timeout=1.0)`) only to look at flags. They now block on their
queue and are cancelled on stop. These tests run the real `_scan_once()` in real
time with a fake `bleak` and a fake gateway on 127.0.0.1 and check that
  * far fewer loop timers are armed while the Mesh bridge is idle,
  * stop still finishes within the old bound,
  * every condition the old 1 s polls noticed (gateway link lost, BLE link lost,
    provisioning switched off) still ends the open GATT session promptly.
Nothing leaves 127.0.0.1 and no radio is touched.
"""
from __future__ import annotations

import asyncio
import os
import socket
import struct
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

import ble_config  # noqa: E402
import ble_scanner as bs  # noqa: E402

NET_ID = bytes.fromhex("ff046958233db014")
PROXY_ADDR = "02:00:00:00:00:BB"
PROV_ADDR = "02:00:00:00:00:CC"
PROV_MAC = "AA:BB:CC:DD:EE:01"


class _Dev:
    def __init__(self, address, name):
        self.address = address
        self.name = name


class _Adv:
    def __init__(self, service_data, rssi=-50):
        self.service_data = service_data
        self.rssi = rssi
        self.local_name = None


def _prov_frame() -> bytes:
    # frame control 0x0010 = "MAC present"; the MAC follows in reverse byte order
    mac = bytes(int(x, 16) for x in PROV_MAC.split(":"))[::-1]
    return struct.pack("<HHB", 0x0010, 0x0001, 7) + mac


def run_mesh(*, proxy: bool, prov: bool, action: str, window_s: float = 3.0) -> dict:
    """Run one scan with the Mesh bridge up; perform `action` once the wanted sessions are open.

    action: "idle" (count armed loop timers over `window_s`, then stop), "stop",
    "drop_gateway", "ble_disc_proxy", "ble_disc_prov", "prov_off".
    Returns timings in seconds; a missing key means the awaited event never came.
    """
    stop = threading.Event()
    out: dict = {"errors": []}
    opened = {PROXY_ADDR: threading.Event(), PROV_ADDR: threading.Event()}
    closed = {PROXY_ADDR: threading.Event(), PROV_ADDR: threading.Event()}
    disc_cb: dict = {}
    box: dict = {}
    timers: list[float] = []
    gw_up = threading.Event()
    drop_gw = threading.Event()
    done = threading.Event()

    class FakeClient:
        mtu_size = 23

        def __init__(self, dev, disconnected_callback=None, timeout=0.0):
            self.addr = dev.address
            disc_cb[self.addr] = (disconnected_callback, self)

        async def __aenter__(self):
            opened[self.addr].set()
            return self

        async def __aexit__(self, *exc):
            closed[self.addr].set()
            return False

        async def start_notify(self, *a):
            return None

        async def read_gatt_char(self, *a):
            return b"1.0"

        async def write_gatt_char(self, *a, **kw):
            return None

    class FakeScanner:
        def __init__(self, detection_callback):
            self.cb = detection_callback

        async def __aenter__(self):
            loop = asyncio.get_running_loop()
            box["loop"] = loop
            orig = loop.call_at  # call_later() and asyncio.timeout() / wait_for() all arm their timer through it

            def counting_call_at(*a, **kw):
                timers.append(time.monotonic())
                return orig(*a, **kw)

            loop.call_at = counting_call_at
            feeder = threading.Thread(target=self._feed, args=(loop,), daemon=True)
            self.feeder = feeder
            feeder.start()
            return self

        def _feed(self, loop):
            # adverts arrive from another thread, like CoreBluetooth's; call_soon_threadsafe arms no timer
            while not done.is_set():
                try:
                    if proxy:
                        loop.call_soon_threadsafe(
                            self.cb, _Dev(PROXY_ADDR, "proxy-lamp"), _Adv({bs.MESH_PROXY_SERVICE_UUID: b"\x00" + NET_ID})
                        )
                    if prov:
                        loop.call_soon_threadsafe(
                            self.cb, _Dev(PROV_ADDR, "new-plug"), _Adv({bs.FE95_SERVICE_UUID: _prov_frame()})
                        )
                except RuntimeError:
                    return
                done.wait(0.2)

        async def __aexit__(self, *exc):
            return False

    gw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    gw.bind(("127.0.0.1", 0))
    gw.listen(4)
    gw.settimeout(20.0)
    conns: list[socket.socket] = []

    def gateway() -> None:
        try:
            conn, _ = gw.accept()
        except OSError:
            return
        conns.append(conn)
        cfg_line = (
            b'{"op":"mesh_cfg","enabled":true,"prov_enabled":%s,"reconnect_s":5,"network_id":"%s"}\n'
            % (b"true" if prov else b"false", NET_ID.hex().encode())
        )
        conn.sendall(cfg_line)
        gw_up.set()
        if prov:
            time.sleep(0.6)  # let the FE95 advert reach the scan cache first
            conn.sendall(b'{"op":"prov_connect","mac":"%s"}\n' % PROV_MAC.encode())
        conn.settimeout(0.1)
        while not done.is_set():
            if drop_gw.is_set():
                conn.close()
                return
            try:
                if conn.recv(4096) == b"":
                    return
            except socket.timeout:
                continue
            except OSError:
                return

    def orchestrate() -> None:
        try:
            need = []
            if proxy:
                need.append(opened[PROXY_ADDR])
            if prov:
                need.append(opened[PROV_ADDR])
            if not gw_up.wait(20.0):
                out["errors"].append("gateway never connected")
                return
            for ev in need:
                if not ev.wait(20.0):
                    out["errors"].append("session never opened")
                    return
            time.sleep(0.5)  # settle
            t0 = time.monotonic()
            if action == "idle":
                n0 = len(timers)
                time.sleep(window_s)
                out["timers_per_s"] = (len(timers) - n0) / (time.monotonic() - t0)
                stop.set()
            elif action == "stop":
                out["t0"] = time.monotonic()
                stop.set()
            elif action == "drop_gateway":
                drop_gw.set()
                if closed[PROXY_ADDR].wait(8.0):
                    out["latency"] = time.monotonic() - t0
                stop.set()
            elif action in ("ble_disc_proxy", "ble_disc_prov"):
                addr = PROXY_ADDR if action == "ble_disc_proxy" else PROV_ADDR
                cb, client = disc_cb[addr]
                box["loop"].call_soon_threadsafe(cb, client)
                if closed[addr].wait(8.0):
                    out["latency"] = time.monotonic() - t0
                stop.set()
            elif action == "prov_off":
                ble_config.save_config({"enabled": True, "mesh_enabled": True, "mesh_prov_enabled": False})
                if closed[PROV_ADDR].wait(10.0):
                    out["latency"] = time.monotonic() - t0
                stop.set()
            else:
                raise AssertionError(action)
        except Exception as exc:  # noqa: BLE001
            out["errors"].append(repr(exc))
            stop.set()

    fake_bleak = mock.Mock(BleakClient=FakeClient, BleakScanner=FakeScanner)
    gthread = threading.Thread(target=gateway, daemon=True)
    othread = threading.Thread(target=orchestrate, daemon=True)
    try:
        with tempfile.TemporaryDirectory() as td:
            env = {"XH_BLE_CONFIG_PATH": str(Path(td) / "ble-gateway.json"), "XH_DATA_DIR": td}
            with mock.patch.dict(os.environ, env), mock.patch.dict(sys.modules, {"bleak": fake_bleak}):
                ble_config.save_config({"enabled": True, "mesh_enabled": True, "mesh_prov_enabled": prov})
                quiet = lambda m: None  # noqa: E731
                with mock.patch.object(bs, "log", quiet), mock.patch.object(bs, "_scan_log", quiet), \
                        mock.patch.object(bs, "_proxy_try_log", quiet), mock.patch.object(bs, "_proxy_end_log", quiet), \
                        mock.patch.object(bs, "_prov_try_log", quiet), mock.patch.object(bs, "_prov_end_log", quiet), \
                        mock.patch.object(bs.ble_config, "write_scanner_status", lambda **kw: None):
                    gthread.start()
                    othread.start()
                    asyncio.run(asyncio.wait_for(bs._scan_once(stop, ("127.0.0.1", 9), gw.getsockname()), 60.0))
                    t_end = time.monotonic()
        if "t0" in out:
            out["latency"] = t_end - out["t0"]
    finally:
        done.set()
        stop.set()
        gw.close()
        for c in conns:
            c.close()
        othread.join(15.0)
        gthread.join(5.0)
    return out


class MeshIdleTests(unittest.TestCase):
    def test_idle_bridge_arms_few_timers(self) -> None:
        # Gateway link up, no proxy in range: the writer, reader and provisioning loops used to arm
        # a 1 s timer each, every second (3 loops + the tick + the 2 s proxy retry = 4.5 timers/s). Now only the
        # scan tick (1/s) and the 2 s proxy retry (0.5/s) remain.
        res = run_mesh(proxy=False, prov=False, action="idle", window_s=4.0)
        self.assertEqual(res["errors"], [])
        self.assertLessEqual(res["timers_per_s"], 2.5, res)

    def test_stop_finishes_within_a_tick_with_sessions_open(self) -> None:
        res = run_mesh(proxy=True, prov=True, action="stop")
        self.assertEqual(res["errors"], [])
        self.assertLessEqual(res["latency"], 2.0, res)

    def test_lost_gateway_link_ends_the_proxy_session(self) -> None:
        res = run_mesh(proxy=True, prov=False, action="drop_gateway")
        self.assertEqual(res["errors"], [])
        self.assertLessEqual(res["latency"], 2.0, res)

    def test_lost_ble_link_ends_the_proxy_session(self) -> None:
        res = run_mesh(proxy=True, prov=False, action="ble_disc_proxy")
        self.assertEqual(res["errors"], [])
        self.assertLessEqual(res["latency"], 2.0, res)

    def test_lost_ble_link_ends_the_provisioning_session(self) -> None:
        res = run_mesh(proxy=False, prov=True, action="ble_disc_prov")
        self.assertEqual(res["errors"], [])
        self.assertLessEqual(res["latency"], 2.0, res)

    def test_switching_provisioning_off_ends_the_provisioning_session(self) -> None:
        # the scan loop re-reads the config every 2 s, then the session must end at once (it used to take up to 1 s more)
        res = run_mesh(proxy=False, prov=True, action="prov_off")
        self.assertEqual(res["errors"], [])
        self.assertLessEqual(res["latency"], 3.5, res)


class GetOrWakeTests(unittest.TestCase):
    def test_returns_item_or_none_without_losing_items(self) -> None:
        async def go():
            q: asyncio.Queue = asyncio.Queue()
            wake = asyncio.Event()
            q.put_nowait("a")
            first = await bs._get_or_wake(q, wake)
            asyncio.get_running_loop().call_later(0.01, wake.set)
            second = await bs._get_or_wake(q, wake)
            q.put_nowait("b")
            wake.set()
            third = await bs._get_or_wake(q, wake)  # wake is cleared on entry, the item wins
            return first, second, third, q.qsize()

        self.assertEqual(asyncio.run(go()), ("a", None, "b", 0))


class EspHomeWithoutBleakTests(unittest.TestCase):
    def test_serve_forever_runs_esphome_when_bleak_missing(self) -> None:
        stop = threading.Event()
        called = {"scan": 0}

        async def _fake_scan(_stop, _target, _mesh_target):
            called["scan"] += 1
            stop.set()

        with (
            mock.patch.object(bs.importlib.util, "find_spec", return_value=None),
            mock.patch.object(
                bs.ble_config,
                "load_config",
                return_value={
                    "enabled": True,
                    "mesh_enabled": False,
                    "local_ble_enabled": False,
                    "esphome_enabled": True,
                    "esphome_proxies": [{"host": "10.0.0.51", "port": 6053, "noise_psk": "", "name": "esp1"}],
                },
            ),
            mock.patch.object(bs.ble_config, "write_scanner_status"),
            mock.patch.object(bs, "_scan_once", side_effect=_fake_scan),
        ):
            self.assertEqual(bs.serve_forever(stop), 0)
        self.assertEqual(called["scan"], 1)


if __name__ == "__main__":
    unittest.main()
