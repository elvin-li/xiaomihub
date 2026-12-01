"""Idle wake-ups and stop latency of the luci_shim and geek_ui HTTP loops.

socketserver.serve_forever(poll_interval) wakes every poll_interval seconds
for no reason except to see whether shutdown() was called. The supervisor
stops these servers inside deadlines (geek_ui.close() blocks its closer chain
until serve_forever returns; every worker thread is joined with 2 s), so the
interval is a trade: fewer wake-ups against a later stop. Both are asserted.
Loopback, ephemeral ports, temp dirs.
"""
from __future__ import annotations

import importlib.util
import json
import os
import selectors
import socket
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _sub in ("lan", "lib"):
    _p = str(ROOT / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

import geek_ui as gu  # noqa: E402

WINDOW_S = 2.2  # old 0.5 s loop: 5 select() calls; 1.0 s loop: 3
MAX_SELECTS = 3
STOP_BOUND_S = 1.5  # worst case must stay well inside the 2 s join deadline

_Base = getattr(selectors, "PollSelector", selectors.SelectSelector)


class CountingSelector(_Base):
    calls = 0

    def select(self, timeout=None):
        type(self).calls += 1
        return super().select(timeout)


def _load_shim(identity_dir: Path):
    os.environ["IDENTITY_DIR"] = str(identity_dir)
    os.environ.setdefault("XIAOMIHUB_ROOT", str(ROOT))
    spec = importlib.util.spec_from_file_location(
        "luci_shim_poll_idle_under_test", ROOT / "luci" / "luci_shim.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _wait_for(pred, limit=5.0):
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.01)
    return False


class HttpPollIdleTests(unittest.TestCase):
    def setUp(self):
        CountingSelector.calls = 0
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = mock.patch.object(socketserver, "_ServerSelector", CountingSelector)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _measure(self):
        self.assertTrue(_wait_for(lambda: CountingSelector.calls >= 1))
        base = CountingSelector.calls
        time.sleep(WINDOW_S)
        return CountingSelector.calls - base

    def test_luci_shim_idle_wakeups_and_stop_latency(self):
        ident = Path(self.tmp.name)
        (ident / "dinfo.json").write_text(json.dumps({
            "did": "1990000423", "model": "xiaomi.router.rd08",
            "mac": "02:00:00:00:04:23", "bound": False,
        }))
        (ident / "secrets.json").write_text("{}\n")
        old_env = os.environ.get("IDENTITY_DIR")
        self.addCleanup(
            lambda: os.environ.__setitem__("IDENTITY_DIR", old_env)
            if old_env is not None else os.environ.pop("IDENTITY_DIR", None)
        )
        mod = _load_shim(ident)
        with mock.patch.object(mod, "PORT", 0):
            t = threading.Thread(target=mod.main, args=([],), daemon=True)
            t.start()
            try:
                calls = self._measure()
            finally:
                t0 = time.monotonic()
                mod.close()
                t.join(10)
            latency = time.monotonic() - t0
        print(f"luci_shim: {calls} select() in {WINDOW_S}s, stop {latency:.2f}s")
        self.assertFalse(t.is_alive())
        self.assertLessEqual(calls, MAX_SELECTS)
        self.assertLess(latency, STOP_BOUND_S)

    def test_geek_ui_idle_wakeups_and_stop_latency(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        stop = threading.Event()
        with mock.patch.dict(os.environ, {"XH_DATA_DIR": self.tmp.name}):
            t = threading.Thread(
                target=gu.serve_forever,
                kwargs={"port": port, "bind_host": "127.0.0.1", "stop": stop},
                daemon=True,
            )
            t.start()
            try:
                calls = self._measure()
            finally:
                t0 = time.monotonic()
                stop.set()
                t.join(10)
            latency = time.monotonic() - t0
        print(f"geek_ui: {calls} select() in {WINDOW_S}s, stop {latency:.2f}s")
        self.assertFalse(t.is_alive())
        self.assertLessEqual(calls, MAX_SELECTS)
        self.assertLess(latency, STOP_BOUND_S)


if __name__ == "__main__":
    unittest.main()
