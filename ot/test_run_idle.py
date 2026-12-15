"""Offline idle-wake-up tests for ot/run.py _watch_proc.

The watcher used to wake every 0.5 s (``stop.wait(0.5)`` + ``proc.poll()``)
only to learn that nothing had happened. It now blocks in ``proc.wait()``.
Children are local ``python -c`` sleepers; nothing touches the network.
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]


def _load_run():
    spec = importlib.util.spec_from_file_location(
        "ot_run_idle_under_test", REPO / "ot" / "run.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class CountingEvent(threading.Event):
    """Event that counts how often a thread asks to wait on it."""

    def __init__(self):
        super().__init__()
        self.waits = 0

    def wait(self, timeout=None):
        self.waits += 1
        return super().wait(timeout)


class CountingPopen(subprocess.Popen):
    """Popen that counts poll() calls made by the watcher."""

    polls = 0

    def poll(self):
        type(self).polls += 1
        return super().poll()


def _sleeper(cls=subprocess.Popen):
    return cls(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


class WatchProcIdleTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_run()
        self.logs: list[str] = []
        patcher = patch.object(self.mod, "log", self.logs.append)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.procs: list[subprocess.Popen] = []
        self.addCleanup(self._reap)

    def _reap(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
            p.wait()

    def _start(self, proc, stop):
        self.procs.append(proc)
        t = threading.Thread(
            target=self.mod._watch_proc, args=(proc, stop, "miio_client"), daemon=True
        )
        t.start()
        return t

    def test_idle_watcher_does_not_wake(self):
        CountingPopen.polls = 0
        stop = CountingEvent()
        proc = _sleeper(CountingPopen)
        t = self._start(proc, stop)
        time.sleep(1.3)  # the old loop woke 2 times in this window
        self.assertTrue(t.is_alive())
        self.assertEqual(stop.waits, 0)
        self.assertLessEqual(CountingPopen.polls, 1)
        self.assertEqual(self.logs, [])

    def test_exit_is_noticed_at_once(self):
        stop = threading.Event()
        proc = _sleeper()
        t = self._start(proc, stop)
        time.sleep(0.05)  # the old loop only looked every 0.5 s
        t0 = time.monotonic()
        proc.kill()
        t.join(5)
        latency = time.monotonic() - t0
        self.assertFalse(t.is_alive())
        self.assertLess(latency, 0.2)
        self.assertEqual(len(self.logs), 1)
        self.assertTrue(self.logs[0].startswith("miio_client exited "), self.logs)

    def test_stop_path_releases_the_watcher(self):
        stop = threading.Event()
        proc = _sleeper()
        t = self._start(proc, stop)
        time.sleep(0.05)
        t0 = time.monotonic()
        stop.set()
        self.mod._stop_proc(proc)  # what both supervisors do on stop
        t.join(5)
        self.assertFalse(t.is_alive())
        self.assertLess(time.monotonic() - t0, 0.6)
        self.assertEqual(self.logs, [])  # a requested stop is not "exited"

    def test_stop_already_set_returns_without_waiting(self):
        stop = threading.Event()
        stop.set()
        proc = _sleeper()
        t = self._start(proc, stop)
        t.join(1)
        self.assertFalse(t.is_alive())
        self.assertEqual(self.logs, [])

    def test_child_already_gone(self):
        stop = threading.Event()
        proc = subprocess.Popen([sys.executable, "-c", "pass"])
        proc.wait()
        t = self._start(proc, stop)
        t.join(2)
        self.assertFalse(t.is_alive())
        self.assertEqual(len(self.logs), 1)


if __name__ == "__main__":
    unittest.main()
