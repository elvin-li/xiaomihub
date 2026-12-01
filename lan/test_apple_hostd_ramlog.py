"""apple_hostd keeps routine log lines in RAM and appends important ones to disk.

The ring is served on data/local/apple-hostd.log.sock. Everything runs against
a temporary root; no LAN, no real data/ directory.
"""
from __future__ import annotations

import io
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import apple_hostd as hd  # noqa: E402


def _ask(path: str, cmd: bytes) -> socket.socket:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect(path)
    try:
        s.sendall(cmd)
    except (BrokenPipeError, ConnectionResetError):
        pass
    return s


def _read_all(s: socket.socket) -> str:
    out = b""
    while True:
        try:
            chunk = s.recv(65536)
        except ConnectionResetError:
            chunk = b""
        if not chunk:
            return out.decode()
        out += chunk


class RamLogTests(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.td, True)
        self.root = Path(self.td)
        (self.root / "data" / "log").mkdir(parents=True)
        (self.root / "data" / "local").mkdir(parents=True)
        self.sock = str(self.root / "data" / "local" / "apple-hostd.log.sock")
        self.disk = self.root / "data" / "log" / "apple-hostd.log"
        self.old = (sys.stdout, sys.stderr)
        sys.stdout, sys.stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(hd.atexit, "register"):
            self.uninstall = hd._install_ramlog(self.root)
        self.assertIsNotNone(self.uninstall)
        self.addCleanup(self._restore)

    def _restore(self) -> None:
        self.uninstall()
        sys.stdout, sys.stderr = self.old

    def test_routine_lines_stay_in_ram_important_lines_reach_disk(self) -> None:
        hd.log("forwarded 100 MiBeacon frames -> 127.0.0.1:15433")
        hd.log("ignoring production heartbeat from this box (192.0.2.10)")
        hd.log("Mesh 2.0 connecting verified 0x1828 GATT Proxy (rssi=-60, candidates=1)")
        hd.log("evicted unreachable primary inst=hub ip=192.0.2.20:18883 did=100000001")
        hd.log("all LAN central hubs temporarily absent; holding failover for 12s grace window")
        hd.log("all LAN central hubs departed; awaiting local failover promotion")
        text = self.disk.read_text()
        self.assertEqual(
            [ln.split("] ", 1)[1].split(" ")[0] for ln in text.splitlines()],
            ["evicted", "all", "all"],
        )
        self.assertNotIn("MiBeacon", text)
        self.assertNotIn("heartbeat", text)
        s = _ask(self.sock, b"dump\n")
        self.addCleanup(s.close)
        dump = _read_all(s)
        self.assertEqual(len(dump.splitlines()), 6)
        self.assertIn("MiBeacon", dump)

    def test_socket_is_0600_and_dump_is_buffer_then_eof(self) -> None:
        self.assertEqual(stat.S_IMODE(os.stat(self.sock).st_mode), 0o600)
        hd.log("hello one")
        s = _ask(self.sock, b"dump\n")
        self.addCleanup(s.close)
        self.assertEqual(_read_all(s), "[apple-hostd] hello one\n")

    def test_follow_streams_new_lines(self) -> None:
        hd.log("before")
        s = _ask(self.sock, b"follow\n")
        self.addCleanup(s.close)
        want = "[apple-hostd] before\n[apple-hostd] after\n"
        hd.log("after")
        got = b""
        deadline = time.monotonic() + 5
        while len(got) < len(want) and time.monotonic() < deadline:
            got += s.recv(4096)
        self.assertEqual(got.decode(), want)

    def test_fifth_client_is_refused(self) -> None:
        for _ in range(4):
            s = _ask(self.sock, b"follow\n")
            self.addCleanup(s.close)
        time.sleep(0.3)
        fifth = _ask(self.sock, b"dump\n")
        self.addCleanup(fifth.close)
        self.assertEqual(_read_all(fifth), "")

    def test_a_client_that_never_reads_does_not_block_log(self) -> None:
        fat = "p" * 3000
        for _ in range(3990):
            sys.stderr.ring.add(fat + "\n")  # fills the ring, so the backlog overflows the socket buffer
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(s.close)
        s.connect(self.sock)
        s.sendall(b"follow\n")
        t0 = time.monotonic()
        for _ in range(300):
            hd.log(fat)
        self.assertLess(time.monotonic() - t0, 3.0)

    def test_socket_is_removed_at_uninstall(self) -> None:
        self.assertTrue(os.path.exists(self.sock))
        self.uninstall()
        self.assertFalse(os.path.exists(self.sock))
        self.uninstall = lambda: None  # already done; _restore must not repeat it


class RamLogProcessTests(unittest.TestCase):
    """The real script under the Mac's /usr/bin/python3 (3.9)."""

    PY = "/usr/bin/python3"

    def setUp(self) -> None:
        self.td = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.td, True)
        self.root = Path(self.td)
        (self.root / "data" / "log").mkdir(parents=True)
        (self.root / "data" / "local").mkdir(parents=True)

    def _run(self, *args: str, **env: str):
        full = {"PATH": "/usr/bin:/bin", "XIAOMIHUB_ROOT": str(self.root), "HOME": self.td}
        full.update(env)
        return subprocess.run(
            [self.PY, str(ROOT / "lan" / "apple_hostd.py"), *args],
            env=full, capture_output=True, text=True, timeout=60,
        )

    @unittest.skipUnless(os.path.exists(PY), "no /usr/bin/python3")
    def test_help_exits_zero_before_any_side_effect(self) -> None:
        for flag in ("-h", "--help"):
            r = self._run(flag)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("usage: apple_hostd.py", r.stdout)
            self.assertEqual(os.listdir(self.root / "data" / "local"), [])
            self.assertEqual(os.listdir(self.root / "data" / "log"), [])

    @unittest.skipUnless(os.path.exists(PY), "no /usr/bin/python3")
    def test_offline_run_logs_important_lines_to_disk_and_cleans_up(self) -> None:
        r = self._run(XH_OFFLINE="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        # stderr still gets every line (apple-up.sh points it at /dev/null).
        self.assertIn("offline mode is pinned", r.stderr)
        text = (self.root / "data" / "log" / "apple-hostd.log").read_text()
        self.assertIn("offline mode is pinned", text)
        self.assertEqual(os.listdir(self.root / "data" / "local"), [])  # socket removed at exit


if __name__ == "__main__":
    unittest.main()
