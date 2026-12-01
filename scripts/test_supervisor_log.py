"""apple-supervisor.log stays bounded: newest ~1 MiB in the file, one .1 copy (C4)."""
from __future__ import annotations

import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "scripts", ROOT / "lib", ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import subprocess  # noqa: E402

import supervisor as core_sup  # noqa: E402

CAP = 1024 * 1024


def _lines(first: int, n: int) -> bytes:
    return b"".join(b"[supervisor] line %08d xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n" % i for i in range(first, first + n))


class StderrLogCapTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.path = os.path.join(self._td.name, "apple-supervisor.log")

    def _open_append(self) -> int:
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        self.addCleanup(lambda: os.close(fd) if _open(fd) else None)
        return fd

    def test_oversized_log_is_cut_to_its_newest_megabyte_at_start(self) -> None:
        data = _lines(0, 90_000)  # ~5 MiB, the way a crash loop leaves it
        Path(self.path).write_bytes(data)
        fd = self._open_append()
        cap = core_sup.StderrLogCap(self.path, CAP, fd)
        self.assertTrue(cap.trim_at_start())
        kept = Path(self.path + ".1").read_bytes()
        self.assertLessEqual(len(kept), CAP)
        self.assertGreater(len(kept), CAP - 200)
        self.assertTrue(data.endswith(kept), "the .1 copy is not the newest content")
        self.assertTrue(kept.startswith(b"[supervisor] line "), "cut through a line")
        self.assertEqual(os.stat(self.path).st_size, 0)
        os.write(fd, b"after start\n")  # O_APPEND: lands at the new end, not at the old offset
        self.assertEqual(Path(self.path).read_bytes(), b"after start\n")

    def test_small_log_is_left_alone(self) -> None:
        Path(self.path).write_bytes(_lines(0, 100))
        fd = self._open_append()
        cap = core_sup.StderrLogCap(self.path, CAP, fd)
        self.assertFalse(cap.trim_at_start())
        self.assertFalse(cap.rotate_if_needed())
        self.assertFalse(os.path.exists(self.path + ".1"))

    def test_runtime_rotation_keeps_one_copy_and_loses_no_line(self) -> None:
        fd = self._open_append()
        cap = core_sup.StderrLogCap(self.path, CAP, fd)
        written = 0
        for _round in range(4):  # about 4 MiB over time
            os.write(fd, _lines(written, 14_000))
            written += 14_000
            cap.rotate_if_needed()
            self.assertLessEqual(os.stat(self.path).st_size, CAP + 70_000)
        total = os.stat(self.path).st_size + (
            os.stat(self.path + ".1").st_size if os.path.exists(self.path + ".1") else 0
        )
        self.assertLessEqual(total, 2 * CAP + 140_000)  # old code: 4 MiB and growing
        self.assertTrue(os.path.exists(self.path + ".1"))
        self.assertFalse(os.path.exists(self.path + ".2"))
        newest = (b"line %08d" % (written - 1))
        self.assertIn(newest, Path(self.path).read_bytes() + Path(self.path + ".1").read_bytes())

    def test_does_nothing_when_the_fd_is_not_that_file(self) -> None:
        Path(self.path).write_bytes(_lines(0, 90_000))
        other = os.path.join(self._td.name, "other.log")
        fd = os.open(other, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        self.addCleanup(os.close, fd)
        cap = core_sup.StderrLogCap(self.path, CAP, fd)
        self.assertFalse(cap.trim_at_start())
        self.assertFalse(cap.rotate_if_needed())
        self.assertGreater(os.stat(self.path).st_size, 4 * CAP)

    def test_serve_stops_with_the_stop_event(self) -> None:
        fd = self._open_append()
        cap = core_sup.StderrLogCap(self.path, CAP, fd)
        stop = threading.Event()
        th = threading.Thread(target=cap.serve, args=(stop, 0.01), daemon=True)
        th.start()
        os.write(fd, _lines(0, 20_000))  # > 1 MiB
        for _ in range(200):
            if os.path.exists(self.path + ".1"):
                break
            stop.wait(0.01)
        stop.set()
        th.join(2.0)
        self.assertFalse(th.is_alive())
        self.assertTrue(os.path.exists(self.path + ".1"))

    def test_rotation_also_follows_matching_stdout_fd_without_touching_unrelated_fd(self) -> None:
        fd_err = self._open_append()
        fd_out = os.dup(fd_err)
        self.addCleanup(lambda: os.close(fd_out) if _open(fd_out) else None)
        other_path = os.path.join(self._td.name, "unrelated.log")
        fd_other = os.open(other_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        self.addCleanup(lambda: os.close(fd_other) if _open(fd_other) else None)

        cap = core_sup.StderrLogCap(self.path, CAP, fd_err, also_fds=(fd_out, fd_other))
        for round_i in range(3):
            os.write(fd_err, _lines(round_i * 20_000, 18_000))
            self.assertTrue(cap.rotate_if_needed())
            os.write(fd_out, f"stdout-after-rot-{round_i}\n".encode())
            os.write(fd_other, f"other-{round_i}\n".encode())

        # fd_out followed every rotation into the live log file (not .1 or an unlinked inode)
        self.assertIn(b"stdout-after-rot-2\n", Path(self.path).read_bytes())
        # unrelated fd was never touched
        self.assertEqual(Path(other_path).read_bytes(), b"other-0\nother-1\nother-2\n")


class LogCapWiringTests(unittest.TestCase):
    def test_active_only_when_stderr_is_the_apple_supervisor_log(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            logdir = Path(td) / "data" / "log"
            logdir.mkdir(parents=True)
            log = logdir / "apple-supervisor.log"
            log.write_bytes(b"x\n")
            fd = os.open(log, os.O_WRONLY | os.O_APPEND)
            other = os.open(logdir / "other.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            try:
                env = {"XIAOMIHUB_ROOT": td}
                cap = core_sup.log_cap_for_stderr(env, fd)
                self.assertIsNotNone(cap)
                self.assertEqual(cap.path, str(log))
                self.assertIsNone(core_sup.log_cap_for_stderr(env, other))  # stderr is another file
                self.assertIsNone(core_sup.log_cap_for_stderr({}, fd))  # no XIAOMIHUB_ROOT
                self.assertIsNone(core_sup.log_cap_for_stderr({"XIAOMIHUB_ROOT": td + "/nope"}, fd))
            finally:
                os.close(fd)
                os.close(other)


class RamLogWiringTests(unittest.TestCase):
    """PID 1 logs to a tmpfs file; only that file is capped there (item 3)."""

    def test_ram_cap_follows_stderr_to_the_tmpfs_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ram = Path(td) / "apple-supervisor.log"
            fallback = Path(td) / "fallback" / "apple-supervisor.log"
            ram.write_bytes(b"x\n")
            other = Path(td) / "other.log"
            fd = os.open(ram, os.O_WRONLY | os.O_APPEND)
            ofd = os.open(other, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            try:
                paths = (str(fallback), str(ram))
                cap = core_sup.ram_log_cap_for_stderr(fd, paths)
                self.assertIsNotNone(cap)
                self.assertEqual(cap.path, str(ram))
                self.assertIsNone(core_sup.ram_log_cap_for_stderr(ofd, paths))
                self.assertIsNone(core_sup.ram_log_cap_for_stderr(fd, ()))
            finally:
                os.close(fd)
                os.close(ofd)

    def test_the_tmpfs_paths_are_the_ones_the_init_script_uses(self) -> None:
        init = (ROOT / "scripts" / "apple-container-init.sh").read_text()
        for path in core_sup._RAM_LOG_PATHS:
            self.assertIn(os.path.dirname(path), init)
        self.assertTrue(all(p.endswith("/apple-supervisor.log") for p in core_sup._RAM_LOG_PATHS))

    def test_plain_launch_modes_have_no_ram_cap(self) -> None:
        # Linux Docker / HAOS / the test runners: stderr is not the tmpfs file.
        self.assertIsNone(core_sup.ram_log_cap_for_stderr(2, ("/nonexistent/apple-supervisor.log",)))


_INSTALL_SCRIPT = r"""
import os, sys, threading
sys.path[:0] = [%(scripts)r, %(lib)r, %(root)r]
import supervisor
ram, td, mode = sys.argv[1], sys.argv[2], sys.argv[3]
if mode == "install-fails":
    import loglines
    def boom(*a, **k):
        raise OSError("no tee for you")
    loglines.install = boom
print("[supervisor] before-install line", file=sys.stderr)
cap, uninstall = supervisor.install_ram_log({"XIAOMIHUB_ROOT": td}, 1, (ram,))
print("[ble-gw] keepalive ack count=1 intvl=60 demoted=0", file=sys.stderr)
print("[supervisor] central_secondary started", file=sys.stderr)
os.write(2, b"C-LEVEL-WRITE\n")
if mode == "rotate":
    cap.cap = 500
    for i in range(30):
        print("[ble-gw] keepalive ack count=%%d intvl=60 demoted=0" %% i, file=sys.stderr)
    assert cap.rotate_if_needed()
    print("[ble-gw] after rotation", file=sys.stderr)
if mode == "thread":
    def f():
        raise KeyError("peer_table")
    t = threading.Thread(target=f, name="hostd-udp")
    t.start(); t.join()
if mode == "segfault":
    import faulthandler
    faulthandler._sigsegv()
if uninstall:
    uninstall()
"""


class RamLogInstallTests(unittest.TestCase):
    """install_ram_log() in a child process whose fd 1 is the RAM file and fd 2 the disk log."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.td = self._td.name
        os.makedirs(os.path.join(self.td, "data", "log"))
        self.ram = os.path.join(self.td, "ram.log")
        self.disk = os.path.join(self.td, "data", "log", "apple-supervisor.log")

    def _run(self, mode: str):
        code = _INSTALL_SCRIPT % {"scripts": str(ROOT / "scripts"), "lib": str(ROOT / "lib"), "root": str(ROOT)}
        with open(self.ram, "ab") as ramf, open(self.disk, "ab") as diskf:
            return subprocess.run(
                [sys.executable, "-c", code, self.ram, self.td, mode],
                env={"PATH": "/usr/bin:/bin"}, stdin=subprocess.DEVNULL, stdout=ramf, stderr=diskf, timeout=60,
            )

    def _read(self, path: str) -> str:
        return Path(path).read_text() if os.path.exists(path) else ""

    def test_routine_lines_stay_in_ram_and_important_ones_reach_disk(self) -> None:
        r = self._run("ok")
        self.assertEqual(r.returncode, 0)
        ram, disk = self._read(self.ram), self._read(self.disk)
        self.assertIn("keepalive ack", ram)
        self.assertNotIn("keepalive ack", disk)
        self.assertIn("central_secondary started", ram)
        self.assertIn("central_secondary started", disk)
        self.assertIn("C-LEVEL-WRITE", ram)          # fd 2 follows stdout to the RAM file
        self.assertNotIn("C-LEVEL-WRITE", disk)

    def test_what_is_printed_before_the_install_reaches_disk(self) -> None:
        self._run("ok")
        self.assertIn("before-install line", self._read(self.disk))
        self.assertNotIn("before-install line", self._read(self.ram))

    def test_if_the_install_fails_fd2_stays_on_the_disk_log(self) -> None:
        r = self._run("install-fails")
        self.assertEqual(r.returncode, 0)
        disk = self._read(self.disk)
        self.assertIn("ram log not installed: OSError: no tee for you", disk)
        self.assertIn("keepalive ack", disk)        # every line, as before this branch
        self.assertIn("C-LEVEL-WRITE", disk)

    def test_a_python_crash_dump_goes_to_the_disk_log(self) -> None:
        r = self._run("segfault")
        self.assertLess(r.returncode, 0)
        self.assertIn("Fatal Python error", self._read(self.disk))
        self.assertNotIn("Fatal Python error", self._read(self.ram))

    def test_a_thread_traceback_is_whole_on_disk(self) -> None:
        self._run("thread")
        disk = self._read(self.disk)
        self.assertIn("Exception in thread hostd-udp:", disk)
        self.assertIn('File "<string>", line', disk)
        self.assertIn("KeyError: 'peer_table'", disk)

    def test_rotating_the_ram_file_moves_fd2_with_fd1(self) -> None:
        r = self._run("rotate")
        self.assertEqual(r.returncode, 0)
        self.assertTrue(os.path.exists(self.ram + ".1"))
        self.assertIn("after rotation", self._read(self.ram))
        self.assertNotIn("after rotation", self._read(self.ram + ".1"))
        self.assertNotIn("C-LEVEL-WRITE", self._read(self.disk))

    def test_other_launch_modes_are_left_alone(self) -> None:
        cap, uninstall = core_sup.install_ram_log({"XIAOMIHUB_ROOT": self.td}, 1, (self.ram + ".nope",))
        self.assertIsNone(cap)
        self.assertIsNone(uninstall)


def _open(fd: int) -> bool:
    try:
        os.fstat(fd)
        return True
    except OSError:
        return False


_MAIN_FAILS_SCRIPT = r"""
import sys
sys.path[:0] = [%(lib)r, %(scripts)r, %(root)r + "/ot", %(root)r + "/lan", %(root)r + "/luci", %(root)r]
import supervisor as sv
sv.install_ram_log.__defaults__ = (1, (sys.argv[1],))
import ot.run as ot_run
ot_run.vendor_ot_wanted = lambda: True
def boom():
    raise FileNotFoundError(2, "No such file or directory", "/opt/miot_rootfs/bin/miio_client")
ot_run._start_miio_client = boom
sys.argv = [sys.argv[0]]
raise SystemExit(sv.main())
"""


class MainFailureTests(unittest.TestCase):
    """An exception escaping supervisor.main() after the install reaches data/log (R-ramlog3 Q1b)."""

    def test_a_start_up_exception_is_whole_on_disk(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "data", "log"))
            os.makedirs(os.path.join(td, "data", "local"))
            ram = os.path.join(td, "ram.log")
            disk = os.path.join(td, "data", "log", "apple-supervisor.log")
            code = _MAIN_FAILS_SCRIPT % {"lib": str(ROOT / "lib"), "scripts": str(ROOT / "scripts"), "root": str(ROOT)}
            env = {"PATH": "/usr/bin:/bin", "HOME": td, "XIAOMIHUB_ROOT": td, "IDENTITY_DIR": os.path.join(td, "id")}
            with open(ram, "ab") as ramf, open(disk, "ab") as diskf:
                r = subprocess.run([sys.executable, "-c", code, ram], env=env, stdin=subprocess.DEVNULL,
                                   stdout=ramf, stderr=diskf, timeout=60)
            self.assertEqual(r.returncode, 1)
            text = Path(disk).read_text()
            self.assertIn("in main", text)
            self.assertIn("FileNotFoundError: [Errno 2] No such file or directory: '/opt/miot_rootfs/bin/miio_client'", text)
            self.assertNotIn("cannot join thread", text)
            self.assertIn("[supervisor] stopped", text)


if __name__ == "__main__":
    unittest.main()
