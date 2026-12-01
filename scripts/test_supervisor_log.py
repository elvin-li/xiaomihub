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


def _open(fd: int) -> bool:
    try:
        os.fstat(fd)
        return True
    except OSError:
        return False


if __name__ == "__main__":
    unittest.main()
