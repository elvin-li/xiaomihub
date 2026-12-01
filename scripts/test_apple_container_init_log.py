"""apple-container-init.sh sends PID 1's output to a tmpfs file (P2-ramlog item 3).

The block between `# BEGIN ramlog` and `# END ramlog` is run on its own, under
sh and dash, with a fake /proc/mounts, fake mount points and a fake `mount`.
Nothing here mounts anything or touches the real /dev/shm.
"""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INIT = ROOT / "scripts" / "apple-container-init.sh"
SHELLS = [s for s in ("/bin/sh", "/bin/dash", "/bin/bash") if os.path.exists(s)]


def _block() -> str:
    text = INIT.read_text()
    a = text.index("# BEGIN ramlog")
    b = text.index("# END ramlog")
    return text[a:b]


class InitLogChoiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.td, True)
        self.shm = os.path.join(self.td, "shm")
        self.run_dir = os.path.join(self.td, "run-ram")
        self.mounts = os.path.join(self.td, "mounts")
        self.logdir = os.path.join(self.td, "disklog")
        self.bin = os.path.join(self.td, "bin")
        os.makedirs(self.bin)
        os.makedirs(self.logdir)

    def _fake_mount(self, works: bool) -> None:
        path = os.path.join(self.bin, "mount")
        with open(path, "w") as fh:
            fh.write("#!/bin/sh\n")
            fh.write('echo "$*" >> "%s/mount.calls"\n' % self.td)
            if works:
                # "-t tmpfs -o opts tmpfs DIR": last argument is the mount point.
                fh.write('for a; do d="$a"; done\n')
                fh.write('echo "tmpfs $d tmpfs rw 0 0" >> "%s"\n' % self.mounts)
            else:
                fh.write("exit 1\n")
        os.chmod(path, 0o755)

    def _run(self, shell: str, mounts: str, mount_works: bool = True):
        Path(self.mounts).write_text(mounts)
        self._fake_mount(mount_works)
        block = (
            _block()
            .replace("/proc/mounts", self.mounts)
            .replace("/dev/shm/xiaomihub", self.shm + "/xiaomihub")
            .replace("/dev/shm", self.shm)
            .replace("/run/xiaomihub-ram", self.run_dir)
        )
        script = "set -eu\nLOGDIR='%s'\n%s\necho \"SUPLOG=$SUPLOG\"\n" % (self.logdir, block)
        env = {"PATH": self.bin + ":/usr/bin:/bin"}
        return subprocess.run([shell, "-c", script], env=env, capture_output=True, text=True, timeout=30)

    def _calls(self) -> str:
        p = os.path.join(self.td, "mount.calls")
        return Path(p).read_text() if os.path.exists(p) else ""

    def test_tmpfs_shm_is_used_without_mounting(self) -> None:
        os.makedirs(self.shm)
        for shell in SHELLS:
            with self.subTest(shell=shell):
                r = self._run(shell, "overlay / overlay rw 0 0\ntmpfs %s tmpfs rw 0 0\n" % self.shm)
                self.assertEqual(r.returncode, 0, r.stderr)
                want = os.path.join(self.shm, "xiaomihub", "apple-supervisor.log")
                self.assertEqual(r.stdout.strip(), "SUPLOG=" + want)
                self.assertEqual(r.stderr, "")
                self.assertTrue(os.path.isfile(want))
                self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(want)).st_mode), 0o700)
                self.assertEqual(self._calls(), "")

    def test_last_mount_entry_wins(self) -> None:
        os.makedirs(self.shm)
        # tmpfs once, then something else stacked on top: not a tmpfs any more.
        r = self._run("/bin/sh", "tmpfs %s tmpfs rw 0 0\nfoo %s ext4 rw 0 0\n" % (self.shm, self.shm))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(self.run_dir, r.stdout)

    def test_shm_that_is_not_tmpfs_gets_a_small_tmpfs_mounted(self) -> None:
        os.makedirs(self.shm)
        for shell in SHELLS:
            with self.subTest(shell=shell):
                r = self._run(shell, "overlay / overlay rw 0 0\n")
                self.assertEqual(r.returncode, 0, r.stderr)
                want = os.path.join(self.run_dir, "apple-supervisor.log")
                self.assertEqual(r.stdout.strip(), "SUPLOG=" + want)
                self.assertIn("-t tmpfs", self._calls())
                self.assertIn("size=4m", self._calls())
                self.assertIn("mode=0700", self._calls())
                self.assertEqual(r.stderr, "")
                os.unlink(self.mounts)
                shutil.rmtree(self.run_dir, True)
                os.unlink(os.path.join(self.td, "mount.calls"))

    def test_no_tmpfs_at_all_keeps_the_disk_path_with_one_warning(self) -> None:
        for shell in SHELLS:
            with self.subTest(shell=shell):
                r = self._run(shell, "overlay / overlay rw 0 0\n", mount_works=False)
                self.assertEqual(r.returncode, 0, r.stderr)
                want = os.path.join(self.logdir, "apple-supervisor.log")
                self.assertEqual(r.stdout.strip(), "SUPLOG=" + want)
                self.assertEqual(len(r.stderr.strip().splitlines()), 1)
                self.assertIn("keeping", r.stderr)

    def test_unreadable_mounts_file_counts_as_no_tmpfs(self) -> None:
        r = self._run("/bin/sh", "")
        os.unlink(self.mounts)
        script_block = _block().replace("/proc/mounts", self.mounts)
        script = "set -eu\n%s\nxh_log_medium %s /dev/shm\n" % (script_block.split("RAMLOG_DIR=")[0], self.mounts)
        out = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(out.stdout.strip(), "none")
        self.assertEqual(out.stderr, "")
        self.assertEqual(r.returncode, 0)


class InitScriptWiringTests(unittest.TestCase):
    def test_pid1_stdout_goes_to_ram_and_stderr_stays_on_the_disk_log(self) -> None:
        # stderr stays on data/log until supervisor.py has installed lib/loglines,
        # so an error before that point still reaches disk (review R-ramlog Q1).
        text = INIT.read_text()
        self.assertIn('>>"$SUPLOG" 2>>"$LOGDIR/apple-supervisor.log"', text)
        # No tmpfs: both streams are the disk log, as before this branch.
        self.assertIn('>>"$SUPLOG" 2>&1', text)
        self.assertIn('if [ "$SUPLOG" = "$LOGDIR/apple-supervisor.log" ]', text)

    def test_syntax_under_each_shell(self) -> None:
        for shell in SHELLS:
            with self.subTest(shell=shell):
                r = subprocess.run([shell, "-n", str(INIT)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
