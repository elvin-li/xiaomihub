"""scripts/apple-up.sh: the usage text names every subcommand the script runs.

Only the paths that exit before any side effect are executed here (help and
an unknown subcommand). The script's other paths drive the Apple `container`
CLI, `pkill` and the Mac's hostd, so they are never run from a test.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import loglines  # noqa: E402

SCRIPT = ROOT / "scripts" / "apple-up.sh"


def _run(*args: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("XH_")}
    env.pop("XIAOMIHUB_CONFIG", None)
    return subprocess.run(
        ["/bin/sh", str(SCRIPT), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=30,
        env=env,
        check=False,
    )


def _case_labels() -> list[str]:
    text = SCRIPT.read_text(encoding="utf-8")
    block = text[text.rindex('case "$sub" in') :]
    labels = []
    for line in block.splitlines():
        m = re.match(r"\s{2}([a-z][a-z|-]*)\)", line)
        if m:
            labels.extend(m.group(1).split("|"))
    return labels


class AppleUpUsageTests(unittest.TestCase):
    def test_help_exits_zero_on_stdout(self) -> None:
        for arg in ("-h", "--help", "help"):
            with self.subTest(arg=arg):
                proc = _run(arg)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn(b"usage: scripts/apple-up.sh", proc.stdout)
                self.assertEqual(proc.stderr, b"")

    def test_every_subcommand_is_in_the_usage(self) -> None:
        usage = _run("--help").stdout.decode("utf-8")
        first = usage.splitlines()[0]
        labels = [s for s in _case_labels() if s not in ("help",)]
        self.assertIn("hostd", labels)
        for sub in labels:
            with self.subTest(sub=sub):
                self.assertIn(sub, first)
                self.assertRegex(usage, rf"(?m)^  {re.escape(sub)}\s+\S")

    def test_build_image_stages_all_non_test_ot_and_lib_modules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for sub in ("ot", "lib"):
                src_dir = ROOT / sub
                dst_dir = root / sub
                for cur, dirs, files in os.walk(src_dir):
                    dirs[:] = [d for d in dirs if d != "__pycache__"]
                    rel = Path(cur).relative_to(src_dir)
                    target_dir = dst_dir / rel
                    target_dir.mkdir(parents=True, exist_ok=True)
                    for fname in files:
                        if fname.endswith(".py") and not fname.startswith("test_"):
                            shutil.copy(Path(cur) / fname, target_dir / fname)
            env = {"PYTHONPATH": f"{root / 'ot'}:{root / 'lib'}:{root}"}
            proc = subprocess.run(
                [sys.executable, "-s", "-c", "import linux_ota_apply, apple_ota_apply, ota_apply"],
                cwd=td,
                env=env,
                capture_output=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))

    def test_an_unknown_subcommand_is_exit_two_with_usage_on_stderr(self) -> None:
        proc = _run("no-such-subcommand")
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")
        self.assertIn(b"unknown subcommand", proc.stderr)
        self.assertIn(b"usage: scripts/apple-up.sh", proc.stderr)

    def test_hostd_restarts_only_hostd(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        m = re.search(r"(?m)^  hostd\) (.*);;$", text)
        self.assertIsNotNone(m, "no hostd) case")
        self.assertEqual(m.group(1).strip(), "start_hostd")
        body = text[text.index("start_hostd() {") : text.index("do_down() {")]
        self.assertNotIn("container ", body.replace("# ", ""))


class HostdRamLogTests(unittest.TestCase):
    """`hostd-log` reads hostd's RAM ring through data/local/apple-hostd.log.sock."""

    def setUp(self) -> None:
        # A copy of the script in a scratch root: its data/local is the scratch one.
        self.td = tempfile.mkdtemp(prefix="x")
        self.addCleanup(shutil.rmtree, self.td, True)
        self.root = Path(self.td)
        (self.root / "scripts").mkdir()
        (self.root / "data" / "local").mkdir(parents=True)
        for name in ("apple-up.sh", "lib.sh"):
            shutil.copy(ROOT / "scripts" / name, self.root / "scripts" / name)
        self.sock = str(self.root / "data" / "local" / "apple-hostd.log.sock")
        if len(self.sock) > 103:  # sun_path is 104 bytes with the NUL
            self.skipTest("scratch path too long for a UNIX socket")
        self.ring = loglines.LineRing()
        self.srv = loglines.LogServer(self.ring, self.sock)
        self.assertTrue(self.srv.start())
        self.addCleanup(self.srv.close)

    def _env(self) -> dict:
        env = {k: v for k, v in os.environ.items() if not k.startswith("XH_")}
        env.pop("XIAOMIHUB_CONFIG", None)
        return env

    def test_dump_prints_the_ring_without_secret_lines(self) -> None:
        for line in ("[apple-hostd] forwarded 100 MiBeacon frames\n",
                     "[apple-hostd] token=abc123 leaked\n",
                     "[apple-hostd] evicted unreachable primary inst=hub\n"):
            self.ring.add(line)
        proc = subprocess.run(["/bin/sh", str(self.root / "scripts" / "apple-up.sh"), "hostd-log"],
                              capture_output=True, timeout=30, env=self._env(), stdin=subprocess.DEVNULL)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.decode(),
                         "[apple-hostd] forwarded 100 MiBeacon frames\n"
                         "[apple-hostd] evicted unreachable primary inst=hub\n")

    def test_follow_streams_new_lines(self) -> None:
        self.ring.add("[apple-hostd] old\n")
        proc = subprocess.Popen(["/bin/sh", str(self.root / "scripts" / "apple-up.sh"), "hostd-log", "-f"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self._env(),
                                stdin=subprocess.DEVNULL)
        self.addCleanup(proc.stderr.close)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        self.assertEqual(proc.stdout.readline(), b"[apple-hostd] old\n")
        self.ring.add("[apple-hostd] new\n")
        self.assertEqual(proc.stdout.readline(), b"[apple-hostd] new\n")

    def test_no_socket_is_one_error_line_and_no_traceback(self) -> None:
        self.srv.close()
        proc = subprocess.run(["/bin/sh", str(self.root / "scripts" / "apple-up.sh"), "hostd-log"],
                              capture_output=True, timeout=30, env=self._env(), stdin=subprocess.DEVNULL)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"")
        self.assertIn(b"no RAM log socket", proc.stderr)
        self.assertNotIn(b"Traceback", proc.stderr)

    def test_bad_arguments_are_exit_two(self) -> None:
        for args in (("hostd-log", "-x"), ("hostd-log", "-f", "extra")):
            with self.subTest(args=args):
                proc = _run(*args)
                self.assertEqual(proc.returncode, 2)
                self.assertEqual(proc.stdout, b"")
                self.assertIn(b"usage: scripts/apple-up.sh", proc.stderr)


class RamLogWiringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = SCRIPT.read_text(encoding="utf-8")

    def test_hostd_stdout_goes_nowhere_and_stderr_stays_on_the_disk_log(self) -> None:
        # stderr is the disk log until hostd's own RAM log is up (an import error
        # or crash before that must reach disk); hostd then silences fd 2 itself.
        body = self.text[self.text.index("start_hostd() {") : self.text.index("do_down() {")]
        self.assertIn("stdout=subprocess.DEVNULL", body)
        self.assertIn("stderr=logf", body)
        self.assertIn('"$HOSTD_LOGFILE"', body)
        self.assertNotIn("subprocess.STDOUT", body)

    def test_status_and_logs_show_the_disk_files_and_the_ram_side(self) -> None:
        status = self.text[self.text.index("do_status() {") : self.text.index("do_logs() {")]
        logs = self.text[self.text.index("do_logs() {") : self.text.index('if [ "$#" -eq 0 ]')]
        for block in (status, logs):
            self.assertIn("hostd_ram_log", block)
            self.assertIn("container_ram_log", block)
        self.assertIn("/work/data/log/apple-supervisor.log", status)
        self.assertIn("apple-hostd.log", logs)
        self.assertIn("apple-supervisor.log", logs)
        helper = self.text[self.text.index("container_ram_log() {") : self.text.index("do_hostd_log() {")]
        self.assertIn("/dev/shm/xiaomihub/apple-supervisor.log", helper)
        self.assertIn("container exec", helper)

    def test_security_defaults_and_port_separation(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("--cap-add ALL", text)
        self.assertNotIn('-v "$ROOT:/work"\n', text)
        self.assertIn('-v "$ROOT:/work:ro"', text)
        self.assertIn('-v "$ROOT/data:/work/data"', text)
        self.assertIn('-e "LUCI_PORT=18088"', text)
        self.assertIn('"host":"127.0.0.1"', text)
        self.assertIn("openssl rand -hex 32", text)
        self.assertNotIn("http://${LAN_IP}:", text)
        self.assertIn("http://127.0.0.1:${LUCI_PORT_OUT}/identity", text)

    def test_secrets_filter_is_applied_to_every_log_read(self) -> None:
        self.assertIn("token|miot_key|bind_key|hmac_seed|partner_id|password|secret", self.text)
        self.assertEqual(self.text.count('grep -ivE "$LOG_SECRETS_RE"'), 5)
        self.assertEqual(self.text.count('grep --line-buffered -ivE "$LOG_SECRETS_RE"'), 1)
        self.assertNotIn("grep -ivE 'token", self.text)


if __name__ == "__main__":
    unittest.main()
