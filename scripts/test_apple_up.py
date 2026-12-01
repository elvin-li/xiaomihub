"""scripts/apple-up.sh: the usage text names every subcommand the script runs.

Only the paths that exit before any side effect are executed here (help and
an unknown subcommand). The script's other paths drive the Apple `container`
CLI, `pkill` and the Mac's hostd, so they are never run from a test.
"""
from __future__ import annotations

import os
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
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


if __name__ == "__main__":
    unittest.main()
