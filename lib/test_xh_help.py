"""Offline smoke test for the `scripts/xh` dispatcher help path.

Only exercises the usage/help exit codes and the text of usage() against the
dispatcher's own case arms; never dispatches a subcommand, so nothing here can
touch docker, the LAN, or the production gateway.
"""
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
XH = ROOT / "scripts" / "xh"

# Arms of the top-level `case "$cmd"` that are commands rather than the help
# aliases or the catch-all. Read out of the script so the check cannot drift
# from it the way the usage line did.
_HELP_ARMS = {"-h", "--help", "help", "*"}


def _dispatched() -> set:
    """Every command the top-level case statement actually dispatches."""
    src = XH.read_text(encoding="utf-8")
    body = src.split('case "$cmd" in', 1)[1]
    found = set()
    for line in body.splitlines():
        # Only the arms of this case, which are indented exactly two spaces;
        # the nested `case "$sub"` arms are deeper.
        match = re.match(r"^  ([A-Za-z0-9|_-]+)\)", line)
        if not match:
            continue
        found.update(match.group(1).split("|"))
    return found - _HELP_ARMS


def _run(*args):
    return subprocess.run(
        [str(XH), *args],
        capture_output=True,
        text=True,
        timeout=30,
    )


class XhHelpTests(unittest.TestCase):
    def test_dash_h_exits_zero(self):
        res = _run("-h")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("usage:", res.stdout)

    def test_help_aliases_exit_zero(self):
        for arg in ("--help", "help"):
            res = _run(arg)
            self.assertEqual(res.returncode, 0, (arg, res.stderr))

    def test_no_args_prints_usage_exit_zero(self):
        res = _run()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("usage:", res.stdout)

    def test_the_usage_line_names_every_command_that_dispatches(self):
        """The first line is what an operator reads after a typo.

        `xh <bogus>` prints usage on stderr with exit 2, so that line is the
        list of what this box can do. It said

          up|status|clean|detect|ingest|activate|identity|role|mesh|peers|
          devices|ip

        while the case statement below it also dispatches `luci`, `lan` and
        `bind` — all three described in the body of the very same here-doc.
        So the summary contradicted the detail six lines later, and an
        operator who trusted it concluded that `xh luci login`, the LuCI
        handshake shim, and `xh bind` were not commands.
        """
        res = _run()
        self.assertEqual(res.returncode, 0, res.stderr)
        usage_line = res.stdout.splitlines()[0]
        self.assertTrue(usage_line.startswith("usage: xh <"), usage_line)
        listed = usage_line[usage_line.index("<") + 1:usage_line.rindex(">")]
        named = [word for word in listed.split("|") if word]
        self.assertEqual(sorted(named), sorted(set(named)), "duplicate in usage")
        dispatched = _dispatched()
        self.assertTrue(dispatched, "could not read the case arms")
        self.assertEqual(set(named), dispatched)

    def test_every_command_also_gets_its_own_body_line(self):
        # The indented block under the usage line is where each command is
        # explained; a command reachable but undescribed is the same drift
        # seen from the other side. Hyphens in the reader's own pattern, or a
        # command the dispatcher spells `bind-cloud` can never be described
        # however the help is written -- which is how it went unread.
        res = _run()
        described = set()
        for line in res.stdout.splitlines()[1:]:
            match = re.match(r"^  ([a-z][a-z-]*) {2,}", line)
            if match:
                described.add(match.group(1))
        self.assertEqual(_dispatched() - described, set())

    def test_mesh_up_help_is_no_join(self):
        """The sidecar is already a wired RE; `up` must not trigger a join."""
        res = _run("mesh", "up", "-h")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--no-join", res.stdout)
        self.assertNotIn("then cab join", res.stdout)
        self.assertNotIn("then join", res.stdout)

    def test_mesh_help_up_line_is_no_join(self):
        res = _run("mesh", "-h")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--no-join", res.stdout)
        self.assertNotIn("then join", res.stdout)

    def test_top_help_does_not_invite_join_from_up(self):
        res = _run("-h")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("--no-join", res.stdout)
        self.assertNotIn("serve+join", res.stdout)
        self.assertNotIn("then join", res.stdout)
        self.assertNotIn("keep cab_meshd_join false", res.stdout)

    def test_top_help_matches_gated_miwifi_on_in_git(self):
        """Top-level help must match the checked-in LAN gate defaults."""
        res = _run("-h")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("git already has miwifi_discovery true", res.stdout)
        self.assertNotIn("keep miwifi_discovery false", res.stdout)
        self.assertNotIn("默认全关", res.stdout)


def _python_entrypoints() -> list:
    """Every tracked module with a `__main__` block, minus the suite's own.

    Discovered rather than listed, like _dispatched() above and _shell_sources()
    in lib/test_checked_in_config.py: a new entrypoint is covered by being
    written, not by somebody remembering to add it here.
    """
    out = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z"],
        capture_output=True, text=True, timeout=60, check=True,
    ).stdout
    found = []
    for rel in (p for p in out.split("\0") if p.endswith(".py")):
        if Path(rel).name.startswith("test_"):
            continue
        path = ROOT / rel
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if '__name__ == "__main__"' in text or "__name__ == '__main__'" in text:
            found.append(rel)
    return found


class PythonEntrypointHelpTests(unittest.TestCase):
    """`--help` on every python entrypoint: stdout, exit 0, nothing on stderr.

    The class above holds the shell dispatcher to this, and every .sh in the
    tree answers help in plain shell for the reason each of them states: help
    has to work on a box that cannot run the command it describes. The python
    side of the same tree had no equivalent check, and mesh/meshctl.py was
    sitting in the gap — invoked as a path rather than with -m it put mesh/ on
    sys.path instead of the repo root and answered `--help` with

      ModuleNotFoundError: No module named 'mesh'

    as a traceback, exit 1, about the directory the file is in. Its callers all
    use -m, so nothing noticed; `python3 lib/device_list.py` is the spelling
    that module's own help text advertises, so the path form is not an exotic
    way to reach one of these.

    Run with a PATH that holds only the interpreter's own directory plus the
    two everyone has -- no docker, no curl, no shellcheck -- because that is
    the promise: help answers before anything it describes is needed. The
    interpreter's directory is derived from sys.executable rather than written
    as /usr/bin, which is where it happens to be on a stock Ubuntu and nowhere
    else: python:3.12-slim puts it in /usr/local/bin, a venv puts it in the
    venv, and the image this repo's own compose runs puts it under /app. A
    hard-coded /usr/bin made all 58 of these an ENOENT on `python3` rather
    than a verdict about the entrypoints.

    XH_OFFLINE=1 as well, so the repo's own offline floor is on for a run that
    must not open a socket either. Both flags, because argparse gives both and
    a hand-rolled parser can implement one and miss the other.
    """

    ENV = {
        "PATH": os.pathsep.join(
            [str(Path(sys.executable).resolve().parent), "/usr/bin", "/bin"]
        ),
        "XH_OFFLINE": "1",
    }

    @classmethod
    def setUpClass(cls):
        cls.entrypoints = _python_entrypoints()

    def test_the_scan_finds_the_entrypoints_this_repo_has(self):
        # Non-vacuous, and named rather than counted: these are the modules an
        # operator or a script actually starts, so a scan that lost one of them
        # is a scan that would pass on a tree where it is broken.
        found = set(self.entrypoints)
        for rel in ("mesh/meshctl.py", "lib/device_list.py", "scripts/peers.py",
                    "luci/luci_shim.py", "ot/mock_ot.py", "lan/run.py"):
            with self.subTest(entrypoint=rel):
                self.assertIn(rel, found)

    def test_help_is_stdout_and_exit_zero_for_every_entrypoint(self):
        for rel in self.entrypoints:
            for flag in ("-h", "--help"):
                with self.subTest(entrypoint=rel, flag=flag):
                    res = subprocess.run(
                        [sys.executable, rel, flag], capture_output=True,
                        text=True, timeout=15, cwd=str(ROOT), env=self.ENV,
                        stdin=subprocess.DEVNULL,
                    )
                    self.assertEqual(
                        res.returncode, 0,
                        f"python3 {rel} {flag} exited {res.returncode}\n"
                        f"{res.stderr}")
                    self.assertTrue(
                        res.stdout.strip(),
                        f"python3 {rel} {flag} printed nothing on stdout")
                    self.assertEqual(
                        res.stderr, "",
                        f"python3 {rel} {flag} wrote to stderr:\n{res.stderr}")


if __name__ == "__main__":
    unittest.main()
