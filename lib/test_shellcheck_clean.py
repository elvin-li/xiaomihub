"""ShellCheck over every shell script git tracks, in a module of its own.

This was a class in lib/test_checked_in_config.py. Its first case pays for the
whole scan (one shellcheck process per group of scripts, scripts/test-shell.sh
alone taking most of it), and the parallel runner runs a module in one
process, so the scan sat at the end of the same process as the other eighty
cases of that file and the two together were the longest module in the suite.
A module of its own starts beside them instead of behind them.

The scripts to check come from lib/test_checked_in_config.py (_shell_sources),
so there is one definition of "a shell script this repo tracks".
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from test_checked_in_config import ROOT, _shell_sources

# Seconds this module takes, roughly, on a quiet machine. scripts/test-parallel.py
# reads it from this source and starts the module before the ones that have no
# weight: it is a small file holding the longest case in lib, and starting by
# file size would put it at the tail of the queue.
XH_TEST_WEIGHT = 60


class ShellCheckCleanTests(unittest.TestCase):
    """The tool, over every shell script git tracks. Nothing ran it before.

    ShellCheckDirectiveTests in lib/test_checked_in_config.py checks that a
    `# shellcheck disable=...` comment parses, and the tree carries several — scripts/status.sh and scripts/lan.sh each disable
    SC2086 for a deliberate word list. A disable directive is a claim that the
    file was analysed and this one finding is intentional, and nothing here or
    in CI ever analysed anything: the directives were decorative and the twenty
    tracked shell scripts had no lint gate at all.

    They are clean today, which is what makes this checkable rather than a
    project. The whole point is the next finding: unquoted `$VAR` reaching a
    command, `[ x = $y ]`, a `local` in a /bin/sh script, `cd` with no `||`.
    Those are the same class of defect the shell half of this repo keeps being
    fixed for one script at a time.

    Warning severity and above, so style opinions stay out of it. Findings are
    matched by code against ALLOWED rather than suppressed with `-e`, so the
    tool's own output is what this test reads and a *new* code fails even in a
    file that already has an allowed one.

    Skipped where ShellCheck is not installed, like that class — and
    declared in lib/test_optional_deps.py OPTIONAL_TOOLS, which is what makes
    the skip a failure on CI rather than silence.
    """

    # Why each code is not a finding about this tree. Every one was checked
    # against the site that reports it, and each is the tool not being able to
    # see something rather than a judgement call.
    ALLOWED = {
        # `ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"`, the first line
        # of a dozen scripts here. `CDPATH=` is a var assignment prefixed to a
        # command, which is the documented way to keep a CDPATH in the
        # operator's environment from making `cd ..` print and land somewhere
        # else. ShellCheck reads the space after `=` as a typo'd assignment; it
        # is the shell's own syntax for exactly this.
        "SC1007",
        # scripts/lib.sh assigns constants for the scripts that source it —
        # XH_PRIMARY_PRIORITY is read by scripts/role.sh in five places. A
        # sourced library's variables are unused only within the file.
        "SC2034",
        # scripts/test-shell.sh `_space_char` assigns through `printf -v "$1"`,
        # so the variable it fills is named by a parameter. ShellCheck cannot
        # follow an indirect assignment and reads the later use as unassigned.
        "SC2154",
    }

    # One serial pass over the tracked scripts takes 25 seconds and more, and
    # two cases read it. Cached on the class rather than run per case, and run
    # as one shellcheck process per file, side by side, rather than one process
    # over all of them.
    _scan = None

    # How many scripts one shellcheck process takes. Small enough that the
    # slowest process is not the sum of a dozen, large enough that a shared
    # context is not re-read for each script.
    _FILES_PER_RUN = 4

    # ... and a run closes early once its files add up to this many bytes.
    # ShellCheck's time grows with the size of what it reads, and the two big
    # test scripts (scripts/test-shell.sh at ~490 KB, scripts/test-init.sh at
    # ~230 KB) share a context, so they used to be one run that took the sum of
    # the two while the other workers sat idle. Each now gets a run, which
    # makes the longest run the largest single script, the floor for this scan.
    _BYTES_PER_RUN = 100_000

    # A line that pulls another file in: `. path` or `source path` where a
    # command can start (line start, after `;` `&` `|` `(` `{`, or after
    # then/do/else), or the `# shellcheck source=` / `source-path=` directive
    # that says where a dynamic `. "$ROOT/..."` points. A comment line is not
    # one -- "the first . in scripts/test-shell.sh" is prose -- except for that
    # directive; reading prose as sourcing put the slowest script in every
    # file's run.
    _SOURCING_RE = re.compile(
        r"^\s*#\s*shellcheck\b[^\n]*\bsource(?:-path)?="
        r"|^\s*(?!#)(?:.*?[;&|({]\s*|(?:then|do|else)\s+)?(?:\.|source)\s+\S")

    @classmethod
    def _sourced_by(cls, sources) -> dict:
        """{rel: [other input files it can pull in, transitively]}.

        Not an optimisation detail: ShellCheck's findings for a file depend on
        which other files are on the same command line. When scripts/lib.sh is
        an input, a `. "$ROOT/scripts/lib.sh"` in scripts/test-shell.sh
        resolves to it and the SC2034 "ROOT appears unused" at
        scripts/test-shell.sh:5665 is not reported; with test-shell.sh alone it
        is. (Measured: 38 findings in the serial pass, 39 from one process per
        file.) So a file is checked together with everything it can source, and
        only its own lines are kept. The rule errs towards more files, never
        fewer: a line counts if it sources anything and names the other file
        (the whole word, so `xh_lan_enabled` is not `xh`), whether or not the
        named file is the one it sources. An extra input can only bring a run
        closer to the serial pass, which has all of them.
        """
        by_name: dict = {}
        for rel, _text in sources:
            by_name.setdefault(Path(rel).name, []).append(rel)
        named = {
            name: re.compile(r"(?<![\w.-])" + re.escape(name) + r"(?![\w-])")
            for name in by_name
        }
        direct: dict = {}
        for rel, text in sources:
            found = set()
            for line in text.split("\n"):
                if not cls._SOURCING_RE.search(line):
                    continue
                for name, pattern in named.items():
                    if pattern.search(line):
                        found.update(by_name[name])
            found.discard(rel)
            direct[rel] = found
        closure = {}
        for rel in direct:
            seen, todo = set(), list(direct[rel])
            while todo:
                other = todo.pop()
                if other in seen or other == rel:
                    continue
                seen.add(other)
                todo.extend(direct[other])
            closure[rel] = sorted(seen)
        return closure

    @classmethod
    def _findings(cls):
        """(files, returncode, stdout, stderr) from one scan, or None.

        stdout is what one serial `shellcheck -- <every file>` prints: each
        file's own lines, in the order the files are listed. The returncode is
        the worst of the runs: a file that is only context in one run is the
        subject of another, so 0, 1 and above 1 come out in the same cases.
        """
        if cls._scan is None:
            shellcheck = shutil.which("shellcheck")
            if shellcheck is None:
                return None
            sources = _shell_sources()
            files = [rel for rel, _text in sources]
            context = cls._sourced_by(sources)
            head = [shellcheck, "--severity=warning", "--format=gcc", "--"]

            # Files with the same context share a run, a few at a time: the
            # context is analysed once per run, not once per file (nearly every
            # script sources lib.sh, which would otherwise be read seventeen
            # extra times). Every file in a run has the same context, so each
            # has all of what it can source on the command line with it.
            by_context: dict = {}
            for rel in files:
                by_context.setdefault(tuple(context[rel]), []).append(rel)
            runs = []
            for ctx, members in by_context.items():
                batch, size = [], 0
                for rel in members:
                    batch.append(rel)
                    size += (ROOT / rel).stat().st_size
                    if len(batch) >= cls._FILES_PER_RUN or size >= cls._BYTES_PER_RUN:
                        runs.append((batch, ctx))
                        batch, size = [], 0
                if batch:
                    runs.append((batch, ctx))

            def check(run):
                members, ctx = run
                proc = subprocess.run(
                    head + members + [c for c in ctx if c not in members],
                    capture_output=True, text=True, timeout=600, cwd=str(ROOT),
                )
                own = {rel: [] for rel in members}
                for line in proc.stdout.splitlines(keepends=True):
                    path = line.split(":", 1)[0]
                    if path in own:
                        own[path].append(line)
                return {rel: "".join(own[rel]) for rel in members}, proc.returncode, proc.stderr

            # Largest run first, so the longest one starts at once and the
            # rest fill in behind it.
            def weight(run):
                return -sum((ROOT / rel).stat().st_size for rel in run[0])

            runs.sort(key=weight)
            lines_of: dict = {}
            codes, errs = [], []
            with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 2, len(runs) or 1)) as pool:
                for own, rc, err in pool.map(check, runs):
                    lines_of.update(own)
                    codes.append(rc)
                    errs.append(err)
            code = max(codes, default=0)
            stdout = "".join(lines_of[rel] for rel in files)
            stderr = "".join(dict.fromkeys(errs))
            cls._scan = (files, code, stdout, stderr)
        return cls._scan

    def test_every_tracked_shell_script_is_shellcheck_clean(self):
        scan = self._findings()
        if scan is None:
            self.skipTest("shellcheck is not installed")
        files, code, stdout, stderr = scan
        # Non-vacuous: an empty list is also a clean one.
        self.assertGreater(len(files), 10, "the shell source scan found almost nothing")
        # Not the exit status alone: 1 means "findings", and whether they matter
        # is decided by their codes below. A status above 1 is the tool refusing
        # to run at all, which is not a clean tree either.
        self.assertLess(code, 2, f"shellcheck could not run: {code}\n{stderr}")
        unexpected = [
            line for line in stdout.splitlines()
            if line.strip() and not any(f"[{c}]" in line for c in self.ALLOWED)
        ]
        self.assertEqual(
            unexpected, [],
            "shellcheck findings this tree does not account for. Fix the "
            "script, or -- if the tool is wrong about it -- add a "
            "`# shellcheck disable=SCxxxx  # reason` at the site, which is the "
            "spelling ShellCheckDirectiveTests checks the grammar of. ALLOWED here is "
            "for a code the tool reports across the tree for a reason that is "
            "not about any one line:\n" + "\n".join(unexpected))

    def test_the_reader_would_notice_a_real_finding(self):
        # The assertion above passes on a clean tree and would also pass if the
        # invocation were wrong, so the invocation gets its own fixture: a
        # script with the finding this gate exists to catch.
        shellcheck = shutil.which("shellcheck")
        if shellcheck is None:
            self.skipTest("shellcheck is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "dirty.sh"
            script.write_text("#!/bin/sh\nrm -rf $HOME/$1\n", encoding="utf-8")
            proc = subprocess.run(
                [shellcheck, "--severity=warning", "--format=gcc", "--",
                 script.name],
                capture_output=True, text=True, timeout=60, cwd=tmp,
            )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        codes = set(re.findall(r"\[(SC\d+)\]", proc.stdout))
        self.assertTrue(codes, proc.stdout)
        # And it is not a code the gate above forgives.
        self.assertFalse(codes <= self.ALLOWED, sorted(codes))

    def test_every_allowed_code_is_one_the_tree_actually_reports(self):
        """An allowance for a finding nobody has is a hole with no lock in it.

        Read in the other direction from the gate: each code here was added
        because a specific construct reports it, so a code that stops appearing
        has had its construct removed and the entry should go with it. Failing
        rather than skipping keeps ALLOWED the size of what it excuses.
        """
        scan = self._findings()
        if scan is None:
            self.skipTest("shellcheck is not installed")
        reported = set(re.findall(r"\[(SC\d+)\]", scan[2]))
        for code in sorted(self.ALLOWED):
            with self.subTest(code=code):
                self.assertIn(
                    code, reported,
                    f"{code} is allowed here and nothing reports it any more; "
                    f"drop the entry so the gate stays as narrow as its "
                    f"comment claims")
