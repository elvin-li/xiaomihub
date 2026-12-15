"""The promises scripts/test-parallel.py and scripts/test.sh make about a run.

scripts/test.sh used to run five `unittest discover` roots one after another
and `exit` at the first root that failed, so a red lib suite meant the mesh,
lan, ot and scripts suites never ran. It now runs every root, each root a
module at a time in separate processes, and these cases hold the parts of
that which are easy to get wrong and silent when they are:

  * a module that exits 0 without a `Ran N tests` line is a failure, not a
    pass, and prints no `Ran` total that would let the floor count it;
  * a hanging module is killed with the processes its tests started, and so
    is every worker when the run is interrupted;
  * the output is the same at -j 1 and -j 4 apart from the timings;
  * every root runs, and the status is the first non-zero one.

Everything runs against small fixture trees built in a temporary directory.
Nothing here starts the real suite, opens a socket or leaves the machine.
"""
import importlib.util
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
PARALLEL = SCRIPTS / "test-parallel.py"

# Seconds this module takes, roughly, on a quiet machine (~40). By file size it
# starts about fifteenth in lib; scripts/test-parallel.py starts a module that
# declares a weight before the ones that do not (see StartOrderTests).
XH_TEST_WEIGHT = 45

# The environment test_xh_help.py gives every python entrypoint: the
# interpreter's own directory, then the system's, and nothing else.
BARE_ENV = {
    "PATH": os.pathsep.join(
        [str(Path(sys.executable).resolve().parent), "/usr/bin", "/bin"]),
    "XH_OFFLINE": "1",
}

_TIMING_RE = re.compile(r"[0-9]+\.[0-9]+s")
_ROOTS = ("lib", "mesh", "lan", "ot", "scripts")


def passing(count):
    body = "".join(
        "    def test_case_%d(self):\n        self.assertTrue(True)\n" % i
        for i in range(count))
    return "import unittest\n\n\nclass Cases(unittest.TestCase):\n" + body


FAILING = textwrap.dedent("""\
    import unittest


    class Cases(unittest.TestCase):
        def test_ok(self):
            self.assertTrue(True)

        def test_breaks(self):
            self.assertEqual("left-marker-7731", "right-marker-7731")
    """)

BROKEN_IMPORT = "import no_such_module_for_the_runner_test\n"

# Exits 0 from inside the import, before unittest can print anything.
NO_SUMMARY = "import os\nos._exit(0)\n"

KILLS_ITSELF = "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n"


def sleeper(pidfile, seconds=60):
    """A module that records its own pid and a grandchild's, then waits."""
    return textwrap.dedent("""\
        import os, subprocess, time

        child = subprocess.Popen(["sleep", "%(sec)d"])
        with open(%(pidfile)r, "a") as fh:
            fh.write("%%d %%d\\n" %% (os.getpid(), child.pid))
        time.sleep(%(sec)d)
        """) % {"sec": seconds, "pidfile": str(pidfile)}


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def wait_dead(pids, within=8.0):
    """The subset of `pids` still alive after `within` seconds."""
    end = time.monotonic() + within
    left = list(pids)
    while left and time.monotonic() < end:
        left = [p for p in left if alive(p)]
        if left:
            time.sleep(0.05)
    return left


def pids_in(pidfile, expect, within=15.0):
    """Every pid the sleepers wrote, once `expect` lines are there."""
    end = time.monotonic() + within
    while time.monotonic() < end:
        if pidfile.exists():
            with open(pidfile, encoding="utf-8") as fh:
                lines = fh.read(65536).split("\n")
            lines = [ln for ln in lines if ln.strip()]
            if len(lines) >= expect:
                return [int(w) for ln in lines for w in ln.split()]
        time.sleep(0.05)
    raise AssertionError("workers never wrote their pids to %s" % pidfile)


def normalise(text):
    return _TIMING_RE.sub("N.NNNs", text)


def _default_sigint():
    signal.signal(signal.SIGINT, signal.SIG_DFL)


class Fixture(unittest.TestCase):
    def setUp(self):
        self._bin_lock = threading.Lock()
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name).resolve()

    def together(self, *calls):
        """What each zero-argument callable returns, run side by side.

        Most of a case's time here is a child process starting up (test.sh
        runs five roots, each a runner and a module) or a fixed wait, not
        this process computing. Runs that only read one fixture tree, or that
        each have a tree of their own, do not need to queue behind each
        other. A failure inside a call is raised here, as it would have been
        in line.
        """
        with ThreadPoolExecutor(max_workers=max(1, len(calls))) as pool:
            futures = [pool.submit(call) for call in calls]
            return [f.result() for f in futures]

    # -- trees -----------------------------------------------------------

    def tree(self, modules, name="lib"):
        """tmp/<name> holding {file name: source}; returns that directory."""
        d = self.tmp / name
        d.mkdir(parents=True, exist_ok=True)
        for fname, source in modules.items():
            (d / fname).write_text(source, encoding="utf-8")
        return d

    def discover(self, d, pattern="test_*.py"):
        return [sys.executable, "-m", "unittest", "discover",
                "-s", str(d), "-p", pattern, "-q"]

    def parallel(self, d, *opts, env=None, timeout=120):
        cmd = [sys.executable, str(PARALLEL), *opts, "--", *self.discover(d)]
        return subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            env=env if env is not None else dict(os.environ),
            stdin=subprocess.DEVNULL)

    # -- a copy of the runner, pointed at fixture roots -------------------

    def runner(self, roots, floors=2, name="runner"):
        """tmp/<name>/scripts/test.sh with fixture roots and small floors.

        test.sh derives ROOT from its own location, so a copy in a tree of
        our own is the only way to drive it end to end without running the
        real suite. {root: {file: source}} for the five roots; a root left
        out gets one passing module so the others stay comparable.
        """
        base = self.tmp / name
        scripts = base / "scripts"
        scripts.mkdir(parents=True, exist_ok=True)
        for name in ("test.sh", "test-env.sh", "test-parallel.py"):
            shutil.copy(SCRIPTS / name, scripts / name)
        text = (scripts / "test.sh").read_text(encoding="utf-8")
        text = re.sub(r"(?m)^(MIN_[A-Z]+_TESTS)=[0-9]+$",
                      lambda m: "%s=%d" % (m.group(1), floors), text)
        (scripts / "test.sh").write_text(text, encoding="utf-8")
        for root in _ROOTS:
            d = base / root
            d.mkdir(exist_ok=True)
            for fname, source in roots.get(
                    root, {"test_%s_default.py" % root: passing(2)}).items():
                (d / fname).write_text(source, encoding="utf-8")
        return base

    def bin_dir(self):
        """A PATH directory whose `python3` is the interpreter running us."""
        b = self.tmp / "bin"
        # Under a lock: together() calls this from several threads, and two
        # that both found the directory missing would both make it.
        with self._bin_lock:
            if not b.exists():
                b.mkdir()
                (b / "python3").symlink_to(sys.executable)
                # A bare `mktemp` is the system's own temp directory on macOS,
                # whatever $TMPDIR says; this one honours it, so the suite log
                # test.sh makes is somewhere these cases can look.
                fd = os.open(str(b / "mktemp"),
                             os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o755)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write('#!/bin/sh\nexec /usr/bin/mktemp '
                             '"$TMPDIR/tmp.XXXXXX"\n')
        return b

    def sh_env(self, **extra):
        tmpdir = self.tmp / "tmpdir"
        tmpdir.mkdir(exist_ok=True)
        env = {
            "PATH": os.pathsep.join([str(self.bin_dir()), "/usr/bin", "/bin"]),
            "TMPDIR": str(tmpdir),
            "HOME": str(self.tmp),
        }
        env.update(extra)
        return env

    def run_sh(self, base, *args, env=None, timeout=180):
        return subprocess.run(
            ["sh", str(base / "scripts" / "test.sh"), *args],
            capture_output=True, text=True, timeout=timeout,
            env=env if env is not None else self.sh_env(),
            stdin=subprocess.DEVNULL)

    def start_sh(self, base, *args):
        return subprocess.Popen(
            ["sh", str(base / "scripts" / "test.sh"), *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=self.sh_env(), stdin=subprocess.DEVNULL,
            preexec_fn=_default_sigint)

    def leftover_logs(self):
        return sorted(p.name for p in (self.tmp / "tmpdir").iterdir())


class ModuleVerdictTests(Fixture):
    """test-parallel.py on one fixture directory."""

    def test_all_passing_modules_exit_zero_with_the_summed_total(self):
        d = self.tree({"test_a.py": passing(2), "test_b.py": passing(3),
                       "test_c.py": passing(5)})
        res = self.parallel(d, "-j", "3")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertRegex(res.stdout, r"(?m)^ok   lib/test_a\.py  2 cases ")
        self.assertRegex(res.stdout, r"(?m)^ok   lib/test_b\.py  3 cases ")
        self.assertRegex(res.stdout, r"(?m)^ok   lib/test_c\.py  5 cases ")
        self.assertRegex(res.stdout, r"(?m)^Ran 10 tests in [0-9.]+s$")
        self.assertEqual(res.stdout.rstrip().splitlines()[-1], "OK")

    def test_the_total_is_the_last_ran_line_and_reads_as_unittests_does(self):
        # suite_floor takes the last `^Ran N tests? in `; a one-case total
        # has to match the singular spelling it accepts too.
        d = self.tree({"test_one.py": passing(1)})
        res = self.parallel(d)
        ran = re.findall(r"(?m)^Ran ([0-9]+) tests? in ", res.stdout)
        self.assertEqual(ran, ["1"])

    def test_one_failing_module_fails_the_run_and_the_rest_still_report(self):
        d = self.tree({"test_a.py": passing(2), "test_b.py": FAILING,
                       "test_c.py": passing(3)})
        res = self.parallel(d, "-j", "2")
        self.assertNotEqual(res.returncode, 0)
        self.assertRegex(res.stdout, r"(?m)^ok   lib/test_a\.py  2 cases ")
        self.assertRegex(res.stdout, r"(?m)^ok   lib/test_c\.py  3 cases ")
        header = res.stdout.index("--- FAIL lib/test_b.py (rc=1) ---")
        marker = res.stdout.index("right-marker-7731")
        end = res.stdout.index("--- end lib/test_b.py ---")
        self.assertLess(header, marker)
        self.assertLess(marker, end)
        self.assertIn("FAILED (modules=1)", res.stdout)
        # The failing module's own summary is earlier than the total.
        self.assertEqual(
            re.findall(r"(?m)^Ran ([0-9]+) tests? in ", res.stdout),
            ["2", "7"])

    def test_a_module_that_fails_at_import_fails_the_run(self):
        d = self.tree({"test_a.py": passing(2), "test_b.py": BROKEN_IMPORT})
        res = self.parallel(d)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("--- FAIL lib/test_b.py", res.stdout)
        self.assertIn("no_such_module_for_the_runner_test", res.stdout)

    def test_exit_zero_without_a_summary_is_a_refusal_and_prints_no_total(self):
        d = self.tree({"test_a.py": passing(2), "test_b.py": NO_SUMMARY})
        res = self.parallel(d)
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("--- FAIL lib/test_b.py (rc=0, no 'Ran N tests' summary)",
                      res.stdout)
        # suite_floor reads the LAST Ran line; there must not be one that
        # counts the modules that did report.
        self.assertNotRegex(res.stdout, r"(?m)^Ran ")
        self.assertIn("FAILED (modules=1)", res.stdout)

    def test_a_module_killed_by_a_signal_is_a_failure(self):
        d = self.tree({"test_a.py": passing(2), "test_b.py": KILLS_ITSELF})
        res = self.parallel(d)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("killed by signal 9", res.stdout)
        self.assertNotRegex(res.stdout, r"(?m)^Ran ")

    def test_the_status_is_the_first_nonzero_module_in_sorted_order(self):
        # Module a dies with 5 before unittest can report; module b fails
        # with 1. Sorted order decides, not which finished first.
        d = self.tree({
            "test_a.py": "import os\nos._exit(5)\n",
            "test_b.py": FAILING,
        })
        res = self.parallel(d, "-j", "2")
        self.assertEqual(res.returncode, 5, res.stdout)

    def test_zero_matches_is_status_two_not_a_pass(self):
        d = self.tree({"helper.py": "x = 1\n"})
        res = self.parallel(d)
        self.assertEqual(res.returncode, 2)
        self.assertNotRegex(res.stdout, r"(?m)^(Ran|OK)")
        self.assertIn("no file", res.stderr)

    def test_a_missing_directory_is_status_two(self):
        res = self.parallel(self.tmp / "absent")
        self.assertEqual(res.returncode, 2)

    def test_a_command_without_s_and_p_is_refused(self):
        res = subprocess.run(
            [sys.executable, str(PARALLEL), "--", sys.executable, "-c", "1"],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 2)
        self.assertIn("-s DIR and -p PATTERN", res.stderr)

    def test_environment_reaches_the_modules(self):
        probe = textwrap.dedent("""\
            import os, unittest


            class Cases(unittest.TestCase):
                def test_env(self):
                    self.assertEqual(os.environ.get("XH_REQUIRE_OPTIONAL"), "1")
                    self.assertEqual(os.environ.get("PYTHONPATH"), "probe-path")
            """)
        d = self.tree({"test_env.py": probe})
        env = dict(os.environ, XH_REQUIRE_OPTIONAL="1", PYTHONPATH="probe-path")
        res = self.parallel(d, env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_verbose_prints_passing_output_and_the_default_does_not(self):
        noisy = textwrap.dedent("""\
            import unittest


            class Cases(unittest.TestCase):
                def test_noise(self):
                    print("chatter-from-a-passing-case")
            """)
        d = self.tree({"test_noise.py": noisy})
        quiet = self.parallel(d)
        loud = self.parallel(d, "-v")
        self.assertNotIn("chatter-from-a-passing-case", quiet.stdout)
        self.assertIn("chatter-from-a-passing-case", loud.stdout)

    def test_output_is_in_sorted_module_order_whichever_finishes_first(self):
        slow = ("import time, unittest\n\n\nclass Cases(unittest.TestCase):\n"
                "    def test_slow(self):\n        time.sleep(1.0)\n")
        d = self.tree({"test_a_slow.py": slow, "test_b_fast.py": passing(1),
                       "test_c_fast.py": passing(1)})
        res = self.parallel(d, "-j", "3")
        names = re.findall(r"(?m)^ok   lib/(test_[a-z_]+\.py)", res.stdout)
        self.assertEqual(names,
                         ["test_a_slow.py", "test_b_fast.py", "test_c_fast.py"])

    def test_j1_and_j4_print_the_same_thing_apart_from_the_timings(self):
        d = self.tree({"test_a.py": passing(2), "test_b.py": FAILING,
                       "test_c.py": passing(4), "test_d.py": passing(1)})
        one, four = self.together(lambda: self.parallel(d, "-j", "1"),
                                  lambda: self.parallel(d, "-j", "4"))
        self.assertEqual(one.returncode, four.returncode)
        self.assertEqual(normalise(one.stdout), normalise(four.stdout))
        self.assertIn("FAILED (modules=1)", one.stdout)

    def test_a_pattern_is_matched_without_recursing(self):
        d = self.tree({"test_top.py": passing(2)})
        (d / "sub").mkdir()
        (d / "sub" / "test_nested.py").write_text(passing(9), encoding="utf-8")
        res = self.parallel(d)
        self.assertEqual(res.returncode, 0, res.stdout)
        self.assertIn("Ran 2 tests", res.stdout)
        self.assertNotIn("nested", res.stdout)


def declaration(names):
    """The module-level line a module uses to name what it needs alone."""
    return "XH_TEST_EXCLUSIVE = %r\n" % (names,) if names is not None else ""


def span_module(marks, me, names, hold=0.8):
    """A module that holds for `hold` seconds and records when it did."""
    return declaration(names) + textwrap.dedent("""\
        import os, time, unittest


        class Cases(unittest.TestCase):
            def test_hold(self):
                start = time.time()
                time.sleep(%(hold)r)
                with open(os.path.join(%(marks)r, %(me)r), "w") as fh:
                    fh.write("%%r %%r" %% (start, time.time()))
        """) % {"hold": hold, "marks": str(marks), "me": me}


def barrier_module(marks, me, partner, names):
    """Passes only if `partner` was running while this module was.

    Each side leaves a marker, waits for the other's, then leaves an ack and
    waits for the other's ack. Neither can finish before the other has started,
    so a runner that serialises the two makes the first one time out.
    """
    return declaration(names) + textwrap.dedent("""\
        import os, time, unittest

        MARKS = %(marks)r


        def wait_for(name, seconds=8.0):
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                if os.path.exists(os.path.join(MARKS, name)):
                    return True
                time.sleep(0.02)
            return False


        class Cases(unittest.TestCase):
            def test_runs_beside_its_partner(self):
                open(os.path.join(MARKS, %(me)r + ".here"), "w").close()
                self.assertTrue(wait_for(%(partner)r + ".here"),
                                "the partner never ran at the same time")
                open(os.path.join(MARKS, %(me)r + ".ack"), "w").close()
                self.assertTrue(wait_for(%(partner)r + ".ack"),
                                "the partner never saw this module")
        """) % {"marks": str(marks), "me": me, "partner": partner}


def read_span(marks, me):
    with open(os.path.join(str(marks), me), encoding="utf-8") as fh:
        start, end = fh.read(200).split()
    return float(start), float(end)


def load_runner():
    spec = importlib.util.spec_from_file_location("test_parallel_under_test",
                                                  PARALLEL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ExclusivityTests(Fixture):
    """A module that names a resource never runs beside another that names it.

    Found when lib/test_run.py (which binds udp/54321 to check that `--help`
    left it free) failed three times in one run while lib/test_loglimit.py had
    lan/run.py's responder on the same port. Each module passes alone; the
    runner was the thing that put them together.
    """

    def marks(self):
        d = self.tmp / "marks"
        d.mkdir(exist_ok=True)
        return d

    def assert_apart(self, marks, one, two):
        a, b = read_span(marks, one), read_span(marks, two)
        self.assertTrue(a[1] <= b[0] or b[1] <= a[0],
                        "ran at the same time: %r and %r" % (a, b))

    def test_two_modules_sharing_a_name_never_overlap(self):
        marks = self.marks()
        d = self.tree({
            "test_a.py": span_module(marks, "a", ("udp:54321",)),
            "test_b.py": span_module(marks, "b", ("udp:54321",)),
        })
        res = self.parallel(d, "-j", "4")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("Ran 2 tests", res.stdout)
        self.assert_apart(marks, "a", "b")

    def test_a_shared_name_among_several_still_serialises_every_pair(self):
        marks = self.marks()
        d = self.tree({
            "test_a.py": span_module(marks, "a", ("x", "y")),
            "test_b.py": span_module(marks, "b", ("y", "z")),
            "test_c.py": span_module(marks, "c", ["z"]),
        })
        res = self.parallel(d, "-j", "4")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assert_apart(marks, "a", "b")
        self.assert_apart(marks, "b", "c")

    def test_a_bare_string_names_one_resource(self):
        marks = self.marks()
        d = self.tree({
            "test_a.py": span_module(marks, "a", "udp:54321"),
            "test_b.py": span_module(marks, "b", "udp:54321"),
        })
        res = self.parallel(d, "-j", "4")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assert_apart(marks, "a", "b")

    def test_modules_that_name_nothing_still_run_in_parallel(self):
        marks = self.marks()
        d = self.tree({
            "test_a.py": barrier_module(marks, "a", "b", None),
            "test_b.py": barrier_module(marks, "b", "a", None),
        })
        res = self.parallel(d, "-j", "2")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_different_names_run_in_parallel(self):
        marks = self.marks()
        d = self.tree({
            "test_a.py": barrier_module(marks, "a", "b", ("udp:54321",)),
            "test_b.py": barrier_module(marks, "b", "a", ("tcp:18088",)),
        })
        res = self.parallel(d, "-j", "2")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_an_exclusive_module_still_runs_beside_one_that_names_nothing(self):
        marks = self.marks()
        d = self.tree({
            "test_a.py": barrier_module(marks, "a", "c", ("udp:54321",)),
            "test_b.py": span_module(marks, "b", ("udp:54321",)),
            "test_c.py": barrier_module(marks, "c", "a", None),
        })
        res = self.parallel(d, "-j", "3")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("Ran 3 tests", res.stdout)

    def test_the_waiting_module_does_not_hold_a_job_slot(self):
        # -j 2, three modules. b is the biggest file, so it starts first and
        # holds "r" for two seconds; a also needs "r"; c needs nothing. If a
        # sat on the second slot waiting for b, c could only start once b was
        # done. It has to start while b is still running.
        marks = self.marks()
        d = self.tree({
            "test_b.py": "# pad\n" * 500 + span_module(marks, "b", ("r",), hold=2.0),
            "test_a.py": span_module(marks, "a", ("r",), hold=0.1),
            "test_c.py": span_module(marks, "c", None, hold=0.1),
        })
        res = self.parallel(d, "-j", "2")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assert_apart(marks, "a", "b")
        self.assertLess(read_span(marks, "c")[0], read_span(marks, "b")[1],
                        "c waited for b to finish before it started")

    def test_the_output_order_and_totals_do_not_change(self):
        marks = self.marks()
        d = self.tree({
            "test_a.py": span_module(marks, "a", ("r",), hold=0.3),
            "test_b.py": span_module(marks, "b", ("r",), hold=0.1),
            "test_c.py": passing(3),
        })
        res = self.parallel(d, "-j", "3")
        names = re.findall(r"(?m)^ok   lib/(test_[a-z]+\.py)", res.stdout)
        self.assertEqual(names, ["test_a.py", "test_b.py", "test_c.py"])
        self.assertIn("Ran 5 tests", res.stdout)
        self.assertIn("OK", res.stdout)

    def test_only_a_top_level_assignment_declares(self):
        # The same words in a docstring or in a function name nothing, so two
        # modules that merely mention the variable still run side by side.
        marks = self.marks()
        in_doc = ('"""\nXH_TEST_EXCLUSIVE = ("r",)\n"""\n')
        in_def = ('def unused():\n    XH_TEST_EXCLUSIVE = ("r",)\n\n\n')
        d = self.tree({
            "test_a.py": in_doc + barrier_module(marks, "a", "b", None),
            "test_b.py": in_def + barrier_module(marks, "b", "a", None),
        })
        res = self.parallel(d, "-j", "2")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_the_declaration_is_read_from_the_source_not_by_importing(self):
        runner = load_runner()
        path = self.tmp / "test_never_imported.py"
        path.write_text(
            'XH_TEST_EXCLUSIVE = ("udp:54321", "tcp:18088")\n'
            'raise SystemExit("importing this module would end the runner")\n',
            encoding="utf-8")
        self.assertEqual(runner._exclusive_names(str(path)),
                         frozenset({"udp:54321", "tcp:18088"}))
        none = self.tmp / "test_none.py"
        none.write_text(passing(1), encoding="utf-8")
        self.assertEqual(runner._exclusive_names(str(none)), frozenset())
        broken = self.tmp / "test_syntax.py"
        broken.write_text("def (:\n", encoding="utf-8")
        self.assertEqual(runner._exclusive_names(str(broken)), frozenset())

    def test_a_declaration_that_is_not_names_is_refused_not_ignored(self):
        for bad in ("54321", '("a b",)', "(1,)", '("",)', "compute()",
                    '["ok", None]', '{"udp:54321": 1}'):
            with self.subTest(declaration=bad):
                marks = self.marks()
                ran = marks / "ran"
                if ran.exists():
                    ran.unlink()
                d = self.tree({
                    "test_a.py": "XH_TEST_EXCLUSIVE = %s\n" % bad
                    + "open(%r, 'w').close()\n" % str(ran) + passing(1),
                    "test_b.py": passing(1),
                })
                res = self.parallel(d, "-j", "2")
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
                self.assertIn("XH_TEST_EXCLUSIVE", res.stderr)
                self.assertIn("test_a.py", res.stderr)
                self.assertEqual(res.stdout, "")
                self.assertFalse(ran.exists(), "a module ran despite the refusal")

    def test_the_real_tree_names_udp_54321_in_every_module_that_binds_it(self):
        runner = load_runner()
        declared = {
            p.name for p in (ROOT / "lib").glob("test_*.py")
            if "udp:54321" in runner._exclusive_names(str(p))}
        # test_miio_probe.py does not bind it; it needs it to be silent, which
        # is the same claim on the port.
        for name in ("test_bindlocal54321.py", "test_loglimit.py",
                     "test_miio_probe.py", "test_run.py"):
            with self.subTest(module=name):
                self.assertIn(name, declared)


class StartOrderTests(Fixture):
    """Which module the runner starts first: declared weight, then file size.

    At -j 1 the modules run one at a time in start order, so the order in
    which they leave their marks is the start order.
    """

    def stamped(self, marks, me, weight=None, pad=0):
        decl = "XH_TEST_WEIGHT = %r\n" % (weight,) if weight is not None else ""
        return decl + textwrap.dedent("""\
            import os, time, unittest
            # %(pad)s

            class Cases(unittest.TestCase):
                def test_stamp(self):
                    with open(os.path.join(%(marks)r, %(me)r), "w") as fh:
                        fh.write("%%r" %% time.time())
            """) % {"marks": str(marks), "me": me, "pad": "x" * pad}

    def started(self, marks, names):
        stamp = {}
        for n in names:
            with open(os.path.join(str(marks), n), encoding="utf-8") as fh:
                stamp[n] = float(fh.read(100))
        return sorted(names, key=stamp.get)

    def test_a_declared_weight_starts_first_heaviest_first_then_by_size(self):
        marks = self.tmp / "marks"
        marks.mkdir()
        d = self.tree({
            "test_a.py": self.stamped(marks, "a", pad=10),
            "test_b.py": self.stamped(marks, "b", pad=5000),
            "test_c.py": self.stamped(marks, "c", weight=5),
            "test_d.py": self.stamped(marks, "d", weight=9.5),
            "test_e.py": self.stamped(marks, "e", pad=900),
        })
        res = self.parallel(d, "-j", "1")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.started(marks, "abcde"),
                         ["d", "c", "b", "e", "a"])
        # Printing stays in sorted module order whatever started first.
        self.assertEqual(re.findall(r"(?m)^ok   lib/(test_[a-e])\.py", res.stdout),
                         ["test_a", "test_b", "test_c", "test_d", "test_e"])
        self.assertIn("Ran 5 tests", res.stdout)

    def test_equal_weights_start_in_sorted_name_order(self):
        marks = self.tmp / "marks"
        marks.mkdir()
        d = self.tree({
            "test_z.py": self.stamped(marks, "z", weight=3),
            "test_m.py": self.stamped(marks, "m", weight=3),
            "test_a.py": self.stamped(marks, "a", weight=3),
        })
        res = self.parallel(d, "-j", "1")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.started(marks, "zma"), ["a", "m", "z"])

    def test_the_weight_is_read_from_the_source_and_only_at_top_level(self):
        runner = load_runner()
        path = self.tmp / "test_never_imported.py"
        path.write_text(
            'XH_TEST_WEIGHT = 12\n'
            'XH_TEST_EXCLUSIVE = ("udp:54321",)\n'
            'raise SystemExit("importing this module would end the runner")\n',
            encoding="utf-8")
        self.assertEqual(runner._declarations(str(path)),
                         (frozenset({"udp:54321"}), 12.0))
        nested = self.tmp / "test_nested.py"
        nested.write_text('"""\nXH_TEST_WEIGHT = 9\n"""\n'
                          'def f():\n    XH_TEST_WEIGHT = 9\n', encoding="utf-8")
        self.assertEqual(runner._declarations(str(nested)), (frozenset(), None))
        broken = self.tmp / "test_syntax.py"
        broken.write_text("def (:\n", encoding="utf-8")
        self.assertEqual(runner._declarations(str(broken)), (frozenset(), None))

    def test_a_weight_that_is_not_a_positive_number_is_refused(self):
        for bad in ("0", "-3", '"9"', "True", "None", "compute()", "(1,)",
                    "float('inf')"):
            with self.subTest(declaration=bad):
                marks = self.tmp / "marks"
                marks.mkdir(exist_ok=True)
                ran = marks / "ran"
                if ran.exists():
                    ran.unlink()
                d = self.tree({
                    "test_a.py": "XH_TEST_WEIGHT = %s\n" % bad
                    + "open(%r, 'w').close()\n" % str(ran) + passing(1),
                    "test_b.py": passing(1),
                })
                res = self.parallel(d, "-j", "2")
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
                self.assertIn("XH_TEST_WEIGHT", res.stderr)
                self.assertIn("test_a.py", res.stderr)
                self.assertEqual(res.stdout, "")
                self.assertFalse(ran.exists(), "a module ran despite the refusal")

    def test_the_real_tree_starts_the_shellcheck_scan_first(self):
        # The scan is ~25 s serial and most of the run's critical path, and it
        # lives in a small file: by size it would start near the end of lib.
        runner = load_runner()
        paths = sorted(str(p) for p in (ROOT / "lib").glob("test_*.py"))
        weights = [runner._declarations(p)[1] for p in paths]
        order = runner._start_order(paths, weights)
        by_name = {Path(paths[i]).name: n for n, i in enumerate(order)}
        declared = [Path(p).name for p, w in zip(paths, weights, strict=True) if w is not None]
        self.assertIn("test_shellcheck_clean.py", declared)
        self.assertLess(by_name["test_shellcheck_clean.py"], len(declared))
        for name in declared:
            self.assertLess(by_name[name], len(declared), name)


class HelpTests(Fixture):
    def test_help_is_stdout_exit_zero_and_silent_on_stderr_in_a_bare_env(self):
        for flag in ("-h", "--help"):
            with self.subTest(flag=flag):
                res = subprocess.run(
                    [sys.executable, str(PARALLEL), flag],
                    capture_output=True, text=True, timeout=60,
                    cwd=str(ROOT), env=BARE_ENV)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("--module-timeout", res.stdout)
                self.assertEqual(res.stderr, "")

    def test_the_runner_answers_help_before_it_sources_anything(self):
        base = self.runner({})
        for flag in ("-h", "--help"):
            with self.subTest(flag=flag):
                res = self.run_sh(base, flag, env=dict(
                    BARE_ENV, TMPDIR=str(self.tmp)))
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("usage: sh scripts/test.sh", res.stdout)
                self.assertEqual(res.stderr, "")
                self.assertNotIn("==>", res.stdout)

    def test_a_bad_jobs_value_or_flag_is_usage_on_stderr_and_status_two(self):
        base = self.runner({})
        for args in (("-j", "0"), ("-j", "abc"), ("-j",), ("-j", "-3"),
                     ("-j", "1000"), ("-j2x",), ("--jobs=0",),
                     ("--frobnicate",), ("2",)):
            with self.subTest(args=args):
                res = self.run_sh(base, *args)
                self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
                self.assertIn("usage: sh scripts/test.sh", res.stderr)
                self.assertEqual(res.stdout, "")
        self.assertEqual(self.leftover_logs(), [])


class TimeoutAndSignalTests(Fixture):
    def test_a_hanging_module_is_killed_with_the_processes_it_started(self):
        pidfile = self.tmp / "pids"
        d = self.tree({"test_ok.py": passing(2),
                       "test_hang.py": sleeper(pidfile)})
        begin = time.monotonic()
        res = self.parallel(d, "-j", "2", "--module-timeout", "2")
        took = time.monotonic() - begin
        self.assertLess(took, 25, "the timeout did not cut the run short")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("timed out after 2s", res.stdout)
        self.assertRegex(res.stdout, r"(?m)^ok   lib/test_ok\.py  2 cases ")
        pids = pids_in(pidfile, 1)
        self.assertEqual(len(pids), 2)
        self.assertEqual(wait_dead(pids), [],
                         "the hung module or its sleeper outlived the run")

    def _signal_the_runner(self, signum, want):
        pidfile = self.tmp / ("pids-%d" % signum)
        # A directory per signal: a second tree written into the first one's
        # directory within the same second would run its stale .pyc.
        d = self.tree({"test_h1.py": sleeper(pidfile),
                       "test_h2.py": sleeper(pidfile)}, name="lib%d" % signum)
        proc = subprocess.Popen(
            [sys.executable, str(PARALLEL), "-j", "2", "--",
             *self.discover(d)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            stdin=subprocess.DEVNULL, preexec_fn=_default_sigint)
        self.addCleanup(proc.kill)
        pids = pids_in(pidfile, 2)
        proc.send_signal(signum)
        try:
            rc = proc.wait(timeout=30)
        finally:
            proc.stdout.close()
            proc.stderr.close()
        self.assertEqual(rc, want)
        self.assertEqual(wait_dead(pids), [],
                         "workers survived signal %d" % signum)

    def test_sigterm_kills_every_worker_and_exits_143(self):
        self._signal_the_runner(signal.SIGTERM, 143)

    def test_sigint_kills_every_worker_and_exits_130(self):
        self._signal_the_runner(signal.SIGINT, 130)

    def test_sighup_and_sigquit_exit_129_and_131(self):
        self._signal_the_runner(signal.SIGHUP, 129)
        self._signal_the_runner(signal.SIGQUIT, 131)


class RunnerTests(Fixture):
    """scripts/test.sh itself, on a copy pointed at fixture roots."""

    def test_every_root_passing_is_status_zero_and_each_reports_its_count(self):
        base = self.runner({})
        res = self.run_sh(base, "-j", "2")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        for root in _ROOTS:
            self.assertIn("==> %s test suite" % root, res.stdout)
            self.assertIn("%s test suite: 2 cases" % root, res.stdout)
        self.assertEqual(self.leftover_logs(), [])

    def test_a_failing_root_does_not_stop_the_later_roots(self):
        base = self.runner({"lib": {"test_lib_bad.py": FAILING}})
        res = self.run_sh(base, "-j", "2")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("right-marker-7731", res.stdout)
        # Everything after lib ran and reported, though lib was red.
        for root in ("mesh", "lan", "ot", "scripts"):
            self.assertIn("==> %s test suite" % root, res.stdout)
            self.assertIn("%s test suite: 2 cases" % root, res.stdout)
        self.assertEqual(self.leftover_logs(), [])

    def test_the_status_is_the_first_failing_roots(self):
        base = self.runner({
            "lib": {"test_lib_exit.py": "import os\nos._exit(7)\n"},
            "ot": {"test_ot_exit.py": "import os\nos._exit(9)\n"},
        })
        res = self.run_sh(base, "-j", "2")
        self.assertEqual(res.returncode, 7, res.stdout + res.stderr)

    def test_j1_runs_the_plain_discover_command_and_agrees_on_the_verdict(self):
        base = self.runner({"mesh": {"test_mesh_bad.py": FAILING}})
        serial, parallel = self.together(lambda: self.run_sh(base, "-j", "1"),
                                         lambda: self.run_sh(base, "-j", "4"))
        self.assertNotEqual(serial.returncode, 0)
        self.assertEqual(serial.returncode, parallel.returncode)
        # -j 1 is `unittest discover` whole: no per-module "ok" lines.
        self.assertNotIn("ok   ", serial.stdout)
        self.assertIn("ok   ", parallel.stdout)
        for root in ("lib", "lan", "ot", "scripts"):
            self.assertIn("%s test suite: 2 cases" % root, serial.stdout)
            self.assertIn("%s test suite: 2 cases" % root, parallel.stdout)

    def test_j2_and_j4_print_the_same_thing_apart_from_the_timings(self):
        mods = {"test_x.py": passing(3), "test_y.py": passing(1),
                "test_z.py": passing(2)}
        base = self.runner({"lib": mods, "mesh": mods})
        spellings = (("-j", "1"), ("-j", "2"), ("-j4",), ("--jobs", "4"),
                     ("--jobs=3",))
        one, *rest = self.together(
            *[lambda a=a: self.run_sh(base, *a) for a in spellings])
        self.assertEqual(one.returncode, 0, one.stdout + one.stderr)
        self.assertIn("lib test suite: 6 cases", one.stdout)
        outs = [normalise(res.stdout) for res in rest]
        self.assertIn("lib test suite: 6 cases", outs[0])
        for out in outs[1:]:
            self.assertEqual(out, outs[0])

    def _jobs_given_to_the_runner(self, *cases):
        """The -j the runner hands test-parallel.py for each (cpus, args) case,
        None where it runs plain discover instead.

        A python3 that reports `cpus` cores, and a test-parallel.py that only
        echoes the arguments it was given, make the default observable without
        running anything. The stand-in answers for both without starting a
        python (it is a few lines of sh behind a python3 that is a shell
        script), and the cases run side by side against the one tree: they
        differ only in the environment they are given.
        """
        base = self.runner({})
        # The stub test-parallel.py is a shell script; the python3 below hands
        # it to sh. It prints what the real one would be given before `--`.
        (base / "scripts" / "test-parallel.py").write_text(
            "printf STUB\n"
            "for a in \"$@\"; do\n"
            "  [ \"$a\" = -- ] && break\n"
            "  printf ' %s' \"$a\"\n"
            "done\n"
            "echo\n"
            "echo 'Ran 99 tests in 0.001s'\n", encoding="utf-8")
        fake = self.tmp / "fakebin"
        fake.mkdir(exist_ok=True)
        shim = fake / "python3"
        fd = os.open(str(shim), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o755)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write('#!/bin/sh\ncase "$*" in\n'
                     '  *cpu_count*) echo "$FAKE_CPUS" ;;\n'
                     '  */test-parallel.py*) exec sh "$@" ;;\n'
                     '  *) exec "%s" "$@" ;;\nesac\n' % sys.executable)

        def one(cpus, args):
            env = self.sh_env(FAKE_CPUS=str(cpus))
            env["PATH"] = os.pathsep.join([str(fake), "/usr/bin", "/bin"])
            res = self.run_sh(base, *args, env=env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            seen = set(re.findall(r"(?m)^STUB -j ([0-9]+)$", res.stdout))
            if not seen:
                self.assertNotIn("STUB", res.stdout)
                return None
            self.assertEqual(len(seen), 1)
            self.assertEqual(res.stdout.count("STUB"), 5)
            return int(seen.pop())

        return self.together(
            *[lambda c=c, a=a: one(c, a) for c, a in cases])

    def test_the_default_is_half_the_cores_at_least_1_and_at_most_6(self):
        # 1 to 3 cores give one worker, which is the plain discover command.
        wants = ((1, None), (2, None), (3, None), (4, 2), (10, 5),
                 (12, 6), (64, 6))
        got = self._jobs_given_to_the_runner(*[(c, ()) for c, _ in wants])
        for (cpus, want), seen in zip(wants, got, strict=True):
            with self.subTest(cpus=cpus):
                self.assertEqual(seen, want)

    def test_an_explicit_value_beats_the_default_in_every_spelling(self):
        spellings = (("-j", "3"), ("-j3",), ("--jobs", "3"), ("--jobs=3",))
        *given, plain = self._jobs_given_to_the_runner(
            *[(64, args) for args in spellings], (64, ("-j", "1")))
        for args, seen in zip(spellings, given, strict=True):
            with self.subTest(args=args):
                self.assertEqual(seen, 3)
        self.assertIsNone(plain)

    def test_a_deleted_module_trips_the_floor(self):
        base = self.runner({"lib": {"test_a.py": passing(2),
                                    "test_b.py": passing(2)}}, floors=4)
        # Floors of 4 hold every other fixture root (2 cases) below its
        # own, so the whole tree is short; the lib root is what this checks.
        (base / "lib" / "test_b.py").unlink()
        res = self.run_sh(base, "-j", "2")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("lib test suite ran only 2 cases, expected at least 4",
                      res.stderr)
        self.assertIn("test modules have gone missing", res.stderr)

    def test_a_root_with_no_summary_is_refused_by_the_floor(self):
        base = self.runner({"lib": {"test_a.py": passing(2),
                                    "test_b.py": NO_SUMMARY}})
        res = self.run_sh(base, "-j", "2")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("--- FAIL lib/test_b.py", res.stdout)
        # The later roots still ran.
        self.assertIn("scripts test suite: 2 cases", res.stdout)

    def test_a_failing_lib_does_not_hide_mesh(self):
        base = self.runner({"lib": {"test_l.py": FAILING},
                            "mesh": {"test_m.py": passing(5)}}, floors=5)
        res = self.run_sh(base, "-j", "2")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("==> mesh test suite", res.stdout)
        self.assertIn("mesh test suite: 5 cases", res.stdout)

    def _signal_the_script(self, signum, want, jobs):
        pidfile = self.tmp / "pids"
        base = self.runner({"lib": {"test_h1.py": sleeper(pidfile),
                                    "test_h2.py": sleeper(pidfile)}})
        proc = self.start_sh(base, "-j", jobs)
        self.addCleanup(proc.kill)
        # -j 1 is one discover process holding both sleepers in turn; it
        # writes one line, then the second module is never reached.
        pids = pids_in(pidfile, 2 if jobs != "1" else 1)
        # The log exists while the root runs.
        self.assertEqual(len(self.leftover_logs()), 1)
        proc.send_signal(signum)
        try:
            rc = proc.wait(timeout=60)
        finally:
            proc.stdout.close()
            proc.stderr.close()
        self.assertEqual(rc, want)
        self.assertEqual(self.leftover_logs(), [],
                         "the suite log was left behind")
        if jobs != "1":
            # -j 1 hands the signal to the one discover process, whose own
            # grandchildren it never knew about; the parallel runner is
            # what owns process groups.
            self.assertEqual(wait_dead(pids), [],
                             "workers survived signal %d" % signum)
        else:
            self.assertEqual(wait_dead(pids[:1]), [])

    def test_sigint_mid_run_removes_the_log_and_leaves_no_worker(self):
        self._signal_the_script(signal.SIGINT, 130, "2")

    def test_sigterm_mid_run_removes_the_log_and_leaves_no_worker(self):
        self._signal_the_script(signal.SIGTERM, 143, "2")

    def test_sigterm_at_j1_still_exits_143_and_removes_the_log(self):
        self._signal_the_script(signal.SIGTERM, 143, "1")


def store_writer(*steps):
    """A passing module whose first case does `steps` under its root.

    The root is the directory above the module's own, which is what the
    runner treats as the checkout. A step is ("write", rel, text),
    ("remove", rel) or ("temp",), the last writing only to a private
    temporary directory.
    """
    return textwrap.dedent("""\
        import os, tempfile, unittest

        ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        STEPS = %r


        class Cases(unittest.TestCase):
            def test_it(self):
                for step in STEPS:
                    if step[0] == "write":
                        path = os.path.join(ROOT, step[1])
                        os.makedirs(os.path.dirname(path), exist_ok=True)
                        with open(path, "w") as fh:
                            fh.write(step[2])
                    elif step[0] == "remove":
                        os.unlink(os.path.join(ROOT, step[1]))
                    else:
                        with tempfile.TemporaryDirectory() as tmp:
                            with open(os.path.join(tmp, "x"), "w") as fh:
                                fh.write("scratch")

            def test_second_case(self):
                self.assertTrue(True)
        """) % (steps,)


class LiveStoreGuardTests(Fixture):
    """--check-live-store: data/, identity/ and logs/ are the live store.

    In the main tree those directories are bind-mounted into the running
    services, so a test that writes there overwrites live state. The guard is
    off unless asked for, because the services themselves write them.
    """

    FLAG = "--check-live-store"

    def seed(self, rel, text="seed"):
        path = self.tmp / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def test_a_module_that_writes_data_local_fails_the_run_and_names_the_path(self):
        d = self.tree({"test_w.py": store_writer(("write", "data/local/x", "1"))})
        res = self.parallel(d, self.FLAG)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("created  data/local/x", res.stdout)
        self.assertIn("created  data\n", res.stdout)   # the directory itself
        self.assertIn("FAILED (live store=", res.stdout)
        # The module itself passed, and its count is still reported, so the
        # floor in test.sh can read it.
        self.assertIn("ok   lib/test_w.py", res.stdout)
        self.assertRegex(res.stdout, r"(?m)^Ran 2 tests in ")

    def test_a_module_that_writes_only_its_temp_dir_passes(self):
        d = self.tree({"test_t.py": store_writer(("temp",))})
        res = self.parallel(d, self.FLAG)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertNotIn("live store", res.stdout)
        self.assertRegex(res.stdout, r"(?m)^OK$")

    def test_without_the_flag_neither_fails(self):
        d = self.tree({
            "test_w.py": store_writer(("write", "data/local/x", "1")),
            "test_t.py": store_writer(("temp",)),
        })
        res = self.parallel(d)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertNotIn("live store", res.stdout)
        self.assertTrue((self.tmp / "data" / "local" / "x").exists())

    def test_identity_and_logs_are_guarded_too(self):
        d = self.tree({"test_w.py": store_writer(
            ("write", "identity/current/dinfo.json", "{}"),
            ("write", "logs/run.log", "line"))})
        res = self.parallel(d, self.FLAG)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("created  identity/current/dinfo.json", res.stdout)
        self.assertIn("created  logs/run.log", res.stdout)

    def test_a_changed_file_and_a_removed_file_are_named(self):
        self.seed("data/local/keep", "before")
        self.seed("data/local/gone", "before")
        self.seed("data/local/same", "before")
        d = self.tree({"test_w.py": store_writer(
            ("write", "data/local/keep", "after, and longer"),
            ("remove", "data/local/gone"))})
        res = self.parallel(d, self.FLAG)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("changed  data/local/keep", res.stdout)
        self.assertIn("removed  data/local/gone", res.stdout)
        self.assertNotIn("data/local/same", res.stdout)
        # data/local itself is the same directory: not a finding.
        self.assertNotIn("changed  data/local\n", res.stdout)

    def test_a_store_that_is_there_and_left_alone_passes(self):
        self.seed("data/local/device_list.json", "{}")
        self.seed("identity/current/dinfo.json", "{}")
        self.seed("logs/old.log", "old")
        d = self.tree({"test_t.py": store_writer(("temp",))})
        res = self.parallel(d, self.FLAG)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_a_rewrite_with_the_same_size_is_still_a_change(self):
        # mtime_ns moves even when the size does not.
        self.seed("data/local/keep", "same")
        d = self.tree({"test_w.py": store_writer(
            ("write", "data/local/keep", "same"))})
        time.sleep(0.05)
        res = self.parallel(d, self.FLAG)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("changed  data/local/keep", res.stdout)

    def test_a_failing_module_keeps_its_status_and_the_paths_are_still_named(self):
        d = self.tree({
            "test_a_bad.py": FAILING,
            "test_b_w.py": store_writer(("write", "logs/z", "1")),
        })
        res = self.parallel(d, self.FLAG)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("right-marker-7731", res.stdout)
        self.assertIn("created  logs/z", res.stdout)
        self.assertIn("FAILED (modules=1, live store=", res.stdout)

    def test_the_root_is_the_parent_of_the_discover_directory(self):
        # A data/ beside some other directory is not this run's store.
        other = self.tmp / "elsewhere"
        d = self.tree({"test_w.py": store_writer(("write", "data/x", "1"))},
                      name="elsewhere/lib")
        self.assertEqual(d.parent, other)
        self.assertEqual(self.parallel(d, self.FLAG).returncode, 1)
        self.assertFalse((self.tmp / "data").exists())

    def test_test_sh_passes_the_flag_through_at_every_job_count(self):
        writes = {"lib": {"test_w.py": store_writer(
            ("write", "data/local/x", "1"))}}
        jobs = (("-j", "1"), ("-j", "2"))

        def run(n, args):
            # A tree of its own each: the module writes into its checkout.
            return self.run_sh(self.runner(writes, name="runner%d" % n),
                               self.FLAG, *args)

        results = self.together(
            *[lambda n=n, a=a: run(n, a) for n, a in enumerate(jobs)])
        for args, res in zip(jobs, results, strict=True):
            with self.subTest(args=args):
                self.assertNotEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertIn("created  data/local/x", res.stdout)
                # The other roots still ran and reported their floors.
                for root in ("mesh", "lan", "ot", "scripts"):
                    self.assertIn("%s test suite: 2 cases" % root, res.stdout)
        self.assertEqual(self.leftover_logs(), [])

    def test_test_sh_without_the_flag_does_not_check(self):
        base = self.runner({"lib": {"test_w.py": store_writer(
            ("write", "data/local/x", "1"))}})
        for args in (("-j", "1"), ("-j", "2")):
            with self.subTest(args=args):
                res = self.run_sh(base, *args)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertNotIn("live store", res.stdout)

    def test_test_sh_clean_run_with_the_flag_is_status_zero(self):
        base = self.runner({})
        res = self.run_sh(base, self.FLAG, "-j", "1")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        for root in _ROOTS:
            self.assertIn("%s test suite: 2 cases" % root, res.stdout)

    def test_both_helps_say_what_it_is_and_why_it_is_opt_in(self):
        res = subprocess.run(
            [sys.executable, str(PARALLEL), "--help"], capture_output=True,
            text=True, timeout=60, cwd=str(ROOT), env=BARE_ENV)
        self.assertEqual(res.returncode, 0, res.stderr)
        sh = subprocess.run(
            ["sh", str(SCRIPTS / "test.sh"), "--help"], capture_output=True,
            text=True, timeout=60, cwd=str(ROOT), env=BARE_ENV)
        self.assertEqual(sh.returncode, 0, sh.stderr)
        for text in (res.stdout, sh.stdout):
            flat = " ".join(text.split())
            self.assertIn(self.FLAG, flat)
            self.assertIn("live store", flat)
            self.assertIn("Off by default", flat)

    def test_ci_turns_it_on_for_the_unit_job(self):
        with open(ROOT / ".github" / "workflows" / "tests.yml",
                  encoding="utf-8") as fh:
            text = fh.read(1 << 20)
        # Both: two workers named rather than left to the image's cores, and
        # the live-store guard on.
        self.assertRegex(text, r"(?m)^\s+run: sh scripts/test\.sh "
                               r"-j 2 --check-live-store\s*$")
        self.assertEqual(len(re.findall(r"(?m)^\s+run: sh scripts/test\.sh\b",
                                        text)), 1)


# Reports, as two cases, the dispositions the runner handed its discover
# command. SIG_IGN on either is what a background job of a non-interactive shell
# inherits, and what exec then keeps.
SIGNAL_REPORT = textwrap.dedent("""\
    import signal
    import unittest


    class Cases(unittest.TestCase):
        def test_sigint_is_python_default_not_ignored(self):
            got = signal.getsignal(signal.SIGINT)
            self.assertIsNot(got, signal.SIG_IGN, "SIGINT is SIG_IGN")
            self.assertIs(got, signal.default_int_handler, repr(got))

        def test_sigquit_is_the_default_not_ignored(self):
            got = signal.getsignal(signal.SIGQUIT)
            self.assertIsNot(got, signal.SIG_IGN, "SIGQUIT is SIG_IGN")
            self.assertEqual(got, signal.SIG_DFL, repr(got))
    """)


class InheritedSignalTests(Fixture):
    """The discover command must not start with SIGINT or SIGQUIT ignored.

    test.sh starts each root as a background job, and a background job in a
    non-interactive shell has both signals set to SIG_IGN, which exec keeps.
    Python then installs no KeyboardInterrupt handler, so a case that sends ^C
    to a child (test_sigint_inside_the_worker_import_is_not_a_traceback) passed
    without testing anything. -j N was never affected: test-parallel.py
    catches the signals, and a caught signal is reset to the default by exec.
    """

    def run_with(self, *args):
        base = self.runner({"lib": {"test_sig.py": SIGNAL_REPORT}})
        return self.run_sh(base, *args)

    def test_j1_hands_the_discover_command_the_default_signals(self):
        res = self.run_with("-j", "1")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("lib test suite: 2 cases", res.stdout)
        # -j 1 stays the plain discover command: no per-module line.
        self.assertNotIn("ok   lib/test_sig.py", res.stdout)

    def test_j2_does_too(self):
        res = self.run_with("-j", "2")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("ok   lib/test_sig.py", res.stdout)

    def test_the_guard_at_j1_does_too(self):
        res = self.run_with("--check-live-store", "-j", "1")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_a_signal_sent_to_a_j1_run_still_ends_it_and_removes_the_log(self):
        # The wrapper execs the discover command, so the job's pid is still
        # the command itself and the trap's kill reaches it.
        base = self.runner({"lib": {"test_hold.py": textwrap.dedent("""\
            import time
            import unittest


            class Cases(unittest.TestCase):
                def test_hold(self):
                    time.sleep(60)

                def test_other(self):
                    pass
            """)}})
        proc = self.start_sh(base, "-j", "1")
        self.addCleanup(proc.wait)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and not os.listdir(self.tmp / "tmpdir"):
            time.sleep(0.05)
        time.sleep(0.5)
        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=30)
        self.assertEqual(proc.returncode, 143, out + err)
        self.assertEqual(self.leftover_logs(), [])


class RunnerTextTests(unittest.TestCase):
    """What test_checked_in_config.py reads out of test.sh, kept true here
    too, so a rewrite of the runner fails near the code that depends on it."""

    def setUp(self):
        with open(SCRIPTS / "test.sh", encoding="utf-8") as fh:
            self.text = fh.read(1 << 20)

    def test_each_root_keeps_one_literal_discover_line(self):
        found = re.findall(
            r"""unittest\s+discover\s+-s\s+"\$ROOT/([^"]+)"\s+-p\s+'([^']+)'""",
            self.text)
        self.assertEqual(found, [(r, "test_*.py") for r in _ROOTS])

    def test_the_parallel_runner_is_stdlib_only_and_not_discovered(self):
        self.assertFalse(PARALLEL.name.startswith("test_"))
        with open(PARALLEL, encoding="utf-8") as fh:
            src = fh.read(1 << 20)
        imports = set(re.findall(r"(?m)^(?:import|from)\s+([A-Za-z_][\w.]*)",
                                 src))
        stdlib = set(sys.stdlib_module_names)
        self.assertEqual({m.split(".")[0] for m in imports} - stdlib, set())


if __name__ == "__main__":
    unittest.main()
