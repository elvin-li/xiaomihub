#!/usr/bin/env python3
"""Run one `unittest discover` root as one process per test module.

    test-parallel.py [-j N] [--module-timeout S] [-v] [--check-live-store] \\
        -- python3 -m unittest discover -s DIR -p 'test_*.py' [-q]

Everything after `--` is the discover command exactly as scripts/test.sh
would have run it whole. The `-s DIR` and `-p PATTERN` in it are read, the
files DIR/PATTERN names are listed (no recursion, which is what `discover`
without a package does too), and each file is run as the same command with
the pattern replaced by that file's name. Output is held back and printed in
sorted module order, so a run reads the same at -j 1 and -j 8.

A module passes only on exit status 0 AND a `Ran N tests in ...` line. A
missing summary, a death by signal and a timeout are failures: this is the
"refusal, not a zero" rule suite_floor() in scripts/test.sh applies to a
whole root, applied to each module. When any module has no summary no
`Ran` total is printed at all, so suite_floor refuses the root as well.

A module that needs something only one process on the machine can have (a
fixed port such as UDP 54321) says so with one module-level line,

    XH_TEST_EXCLUSIVE = ("udp:54321",)

a tuple (or list) of resource names. The line is read from the module's source
with `ast`, never by importing it, and only a top-level assignment counts, so
the same words in a docstring or inside a function declare nothing. Two modules
that name the same resource never run at the same time; every other pair still
does. A declaration that is not a string or a sequence of non-empty strings
without whitespace is a refusal (status 2), not a module that quietly runs
unprotected. The rule holds within one invocation of this runner, which is one
`unittest discover` root.

A module that is known to take long says so with one more module-level line,

    XH_TEST_WEIGHT = 75

roughly its seconds on a quiet machine. The runner starts the modules that
declare a weight first, heaviest first, and the rest after them biggest file
first, so a long module that lives in a small file (a scan, a build, a wait)
starts at once instead of at the tail of the queue. It is read the same way,
out of the source with `ast`, and is only an order: a module with no weight, or
a wrong one, runs all the same and prints the same. A weight that is not a
positive number is a refusal (status 2). Nothing is written to disk to keep
it; the number is in the file, in review, like XH_TEST_EXCLUSIVE.

--check-live-store (opt-in) fails a run that created, changed or removed
anything under data/, identity/ or logs/ of the checkout the root belongs to
(the parent of the `-s DIR` directory). The three are recorded before the
first module starts and compared after the last one has been killed, as
path -> inode, size and mtime_ns; every difference is named and the status is 1
(a directory is compared by inode only, since adding a file under it moves its
mtime). Off by default because in the main tree those directories are the live
store: the running services write them all the time, and a guard that was on
there would fail for writes that are not the tests'. Turn it on where nothing
else writes them (CI, a fresh clone).

Stdlib only. Environment is passed through unchanged (XH_REQUIRE_OPTIONAL
and PYTHONPATH must reach the cases).
"""
import argparse
import ast
import concurrent.futures
import fnmatch
import os
import re
import signal
import stat
import subprocess
import sys
import threading
import time

_RAN_RE = re.compile(r"^Ran ([0-9]+) tests? in ", re.MULTILINE)
_CHUNK = 65536
EXCLUSIVE_VAR = "XH_TEST_EXCLUSIVE"
WEIGHT_VAR = "XH_TEST_WEIGHT"
_SOURCE_CAP = 8 << 20     # largest test module is ~250 KB; this is a bound, not a size
LIVE_DIRS = ("data", "identity", "logs")
_SNAPSHOT_CAP = 200000   # entries; a bound on the walk, not a size
_EXIT_FOR_SIGNAL = {
    signal.SIGHUP: 129,
    signal.SIGINT: 130,
    signal.SIGQUIT: 131,
    signal.SIGTERM: 143,
}

_live = {}            # pid -> Popen, every worker whose group is still running
_stopping = False


def _kill_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _kill_all():
    for proc in list(_live.values()):
        _kill_group(proc)


def _on_signal(signum, _frame):
    global _stopping
    if _stopping:
        return
    _stopping = True
    _kill_all()
    try:
        sys.stdout.flush()
    except (OSError, ValueError):
        pass
    os._exit(_EXIT_FOR_SIGNAL.get(signum, 1))


def _split(argv):
    """(options before `--`, command after it). The command may be empty."""
    if "--" in argv:
        i = argv.index("--")
        return argv[:i], argv[i + 1:]
    return argv, []


def _discover_args(cmd):
    """(start dir, pattern, index of the pattern word) from a discover command."""
    start = pattern = None
    at = -1
    for i, word in enumerate(cmd):
        if word == "-s" and i + 1 < len(cmd):
            start = cmd[i + 1]
        elif word == "-p" and i + 1 < len(cmd):
            pattern, at = cmd[i + 1], i + 1
    return start, pattern, at


class ExclusiveError(ValueError):
    """A module's XH_TEST_EXCLUSIVE line is not a set of resource names."""


def _declarations(path):
    """(frozenset of resources, weight or None) the module at `path` declares.

    Read from its source, never by importing it. A file that cannot be read or
    parsed declares nothing here; it fails by itself when it is run, which is
    reported. A declaration that parses but is not what it should be raises
    ExclusiveError: names for XH_TEST_EXCLUSIVE, a positive number for
    XH_TEST_WEIGHT.
    """
    try:
        with open(path, "rb") as fh:
            raw = fh.read(_SOURCE_CAP + 1)
    except OSError:
        return frozenset(), None
    if len(raw) > _SOURCE_CAP:
        raise ExclusiveError("%s is over %d bytes; its %s line cannot be read"
                             % (path, _SOURCE_CAP, EXCLUSIVE_VAR))
    try:
        tree = ast.parse(raw)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return frozenset(), None
    found = frozenset()
    weight = None
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        targets = {t.id for t in node.targets if isinstance(t, ast.Name)}
        if EXCLUSIVE_VAR not in targets and WEIGHT_VAR not in targets:
            continue
        try:
            value = ast.literal_eval(node.value)
        except (ValueError, SyntaxError, TypeError, RecursionError, MemoryError):
            value = None
        if WEIGHT_VAR in targets:
            if (isinstance(value, bool) or not isinstance(value, (int, float))
                    or not 0 < value < float("inf")):
                raise ExclusiveError(
                    "%s line %d: %s must be a positive number"
                    % (path, node.lineno, WEIGHT_VAR))
            weight = float(value)    # the last assignment is the one in force
        if EXCLUSIVE_VAR not in targets:
            continue
        if isinstance(value, str):
            value = (value,)
        if (not isinstance(value, (tuple, list))
                or not all(isinstance(v, str) and v
                           and not any(c.isspace() for c in v) for v in value)):
            raise ExclusiveError(
                "%s line %d: %s must be a string or a tuple/list of non-empty "
                "strings without whitespace" % (path, node.lineno, EXCLUSIVE_VAR))
        found = frozenset(value)     # the last assignment is the one in force
    return found, weight


def _exclusive_names(path):
    """frozenset of the resources the module at `path` declares, from its source."""
    return _declarations(path)[0]


def _start_order(paths, weights):
    """Indexes of `paths` in the order they should start.

    Modules with a declared weight first, heaviest first; then the rest, the
    biggest file first (a bigger file is a rough guess for a longer run). Ties
    fall back to the sorted position, so the order is the same on every run.
    """
    def key(i):
        if weights[i] is not None:
            return (0, -weights[i], 0, i)
        return (1, 0, -os.stat(paths[i]).st_size, i)
    return sorted(range(len(paths)), key=key)


class SnapshotError(Exception):
    """The live store could not be recorded, so it cannot be compared."""


def _snapshot(root):
    """{relative path: ("d", inode) | ("f", inode, size, mtime_ns)} for LIVE_DIRS.

    lstat throughout, so a symlink is recorded as itself and never followed
    out of the tree. An absent directory simply has no entries.
    """
    seen = {}
    todo = list(LIVE_DIRS)
    while todo:
        rel = todo.pop()
        try:
            st = os.lstat(os.path.join(root, rel))
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise SnapshotError("cannot stat %s: %s" % (rel, exc)) from exc
        if len(seen) >= _SNAPSHOT_CAP:
            raise SnapshotError("more than %d entries under %s; too large to "
                                "guard" % (_SNAPSHOT_CAP, ", ".join(LIVE_DIRS)))
        if stat.S_ISDIR(st.st_mode):
            seen[rel] = ("d", st.st_ino)
            try:
                with os.scandir(os.path.join(root, rel)) as it:
                    todo.extend(os.path.join(rel, e.name) for e in it)
            except OSError as exc:
                raise SnapshotError("cannot list %s: %s" % (rel, exc)) from exc
        else:
            seen[rel] = ("f", st.st_ino, st.st_size, st.st_mtime_ns)
    return seen


def _differences(before, after):
    """Sorted (path, "created" | "changed" | "removed") between two snapshots."""
    out = []
    for rel in sorted(set(before) | set(after)):
        if rel not in before:
            out.append((rel, "created"))
        elif rel not in after:
            out.append((rel, "removed"))
        elif before[rel] != after[rel]:
            out.append((rel, "changed"))
    return out


def _run_module(cmd, at, path, timeout):
    """(rc, output bytes, cases or None, seconds, note) for one module."""
    begin = time.monotonic()
    if _stopping:
        return 1, b"", None, 0.0, "not started"
    argv = list(cmd)
    argv[at] = os.path.basename(path)
    proc = subprocess.Popen(
        argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL, start_new_session=True)
    _live[proc.pid] = proc
    if _stopping:
        _kill_group(proc)
    chunks = []

    def drain():
        while True:
            data = proc.stdout.read(_CHUNK)
            if not data:
                return
            chunks.append(data)

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    note = ""
    try:
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            note = "timed out after %gs" % timeout
            _kill_group(proc)
            rc = proc.wait()
        # Whatever the module's tests left running in its group goes too, or
        # a grandchild holding the pipe would keep the reader here for good.
        _kill_group(proc)
        reader.join(10)
    finally:
        _live.pop(proc.pid, None)
        if not reader.is_alive():
            proc.stdout.close()
    out = b"".join(chunks)
    found = _RAN_RE.findall(out.decode("utf-8", "replace"))
    cases = int(found[-1]) if found else None
    if rc < 0:
        note = note or "killed by signal %d" % -rc
    return rc, out, cases, time.monotonic() - begin, note


class _Schedule:
    """Hands modules to `jobs` worker threads, never two sharing a resource.

    `order` is the start order (see _start_order). A worker takes the first
    module in it whose declared resources are all free, holds them until that
    module's process group is gone, then wakes the others. Every module has a
    Future from the start so the caller can print in sorted order as before; a
    resource shared by nothing else costs nothing.
    """

    def __init__(self, jobs, order, names, run):
        self._cond = threading.Condition()
        self._pending = list(order)
        self._names = names
        self._held = set()
        self._run = run
        self.futures = {i: concurrent.futures.Future() for i in order}
        self._threads = [threading.Thread(target=self._work, daemon=True)
                         for _ in range(jobs)]

    def start(self):
        for t in self._threads:
            t.start()

    def cancel(self):
        with self._cond:
            self._pending = []
            self._cond.notify_all()

    def _take(self):
        with self._cond:
            while True:
                if not self._pending:
                    return None
                for i in self._pending:
                    if not (self._names[i] & self._held):
                        self._pending.remove(i)
                        self._held |= self._names[i]
                        return i
                self._cond.wait()

    def _work(self):
        while True:
            i = self._take()
            if i is None:
                return
            fut = self.futures[i]
            try:
                fut.set_result(self._run(i))
            except BaseException as exc:  # noqa: BLE001 - the caller re-raises
                fut.set_exception(exc)
            finally:
                with self._cond:
                    self._held -= self._names[i]
                    self._cond.notify_all()


def main(argv):
    ap = argparse.ArgumentParser(
        prog="test-parallel.py",
        usage="test-parallel.py [-j N] [--module-timeout S] [-v] "
              "[--check-live-store] -- "
              "<unittest discover command>",
        description="Run each test module of one unittest discover root in "
                    "its own process and print the results in module order.")
    ap.add_argument("-j", "--jobs", type=int, default=1,
                    help="modules to run at once (default 1)")
    ap.add_argument("--module-timeout", type=float, default=600.0,
                    help="seconds before a module's process group is killed "
                         "(default 600)")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="print the output of passing modules too")
    ap.add_argument("--check-live-store", action="store_true",
                    help="fail the run (status 1, each path named) if it "
                         "created, changed or removed anything under data/, "
                         "identity/ or logs/ of the checkout. Off by default: "
                         "in the main tree those directories are the live "
                         "store and the running services write them, so use "
                         "it where nothing else does (CI, a fresh clone)")
    opts_argv, cmd = _split(argv)
    opts = ap.parse_args(opts_argv)
    if opts.jobs < 1 or opts.module_timeout <= 0:
        ap.error("-j and --module-timeout must be positive")
    if not cmd:
        ap.error("no discover command after --")
    start, pattern, at = _discover_args(cmd)
    if start is None or pattern is None:
        ap.error("the command needs -s DIR and -p PATTERN")
    try:
        names = sorted(n for n in os.listdir(start)
                       if fnmatch.fnmatchcase(n, pattern)
                       and os.path.isfile(os.path.join(start, n)))
    except OSError as exc:
        print("test-parallel.py: cannot list %s: %s" % (start, exc),
              file=sys.stderr)
        return 2
    if not names:
        print("test-parallel.py: no file in %s matches %s; refusing to call "
              "an empty root a pass" % (start, pattern), file=sys.stderr)
        return 2
    paths = [os.path.join(start, n) for n in names]
    rel = [os.path.join(os.path.basename(os.path.normpath(start)), n)
           for n in names]
    try:
        declared = [_declarations(p) for p in paths]
    except ExclusiveError as exc:
        print("test-parallel.py: %s; refusing to run it unprotected" % exc,
              file=sys.stderr)
        return 2

    exclusive = [d[0] for d in declared]
    weights = [d[1] for d in declared]

    live_root = os.path.dirname(os.path.abspath(start))
    before = None
    if opts.check_live_store:
        try:
            before = _snapshot(live_root)
        except SnapshotError as exc:
            print("test-parallel.py: --check-live-store: %s" % exc,
                  file=sys.stderr)
            return 2

    for signum in _EXIT_FOR_SIGNAL:
        signal.signal(signum, _on_signal)

    began = time.monotonic()
    # Declared-heavy modules first, then the biggest file first, so the long
    # pole starts at once; printing is by sorted name regardless.
    order = _start_order(paths, weights)
    failed = 0
    first_rc = 0
    total = 0
    unknown = False
    schedule = _Schedule(
        opts.jobs, order, exclusive,
        lambda i: _run_module(cmd, at, paths[i], opts.module_timeout))
    try:
        schedule.start()
        futures = schedule.futures
        for i in range(len(paths)):
            rc, out, cases, secs, note = futures[i].result()
            ok = rc == 0 and cases is not None
            if ok:
                total += cases
                print("ok   %s  %d cases  %.1fs" % (rel[i], cases, secs))
                if opts.verbose and out:
                    sys.stdout.flush()
                    sys.stdout.buffer.write(out)
            else:
                failed += 1
                if cases is None:
                    unknown = True
                else:
                    total += cases
                if first_rc == 0:
                    first_rc = rc if rc > 0 else 1
                print("--- FAIL %s (rc=%d%s%s) ---" % (
                    rel[i], rc, ", " + note if note else "",
                    "" if cases is not None else ", no 'Ran N tests' summary"))
                sys.stdout.flush()
                sys.stdout.buffer.write(out)
                if out and not out.endswith(b"\n"):
                    sys.stdout.buffer.write(b"\n")
                print("--- end %s ---" % rel[i])
            sys.stdout.flush()
    finally:
        _kill_all()
        schedule.cancel()

    touched = []
    if before is not None:
        try:
            touched = _differences(before, _snapshot(live_root))
        except SnapshotError as exc:
            print("test-parallel.py: --check-live-store: %s" % exc,
                  file=sys.stderr)
            return 2
        if touched:
            print("--- live store touched: %d path(s) under %s ---"
                  % (len(touched), ", ".join(d + "/" for d in LIVE_DIRS)))
            for rel, what in touched:
                print("%-8s %s" % (what, rel))
            print("--- end live store ---")

    wall = time.monotonic() - began
    print()
    if not unknown:
        print("Ran %d tests in %.3fs" % (total, wall))
    if failed:
        print("FAILED (modules=%d%s)" % (
            failed, ", live store=%d" % len(touched) if touched else ""))
    elif touched:
        print("FAILED (live store=%d)" % len(touched))
    else:
        print("OK")
    return first_rc or (1 if touched else 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
