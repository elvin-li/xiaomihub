#!/usr/bin/env python3
"""Run one `unittest discover` root as one process per test module.

    test-parallel.py [-j N] [--module-timeout S] [-v] -- python3 -m unittest \\
        discover -s DIR -p 'test_*.py' [-q]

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

Stdlib only. Environment is passed through unchanged (XH_REQUIRE_OPTIONAL
and PYTHONPATH must reach the cases).
"""
import argparse
import concurrent.futures
import fnmatch
import os
import re
import signal
import subprocess
import sys
import threading
import time

_RAN_RE = re.compile(r"^Ran ([0-9]+) tests? in ", re.MULTILINE)
_CHUNK = 65536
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


def main(argv):
    ap = argparse.ArgumentParser(
        prog="test-parallel.py",
        usage="test-parallel.py [-j N] [--module-timeout S] [-v] -- "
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

    for signum in _EXIT_FOR_SIGNAL:
        signal.signal(signum, _on_signal)

    began = time.monotonic()
    # Biggest file first, so the long pole starts at once; printing is by
    # sorted name regardless.
    order = sorted(range(len(paths)),
                   key=lambda i: -os.stat(paths[i]).st_size)
    failed = 0
    first_rc = 0
    total = 0
    unknown = False
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=opts.jobs)
    try:
        futures = {i: pool.submit(_run_module, cmd, at, paths[i],
                                  opts.module_timeout) for i in order}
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
        pool.shutdown(wait=False, cancel_futures=True)

    wall = time.monotonic() - began
    print()
    if not unknown:
        print("Ran %d tests in %.3fs" % (total, wall))
    print("OK" if not failed else "FAILED (modules=%d)" % failed)
    return first_rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
