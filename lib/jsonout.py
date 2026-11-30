"""One JSON document on stdout, for the CLIs whose stdout is their API.

Two things go wrong when a command prints a device list, and both of them
belong here rather than in each caller:

Encoding. JSON is utf-8 by definition (RFC 8259 8.1), but `sys.stdout` takes
its codec from the process locale and uses strict error handling. Under
LC_ALL=C with the C.UTF-8 coercion off — a bare container, a cron job,
BusyBox init — that codec is ascii, so a device named in Chinese (the normal
case in this repo's inventory.json) raised UnicodeEncodeError. `xh devices`
and `xh lan scan` both ended in a traceback, and because the exception lands
mid-write the bytes already flushed are a truncated document. Writing
through `sys.stdout.buffer` sidesteps the locale entirely: the caller gets
utf-8 whatever LANG says, which is the only encoding the output was ever
documented to be.

Unencodable text. utf-8 has no encoding for a lone surrogate, and JSON does:
`json.loads('"\\ud800"')` is a str holding U+D800, so a `\\udXXX` escape in a
gateway HTTP body or in inventory.json travels through a device row and
reaches the encoder. That raised UnicodeEncodeError out of a command whose
stdout is its API, after the rows had already gone to stderr. See `_encode`.

Closed pipes. `xh lan scan | head -1` closes stdout under the writer. That
is a normal way to use a JSON command, not a failure, so it exits non-zero
quietly instead of letting the interpreter print "Exception ignored in:
<_io.TextIOWrapper ...>" from its final flush.

`sys.stdout` is not always a real file object — tests replace it — so the
buffer is used when it is there and the text stream when it is not. Nor is it
always an object at all: see `_usable`.
"""
from __future__ import annotations

import json
import math
import os
import sys


def _usable(stream, method: str = "write") -> bool:
    """True when `stream` can take the call the caller is about to make.

    sys.stdout and sys.stderr are *None*, not a closed file, when their fd was
    closed before the interpreter started — `python3 -m mesh.meshctl backends
    >&-`, `xh devices 1>&-`, an init script or a supervisor that discards a
    stream. Every guard in this module was written for the other failure, a
    pipe whose reader went away, and catches BrokenPipeError/OSError/ValueError
    accordingly. None raises AttributeError, which is in none of those clauses,
    so the sink this module exists to keep a traceback off of was the one that
    produced one. Measured on the tree before this, with fd 1 closed:

        python3 -m mesh.meshctl backends   ->  exit 1, two tracebacks
        python3 lib/device_list.py --help  ->  exit 1, two tracebacks

    against a documented 0 for both — `--help` is 0 everywhere in this repo,
    and `backends` prints a fixed table and cannot fail. Two tracebacks
    because settle() raises again out of the `finally` that was added to make
    the refusal paths quiet, so the second one replaces whatever the first left
    behind.

    lib/loglimit.py emit() makes the same test with the same reasoning for the
    four long-running entrypoints ("None, not a closed file, when the fd was
    closed before exec"). This is the CLI half of it: the guard has to be a
    question about the object, not a clause on the exception, because
    AttributeError is also what a defect in a caller's own formatting raises
    and that one has to keep surfacing.

    Asked about the method rather than about the type, so settle() — whose
    whole call is `flush()` — keeps working for a stand-in that has one and no
    `write`, which is what the suites hand it.
    """
    return hasattr(stream, method)


def _silence_stdout() -> int:
    """Point stdout at /dev/null so the interpreter's last flush is quiet."""
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return 1
    try:
        os.dup2(fd, sys.stdout.fileno())
    except (OSError, ValueError, AttributeError):
        pass
    finally:
        os.close(fd)
    return 1


def _encode(text: str) -> bytes:
    """`text` as utf-8 bytes, always. Never raises.

    A lone surrogate is not encodable as utf-8, and `json.dumps` will happily
    put one in the document: `json.loads('"\\ud800"')` is a one-character str
    holding U+D800, so any `\\udXXX` escape in a gateway body or in
    inventory.json reaches here intact. `text.encode("utf-8")` then raised
    UnicodeEncodeError — a ValueError, not a BrokenPipeError — out of write(),
    out of emit(), and out of `xh devices` and `xh lan scan` as a traceback,
    with the rows already printed to stderr and a truncated document on
    stdout.

    Same fallback lib/hubconf.py _emit() uses for the same reason, and in the
    same order: surrogateescape first, so a value that came in as bytes goes
    back out as those bytes, and backslashreplace for a surrogate that is not
    a smuggled byte. Either way the document stays valid utf-8 and the caller
    still gets an exit status rather than a stack trace.
    """
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        pass
    try:
        return text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return text.encode("utf-8", "backslashreplace")


def write(text: str) -> int:
    """Write `text` to stdout as utf-8. 0 on success, 1 when it cannot.

    A closed pipe is the ordinary case (`xh lan scan | head -1`). The rest of
    the OSError/ValueError family is here for the same reason lib/hubconf.py
    _emit() carries it: this is the last thing a CLI does, so a write that
    cannot happen has to be an exit status. Letting it out would print a
    traceback after a partial document, which is worse for a reader parsing
    stdout than a non-zero exit with nothing further on it.

    A stdout of None is that same "cannot happen" and is answered the same way,
    before the write rather than through the exception clauses — see _usable().
    There is no fd to point at /dev/null in that case, because there was never
    a stream holding one.
    """
    stream = sys.stdout
    if not _usable(stream):
        return 1
    buffer = getattr(stream, "buffer", None)
    try:
        if buffer is None:
            # A StringIO or a stand-in: it has no byte layer to write to,
            # and it is not subject to the locale either.
            stream.write(text)
            stream.flush()
        else:
            # Flush first: anything already written through the text layer
            # has to reach the fd before these bytes do.
            data = _encode(text)
            stream.flush()
            buffer.write(data)
            buffer.flush()
    except BrokenPipeError:
        return _silence_stdout()
    except (OSError, ValueError):
        return 1
    return 0


_stderr_lost = False


def _silence_stderr() -> None:
    """_silence_stdout() for the other sink. Only after it is known broken."""
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        os.dup2(fd, sys.stderr.fileno())
    except (OSError, ValueError, AttributeError):
        pass
    finally:
        os.close(fd)


def note(*parts) -> None:
    """One diagnostic line on stderr. A closed stderr must not end the run.

    This module exists because stdout is these CLIs' API and a closed pipe is an
    ordinary way to read one. Their *other* sink was left to bare print()s, and
    that reopened the same hole one redirection away, because the notes are
    written before the document:

      * `xh devices 2>&1 | head -1` — the device rows go to stderr, one per
        device, and the JSON document follows them on stdout. A LAN with more
        rows than the reader wants meant a stderr write failed part-way through
        the loop and the document was never written at all;
      * `python3 -m mesh.meshctl detect 2>&1 | head -1` with XH_OFFLINE=1 —
        cmd_detect() print()s "not detecting: ..." and *then* calls _emit(), so
        the note took the payload with it and left a BrokenPipeError out of
        main();
      * `xh peers 2>&1 | grep -q ...` — the no-host warning is written before
        the peers query runs.

    In each case the same command without `2>&1` produced the document. stderr
    here is a note about the run; stdout is the run's result, and losing the
    result to a note about it is backwards.

    Written through with flush=True on purpose. stderr is line-buffered rather
    than unbuffered, and the whole lesson of `settle()` below is that a sink
    whose failure is deferred to interpreter shutdown fails where nothing can
    absorb it. Flushing here means note() either delivers the line or learns
    that it cannot, at the point of writing.

    Once stderr has gone the rest of the notes are dropped rather than retried,
    and the fd is pointed at /dev/null so the interpreter's final flush stays
    quiet — the same contract `write()` keeps for stdout.
    """
    note_text(" ".join(str(part) for part in parts) + "\n")


def note_text(text: str) -> None:
    """note() for text that already carries its own newlines.

    argparse builds its usage and error output with the line breaks already in
    it, and hands the whole block to one write. Going through note() would mean
    trimming a trailing newline and letting print() put one back, which is only
    the same bytes when there is exactly one — `format_help()` ends with a blank
    line and would have lost it. So the raw form is the one argparse uses and
    note() is the convenience on top.
    """
    global _stderr_lost
    if _stderr_lost or not text:
        return
    if not _usable(sys.stderr):
        # Latched rather than merely skipped: a stderr of None stays None, so
        # every later note would ask the same question again. See _usable().
        _stderr_lost = True
        return
    try:
        sys.stderr.write(text)
        sys.stderr.flush()
    except (BrokenPipeError, OSError, ValueError):
        _stderr_lost = True
        _silence_stderr()


def settle() -> None:
    """Flush both sinks here, where a failed flush can still be absorbed.

    `write()` learns a pipe is gone because it flushes; anything that reached
    stdout by another route — argparse's --help, a `print()` this module does
    not own — did not. A pipe makes stdout block-buffered, so a CLI whose whole
    output fits in that buffer never writes to the fd at all, and the
    *interpreter's* shutdown flush is the first thing to fail. CPython answers
    that with "Exception ignored in: <_io.TextIOWrapper name='<stdout>'>" and
    exit **120**, which is not a status any CLI here chose:

      * `python3 -m mesh.meshctl backends | grep -q xiaomi_cab` — grep -q exits
        on the first match, so the reader is gone within a line;
      * worse on the refusal paths, because 120 replaces the status rather than
        adding to it. mesh/meshctl.py documents four exit statuses in its
        docstring, its epilog and scripts/status.sh; behind a merged, closed
        pipe every one of them came out 120.

    Call it from a `finally` at the entry point, so the refusal paths get the
    same flush a clean run does. Silencing rather than dropping the buffer: the
    bytes that failed stay in the wrapper and the shutdown flush retries them
    against /dev/null.

    A sink of None has no buffer to flush and no fd to silence, and being in a
    `finally` is what made asking about it matter: the AttributeError raised
    *through* this function replaced the status the entry point had already
    decided on, and did it on every path at once. See _usable().
    """
    global _stderr_lost
    if _usable(sys.stdout, "flush"):
        try:
            sys.stdout.flush()
        except (BrokenPipeError, OSError, ValueError):
            _silence_stdout()
    if not _usable(sys.stderr, "flush"):
        _stderr_lost = True
        return
    try:
        sys.stderr.flush()
    except (BrokenPipeError, OSError, ValueError):
        _stderr_lost = True
        _silence_stderr()


def exit_status(exc: SystemExit) -> int:
    """`exc`'s exit status, with a string message reported through note().

    The last thing that writes after settle() is CPython's own SystemExit
    handling: a SystemExit carrying a string is printed to stderr by the
    interpreter, on the way out, where a failed write cannot be absorbed and
    becomes exit 120. Several CLIs here raise exactly that —
    `raise SystemExit(f"error: ...")` — so their documented exit 1 turned into
    120 behind a closed stderr.

    This is what the interpreter would have done, minus the part that cannot
    fail safely: the message goes through note(), and the status is 1. An int
    code (argparse's 2, for usage) passes through untouched, and a bare
    `SystemExit()` is 0, as it is for the interpreter.
    """
    code = exc.code
    if code is None:
        return 0
    if isinstance(code, int):
        return code
    note(code)
    return 1


# A payload that nests deeper than this is not a device list. The bound is what
# makes _plain() terminate on a structure that refers to itself, which is the
# other thing json.dumps answers with a ValueError.
_MAX_DEPTH = 200


def _renderable_int(value: int) -> bool:
    """True when json.dumps can write `value` at all.

    An int is a JSON number, but only up to a point: python refuses to convert
    one longer than `sys.get_int_max_str_digits()` decimal digits to a string,
    and `int.__repr__` is how the encoder writes it. The refusal is a
    ValueError raised off the int's bit length, so this costs a comparison for
    every number a device list actually holds.
    """
    try:
        str(value)
    except ValueError:
        return False
    return True


def _scalar(value):
    """A number json.dumps accepts, or None. Only for int/float/bool.

    The two things this module's own encoder settings refuse: a non-finite
    float (allow_nan=False, because `Infinity` and `NaN` are not JSON) and an
    int too long to render. Either one reads as null, which is one field lost
    rather than the whole document — the trade the rest of _plain() makes.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if _renderable_int(value) else None
    return value if math.isfinite(value) else None


def _plain(value, depth: int = 0):
    """`value` with everything json.dumps refuses replaced. Never raises.

    Non-finite floats become null. json.loads accepts `Infinity`, `-Infinity`
    and `NaN` as extensions (RFC 8259 §6 defines no such literals) and
    json.dumps writes the same tokens back out, so a number from a gateway body
    or from inventory.json travelled through a device row and came out on the
    stdout this module exists to keep parseable — a document a strict reader
    refuses in full, which is worse than one field reading null.

    An int python will not render as a decimal string becomes null for the same
    reason. emit() below already names the ValueError json.dumps raises for one
    and catches it, and this is the function that catch hands the payload to:
    handing the int straight back meant the second dumps raised the same
    ValueError, and a fallback documented to answer with a document answered
    with nothing at all.

    A number in *key* position is the same two problems in the one place they
    were not looked at. json.dumps renders an int, float, bool or None key as a
    string (`{1: "a"}` is `{"1": "a"}`), and refuses exactly the same two values
    there as in a value: `{float("nan"): 1}` is a ValueError out of the fallback
    encoder, which is emit() returning 1 with the whole device list unwritten.

    Anything json cannot represent at all becomes its str(), which is the
    fallback lib/device_list.py save() already applies to this repo's other
    serialiser and for the same reason: one odd value (a Path, a set) must not
    cost the caller the whole document.
    """
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, (bool, int, float)):
        return _scalar(value)
    if depth >= _MAX_DEPTH:
        return None
    try:
        if isinstance(value, dict):
            return {
                (_scalar(key) if isinstance(key, (bool, int, float))
                 else key if isinstance(key, str) or key is None
                 else str(key)): _plain(item, depth + 1)
                for key, item in value.items()
            }
        if isinstance(value, (list, tuple, set, frozenset)):
            return [_plain(item, depth + 1) for item in value]
        return str(value)
    except Exception:
        return None


def emit(payload, *, indent: int | None = None) -> int:
    """Serialize `payload` and write it as one utf-8 line/document.

    ensure_ascii=False on purpose: the names in a device list are meant to
    be read, and \\u5ba2\\u5385 is not. That is safe precisely because the
    bytes go out as utf-8 rather than through the locale codec.

    allow_nan=False so the fast path *fails* on a non-finite float rather than
    writing `Infinity` to a stdout that is documented to be JSON, and default=str
    so a lone unserialisable value does not. Both failures land in `_plain`,
    which answers with a document rather than nothing: losing a whole device
    list because one field of one row is odd is the outcome this module was
    written to avoid.

    A serialisation that cannot happen is an exit status for the same reason a
    write that cannot happen is one. json.dumps raises TypeError for a value it
    has no rendering for, ValueError for a structure that refers to itself and
    for an int too long to render as a string, and RecursionError for one nested
    deeply enough — every one of them used to leave `emit` as a traceback, which
    is exactly what `write` below refuses to do two lines later.
    """
    try:
        text = json.dumps(payload, ensure_ascii=False, indent=indent,
                          allow_nan=False, default=str) + "\n"
    except (TypeError, ValueError, RecursionError):
        try:
            text = json.dumps(_plain(payload), ensure_ascii=False, indent=indent,
                              allow_nan=False, default=str) + "\n"
        except (TypeError, ValueError, RecursionError):
            return 1
    return write(text)
