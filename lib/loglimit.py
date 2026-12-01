"""Rate limiter for log lines an unauthenticated packet can trigger.

Both LAN workers write a line per received datagram, and neither datagram
needs a credential: a miio hello carries no token, and an mDNS query is
whatever the multicast group happens to carry. One line per packet is a
log file that a peer on the LAN — or just a chatty Bonjour network —
decides the size of.

Keeping the first lines of each window is the point: those are what an
operator actually reads. The rest become a single count when the window
closes, so suppression is never silent, and the log stays a place where a
real problem is visible instead of buried.

A window closes on the next call rather than on a timer — there is no thread
here — so the count is emitted whenever something is logged next, and the line
says how long the window it is summarising actually ran rather than naming the
configured length.

Which leaves one window with no next call: the last one. A flood that stops,
or a worker that is asked to stop while one is running, has a count that
nothing is ever going to trigger the emission of, and "suppression is never
silent" was false for exactly the number an operator most wants — the size of
the flood the log only showed the first `burst` lines of. flush() emits it, and
flush_all() emits the calling module's, so a shutdown path does not have to
know which globals its own module happens to build.
"""
from __future__ import annotations

import atexit
import math
import os
import sys
import threading
import time
import weakref

# Every limiter this process built, in construction order, weakly held.
#
# A registry rather than a list of names in each worker's shutdown path,
# because that list is the thing that drifts: luci_shim.py builds three of
# these, lan/miio_lan.py two, and a fourth or third added later would be
# flushed by nobody and silent again in the one place its count matters.
# Registration happens in __init__, so a limiter cannot be built without
# joining it.
#
# Weakly, so that a limiter built by a test — or handed to a module global that
# is later replaced, which the test suites do — is not kept alive by this list,
# and flush_all() does not emit into a collector nobody is reading any more.
_LIVE: list[weakref.ref] = []
_LIVE_LOCK = threading.Lock()
_LIVE_HIGH_WATER = 64


def _caller_module(depth: int) -> str:
    """__name__ of the module `depth` frames up, or "" if it cannot be read.

    The owner key below, read from the frame rather than passed in, because a
    parameter that has to be remembered is the drift the registry exists to
    remove: a limiter constructed without `owner=__name__` would be owned by
    nobody and flushed by nobody, which is the state this whole mechanism was
    added to fix.
    """
    try:
        frame = sys._getframe(depth + 1)
    except (ValueError, AttributeError):  # no such frame / no _getframe
        return ""
    return frame.f_globals.get("__name__") or ""


def flush_all(owner: str | None = None) -> None:
    """Flush the calling module's limiters. Call it from a shutdown path.

    The calling module's and not the process's, because lan/run.py runs both
    LAN workers as threads in one interpreter. miio_lan.main() reaching its
    finally does not mean mdns_advertise has stopped — a bind failure on
    udp/54321 gets there while the advertiser is serving the multicast group
    quite happily — and a process-wide flush then emitted the advertiser's
    open count as "final" with more of its lines still to come, and handed it a
    fresh burst budget on the way out. _supervise() polls at one second and the
    join is bounded at five, so that is several seconds of a log saying the
    window closed while the window is still filling: the mirror image of
    reporting a finished flood as a current one, which this module already
    refuses to do.

    Order is construction order, which is import order for the module globals
    these actually are: the log reads the way the process built it.

    Exceptions are not caught: an emit that raises here is the same emit the
    workers already call unguarded on every log line, and swallowing it in a
    shutdown path would hide a broken logger at the one moment the log is
    being read to find out what happened.
    """
    if owner is None:
        owner = _caller_module(1)
    with _LIVE_LOCK:
        limiters = [ref() for ref in _LIVE]
        _LIVE[:] = [ref for ref in _LIVE if ref() is not None]
    for limiter in limiters:
        if limiter is not None and limiter.owner == owner:
            limiter.flush()


# The process-wide serialisation for the byte writes every log() in this tree
# ends in, and the latch that closes it. See emit() and close().
_EMIT_LOCK = threading.Lock()
_EMIT_CLOSED = False

_NO_STREAM = object()
"""emit()'s `stream` was not given, as distinct from being given as None.

Needed because None is a real value for it: sys.stdout and sys.stderr are
*None*, not a closed file, when their fd was closed before the interpreter
started -- `python3 luci/luci_shim.py 2>&-`, an init script or a supervisor
that discards a stream. So `emit(_write, sys.stderr)` and `emit(_write)` are
different calls that would otherwise look identical, and the first one is the
one that has to answer "that sink cannot take a line".
"""


def silence(stream) -> None:
    """Point `stream`'s fd at /dev/null, so nothing later writes through it.

    Called when a log write has already failed. Two things it buys, and the
    second is why it is here rather than a flag saying "this sink is gone":

      * the interpreter's own final flush of that stream stops failing, so it
        stops turning a chosen exit status into 120 (see settle());
      * every later write to it succeeds against /dev/null, at the cost of a
        write to /dev/null. So no per-stream bookkeeping is needed to stop
        re-trying a sink that cannot be written to -- the retry is already
        free, and a set of "lost" stream objects would have to be keyed on
        identity and would outlive whatever was in it.

    Same helper, and the same reason, as scripts/decrypt-unqlite-ot.py
    `_silence` and lib/jsonout.py `_silence_stdout`: without it python prints
    "Exception ignored in: <_io.TextIOWrapper name='<stderr>'>" from the final
    flush, after the run has already finished. Bytes that failed stay in the
    wrapper and the shutdown flush retries them against /dev/null.

    A stand-in with no fd (a StringIO, which most of these suites use) has no
    fileno to redirect and does not need one -- it cannot fail this way. Nor
    can None, which is what sys.stderr is when its fd was closed before exec,
    or emit()'s "no stream was given" sentinel.
    """
    if stream is None or stream is _NO_STREAM:
        return
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        os.dup2(fd, stream.fileno())
    except (OSError, ValueError, AttributeError):
        pass
    finally:
        try:
            os.close(fd)
        except OSError:  # pragma: no cover - just opened
            pass


def settle(*streams) -> None:
    """Flush `streams` here, where a failed flush can still be absorbed.

    A log write only learns its sink is gone if it reaches the fd, and a pipe
    makes a stream block-buffered: a unit whose whole output so far fits in
    that buffer has had every write succeed, and the *interpreter's* shutdown
    flush is the first thing to fail. CPython answers that with "Exception
    ignored in: <_io.TextIOWrapper name='<stderr>'>" and exit 120 -- a status
    none of these units chose, replacing the one they did, which is exactly
    what mesh/meshctl.py records as "not one of the four statuses this
    module's docstring documents".

    So the flush has to happen while the process is still in control.
    scripts/decrypt-unqlite-ot.py `_settle` is this function for that tool,
    with the reproductions; close_logging() calls it for these four.
    """
    for stream in streams:
        if stream is None:
            continue
        try:
            stream.flush()
        except (OSError, ValueError):
            silence(stream)


def emit(write, stream=_NO_STREAM) -> bool:
    """Run one log line's write, unless logging has been closed. True if it ran.

    `stream` is the sink `write` writes to, so that a write which fails can be
    absorbed and the sink taken out of the way of the interpreter's final
    flush. Optional only because a caller with no single stream (a stand-in, a
    test) has nothing to hand over; every log() in this tree passes one.

    Every entrypoint here logs from daemon threads -- mock_ot's per-connection
    handlers and its two accept loops, luci_shim's, and the two LAN workers,
    which lan/run.py runs as daemon threads of its own. Each of those log()
    functions ends in a write to a BufferedWriter (`sys.stdout.buffer` for
    mock_ot, `sys.stderr` for the rest), and that object has a lock.

    CPython's finalisation takes that same lock to flush the stream on the way
    out, and it does not wait for it: if a daemon thread is holding it, the
    interpreter calls Py_FatalError and the process dies of SIGABRT with

        Fatal Python error: _enter_buffered_busy: could not acquire lock for
        <_io.BufferedWriter name='<stdout>'> at interpreter shutdown,
        possibly due to daemon threads

    printed over whatever the last real line was. Which makes every one of
    these units able to end a clean `docker stop` as a 134 rather than a 0,
    at exactly the moment the log is being read to find out what happened,
    and the more traffic the unit was serving the likelier it is. It is not
    theoretical: lib/test_mock_ot.py's non-ascii case aborted on 1 run in 40
    measured here, and a daemon thread logging in a loop aborted on 29 of 30.

    The daemon flag is deliberate everywhere it appears -- a handler stuck on
    a peer must not be able to hold the container open past its grace period
    -- so the answer is not to join these threads. It is that the interpreter
    must not find one inside the write.     A line is emitted under this lock, and
    close_logging() below takes the same lock and latches the flag, so once a
    shutdown path has called it every thread that wants to log returns here
    without touching the stream at all.

    Not the rate limiter's business, but this is the module every one of those
    log() functions already imports for flush_all(), and a second module for
    one lock would be one more thing to remember to call.

    The other half of "the interpreter must not find one inside the write" is
    that a write that cannot happen must not end the unit either. A log sink is
    somebody else's pipe: `docker stop`ping the log collector, a daemon restart
    that breaks a container's log pipe, `2>&1 | head -1`, `2>&1 | grep -q`, a
    supervisor that merges both streams and stops reading. Measured, on the
    tree before this: the reader leaving took `lan/run.py` down at exit **120**
    -- the whole LAN plane, both workers, on a BrokenPipeError out of a log
    line -- and `luci/luci_shim.py`, which serves the App handshake, at 120 as
    well. ot/mock_ot.py survived, because its log() already had this guard
    inline for its own reason ("a closed or detached stdout must not be what
    ends a connection"); the other four each wrote to the stream bare.

    Which makes it the same bug scripts/decrypt-unqlite-ot.py `_say`/`_warn`
    fixed for that tool, in the four units that log the most, and the reason
    the answer belongs here rather than as a fifth copy: these are the two
    things every one of these log() functions has to get right about a stream
    it does not own, and this is the one place all of them already pass
    through. lan/run.py's log() did not even do that, and its own docstring is
    the one that says nothing here is allowed to end in a traceback.

    Dropped rather than retried, and the stream silenced -- see silence(). A
    log line is a note about the run, never its result; lib/jsonout.py takes
    the opposite line for the opposite reason, because there stdout *is* the
    document.
    """
    if _EMIT_CLOSED:
        return False
    if stream is not _NO_STREAM and not hasattr(stream, "write"):
        # A sink that cannot take a line at all, which is what sys.stderr *is*
        # when its fd was closed before exec: None, so the write would be an
        # `AttributeError: 'NoneType' object has no attribute 'write'` out of
        # the log line. Measured: fd 2 closed at exec killed luci/luci_shim.py
        # and lan/run.py, and fd 1 closed killed ot/mock_ot.py, all at exit 1.
        #
        # Checked here rather than caught below, because AttributeError is also
        # what a defect in the caller's own formatting raises, and that one has
        # to keep surfacing -- see test_only_a_sink_failure_is_absorbed. A
        # caller that hands over its stream is saying which sink this line is
        # for, so whether that sink is usable is a question about the argument
        # and not about the exception.
        return False
    with _EMIT_LOCK:
        # Re-checked under the lock: close_logging() may have latched while
        # this thread was waiting for it, and the whole point is that no
        # write starts after that.
        if _EMIT_CLOSED:
            return False
        try:
            write()
        except (OSError, ValueError):
            silence(stream)
            return False
        return True


def write_line(stream, text: str) -> bool:
    """One line of an entrypoint's own output on `stream`. True if it landed.

    emit()'s guard for the writes that are not log lines: the usage text and
    the usage-error line each argless() prints. Those were bare writes, and
    they are the last thing the process does before returning a status the
    module documents -- so losing the sink replaced the status. Measured with
    stderr closed, on every entrypoint that has an argless():

        python3 luci/luci_shim.py --bogus-flag   ->  exit 1, traceback
        python3 ot/mock_ot.py     --bogus-flag   ->  exit 1, traceback
        python3 lan/run.py        --bogus-flag   ->  exit 1, traceback
        python3 lan/miio_lan.py   --bogus-flag   ->  exit 1, traceback

    against a documented 2 for a usage error -- the status scripts/xh and every
    shell entrypoint here use, and the shape mesh/meshctl.py calls "not one of
    the four statuses this module's docstring documents". `--help` behind a
    closed stdout was the same, 1 instead of 0.

    Through emit() rather than beside it, so there is one implementation of
    "absorb the failure and take the sink out of the final flush" and one
    answer for a stream of None. The lock and the latch come along and are a
    no-op for these callers -- argless() runs before any thread of these
    processes exists and before anything could have latched -- but they are the
    right behaviour if that ever stops being true.
    """
    def _write() -> None:
        stream.write(text)
        stream.flush()

    return emit(_write, stream)


def close_logging(timeout: float = 2.0) -> bool:
    """Stop new log lines and wait out the one in flight. True if it finished.

    Call it last in a shutdown path, after flush_all(): past this point log()
    is a no-op, so anything still worth saying has already been said.

    A process's own entrypoint calls this, and only that -- ot/mock_ot.py,
    luci/luci_shim.py and lan/run.py do; lan/miio_lan.py and
    lan/mdns_advertise.py do not. The latch is process-wide, and run.py runs
    both LAN workers as threads in one interpreter, so miio_lan.main()
    reaching its finally would silence the advertiser that is still serving
    the multicast group. That is flush_all()'s distinction above, one step
    further: flushing the wrong module's counters mislabels a line, latching
    this from the wrong module deletes every line that was still to come.

    Bounded, and the bound is the point. The thread this waits for is writing
    to a pipe, and a pipe whose reader has gone away or stopped reading blocks
    -- `docker logs` detaching mid-line is that shape. Waiting forever would
    trade a rare abort at exit for a hang at exit, which is the worse of the
    two: the abort at least ends the process. On a timeout the flag is latched
    anyway and the caller is told, so the window is as narrow as it was going
    to get and nothing is silent about it.

    Then settle(), for the failure the latch cannot see: a sink that has not
    been written to since its reader left still has the unit's last lines in a
    block buffer, and the interpreter's flush of it is what turns a chosen exit
    status into 120. Both streams, because between them these four units use
    both and this function does not know which. Flushing a healthy stream is
    what any of them would have done next anyway.
    """
    global _EMIT_CLOSED
    got = _EMIT_LOCK.acquire(timeout=max(0.0, float(timeout)))
    _EMIT_CLOSED = True
    if got:
        _EMIT_LOCK.release()
    settle(sys.stdout, sys.stderr)
    return got


def _reopen_for_tests() -> None:
    """Undo close_logging(). Only the suites call this; a shutdown is one-way."""
    global _EMIT_CLOSED
    _EMIT_CLOSED = False


# The backstop, so this cannot be reintroduced by forgetting a call. atexit
# handlers run at the top of interpreter finalisation, before the flush that
# aborts, and they run on every way out -- including the ones an entrypoint's
# own shutdown path never reaches: an unhandled exception out of main(), a
# SystemExit raised somewhere else, and a test or supervisor that drives these
# servers in-process rather than through main() (lib/test_mock_ot.py does
# exactly that, and it is the case that was measured aborting).
#
# The explicit close_logging() in each shutdown path stays: it runs while the
# unit is still in control, so the last lines are ordered against the rest of
# the teardown rather than against whatever else atexit has queued.
atexit.register(close_logging)


def _window(value) -> float:
    """A window length this limiter can actually close, or the default.

    `float(window)` accepted the two values that turn the limiter off, in the
    two opposite directions, and both are reachable from a caller that reads
    the length out of a config or an env var:

      * zero or negative. `now - start >= window` is then true on every call,
        so every line opens a fresh window with a fresh budget and nothing is
        ever limited. That is the unbounded log an unauthenticated datagram
        used to write, back again, from a value that looks like it makes the
        limiter stricter.
      * NaN. The comparison is false forever, so the first window never
        closes: after `burst` lines everything is dropped for the life of the
        process and the count is never emitted. Suppression going silent is
        the one thing this class documents that it does not do.

    RangeError is not the answer — this wraps a *logger*, and refusing to
    construct one turns a bad number into a dead LAN worker — so an unusable
    length reads as the documented default.

    Which is why OverflowError belongs beside the other two: float() raises it,
    not ValueError, for an int too large for a double, so `window=10 ** 400`
    came out of RateLimitedLog.__init__ — a traceback at module import for
    lan/miio_lan.py, lan/mdns_advertise.py, luci/luci_shim.py and
    ot/mock_ot.py, each of which builds one of these at import time. Exactly
    the dead worker this function exists to avoid, reached through the
    function that avoids it.
    """
    try:
        seconds = float(value)
    except (TypeError, ValueError, OverflowError):
        return RateLimitedLog.WINDOW
    if not math.isfinite(seconds) or seconds <= 0:
        return RateLimitedLog.WINDOW
    return seconds


def _burst(value) -> int:
    """Lines to keep per window: a non-negative int, or the default.

    int(NaN) and int(inf) raise (ValueError / OverflowError) rather than
    clamping, so a non-finite burst used to come out of the constructor
    instead of out of the logger. A negative one shows nothing at all, which
    is not a rate limit but a mute — 0 is the spelling for that, and it is
    reachable on purpose.
    """
    try:
        count = int(value)
    except (TypeError, ValueError, OverflowError):
        return RateLimitedLog.BURST
    return count if count >= 0 else RateLimitedLog.BURST


class RateLimitedLog:
    """Call it like the log function it wraps; it drops the excess.

    Lock-guarded: the workers serve from one thread but run.py owns them
    and close() runs from another.
    """

    WINDOW = 60.0
    BURST = 20

    def __init__(self, emit, *, window: float | None = None,
                 burst: int | None = None, time_fn=time.monotonic,
                 owner: str | None = None):
        self._emit = emit
        self._time = time_fn
        # Which module's shutdown reports this one. Defaults to the module that
        # built it, which for every limiter in the tree is the module whose
        # main() flushes; `owner=` is for a caller that builds one on another
        # module's behalf, and for the tests.
        self.owner = _caller_module(1) if owner is None else owner
        self.window = self.WINDOW if window is None else _window(window)
        self.burst = self.BURST if burst is None else _burst(burst)
        self._lock = threading.Lock()
        # None, not 0.0: time.monotonic() is uptime on Linux, so a value of
        # exactly zero is a legal clock reading and must not double as "no
        # window has opened yet".
        self._window_start: float | None = None
        self._shown = 0
        self._dropped = 0
        with _LIVE_LOCK:
            if len(_LIVE) >= _LIVE_HIGH_WATER:
                # A dead entry is only two words, but nothing else prunes on
                # the construction path, and a caller that builds one of these
                # per connection instead of one per module would grow this list
                # for the life of the process. Pruning at a high-water mark
                # keeps the ordinary case — four modules, seven limiters — free
                # of a scan per construction.
                _LIVE[:] = [ref for ref in _LIVE if ref() is not None]
            _LIVE.append(weakref.ref(self))

    def __call__(self, msg: str) -> None:
        now = self._time()
        with self._lock:
            if self._window_start is None or now - self._window_start >= self.window:
                summary = self._dropped
                # How long the window being summarised actually ran, which is
                # `self.window` only when the next line arrives right after it
                # closed. A window closes on the next call and not on a timer,
                # so a flood that stops is summarised whenever something else
                # is logged: the count was reported as "in the last 60s"
                # however long ago it happened, which reads as a flood that is
                # still going. The number of dropped lines was right and the
                # 60s beside it was this class's own, not a measurement.
                spent = (0.0 if self._window_start is None
                         else now - self._window_start)
                self._window_start = now
                self._shown = 0
                self._dropped = 0
            else:
                summary = 0
                spent = 0.0
            show = self._shown < self.burst
            if show:
                self._shown += 1
            else:
                self._dropped += 1
        # Emitted outside the lock: a slow stderr must not serialize the
        # receive loop against whoever else is logging.
        if summary:
            self._emit(f"{summary} further log lines suppressed in the "
                       f"{spent:.0f}s before this one")
        if show:
            self._emit(msg)

    def flush(self) -> None:
        """Emit the open window's count now, because nothing else will.

        Every other count is emitted by the *next* line, which is what makes
        this class threadless. The last window has no next line: a flood that
        stops, and a worker that is stopped, both leave a count in _dropped
        that stays there until the process ends. The log then showed `burst`
        lines of a flood and never said how big it was — and how big it was is
        the whole question, since one line per datagram is the shape a chatty
        Bonjour network and a peer pointing at :54321 share.

        Says "final" rather than "before this one", because there is no next
        line for it to be before, and a shutdown log that claims otherwise is
        describing a line an operator would then go looking for.

        Idempotent: the window is closed as it is reported, so a shutdown path
        that runs twice — run.py's stop and then main()'s finally, which is a
        real pair — reports the count once. Safe to call on a limiter that
        dropped nothing, which is the ordinary case and stays silent.
        """
        with self._lock:
            summary = self._dropped
            spent = (0.0 if self._window_start is None
                     else self._time() - self._window_start)
            self._window_start = None
            self._shown = 0
            self._dropped = 0
        if summary:
            self._emit(f"{summary} further log lines suppressed in the final "
                       f"{spent:.0f}s")

    def reset(self) -> None:
        """Drop the window and its pending count without reporting it.

        This is the state-clearing half of flush(), for a caller that wants a
        fresh window and not a log line — the test suites, which assert on
        exact emitted lines. A shutdown path wants flush().
        """
        with self._lock:
            self._window_start = None
            self._shown = 0
            self._dropped = 0


class LogFileCap:
    """Keep a redirected log file (`>>file 2>&1`) bounded at ~`cap` bytes plus one `.1` copy.

    Nothing is written per line: the size is checked once per interval and a
    rotation is one atomic rename plus `dup2`. When `fd == 2` and `also_fds` is
    not given, `fd 1` (stdout) is also updated whenever it shares the same
    `(st_dev, st_ino)` as `fd` before rotation, so stdout writers (e.g.
    `helper_client`, `mock_ot`) never keep appending to `.1` or an unlinked inode.
    """

    def __init__(
        self,
        path: str,
        cap: int = 1024 * 1024,
        fd: int = 2,
        also_fds: tuple[int, ...] | None = None,
    ) -> None:
        self.path = path
        self.cap = cap
        self.fd = fd
        self.also_fds: tuple[int, ...] = (1,) if (also_fds is None and fd == 2) else tuple(also_fds or ())
        self.alias_fds: tuple[int, ...] = ()  # descriptors that must always follow `fd` to the new file

    def _is_path(self) -> bool:
        try:
            a, b = os.fstat(self.fd), os.stat(self.path)
        except OSError:
            return False
        return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)

    def _matching_also_fds(self, target_id: tuple[int, int]) -> list[int]:
        out: list[int] = []
        for afd in self.also_fds:
            if afd == self.fd:
                continue
            try:
                st = os.fstat(afd)
            except OSError:
                continue
            if (st.st_dev, st.st_ino) == target_id:
                out.append(afd)
        return out

    def trim_at_start(self) -> bool:
        """An existing oversized file keeps only its newest `cap` bytes, in `path.1`."""
        try:
            size = os.stat(self.path).st_size
        except OSError:
            return False
        if size <= self.cap or not self._is_path():
            return False
        tmp = f"{self.path}.1.tmp"
        with open(self.path, "rb") as src:
            src.seek(size - self.cap)
            tail = src.read(self.cap)
        nl = tail.find(b"\n")
        if 0 <= nl < len(tail) - 1:
            tail = tail[nl + 1 :]  # drop the line the cut went through
        with open(tmp, "wb") as dst:
            dst.write(tail)
        os.replace(tmp, f"{self.path}.1")
        os.truncate(self.path, 0)  # fd is O_APPEND: the next write lands at the new end
        return True

    def rotate_if_needed(self) -> bool:
        try:
            cur = os.fstat(self.fd)
            path_st = os.stat(self.path)
            if cur.st_size <= self.cap or (cur.st_dev, cur.st_ino) != (path_st.st_dev, path_st.st_ino):
                return False
            follow = self._matching_also_fds((cur.st_dev, cur.st_ino))
            os.replace(self.path, f"{self.path}.1")
            new_fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        except OSError:
            return False
        try:
            os.dup2(new_fd, self.fd)
            for afd in dict.fromkeys((*follow, *self.alias_fds)):
                if afd == self.fd:
                    continue
                try:
                    os.dup2(new_fd, afd)
                except OSError:
                    pass
        finally:
            os.close(new_fd)
        return True

    def serve(self, stop: threading.Event, interval: float = 60.0, on_tick=None) -> None:
        while not stop.wait(interval):
            self.rotate_if_needed()
            if on_tick is not None:
                try:
                    on_tick()
                except Exception:  # noqa: BLE001
                    pass
