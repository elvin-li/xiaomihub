import gc
import io
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

import loglimit
from loglimit import RateLimitedLog, flush_all

# A statement that calls close_logging(), as opposed to a sentence naming it.
# `close_logging()`, `x = close_logging()`, `loglimit.close_logging(...)` --
# but not a comment, a docstring line or `from loglimit import close_logging`.
_CALLS_CLOSE_RE = re.compile(
    r"^(?!#)(?:\w[\w.]*\s*=\s*)?(?:\w+\.)?close_logging\s*\(")

# Declared for scripts/test-parallel.py, which never runs two modules that name
# the same resource at once. LogReaderLeftTests start lan/run.py as a program,
# and its miio_lan worker holds 127.0.0.1:54321 while the case runs.
XH_TEST_EXCLUSIVE = ("udp:54321",)


class RateLimitedLogTests(unittest.TestCase):
    """A LAN peer decides how many of these lines are attempted, so the
    limiter decides how many are written — and says what it dropped."""

    def setUp(self):
        self.seen: list[str] = []
        self.now = [1000.0]

    def _limiter(self, **kwargs):
        return RateLimitedLog(self.seen.append, time_fn=lambda: self.now[0],
                              **kwargs)

    def test_burst_is_capped_and_suppression_is_reported(self):
        limiter = self._limiter()
        for i in range(500):
            limiter(f"hello from 10.0.0.{i % 256}")
        self.assertEqual(len(self.seen), limiter.burst)
        # Nothing is lost silently: the next window opens with the count.
        self.now[0] += limiter.window + 1
        limiter("hello again")
        self.assertIn("480 further log lines suppressed", self.seen[limiter.burst])
        self.assertEqual(self.seen[-1], "hello again")

    def test_a_quiet_window_reports_nothing_extra(self):
        limiter = self._limiter()
        for _ in range(5):
            self.now[0] += limiter.window + 1
            limiter("hello")
        self.assertEqual(self.seen, ["hello"] * 5)

    def test_each_window_gets_a_fresh_budget(self):
        limiter = self._limiter(window=10.0, burst=2)
        for _ in range(3):
            for _ in range(5):
                limiter("x")
            self.now[0] += 11.0
        # 2 shown per window, plus the two suppression counts that the
        # second and third windows opened with.
        self.assertEqual(self.seen.count("x"), 6)
        summaries = [line for line in self.seen if "suppressed" in line]
        self.assertEqual(len(summaries), 2)
        self.assertTrue(all("3 further" in line for line in summaries))

    def test_the_clock_starting_at_zero_is_not_read_as_no_window(self):
        # time.monotonic() can legitimately be near 0 on a fresh boot; the
        # first call has to open a window rather than look like one.
        self.now[0] = 0.0
        limiter = self._limiter(window=10.0, burst=1)
        limiter("first")
        limiter("second")
        self.assertEqual(self.seen, ["first"])

    def test_emitting_does_not_hold_the_lock(self):
        # The receive loop calls this; a slow stderr must not serialize it.
        held = []

        def emit(msg):
            held.append(limiter._lock.acquire(blocking=False))
            if held[-1]:
                limiter._lock.release()

        limiter = RateLimitedLog(emit, time_fn=lambda: self.now[0])
        limiter("x")
        self.assertEqual(held, [True])

    def test_concurrent_callers_never_exceed_the_burst(self):
        limiter = RateLimitedLog(self.seen.append, window=3600.0, burst=10)
        lock = threading.Lock()
        safe: list[str] = []

        def emit(msg):
            with lock:
                safe.append(msg)

        limiter._emit = emit
        start = threading.Barrier(8, timeout=10)

        def worker():
            start.wait()
            for _ in range(100):
                limiter("flood")

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertEqual(len(safe), 10)

    def test_the_summary_names_the_span_it_measured(self):
        # Back to back: the window that closed ran for its own length, so the
        # line reads as it always did.
        limiter = self._limiter(window=60.0, burst=1)
        limiter("flood")
        limiter("flood")
        self.now[0] += 60.0
        limiter("next")
        self.assertEqual(self.seen[1],
                         "1 further log lines suppressed in the 60s before this one")

    def test_a_flood_that_stopped_is_not_reported_as_a_current_one(self):
        # The window closes on the next call, not on a timer, so a flood that
        # ends is summarised whenever something else is logged. That count used
        # to arrive as "in the last 60s" however long ago it happened — a
        # finished flood read as one still going, in the log line an operator
        # reads to decide whether the box is under one.
        limiter = self._limiter(window=60.0, burst=2)
        for _ in range(12):
            limiter("hello from the LAN")
        self.assertEqual(len(self.seen), 2)
        self.now[0] += 3 * 3600.0  # three quiet hours later
        limiter("startup finished")
        summary = self.seen[2]
        self.assertIn("10 further log lines suppressed", summary)
        self.assertIn("10800s", summary)
        self.assertNotIn("60s", summary)
        self.assertEqual(self.seen[-1], "startup finished")

    def test_reset_reopens_the_window(self):
        limiter = self._limiter(burst=1)
        limiter("a")
        limiter("b")
        limiter.reset()
        limiter("c")
        self.assertEqual(self.seen, ["a", "c"])


class BadParameterTests(unittest.TestCase):
    """A window or burst that turns the limiter off is not a limiter.

    Both parameters read like they make it stricter and used to make it
    useless in one of two opposite directions, so an unusable value falls
    back to the documented default rather than being taken literally (or,
    for a non-finite burst, raising out of the constructor and taking the
    LAN worker with it).
    """

    def setUp(self):
        self.seen: list[str] = []
        self.now = [1000.0]

    def _limiter(self, **kwargs):
        return RateLimitedLog(self.seen.append, time_fn=lambda: self.now[0],
                              **kwargs)

    def test_a_non_positive_window_still_limits(self):
        # `now - start >= 0` is true on every call, so every line opened a
        # fresh window with a fresh budget: the unbounded log an
        # unauthenticated datagram writes, back again.
        for window in (0, 0.0, -5, -0.001):
            with self.subTest(window=window):
                self.seen.clear()
                limiter = self._limiter(window=window, burst=2)
                self.assertEqual(limiter.window, RateLimitedLog.WINDOW)
                for _ in range(200):
                    limiter("flood")
                self.assertEqual(len(self.seen), 2)

    def test_a_non_finite_window_does_not_make_suppression_silent(self):
        # NaN compares false against everything, so the first window never
        # closed: past the burst, every line was dropped for the life of the
        # process and the count was never emitted.
        limiter = self._limiter(window=float("nan"), burst=2)
        self.assertEqual(limiter.window, RateLimitedLog.WINDOW)
        for _ in range(10):
            limiter("flood")
        self.assertEqual(len(self.seen), 2)
        self.now[0] += limiter.window + 1
        limiter("later")
        self.assertIn("8 further log lines suppressed", self.seen[2])
        self.assertEqual(self.seen[-1], "later")

    def test_an_infinite_window_would_never_report_either(self):
        limiter = self._limiter(window=float("inf"), burst=1)
        self.assertEqual(limiter.window, RateLimitedLog.WINDOW)

    def test_a_non_finite_burst_does_not_raise_out_of_the_constructor(self):
        # int(nan) is a ValueError and int(inf) an OverflowError, so this used
        # to kill the caller at construction rather than degrade.
        for burst in (float("nan"), float("inf"), float("-inf"), "twenty", None):
            with self.subTest(burst=burst):
                limiter = self._limiter(burst=burst)
                self.assertEqual(limiter.burst, RateLimitedLog.BURST)

    def test_a_negative_burst_falls_back_but_zero_is_honoured(self):
        # A negative burst shows nothing at all, which is a mute rather than a
        # rate limit. 0 is the spelling for a mute and stays reachable.
        self.assertEqual(self._limiter(burst=-1).burst, RateLimitedLog.BURST)
        muted = self._limiter(window=10.0, burst=0)
        for _ in range(5):
            muted("x")
        self.assertEqual(self.seen, [])
        # Still not silent: the next window opens with the count.
        self.now[0] += 11.0
        muted("x")
        self.assertEqual(len(self.seen), 1)
        self.assertIn("5 further log lines suppressed", self.seen[0])

    def test_a_fractional_burst_truncates_and_a_string_window_is_read(self):
        self.assertEqual(self._limiter(burst=3.9).burst, 3)
        self.assertEqual(self._limiter(window="12.5").window, 12.5)

    def test_an_int_too_large_for_a_double_is_not_an_overflow_error(self):
        # float() raises OverflowError, not ValueError, for an int a double
        # cannot hold. It came out of __init__ -- and every caller in this
        # repo builds one of these at module import (lan/miio_lan.py,
        # lan/mdns_advertise.py, luci/luci_shim.py, ot/mock_ot.py), so it was
        # a traceback at import: the dead worker _window() exists to avoid,
        # reached through _window().
        for window in (10 ** 400, -(10 ** 400), 2 ** 2000):
            with self.subTest(window=window):
                limiter = self._limiter(window=window, burst=2)
                self.assertEqual(limiter.window, RateLimitedLog.WINDOW)
                for _ in range(50):
                    limiter("flood")
                self.assertEqual(len(self.seen), 2)
                self.seen.clear()

    def test_no_parameter_value_raises_out_of_the_constructor(self):
        # The contract of both helpers, over one hostile set: a logger that
        # refuses to exist is worse than one with default settings.
        values = (10 ** 400, -(10 ** 400), float("inf"), float("-inf"),
                  float("nan"), 0, -1, "60", "x", "", None, 2.9, True, False,
                  [], {}, object(), b"60")
        for value in values:
            with self.subTest(value=value):
                for key in ("window", "burst"):
                    limiter = self._limiter(**{key: value})
                    self.assertGreater(limiter.window, 0)
                    self.assertEqual(limiter.window, limiter.window)  # not NaN
                    self.assertGreaterEqual(limiter.burst, 0)

    def test_a_limiter_built_from_junk_still_limits_and_still_reports(self):
        limiter = self._limiter(window=10 ** 400, burst=float("nan"))
        for _ in range(RateLimitedLog.BURST + 7):
            limiter("flood")
        self.assertEqual(len(self.seen), RateLimitedLog.BURST)
        self.now[0] += limiter.window + 1
        limiter("later")
        self.assertIn("7 further log lines suppressed", self.seen[-2])
        self.assertEqual(self.seen[-1], "later")


class FlushTests(unittest.TestCase):
    """The last window has no next line, and used to have no count either.

    Every other window is reported by the call that closes it, which is what
    lets this class run without a thread. The last one is closed by nothing: a
    flood that stops, and a worker that is stopped while one is running, both
    leave the count in _dropped, and "suppression is never silent" was false
    for the single number that says how big the flood was.
    """

    def setUp(self):
        self.seen: list[str] = []
        self.now = [1000.0]

    def _limiter(self, **kwargs):
        return RateLimitedLog(self.seen.append, time_fn=lambda: self.now[0],
                              **kwargs)

    def test_a_flood_nothing_follows_is_still_counted(self):
        limiter = self._limiter(window=60.0, burst=3)
        for _ in range(500):
            limiter("hello from the LAN")
        self.assertEqual(len(self.seen), 3)
        limiter.flush()
        self.assertIn("497 further log lines suppressed", self.seen[-1])

    def test_the_flush_line_does_not_promise_a_line_after_it(self):
        # "before this one" is true of every summary __call__ emits, because
        # one is about to follow it. Nothing follows this one.
        limiter = self._limiter(burst=1)
        limiter("a")
        limiter("b")
        limiter.flush()
        self.assertIn("final", self.seen[-1])
        self.assertNotIn("before this one", self.seen[-1])

    def test_the_flush_line_measures_the_window_it_summarises(self):
        limiter = self._limiter(window=60.0, burst=2)
        for _ in range(9):
            limiter("flood")
        self.now[0] += 45.0
        limiter.flush()
        summary = self.seen[-1]
        self.assertIn("7 further log lines suppressed", summary)
        self.assertIn("45s", summary)
        self.assertNotIn("60s", summary)

    def test_flush_is_idempotent(self):
        # run.py's stop path and main()'s finally are a real pair, and a count
        # reported twice is a flood an operator reads as two.
        limiter = self._limiter(burst=1)
        for _ in range(5):
            limiter("flood")
        limiter.flush()
        limiter.flush()
        limiter.flush()
        self.assertEqual(len(self.seen), 2)
        self.assertIn("4 further log lines suppressed", self.seen[-1])

    def test_flushing_a_limiter_that_dropped_nothing_says_nothing(self):
        # The ordinary shutdown, on every worker: no flood, so no line. A
        # shutdown that always logged a suppression count would be noise in
        # the log this class exists to keep readable.
        limiter = self._limiter()
        limiter("one")
        limiter.flush()
        self.assertEqual(self.seen, ["one"])

    def test_flush_reopens_the_window(self):
        # The state half of flush() is reset()'s, so a limiter flushed and then
        # used again gets a fresh budget rather than a spent one.
        limiter = self._limiter(burst=1)
        limiter("a")
        limiter("b")
        limiter.flush()
        limiter("c")
        self.assertEqual(self.seen[-1], "c")

    def test_a_flushed_count_is_not_reported_again_by_the_next_line(self):
        limiter = self._limiter(window=60.0, burst=1)
        for _ in range(5):
            limiter("flood")
        limiter.flush()
        self.now[0] += 61.0
        limiter("later")
        self.assertEqual(self.seen, [
            "flood",
            "4 further log lines suppressed in the final 0s",
            "later",
        ])

    def test_reset_still_drops_the_count_without_a_line(self):
        # The two halves are deliberately different: the suites assert on
        # exact emitted lines and need the silent one.
        limiter = self._limiter(burst=1)
        for _ in range(5):
            limiter("flood")
        limiter.reset()
        limiter("later")
        self.assertEqual(self.seen, ["flood", "later"])


class FlushAllTests(unittest.TestCase):
    """A shutdown path must not have to know which globals a module built.

    luci_shim.py builds three limiters, lan/miio_lan.py two; a fourth added
    later and flushed by nobody is silent again in the one place its count
    matters. Registration happens in the constructor so it cannot be skipped.
    """

    def test_every_live_limiter_is_flushed(self):
        seen_a: list[str] = []
        seen_b: list[str] = []
        a = RateLimitedLog(seen_a.append, burst=1)
        b = RateLimitedLog(seen_b.append, burst=1)
        for _ in range(5):
            a("from a")
            b("from b")
        flush_all()
        self.assertIn("4 further log lines suppressed", seen_a[-1])
        self.assertIn("4 further log lines suppressed", seen_b[-1])

    def test_a_limiter_nobody_holds_is_not_flushed(self):
        # Weakly held, so a limiter a test replaced — which the suites do to
        # every module global here — is not still being emitted into, and this
        # registry does not pin every limiter a long run ever built.
        collected: list[str] = []
        limiter = RateLimitedLog(collected.append, burst=0)
        limiter("dropped")
        del limiter
        gc.collect()
        flush_all()
        self.assertEqual(collected, [])

    def test_the_registry_does_not_grow_without_bound(self):
        # Nothing prunes on the call path, so construction does at a high-water
        # mark: a caller building one of these per connection rather than one
        # per module would otherwise grow this list for the life of the process.
        for _ in range(loglimit._LIVE_HIGH_WATER * 4):
            RateLimitedLog(lambda _msg: None)
            gc.collect()
        with loglimit._LIVE_LOCK:
            self.assertLessEqual(len(loglimit._LIVE),
                                 loglimit._LIVE_HIGH_WATER + 1)

    def test_flush_all_survives_a_registry_of_only_dead_entries(self):
        for _ in range(8):
            RateLimitedLog(lambda _msg: None)
        gc.collect()
        flush_all()  # must not raise on a ref() that returns None

    def test_another_modules_open_window_is_left_alone(self):
        """lan/run.py runs both LAN workers as threads in one interpreter.

        miio_lan.main() reaching its finally does not mean mdns_advertise has
        stopped -- a bind failure on udp/54321 gets there while the advertiser
        is serving the group quite happily. A process-wide flush emitted the
        advertiser's *open* count as "final" with more of its lines still to
        come, and handed it a fresh burst budget on the way out: _supervise()
        polls at one second and the join is bounded at five, so that is several
        seconds of a log saying a window closed while it is still filling.
        """
        worker_a: list[str] = []
        worker_b: list[str] = []
        a = RateLimitedLog(worker_a.append, burst=1, owner="miio_lan")
        b = RateLimitedLog(worker_b.append, burst=1, owner="mdns_advertise")
        for _ in range(5):
            a("hello from the LAN")
            b("query off the group")

        flush_all("miio_lan")
        self.assertIn("4 further log lines suppressed", worker_a[-1])
        # The advertiser is still running: its count is still its own, and its
        # budget was not refilled behind its back.
        self.assertEqual(worker_b, ["query off the group"])
        self.assertEqual(b._dropped, 4)

        b("still advertising")
        flush_all("mdns_advertise")
        self.assertIn("5 further log lines suppressed", worker_b[-1])

    def test_the_owner_defaults_to_the_module_that_built_it(self):
        # Read from the frame rather than passed in, because a parameter that
        # has to be remembered is the drift the registry removes.
        limiter = RateLimitedLog(lambda _msg: None)
        self.assertEqual(limiter.owner, __name__)

    def test_a_module_that_built_nothing_flushes_nothing(self):
        seen: list[str] = []
        limiter = RateLimitedLog(seen.append, burst=0, owner="somebody_else")
        limiter("dropped")
        flush_all()  # this module's, and this module did not build that one
        self.assertEqual(seen, [])
        flush_all("somebody_else")
        self.assertIn("1 further log lines suppressed", seen[-1])

    def test_an_unreadable_caller_frame_is_not_an_error(self):
        # _getframe is guarded because a stripped or non-CPython runtime need
        # not have it, and a logger that refuses to exist is worse than one
        # nobody flushes.
        with unittest.mock.patch.object(loglimit.sys, "_getframe",
                                        side_effect=ValueError):
            limiter = RateLimitedLog(lambda _msg: None)
            self.assertEqual(limiter.owner, "")
            flush_all()  # must not raise

    def test_a_flush_that_raises_is_not_swallowed(self):
        # The workers call emit unguarded on every log line; hiding a broken
        # logger inside a shutdown path hides it at the moment the log is
        # being read to find out what happened.
        def boom(_msg):
            raise RuntimeError("stderr is gone")

        limiter = RateLimitedLog(boom, burst=0)
        limiter("dropped")  # silent: nothing is shown, so nothing is emitted
        with self.assertRaises(RuntimeError):
            flush_all()
        # And the count went with the attempt rather than being kept for a
        # retry: the window is closed under the lock, before the emit.
        self.assertEqual(limiter._dropped, 0)


class EmitGuardTests(unittest.TestCase):
    """The latch that keeps a daemon thread out of the stream at finalisation.

    See loglimit.emit(). The unit-level properties are here; that the abort it
    exists to prevent actually happens, and actually stops happening, is
    lib/test_mock_ot.py ShutdownAbortTests, which runs a real interpreter to
    the point of dying.
    """

    def setUp(self):
        self.addCleanup(loglimit._reopen_for_tests)

    def test_a_line_is_written_while_logging_is_open(self):
        seen = []
        self.assertTrue(loglimit.emit(lambda: seen.append("x")))
        self.assertEqual(seen, ["x"])

    def test_nothing_is_written_after_the_latch(self):
        seen = []
        self.assertTrue(loglimit.close_logging())
        self.assertFalse(loglimit.emit(lambda: seen.append("x")))
        self.assertEqual(seen, [], "a write reached the stream after the latch")

    def test_the_latch_is_one_way_until_a_test_reopens_it(self):
        loglimit.close_logging()
        self.assertFalse(loglimit.emit(lambda: None))
        # Twice, because a shutdown path and the atexit backstop both call it.
        self.assertTrue(loglimit.close_logging())
        self.assertFalse(loglimit.emit(lambda: None))
        loglimit._reopen_for_tests()
        self.assertTrue(loglimit.emit(lambda: None))

    def test_the_latch_waits_for_a_write_already_in_flight(self):
        """The half that matters: the abort is a thread *inside* the write."""
        entered = threading.Event()
        release = threading.Event()
        finished = []

        def slow():
            entered.set()
            release.wait(10)
            finished.append("done")

        writer = threading.Thread(target=lambda: loglimit.emit(slow),
                                  daemon=True)
        writer.start()
        self.assertTrue(entered.wait(10), "the write never started")

        latched = []
        closer = threading.Thread(
            target=lambda: latched.append(loglimit.close_logging(timeout=10)),
            daemon=True)
        closer.start()
        # The closer cannot have returned: the writer still holds the lock.
        closer.join(0.2)
        self.assertTrue(closer.is_alive(),
                        "close_logging() returned with a write in flight")
        release.set()
        closer.join(10)
        self.assertEqual(finished, ["done"])
        self.assertEqual(latched, [True], "close_logging() reported a timeout")

    def test_a_write_that_never_finishes_does_not_hang_the_exit(self):
        """Bounded, because the alternative is a hang instead of an abort.

        A pipe whose reader has gone away blocks in exactly this shape, and
        waiting forever at exit would be the worse of the two failures.
        """
        entered = threading.Event()
        release = threading.Event()
        self.addCleanup(release.set)
        threading.Thread(
            target=lambda: loglimit.emit(
                lambda: (entered.set(), release.wait(30))),
            daemon=True).start()
        self.assertTrue(entered.wait(10))
        start = time.monotonic()
        self.assertFalse(loglimit.close_logging(timeout=0.2),
                         "a stuck write should be reported, not waited out")
        self.assertLess(time.monotonic() - start, 5.0)
        # Latched anyway: the window is as narrow as it was going to get.
        self.assertFalse(loglimit.emit(lambda: None))

    def test_a_write_that_cannot_happen_is_absorbed(self):
        """A log sink is somebody else's pipe. Losing it must not end the unit."""
        for exc in (BrokenPipeError(32, "Broken pipe"),
                    OSError(9, "Bad file descriptor"),
                    ValueError("I/O operation on closed file")):
            with self.subTest(exc=type(exc).__name__):
                def boom(err=exc):
                    raise err

                self.assertFalse(loglimit.emit(boom),
                                 "a failed write reported success")

    def test_a_failed_write_does_not_leave_the_lock_held(self):
        """Or the next line -- and close_logging() -- blocks forever."""
        def boom():
            raise BrokenPipeError(32, "Broken pipe")

        loglimit.emit(boom)
        seen = []
        self.assertTrue(loglimit.emit(lambda: seen.append("x")))
        self.assertEqual(seen, ["x"])
        self.assertTrue(loglimit.close_logging(timeout=1.0))

    def test_only_a_sink_failure_is_absorbed(self):
        """A defect in the caller's formatting is a defect, not a lost pipe.

        AttributeError is on this list on purpose. It is also what a write to a
        sys.stderr of None raises, and that case is real -- but it is answered
        by checking the `stream` argument rather than by widening this catch,
        so that a genuine AttributeError from inside the write still surfaces.
        See test_a_stream_that_cannot_take_a_line_is_not_written_to.
        """
        for exc in (TypeError("not a string"), KeyError("did"),
                    AttributeError("'NoneType' object has no attribute 'x'")):
            with self.subTest(exc=type(exc).__name__):
                def boom(err=exc):
                    raise err

                with self.assertRaises(type(exc)):
                    loglimit.emit(boom, io.StringIO())

    def test_a_stream_that_cannot_take_a_line_is_not_written_to(self):
        """sys.stderr is None -- not a closed file -- when fd 2 was closed at exec.

        `python3 luci/luci_shim.py 2>&-`, an init script or a supervisor that
        discards a stream. So the write is an AttributeError on None, and
        measured on the tree before this check: fd 2 closed at exec killed
        luci/luci_shim.py and lan/run.py, and fd 1 closed killed ot/mock_ot.py,
        all at exit 1.
        """
        for sink in (None, object(), 7):
            with self.subTest(sink=type(sink).__name__):
                ran = []
                self.assertFalse(loglimit.emit(lambda r=ran: r.append("x"), sink))
                self.assertEqual(ran, [], "a write was attempted anyway")

    def test_not_passing_a_stream_is_not_the_same_as_passing_none(self):
        """Or every caller that has no single sink is silently a no-op."""
        ran = []
        self.assertTrue(loglimit.emit(lambda: ran.append("x")))
        self.assertEqual(ran, ["x"])
        self.assertFalse(loglimit.emit(lambda: ran.append("y"), None))
        self.assertEqual(ran, ["x"])

    def test_write_line_puts_the_line_where_it_was_told_to(self):
        sink = io.StringIO()
        self.assertTrue(loglimit.write_line(sink, "usage: nothing\n"))
        self.assertEqual(sink.getvalue(), "usage: nothing\n")

    def test_write_line_flushes_so_a_dead_sink_is_found_here(self):
        """Buffered, the failure surfaces at finalisation instead -- as 120."""
        flushed = []

        class Sink(io.StringIO):
            def flush(self):
                flushed.append(True)

        loglimit.write_line(Sink(), "x\n")
        self.assertEqual(flushed, [True])

    def test_write_line_absorbs_a_sink_that_is_gone(self):
        """The usage text is not worth the status the caller was returning."""
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        stream = open(write_fd, "w", closefd=True)
        self.addCleanup(stream.close)
        self.assertFalse(loglimit.write_line(stream, "usage: nothing\n"))

    def test_write_line_takes_a_stream_of_none(self):
        """`2>&-` leaves sys.stderr as None, and argless() writes to it."""
        self.assertFalse(loglimit.write_line(None, "usage: nothing\n"))

    def test_write_line_is_shut_by_the_same_latch_as_emit(self):
        sink = io.StringIO()
        loglimit.close_logging(timeout=1.0)
        self.assertFalse(loglimit.write_line(sink, "too late\n"))
        self.assertEqual(sink.getvalue(), "")

    def test_the_failed_stream_is_pointed_at_devnull(self):
        """The half that stops a chosen exit status becoming 120.

        A write only learns the reader is gone if it reaches the fd, so the
        stream has to come out of the interpreter's final flush -- and the way
        it comes out is its fd being /dev/null, which also makes every later
        line cost a write to /dev/null instead of needing a "lost" flag.
        """
        read_fd, write_fd = os.pipe()
        os.close(read_fd)  # reader gone: writing this fd is EPIPE
        stream = open(write_fd, "w", closefd=True)
        self.addCleanup(stream.close)

        def broken():
            stream.write("nobody is reading this\n")
            stream.flush()

        with self.assertRaises(BrokenPipeError):
            broken()  # the control: it really is a dead pipe
        self.assertFalse(loglimit.emit(broken, stream))
        # Silenced, so the same write now succeeds against /dev/null.
        broken()
        self.assertTrue(loglimit.emit(broken, stream))

    def test_a_stream_with_no_fd_is_left_alone_rather_than_crashing(self):
        """Most of these suites hand log() a StringIO, which cannot fail this way."""
        stand_in = io.StringIO()
        stand_in.close()

        def broken():
            stand_in.write("x")  # ValueError on a closed StringIO

        self.assertFalse(loglimit.emit(broken, stand_in))

    def test_silence_and_settle_take_none_without_complaint(self):
        # sys.stdout is None under `pythonw` and under a `2>&-` exec, and
        # close_logging() hands both streams over unconditionally.
        loglimit.silence(None)
        loglimit.settle(None, None)

    def test_settle_flushes_where_the_failure_can_still_be_absorbed(self):
        flushed = []

        class Sink(io.StringIO):
            def flush(self):
                flushed.append(1)

        sink = Sink()
        loglimit.settle(sink)
        self.assertEqual(flushed, [1])

    def test_settle_absorbs_a_flush_that_cannot_happen(self):
        class Dead(io.StringIO):
            def flush(self):
                raise BrokenPipeError(32, "Broken pipe")

        loglimit.settle(Dead())  # must not raise

    def test_closing_settles_both_streams(self):
        """Both, because between them these four units use both."""
        flushed = []

        class Sink(io.StringIO):
            def __init__(self, name):
                super().__init__()
                self.name = name

            def flush(self):
                flushed.append(self.name)

        with unittest.mock.patch.object(sys, "stdout", Sink("out")), \
                unittest.mock.patch.object(sys, "stderr", Sink("err")):
            loglimit.close_logging(timeout=1.0)
        self.assertEqual(sorted(flushed), ["err", "out"])

    def test_the_backstop_is_registered(self):
        """Forgetting the call in a shutdown path must not reopen the hole."""
        import atexit
        registered = getattr(atexit, "_ncallbacks", None)
        self.assertIsNotNone(registered, "no atexit introspection on this build")
        source = (Path(loglimit.__file__).read_text(encoding="utf-8"))
        self.assertIn("atexit.register(close_logging)", source,
                      "loglimit no longer registers the exit-time latch")

    # Every module with a log() that reaches a real stream. lan/run.py is on
    # the list because it was the one left off it: its log() is the only one
    # here not also on a daemon thread, so the abort emit() was added for
    # cannot reach it -- and it went down at exit 120 on the half that can,
    # a BrokenPipeError from the main thread out of PID 1.
    _LOGGERS = ("ot/mock_ot.py", "luci/luci_shim.py", "lan/mdns_advertise.py",
                "lan/miio_lan.py", "lan/run.py")

    # Where the write actually is, when log() is not the function that does it.
    # lan/run.py's log() is one line handing over to _write_line(), which is
    # also what its argless() writes the usage text through -- one guard for
    # both, because both of them ended the unit when the sink went away.
    _WRITERS = {"lan/run.py": "_write_line"}

    # The two entry points into the guard. write_line() is emit() with the
    # closure written for you; a scan that knew only the first name would read
    # "no guard here" off a module that goes through both.
    _GUARDS = ("emit", "write_line")

    @staticmethod
    def _function_body(rel: str, name: str) -> str:
        root = Path(loglimit.__file__).resolve().parents[1]
        text = (root / rel).read_text(encoding="utf-8")
        body = text.split(f"\ndef {name}(", 1)
        if len(body) != 2:
            raise AssertionError(f"{rel} has no module-level {name}()")
        tail = body[1]
        end = min((i for i in (tail.find("\ndef "), tail.find("\nclass "),
                               tail.find("\n@")) if i != -1), default=len(tail))
        return tail[:end]

    @classmethod
    def _log_body(cls, rel: str) -> str:
        """The body that reaches the stream for `rel`'s log lines."""
        return cls._function_body(rel, cls._WRITERS.get(rel, "log"))

    def test_a_delegating_log_still_delegates(self):
        """Otherwise the scans below read a helper nothing calls any more."""
        for rel, writer in self._WRITERS.items():
            with self.subTest(module=rel):
                self.assertIn(
                    f"{writer}(", self._function_body(rel, "log"),
                    f"{rel} log() no longer goes through {writer}(), so the "
                    f"guard scans in this class are checking the wrong body")

    def test_every_entrypoint_log_goes_through_the_guard(self):
        """A log() that writes directly is a log() neither guard can reach."""
        wanted = "(" + "|".join(self._GUARDS) + r")\("
        for rel in self._LOGGERS:
            with self.subTest(module=rel):
                self.assertRegex(
                    self._log_body(rel), wanted,
                    f"{rel} log() writes to the stream without emit(), so "
                    f"close_logging() cannot keep it out of finalisation and a "
                    f"reader that goes away is a traceback out of the unit")

    def test_every_entrypoint_log_hands_over_its_stream(self):
        """Without it emit() can absorb the write but not silence the sink.

        Which is measurably not enough: ot/mock_ot.py absorbed a dead stdout
        inline, on its own, and still exited 120 -- the interpreter's final
        flush of a stream nobody had taken out of the way.
        """
        wanted = "(" + "|".join(self._GUARDS) + r")\(\s*\w+\s*,"
        for rel in self._LOGGERS:
            with self.subTest(module=rel):
                self.assertRegex(
                    self._log_body(rel), wanted,
                    f"{rel} log() calls emit() with no stream, so a failed "
                    f"write leaves the dead sink in the interpreter's final "
                    f"flush and the unit's exit status becomes 120")

    def test_no_entrypoint_log_absorbs_the_failure_before_emit_sees_it(self):
        """mock_ot's own inline guard was why it exited 120 while surviving."""
        for rel in self._LOGGERS:
            with self.subTest(module=rel):
                body = self._log_body(rel)
                # lan/run.py is the exception and says why in its docstring:
                # it has a pre-import fallback that must write bare.
                if rel == "lan/run.py":
                    self.assertIn("from loglimit import write_line", body)
                    continue
                # As a statement, not as a substring: these functions explain
                # in prose why the guard moved, and the sentence that explains
                # it names it. A comment cannot catch anything.
                caught = [line.strip() for line in body.splitlines()
                          if line.strip().startswith("except ")]
                self.assertEqual(
                    caught, [],
                    f"{rel} log() catches {caught} itself, so emit() never "
                    f"learns the sink is gone and cannot silence it")

    def test_only_a_process_entrypoint_latches(self):
        """The latch is process-wide; a worker calling it silences its sibling."""
        root = Path(loglimit.__file__).resolve().parents[1]
        for rel in ("lan/mdns_advertise.py", "lan/miio_lan.py"):
            with self.subTest(worker=rel):
                self.assertNotIn(
                    "close_logging", (root / rel).read_text(encoding="utf-8"),
                    f"{rel} runs as a thread of lan/run.py; latching there "
                    f"would delete the other worker's remaining lines")

    def test_the_latch_is_taken_by_the_program_and_not_by_main(self):
        """Where it is called is the whole difference, and it was measured.

        The latch is process-wide and one-way, and these suites call every
        one of these main() functions in-process. A close_logging() at the end
        of main() therefore silenced log() for every case that ran after it in
        the same interpreter: 52 of 2243 failed that way, all of them cases
        whose subject is a log line -- redaction, flood counts, gate messages.

        So it belongs under `if __name__ == "__main__"`, which is the only
        time the process really is ending. The atexit backstop in loglimit
        covers everything else, including the in-process case.
        """
        root = Path(loglimit.__file__).resolve().parents[1]
        for rel in ("ot/mock_ot.py", "luci/luci_shim.py", "lan/run.py"):
            with self.subTest(entrypoint=rel):
                text = (root / rel).read_text(encoding="utf-8")
                head, _, program = text.partition('if __name__ == "__main__":')
                self.assertTrue(program, f"{rel} has no __main__ block")
                self.assertIn(
                    "close_logging()", program,
                    f"{rel} owns its process but never latches logging")
                # As a call, not as a substring: these modules explain in prose
                # why the latch is where it is, and the explanation names it.
                # A sentence about close_logging() does not latch anything, and
                # a scan that cannot tell the two apart fails on the comment
                # that documents it -- which is what luci/luci_shim.py's
                # _startup_warn docstring did.
                called = [line.strip() for line in head.splitlines()
                          if _CALLS_CLOSE_RE.match(line.strip())]
                self.assertEqual(
                    called, [],
                    f"{rel} latches logging at {called}, outside its __main__ "
                    f"block, so an in-process caller silences every later log "
                    f"line")

    def test_that_scan_can_still_tell_a_call_from_a_sentence(self):
        """A pattern that matched nothing would pass the check above forever."""
        for line in ("close_logging()", "close_logging(timeout=2.0)",
                     "loglimit.close_logging()", "got = close_logging()",
                     "    close_logging()"):
            with self.subTest(call=line):
                self.assertTrue(_CALLS_CLOSE_RE.match(line.strip()), line)
        for line in ("# close_logging() is called by the __main__ block",
                     "or close_logging() next touches it to silence.",
                     "from loglimit import close_logging",
                     "def close_logging(timeout: float = 2.0) -> bool:",
                     "See close_logging()."):
            with self.subTest(prose=line):
                self.assertIsNone(_CALLS_CLOSE_RE.match(line.strip()), line)


class LogReaderLeftTests(unittest.TestCase):
    """The three sidecars, run as programs, with their log reader gone.

    The unit-level properties are EmitGuardTests above. This is the failure
    itself, which only a real process can show, because what it does is
    replace the exit status the unit chose:

      * lan/run.py exited 120 and took both LAN workers with it;
      * luci/luci_shim.py exited 120, from startup or from a handler;
      * ot/mock_ot.py stayed up -- its log() absorbed the write on its own --
        and still exited 120, from the interpreter's final flush of a stream
        nothing had silenced.

    A reader that takes one line and closes is `2>&1 | head -1`, and it is the
    same shape as a supervisor that merges both streams and stops reading, and
    as a docker daemon restart breaking a running container's log pipe. All
    three are ways somebody else's pipe goes away under a unit that has to
    keep running.

    Offline and on loopback, with a temporary identity root: nothing here
    reaches the network, and the LAN plane's own hub.yaml gates are false, so
    lan/run.py's workers idle.
    """

    REPO = Path(loglimit.__file__).resolve().parents[1]
    # Long enough that a unit which is going to die of its next log line has
    # logged one. All three log at least once per second while starting.
    SETTLE = 2.5

    # name -> (program, fd closed at exec or None for "reader leaves a pipe",
    # which port set it takes). The six runs are independent processes with
    # nothing in common but the clock, and each spends SETTLE seconds doing
    # nothing but being watched, so all six are started together and watched
    # together: six back to back were 6 x (SETTLE + startup), about 16 s of wall
    # clock for what is one SETTLE of waiting. Every run still gets its own full
    # SETTLE after its reader left (or after exec), its own temporary identity
    # root, its own pidfiles and bind state, and its own port: the two lan/run.py
    # runs take a free udp port through MIIO_LAN_PORT instead of the fixed 54321
    # (which another process on the machine may hold, and which the second copy
    # would find held by the first), luci_shim and mock_ot a free tcp port each.
    _RUNS = {
        "lan_closed": ("lan/run.py", 2, "lan"),
        "luci_closed": ("luci/luci_shim.py", 2, "luci"),
        "ot_closed": ("ot/mock_ot.py", 1, "ot"),
        "lan_reader": ("lan/run.py", None, "lan"),
        "luci_reader": ("luci/luci_shim.py", None, "luci"),
        "ot_reader": ("ot/mock_ot.py", None, "ot"),
    }

    @classmethod
    def setUpClass(cls):
        cls.tmp_root = Path(tempfile.mkdtemp(prefix="xh-logsink-"))
        cls.addClassCleanup(shutil.rmtree, cls.tmp_root, True)
        cls.runs = cls._run_all(list(cls._RUNS))

    @staticmethod
    def _free_ports(count: int) -> list:
        """`count` distinct free loopback ports: all held open until all are known."""
        probes = [socket.socket() for _ in range(count)]
        try:
            for probe in probes:
                probe.bind(("127.0.0.1", 0))
            return [probe.getsockname()[1] for probe in probes]
        finally:
            for probe in probes:
                probe.close()

    @classmethod
    def _env(cls, tmp: Path, extra: dict) -> dict:
        env = dict(os.environ, XH_OFFLINE="1",
                   XIAOMIHUB_ROOT=str(cls.REPO),
                   XIAOMIHUB_LIB=str(cls.REPO / "lib"),
                   IDENTITY_DIR=str(tmp / "identity"),
                   EXTERNAL_DIR=str(tmp / "external"),
                   # lan/run.py keeps a pidfile and a bind-state file under
                   # XIAOMIHUB_ROOT/data/local, which is the checkout here.
                   XH_MDNS_ADVERTISE_PIDFILE=str(tmp / "mdns-advertise.pid"),
                   XH_MDNS_OBSERVER_PIDFILE=str(tmp / "mdns-observer.pid"),
                   XH_MIIO_LAN_BIND_STATE=str(tmp / "miio-lan.bind"),
                   **extra)
        env.pop("PYTHONPATH", None)
        return env

    @classmethod
    def _run_all(cls, names: list) -> dict:
        """Start the named runs, give each its SETTLE, stop each politely.

        A run whose fd 1 or 2 was closed before exec starts its clock at the
        exec. A run with a pipe reads one line, drops the reader and starts its
        clock then: the unit's next log line meets a pipe with no other end.
        Each run is stopped with SIGTERM the moment its own SETTLE is over, as
        the one-at-a-time version did.

        Returns name -> {rel, fd, alive, status, first, hung}.
        """
        free = iter(cls._free_ports(len(names)))
        extras = {
            "luci": lambda: {"LUCI_BIND": "127.0.0.1", "LUCI_PORT": str(next(free))},
            "ot": lambda: {"MOCK_OT_HOST": "127.0.0.1",
                           "MOCK_OT_PORTS": str(next(free))},
            "lan": lambda: {"MIIO_LAN_PORT": str(next(free))},
        }
        started = {}   # name -> [proc, when its SETTLE began, first line]
        results = {}
        try:
            # Closed-sink runs first: they need no reader, so they are already
            # settling while the pipe runs wait for their first line.
            for name in sorted(names, key=lambda n: cls._RUNS[n][1] is None):
                rel, fd, kind = cls._RUNS[name]
                env = cls._env(cls.tmp_root / name, extras[kind]())
                first = None
                if fd is None:
                    read_fd, write_fd = os.pipe()
                    proc = subprocess.Popen(
                        [sys.executable, rel], stdout=write_fd, stderr=write_fd,
                        cwd=str(cls.REPO), env=env)
                    os.close(write_fd)
                    with os.fdopen(read_fd, "rb") as reader:
                        first = reader.readline()
                else:
                    proc = subprocess.Popen(
                        [sys.executable, rel], cwd=str(cls.REPO), env=env,
                        stdout=(subprocess.DEVNULL if fd != 1 else None),
                        stderr=(subprocess.DEVNULL if fd != 2 else None),
                        preexec_fn=lambda fd=fd: os.close(fd))
                started[name] = [proc, time.monotonic(), first]
            for name, (proc, gone_at, first) in started.items():
                rel, fd = cls._RUNS[name][:2]
                remaining = gone_at + cls.SETTLE - time.monotonic()
                if remaining > 0:
                    time.sleep(remaining)
                alive = proc.poll() is None
                if alive:
                    proc.send_signal(signal.SIGTERM)
                results[name] = {"rel": rel, "fd": fd, "alive": alive,
                                 "first": first, "hung": False}
            for name, (proc, _gone_at, _first) in started.items():
                try:
                    proc.wait(timeout=20)
                except subprocess.TimeoutExpired:  # pragma: no cover - hung unit
                    proc.kill()
                    proc.wait(timeout=20)
                    results[name]["hung"] = True
                results[name]["status"] = proc.returncode
        finally:
            for proc, _gone_at, _first in started.values():
                if proc.poll() is None:  # pragma: no cover - every path stops it
                    proc.kill()
                    proc.wait(timeout=20)
        return results

    def _assert_survives_and_exits_clean(self, name: str):
        run = self.runs[name]
        rel, alive, status, first = (run["rel"], run["alive"], run["status"],
                                     run["first"])
        self.assertFalse(run["hung"], f"{rel} did not stop on SIGTERM")
        self.assertTrue(
            first.strip(),
            f"{rel} logged nothing, so the reader never went away under it and "
            f"this case is not testing what it says")
        self.assertTrue(
            alive,
            f"{rel} died {self.SETTLE}s after its log reader left (exit "
            f"{status}); a log line is a note about the run, never its result")
        self.assertEqual(
            status, 0,
            f"{rel} stopped with {status} rather than 0. 120 is the "
            f"interpreter's failed flush of a stream nobody silenced, "
            f"substituted for the status the unit chose")

    def test_the_lan_plane_survives_its_log_reader_leaving(self):
        self._assert_survives_and_exits_clean("lan_reader")

    def test_the_luci_shim_survives_its_log_reader_leaving(self):
        self._assert_survives_and_exits_clean("luci_reader")

    def test_mock_ot_survives_its_log_reader_leaving(self):
        self._assert_survives_and_exits_clean("ot_reader")

    def _assert_closed_sink_survived(self, name: str):
        """`rel` started with `fd` closed before exec, then stopped politely.

        Not a broken pipe: a stream whose fd was closed before the interpreter
        started is *None*, so the write is an AttributeError rather than an
        OSError. `2>&-` from an init script, and a supervisor that discards a
        stream. Measured on the tree before the check for it: all three units
        died at exit 1 on their first log line.
        """
        run = self.runs[name]
        rel, fd = run["rel"], run["fd"]
        self.assertFalse(run["hung"], f"{rel} did not stop on SIGTERM")
        self.assertTrue(
            run["alive"],
            f"{rel} died with fd {fd} closed at exec (exit {run['status']}); "
            f"the stream is None there, so the log line is an AttributeError")
        self.assertEqual(run["status"], 0,
                         f"{rel} stopped with {run['status']} rather than 0")

    def test_the_lan_plane_survives_a_stderr_that_was_closed_at_exec(self):
        self._assert_closed_sink_survived("lan_closed")

    def test_the_luci_shim_survives_a_stderr_that_was_closed_at_exec(self):
        self._assert_closed_sink_survived("luci_closed")

    def test_mock_ot_survives_a_stdout_that_was_closed_at_exec(self):
        # fd 1 for this one: it is the module that logs to stdout, because
        # scripts/status.sh reads its container log with `2>/dev/null`.
        self._assert_closed_sink_survived("ot_closed")


class UsageWithNoSinkTests(unittest.TestCase):
    """`--help` and a typo, on every entrypoint, with the sink for it gone.

    The other half of loglimit.write_line(). LogReaderLeftTests above is about
    a running unit whose log reader leaves; this is about the two lines a unit
    prints on its way out, where losing the sink does not merely lose the text
    -- it replaces the exit status, which is the only thing a caller of
    `--help` or of a mistyped flag can actually read:

        python3 luci/luci_shim.py --bogus-flag 2>&-   ->  1, traceback (want 2)
        python3 ot/mock_ot.py     --bogus-flag 2>&-   ->  1, traceback (want 2)
        python3 lan/run.py        --bogus-flag 2>&-   ->  1, traceback (want 2)
        python3 lan/miio_lan.py   --help        >&-   ->  1, traceback (want 0)
        python3 lan/mesh_icons.py --bogus-flag  2>&-   ->  1, traceback (want 2)

    `2>&-` is an init script or a supervisor discarding a stream, and `>&-` is
    `xh ... >/dev/full`'s neighbour: both leave the stream as None rather than
    as a closed file, so the write is an AttributeError. Same contract as the
    shell entrypoints in scripts/, which all document 2 for a usage error.

    Nothing here binds a port or touches the network: argless() answers before
    any of these units reach their sockets, which is also why it is cheap
    enough to run against all six.
    """

    REPO = Path(loglimit.__file__).resolve().parents[1]
    # Every module with an argless(). The three programs plus the three workers,
    # which are reachable directly (`python3 lan/miio_lan.py`) even though
    # compose starts them through lan/run.py.
    ENTRYPOINTS = ("luci/luci_shim.py", "ot/mock_ot.py", "lan/run.py",
                   "lan/miio_lan.py", "lan/mdns_advertise.py",
                   "lan/mesh_icons.py")

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="xh-usage-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _run(self, rel: str, arg: str, *, closed: int | None):
        env = dict(os.environ, XH_OFFLINE="1",
                   XIAOMIHUB_ROOT=str(self.REPO),
                   XIAOMIHUB_LIB=str(self.REPO / "lib"),
                   IDENTITY_DIR=str(self.tmp / "identity"),
                   EXTERNAL_DIR=str(self.tmp / "external"))
        env.pop("PYTHONPATH", None)
        kwargs = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE}
        if closed == 1:
            kwargs["stdout"] = None
        elif closed == 2:
            kwargs["stderr"] = None
        proc = subprocess.Popen(
            [sys.executable, rel, arg], cwd=str(self.REPO), env=env,
            preexec_fn=(None if closed is None
                        else (lambda fd=closed: os.close(fd))),
            **kwargs)
        try:
            out, err = proc.communicate(timeout=30)
        except subprocess.TimeoutExpired:  # pragma: no cover - hung unit
            proc.kill()
            proc.communicate()
            self.fail(f"{rel} {arg} never returned; argless() must not run the "
                      f"unit")
        return proc.returncode, (out or b""), (err or b"")

    def test_help_answers_zero_and_says_something(self):
        """The control: with the sink there, these two cases are 0 and 2."""
        for rel in self.ENTRYPOINTS:
            with self.subTest(module=rel):
                status, out, _ = self._run(rel, "--help", closed=None)
                self.assertEqual(status, 0, f"{rel} --help is not 0")
                self.assertIn(b"usage", out.lower(),
                              f"{rel} --help printed no usage text, so the "
                              f"closed-stdout case below proves nothing")

    def test_a_typo_answers_two_and_says_something(self):
        for rel in self.ENTRYPOINTS:
            with self.subTest(module=rel):
                status, _, err = self._run(rel, "--bogus-flag", closed=None)
                self.assertEqual(status, 2, f"{rel} bad flag is not 2")
                self.assertIn(b"unexpected argument", err,
                              f"{rel} wrote its usage error somewhere other "
                              f"than stderr, or not at all")

    def test_help_is_still_zero_with_stdout_gone(self):
        for rel in self.ENTRYPOINTS:
            with self.subTest(module=rel):
                status, _, err = self._run(rel, "--help", closed=1)
                self.assertNotIn(b"Traceback", err,
                                 f"{rel} --help ended in a traceback")
                self.assertEqual(
                    status, 0,
                    f"{rel} --help returned {status} with stdout closed; the "
                    f"status is the only part of the answer left")

    def test_a_typo_is_still_two_with_stderr_gone(self):
        for rel in self.ENTRYPOINTS:
            with self.subTest(module=rel):
                status, out, _ = self._run(rel, "--bogus-flag", closed=2)
                self.assertNotIn(b"Traceback", out,
                                 f"{rel} sent a traceback to stdout")
                self.assertEqual(
                    status, 2,
                    f"{rel} returned {status} for a usage error with stderr "
                    f"closed; 1 is the write dying, and 1 is not a usage error")

    def test_no_argless_writes_to_its_stream_without_the_guard(self):
        """A seventh entrypoint copied from the others must not reopen this."""
        for rel in self.ENTRYPOINTS:
            with self.subTest(module=rel):
                text = (self.REPO / rel).read_text(encoding="utf-8")
                body = text.split("\ndef argless(", 1)
                self.assertEqual(len(body), 2, f"{rel} has no argless()")
                tail = body[1]
                end = min((i for i in (tail.find("\ndef "), tail.find("\nclass "))
                           if i != -1), default=len(tail))
                bare = [line.strip() for line in tail[:end].splitlines()
                        if re.match(r"^sys\.std(out|err)\.(write|flush)\(",
                                    line.strip())]
                self.assertEqual(
                    bare, [],
                    f"{rel} argless() writes {bare} straight to the stream, so "
                    f"a sink that has gone replaces the status it returns")


class LogFileCapAtomicRotationTests(unittest.TestCase):
    def test_atomic_rotation_never_leaves_target_missing_and_updates_fds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "service.log")
            fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            alias_fd = os.open(log_path, os.O_WRONLY | os.O_APPEND)
            try:
                os.write(fd, b"x" * 2048)
                cap = loglimit.LogFileCap(log_path, cap=512, fd=fd)
                cap.alias_fds = (alias_fd,)
                missing: list[BaseException] = []
                stop = threading.Event()

                def _stat_loop() -> None:
                    while not stop.is_set():
                        try:
                            os.stat(log_path)
                        except OSError as exc:
                            missing.append(exc)
                            return

                t = threading.Thread(target=_stat_loop, daemon=True)
                t.start()
                try:
                    self.assertTrue(cap.rotate_if_needed())
                finally:
                    stop.set()
                    t.join(timeout=2.0)

                self.assertEqual(missing, [])
                self.assertTrue(os.path.exists(f"{log_path}.1"))
                self.assertEqual(os.stat(f"{log_path}.1").st_size, 2048)
                self.assertEqual(os.fstat(fd).st_ino, os.stat(log_path).st_ino)
                self.assertEqual(os.fstat(alias_fd).st_ino, os.stat(log_path).st_ino)
                leftovers = [n for n in os.listdir(td) if ".rot." in n or ".bak." in n]
                self.assertEqual(leftovers, [])
            finally:
                os.close(fd)
                os.close(alias_fd)

    def test_rotation_fallback_when_hardlink_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "fallback.log")
            fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            try:
                os.write(fd, b"y" * 1024)
                cap = loglimit.LogFileCap(log_path, cap=256, fd=fd)
                with unittest.mock.patch.object(loglimit.os, "link", side_effect=OSError("EXDEV")):
                    self.assertTrue(cap.rotate_if_needed())
                self.assertTrue(os.path.exists(f"{log_path}.1"))
                self.assertEqual(os.fstat(fd).st_ino, os.stat(log_path).st_ino)
            finally:
                os.close(fd)


if __name__ == "__main__":
    unittest.main()
