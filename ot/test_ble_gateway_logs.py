"""Log volume of ot/ble_gateway.py: routine keepalives, GATT proxy flaps.

A counting fake logger and a fake clock stand in for stderr and for time, so a
simulated hour costs no time. Nothing here opens a socket.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ble_gateway as bg  # noqa: E402
from loglimit import RateLimitedLog  # noqa: E402

HOUR = 3600.0


class _Clock:
    def __init__(self, t: float = 1000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def _patched_logs(clock: _Clock, lines: list[str]):
    """Fresh keepalive limiters on the fake clock/sink, wired into the module."""
    mk = lambda label: bg._PeriodicLog(lines.append, label, interval=bg._KA_LOG_S, time_fn=clock)  # noqa: E731
    ack, mack = mk("keepalive ack"), mk("mesh keepalive ack")
    sent, msent = mk("keepalive(uptype=2)"), mk("mesh keepalive(uptype=2)")
    stack = mock.patch.multiple(
        bg,
        _ka_ack_log=ack,
        _mesh_ka_ack_log=mack,
        _ka_sent_log=sent,
        _mesh_ka_sent_log=msent,
        _ka_logs=(ack, mack, sent, msent),
    )
    return stack, (ack, mack, sent, msent)


class PeriodicLogTests(unittest.TestCase):
    def test_routine_events_are_one_summary_per_interval(self):
        clock, lines = _Clock(), []
        pl = bg._PeriodicLog(lines.append, "x", interval=600.0, time_fn=clock)
        for i in range(720):  # one event every 5 s for an hour
            pl.event(f"x count={i}", 2)
            clock.t += 5.0
        # first event + one summary per 600 s window
        self.assertEqual(lines[0], "x count=0")
        self.assertLessEqual(len(lines), 8)
        self.assertGreaterEqual(len(lines), 2)

    def test_totals_are_not_lost(self):
        clock, lines = _Clock(), []
        pl = bg._PeriodicLog(lines.append, "x", interval=600.0, time_fn=clock)
        for _ in range(500):
            pl.event("x first", 3)
            clock.t += 7.0
        pl.flush()
        # the first event is logged on its own (3 items); the rest are in summaries
        got = 0
        n_more = 0
        for s in lines[1:]:
            got += int(s.split("count total=")[1].rstrip(")"))
            n_more += int(s.split(": ")[1].split(" more")[0])
        self.assertEqual(n_more, 499)
        self.assertEqual(got, 499 * 3)

    def test_urgent_and_changed_key_are_logged_at_once(self):
        clock, lines = _Clock(), []
        pl = bg._PeriodicLog(lines.append, "x", interval=600.0, time_fn=clock)
        pl.event("a", key=1200)
        pl.event("b", key=1200)
        pl.event("c", key=1200)
        self.assertEqual(lines, ["a"])
        pl.event("d", key=300)  # interval changed: pending summary, then the line
        self.assertEqual(len(lines), 3)
        self.assertIn("2 more", lines[1])
        self.assertEqual(lines[2], "d")
        pl.event("e", key=300, urgent=True)  # e.g. demoted != 0
        self.assertEqual(lines[-1], "e")

    def test_rearm_logs_next_event_in_full_after_a_failure(self):
        clock, lines = _Clock(), []
        pl = bg._PeriodicLog(lines.append, "x", interval=600.0, time_fn=clock)
        pl.event("a")
        pl.event("b")
        pl.rearm()
        self.assertEqual(len(lines), 2)  # a, then the pending summary
        pl.event("c")
        self.assertEqual(lines[-1], "c")

    def test_flush_all_reports_the_pending_count_once(self):
        clock, lines = _Clock(), []
        pl = bg._PeriodicLog(lines.append, "x", interval=600.0, time_fn=clock)
        for _ in range(4):
            pl.event("a")
        from loglimit import flush_all

        flush_all(bg.__name__)
        flush_all(bg.__name__)
        finals = [s for s in lines if "final" in s]
        self.assertEqual(len(finals), 1)
        self.assertIn("3 more", finals[0])


class KeepaliveVolumeTests(unittest.TestCase):
    """Lines per simulated hour, old path against the real handlers."""

    def _state(self):
        st = bg.BleGatewayState(local_did="100000001")
        return st

    def test_ack_lines_per_hour_before_and_after(self):
        clock, lines = _Clock(), []
        ctx, _ = _patched_logs(clock, lines)
        st = self._state()
        old_lines: list[str] = []
        old = RateLimitedLog(old_lines.append, burst=20, window=60.0, time_fn=clock, owner="t")
        with ctx:
            for _i in range(720):  # an ack every 5 s for an hour
                rid = st.next_id()
                st._inflight[rid] = ("keep_alive", 4)
                st.handle_downlink({"id": rid, "result": {"intvl": 1200}}, now=clock.t)
                old("keepalive ack count=4 intvl=1200 demoted=0")
                clock.t += 5.0
        self.assertEqual(len(old_lines), 720)  # old: one line per ack under the 20/min cap
        self.assertLessEqual(len(lines), 8)
        self.assertTrue(lines[0].startswith("keepalive ack count=4 intvl=1200 demoted=0"))

    def test_mesh_ack_and_sent_lines_are_summarised(self):
        clock, lines = _Clock(), []
        ctx, (_, mack, _, msent) = _patched_logs(clock, lines)
        st = self._state()
        with ctx:
            for _ in range(360):
                rid = st.next_id()
                st._inflight[rid] = ("mesh_keep_alive", 2)
                st.handle_downlink({"id": rid, "result": {"intvl": 600}}, now=clock.t)
                bg._mesh_ka_sent_log.event("mesh keepalive(uptype=2) count=2", 2)
                clock.t += 10.0
        self.assertLessEqual(len(lines), 14)

    def test_keepalive_error_and_demotion_still_logged_at_once(self):
        clock, lines = _Clock(), []
        ctx, _ = _patched_logs(clock, lines)
        st = self._state()
        stderr_lines: list[str] = []
        with ctx, mock.patch.object(bg, "log", stderr_lines.append):
            rid = st.next_id()
            st._inflight[rid] = ("keep_alive", 1)
            st.handle_downlink({"id": rid, "result": {"intvl": 1200}}, now=clock.t)
            first = len(lines)
            self.assertEqual(first, 1)
            rid = st.next_id()
            st._inflight[rid] = ("keep_alive", 1)
            st.handle_downlink({"id": rid, "result": {"intvl": 1200}}, now=clock.t + 1)
            self.assertEqual(len(lines), first)  # routine: counted, not logged
            rid = st.next_id()
            st._inflight[rid] = ("keep_alive", 1)
            st.handle_downlink({"id": rid, "error": {"code": -1, "message": "boom"}}, now=clock.t + 2)
            self.assertTrue(any("keepalive error code=-1" in s for s in stderr_lines))
            # after the failure the next ack is a full line again
            rid = st.next_id()
            st._inflight[rid] = ("keep_alive", 1)
            st.handle_downlink({"id": rid, "result": {"intvl": 1200}}, now=clock.t + 3)
            self.assertTrue(lines[-1].startswith("keepalive ack count=1"))


KEY = "00112233445566778899aabbccddeeff"


class ProxyFlapLogTests(unittest.TestCase):
    def _state(self):
        st = bg.BleGatewayState(local_did="100000001")
        st.mesh_enabled = True
        ok = st.mesh.load_ctl_info(
            {"primary_netkey": {"key": KEY, "id": 0}, "ctl_appkey": {"key": KEY, "id": 0}, "iv_index": 0,
             "uni_address": 1},
            seq_seed=1,
        )
        assert ok, st.mesh.last_error
        return st

    def _run(self, st, clock, lines, up_s, down_s, cycles):
        up = RateLimitedLog(lines.append, burst=1, window=60.0, time_fn=clock, owner="t")
        down = RateLimitedLog(lines.append, burst=1, window=60.0, time_fn=clock, owner="t")
        n_proxy_tx = 0
        with mock.patch.object(bg, "_proxy_up_log", up), mock.patch.object(bg, "_proxy_down_log", down), \
                mock.patch.object(bg, "log", lines.append):
            for _ in range(cycles):
                reps = st.handle_scanner_proxy_msg({"op": "proxy_state", "connected": True, "mtu": 69}, now=clock.t)
                n_proxy_tx += sum(1 for r in reps if r.get("op") == "proxy_tx")
                clock.t += up_s
                st.tick(clock.t, 1700000000)
                st.handle_scanner_proxy_msg({"op": "proxy_state", "connected": False}, now=clock.t)
                clock.t += down_s
        return n_proxy_tx

    def test_fast_flapping_is_once_a_minute_and_the_wire_is_unchanged(self):
        clock, lines = _Clock(), []
        st = self._state()
        cycles = 600  # up 2 s, down 4 s: an hour
        tx = self._run(st, clock, lines, 2.0, 4.0, cycles)
        self.assertEqual(tx, cycles)  # every connect still sends its filter
        before = 2 * cycles  # old code: a line per connect and per disconnect
        # per minute: up + down + one suppressed-count line for each
        self.assertLessEqual(len(lines), 4 * 60)
        self.assertLess(len(lines), before // 4)
        self.assertTrue(any("further log lines suppressed" in s for s in lines))

    def test_stable_again_line_after_short_connections(self):
        clock, lines = _Clock(), []
        st = self._state()
        self._run(st, clock, lines, 2.0, 4.0, 5)
        self.assertEqual(st._proxy_short, 5)
        with mock.patch.object(bg, "log", lines.append), mock.patch.object(bg, "_proxy_up_log", lines.append):
            st.handle_scanner_proxy_msg({"op": "proxy_state", "connected": True}, now=clock.t)
            st.tick(clock.t + 5.0, 1700000000)
            self.assertFalse(any("stable again" in s for s in lines))
            st.tick(clock.t + 11.0, 1700000000)
            st.tick(clock.t + 12.0, 1700000000)
        stable = [s for s in lines if "stable again after 5 short-lived" in s]
        self.assertEqual(len(stable), 1)

    def test_slow_flaps_each_logged(self):
        clock, lines = _Clock(), []
        st = self._state()
        self._run(st, clock, lines, 120.0, 120.0, 10)
        self.assertEqual(len(lines), 20)


if __name__ == "__main__":
    unittest.main()
