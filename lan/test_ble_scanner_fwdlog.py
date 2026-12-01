"""Offline test for lan/ble_scanner.py: the "forwarded N MiBeacon frames" line (P4-hostd).

One line used to be logged on the first frame and then on every 100th (up to 10
a minute). Now: the first frame, then at most one line per 10 minutes carrying
the running total. Same fake-clock harness as test_ble_scanner_status.
"""
from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ble_scanner as bs  # noqa: E402
import test_ble_scanner_status as harness  # noqa: E402


def _totals(lines: list[str]) -> list[int]:
    return [int(re.match(r"forwarded (\d+) MiBeacon frames", x).group(1)) for x in lines]  # type: ignore[union-attr]


class ForwardedLogTests(unittest.TestCase):
    def test_one_line_per_ten_minutes_with_the_running_total(self) -> None:
        lines: list[str] = []
        res = harness.run_scan(stop_at=3600.0, per_tick=1, scan_log=lines.append)
        self.assertGreaterEqual(res["sent"], 3590)
        # 1 hour at 1 frame/s: the first frame, then one line every 600 s (it was 37 lines)
        self.assertLessEqual(len(lines), 8, lines)
        self.assertGreaterEqual(len(lines), 6, lines)
        totals = _totals(lines)
        self.assertEqual(totals[0], 1)
        self.assertEqual(totals, sorted(set(totals)))
        # the total of line k is the number of frames sent by its fake time, about 600 s apart
        for a, b in zip(totals[1:], totals[2:]):
            self.assertAlmostEqual(b - a, 600, delta=3)
        self.assertIn("-> 127.0.0.1:", lines[0])

    def test_busy_scanner_is_not_louder_than_a_quiet_one(self) -> None:
        lines: list[str] = []
        res = harness.run_scan(stop_at=1300.0, per_tick=20, scan_log=lines.append)
        self.assertGreater(res["sent"], 20000)
        self.assertLessEqual(len(lines), 4, lines)

    def test_no_frames_no_line(self) -> None:
        lines: list[str] = []
        harness.run_scan(stop_at=700.0, per_tick=0, scan_log=lines.append)
        self.assertEqual(lines, [])


if __name__ == "__main__":
    unittest.main()
