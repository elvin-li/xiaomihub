"""The cache-key suites must survive a filesystem with a fine clock.

lib/hubconf.py and lib/mesh_view.py both key a cached parse on the bytes they
read rather than on a stat, and both are tested by a class that demonstrates
why a stat is not enough: a filesystem timestamp is only as granular as the
kernel's coarse clock, so two writes inside one tick are indistinguishable.

Those demonstrations are measurements of the *host*, and three of them used to
assert on the result. On a filesystem that hands every write its own
st_mtime_ns they failed — not because anything was broken, but because the
setup could not be built — and this repo's CI had been red on exactly that for
days, across every branch. A suite that is red for something that is not a bug
is a suite nobody reads, so the next real regression would have arrived into a
red board and stayed there.

This is the guard against that returning. It runs the two classes in-process
with every write given a strictly increasing mtime, which is what a clock finer
than the gap between two writes does, and requires them to come out green:
asserting where the coarse-clock repeat is observable, skipping with the number
where it is not, and constructing the repeat with os.utime() wherever the
behaviour itself is what is being checked.

The simulation moves the timestamp rather than faking stat(). Faking it is the
obvious approach and it is wrong here: several of the cases under test call
os.utime() themselves to force a timestamp back, and a stat that reports a
synthetic clock ignores them — so the fake fails the tests that pass on the
runner this file is about.
"""
from __future__ import annotations

import io
import os
import unittest
from pathlib import Path

# The classes whose premises depend on the host's timestamp granularity. Named
# rather than discovered: this file runs them a second time, and a pattern that
# picked up new classes would silently double the cost of the suite.
UNDER_TEST = (
    "test_hubconf.StaleCacheTests",
    "test_mesh_view.InventoryCacheKeyTests",
)


class _FineClock:
    """Every write through Path/os gets a strictly increasing mtime.

    Only the three calls the classes under test write files with. A test that
    starts writing through something else will simply not be sped up by this,
    which shows up as a skip rather than as a wrong pass — the failure mode
    worth having.
    """

    def __init__(self):
        self._tick = int(1e18)
        self._saved: list[tuple] = []

    def _fresh(self, path) -> None:
        self._tick += 1
        try:
            os.utime(path, ns=(self._tick, self._tick))
        except OSError:
            pass

    def __enter__(self):
        real_write_text = Path.write_text
        real_write_bytes = Path.write_bytes
        real_replace = os.replace

        def write_text(inner_self, *args, **kwargs):
            out = real_write_text(inner_self, *args, **kwargs)
            self._fresh(inner_self)
            return out

        def write_bytes(inner_self, *args, **kwargs):
            out = real_write_bytes(inner_self, *args, **kwargs)
            self._fresh(inner_self)
            return out

        def replace(src, dst, *args, **kwargs):
            out = real_replace(src, dst, *args, **kwargs)
            self._fresh(dst)
            return out

        self._saved = [
            (Path, "write_text", real_write_text),
            (Path, "write_bytes", real_write_bytes),
            (os, "replace", real_replace),
        ]
        Path.write_text = write_text
        Path.write_bytes = write_bytes
        os.replace = replace
        return self

    def __exit__(self, *exc):
        for owner, name, original in self._saved:
            setattr(owner, name, original)
        return False


class StatKeySuitesOnAFineClockTests(unittest.TestCase):
    def test_every_write_getting_its_own_mtime_is_not_a_failure(self):
        suite = unittest.defaultTestLoader.loadTestsFromNames(UNDER_TEST)
        self.assertGreater(suite.countTestCases(), 0,
                           "the classes under test could not be loaded")
        stream = io.StringIO()
        with _FineClock():
            result = unittest.TextTestRunner(
                stream=stream, verbosity=0).run(suite)
        if not result.wasSuccessful():
            self.fail(
                "the stat-key suites go red on a filesystem that stamps every "
                "write distinctly, which is what this repo's CI runs on:\n"
                + stream.getvalue()
                + "\n".join(text for _case, text in
                            list(result.failures) + list(result.errors))
            )

    def test_the_simulation_really_does_move_the_clock(self):
        # Without this the case above could pass by not simulating anything,
        # which is the shape of the bug it exists to catch.
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            probe = Path(tmp) / "probe"
            with _FineClock():
                stamps = set()
                for _ in range(200):
                    probe.write_text("x" * 10, encoding="utf-8")
                    stamps.add(probe.stat().st_mtime_ns)
        self.assertEqual(len(stamps), 200,
                         "the fine-clock simulation repeated a timestamp")

    def test_the_patches_are_put_back(self):
        before = (Path.write_text, Path.write_bytes, os.replace)
        with _FineClock():
            self.assertIsNot(Path.write_text, before[0])
        self.assertEqual((Path.write_text, Path.write_bytes, os.replace), before)


if __name__ == "__main__":
    unittest.main()
