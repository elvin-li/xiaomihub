"""Log volume of the refused production heartbeat in lan/mdns_advertise.py.

A refused heartbeat repeats for as long as the peer keeps announcing; the
refusal must keep refusing, and its log line is once per (peer, production.host)
pair per hour. Offline: no socket is opened.
"""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_mdns_advertise import ENV_ONLINE, _load_mdns

HOUR = 3600.0


class IgnoredHeartbeatLogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        env = patch.dict(os.environ, dict(ENV_ONLINE, XIAOMIHUB_ROOT=str(self.root)), clear=False)
        env.start()
        self.addCleanup(env.stop)
        self.heartbeat = self.root / "observer" / "production.seen"
        os.environ["XH_PRODUCTION_SEEN_FILE"] = str(self.heartbeat)
        self.mod = _load_mdns()
        self.logs = []
        logs = patch.object(self.mod, "log", self.logs.append)
        logs.start()
        self.addCleanup(logs.stop)
        self.addCleanup(self.mod.close)

    def _refusals(self):
        return [s for s in self.logs if "ignoring production heartbeat" in s]

    def test_same_peer_every_five_seconds_is_one_line_an_hour(self):
        clock = [1000.0]
        with patch.object(self.mod.time, "monotonic", lambda: clock[0]):
            for _ in range(720):  # an hour at one announce per 5 s
                self.mod._write_production_seen("192.168.1.51")
                clock[0] += 5.0
            self.assertEqual(len(self._refusals()), 1)  # old code: 720
            self.assertFalse(self.heartbeat.exists())  # still refused every time
            clock[0] += HOUR
            self.mod._write_production_seen("192.168.1.51")
        self.assertEqual(len(self._refusals()), 2)

    def test_each_distinct_peer_is_logged(self):
        for ip in ("192.168.1.51", "192.168.1.52", "192.168.1.51", "192.168.1.52"):
            self.mod._write_production_seen(ip)
        self.assertEqual(len(self._refusals()), 2)
        self.assertFalse(self.heartbeat.exists())

    def test_a_different_production_host_is_a_different_pair(self):
        self.mod._write_production_seen("192.168.1.51")
        with patch.object(self.mod, "production_ip", return_value="192.168.1.203"):
            self.mod._write_production_seen("192.168.1.51")
            self.assertFalse(self.heartbeat.exists())
        self.assertEqual(len(self._refusals()), 2)

    def test_the_production_host_still_writes_the_heartbeat(self):
        for _ in range(3):
            self.mod._write_production_seen("192.168.1.202")
        self.assertTrue(self.heartbeat.exists())
        self.assertEqual(self._refusals(), [])

    def test_the_table_is_bounded(self):
        for i in range(1, 250):
            self.mod._write_production_seen(f"10.0.{i // 250}.{i}")
        self.assertLessEqual(len(self.mod._ignored_logged), self.mod._IGNORED_LOG_MAX)
        self.assertFalse(self.heartbeat.exists())


if __name__ == "__main__":
    unittest.main()
