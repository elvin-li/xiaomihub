"""Offline tests for lan/miio_pass.py.

Nothing here binds 54321, 0.0.0.0, 192.168.1.206 or 192.168.1.202.
"""
from __future__ import annotations

import importlib.util
import socket
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location(
        "miio_pass_under_test", REPO / "lan" / "miio_pass.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ListenHostTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()

    def test_default_listen_is_sidecar_not_cap(self):
        host = self.mod.listen_host()
        self.assertEqual(host, "192.168.1.206")
        self.assertNotEqual(host, "192.168.1.202")

    def test_production_202_is_refused_as_listen(self):
        def fake_get(key, default=""):
            if key == "local.host":
                return "192.168.1.202"
            if key == "production.host":
                return "192.168.1.202"
            return default

        with patch.object(self.mod, "get", side_effect=fake_get):
            with patch.object(socket.socket, "bind") as bound:
                with self.assertRaises(self.mod.Refused) as ctx:
                    self.mod.listen_host()
                self.assertIn("production cap", str(ctx.exception).lower())
                with self.assertRaises(self.mod.Refused):
                    self.mod.Relay("192.168.1.202", ("192.168.139.2", 54321))
                bound.assert_not_called()

    def test_octal_spelling_of_202_is_refused(self):
        def fake_get(key, default=""):
            if key == "local.host":
                return "192.168.001.202"
            if key == "production.host":
                return "192.168.1.202"
            return default

        with patch.object(self.mod, "get", side_effect=fake_get):
            with patch.object(socket.socket, "bind") as bound:
                with self.assertRaises(self.mod.Refused):
                    self.mod.listen_host()
                bound.assert_not_called()


if __name__ == "__main__":
    unittest.main()
