"""Security unit tests for LuCI auth challenge store, generated password, and write auth."""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT, ROOT / "lib", ROOT / "luci"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from luci import auth as luci_auth  # noqa: E402
import luci_shim  # noqa: E402


class ChallengeAndHashTests(unittest.TestCase):
    def test_hash_password_rejects_sha1_fallback(self) -> None:
        digest = luci_auth.hash_password("n1", "secret", mode=1)
        self.assertEqual(len(digest), 64)
        with self.assertRaises(ValueError):
            luci_auth.hash_password("n1", "secret", mode=0)

    def test_challenge_store_single_use_client_bound_and_expiry(self) -> None:
        clock = [100.0]
        store = luci_auth.ChallengeStore(ttl=10.0, time_fn=lambda: clock[0])
        nonce, ttl = store.issue(client="127.0.0.1")
        self.assertEqual(ttl, 10.0)
        self.assertFalse(store.consume(nonce, client="10.0.0.9"))
        # Wrong client consumes/invalidates the nonce atomically; issue a fresh one.
        nonce2, _ = store.issue(client="127.0.0.1")
        self.assertTrue(store.consume(nonce2, client="127.0.0.1"))
        self.assertFalse(store.consume(nonce2, client="127.0.0.1"))

        nonce3, _ = store.issue(client="127.0.0.1")
        clock[0] += 11.0
        self.assertFalse(store.consume(nonce3, client="127.0.0.1"))


class LuciAuthIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.ident = Path(self.tmp.name)
        self.orig_pw_path = luci_shim.PASSWORD_PATH
        self.orig_key = luci_shim._password_key
        self.orig_val = luci_shim._password_val
        self.orig_unsaved = luci_shim._password_unsaved
        luci_shim.PASSWORD_PATH = self.ident / "luci_password"
        luci_shim._password_key = None
        luci_shim._password_val = ""
        luci_shim._password_unsaved = ""
        self.env_patch = mock.patch.dict(os.environ, {}, clear=False)
        self.env_patch.start()
        os.environ.pop("LUCI_PASSWORD", None)
        self.hub_patch = mock.patch.object(luci_shim, "get", return_value="")
        self.hub_patch.start()
        self.httpd = luci_shim.BoundedHTTPServer(("127.0.0.1", 0), luci_shim.Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2.0)
        self.hub_patch.stop()
        self.env_patch.stop()
        luci_shim.PASSWORD_PATH = self.orig_pw_path
        luci_shim._password_key = self.orig_key
        luci_shim._password_val = self.orig_val
        luci_shim._password_unsaved = self.orig_unsaved
        self.tmp.cleanup()

    def test_generates_strong_random_password_mode_0600(self) -> None:
        pw = luci_shim.password()
        self.assertGreaterEqual(len(pw), 20)
        self.assertNotEqual(pw, "XiaomiHub")
        self.assertEqual(luci_shim.PASSWORD_PATH.read_text(encoding="utf-8").strip(), pw)
        self.assertEqual(stat.S_IMODE(luci_shim.PASSWORD_PATH.stat().st_mode), 0o600)

    def test_login_requires_server_challenge_and_rejects_replay(self) -> None:
        pw = luci_shim.password()
        # Client-chosen nonce must be rejected
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        fake_nonce = "0_123_clientchosen"
        conn.request(
            "POST",
            "/cgi-bin/luci/api/xqsystem/login",
            json.dumps({
                "username": "admin",
                "nonce": fake_nonce,
                "password": luci_auth.hash_password(fake_nonce, pw, 1),
            }),
            {"Content-Type": "application/json"},
        )
        data = json.loads(conn.getresponse().read())
        conn.close()
        self.assertEqual(data["code"], 401)

        # Fetch server-issued challenge
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/cgi-bin/luci/api/xqsystem/login_challenge")
        ch = json.loads(conn.getresponse().read())
        conn.close()
        self.assertEqual(ch["code"], 0)
        nonce = ch["nonce"]
        proof = luci_auth.hash_password(nonce, pw, 1)

        # First login succeeds
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(
            "POST",
            "/cgi-bin/luci/api/xqsystem/login",
            json.dumps({"username": "admin", "nonce": nonce, "password": proof}),
            {"Content-Type": "application/json"},
        )
        ok = json.loads(conn.getresponse().read())
        conn.close()
        self.assertEqual(ok["code"], 0)
        self.assertTrue(ok.get("token"))

        # Replaying exact same proof must fail
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(
            "POST",
            "/cgi-bin/luci/api/xqsystem/login",
            json.dumps({"username": "admin", "nonce": nonce, "password": proof}),
            {"Content-Type": "application/json"},
        )
        replay = json.loads(conn.getresponse().read())
        conn.close()
        self.assertEqual(replay["code"], 401)

    def test_loopback_mutating_routes_require_valid_stok(self) -> None:
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(
            "POST",
            "/api/save",
            json.dumps({"did": "1990000555"}),
            {"Content-Type": "application/json"},
        )
        resp = json.loads(conn.getresponse().read())
        conn.close()
        self.assertEqual(resp["code"], 401)


if __name__ == "__main__":
    unittest.main()
