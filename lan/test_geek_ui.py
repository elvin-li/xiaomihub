"""Offline unit tests for lan/geek_ui.py (role-aware Geek UI + /centrallinkws/)."""
from __future__ import annotations

import http.client
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import geek_ui as gu  # noqa: E402


class GeekUiTests(unittest.TestCase):
    def setUp(self):
        with gu._CACHE_LOCK:
            gu._ASSET_CACHE.clear()
            gu._CACHE_BYTES = 0

    def test_sanitize_upstream_path_blocks_xss_and_traversal(self):
        self.assertEqual(
            gu.sanitize_upstream_path("/"),
            (
                "/mijia-tob/prod/ai-config/ai-config-v5/index.html",
                "/mijia-tob/prod/ai-config/ai-config-v5/index.html",
            ),
        )
        self.assertEqual(
            gu.sanitize_upstream_path("/assets/app.123.js?v=1"),
            (
                "/mijia-tob/prod/ai-config/ai-config-v5/assets/app.123.js",
                "/mijia-tob/prod/ai-config/ai-config-v5/assets/app.123.js?v=1",
            ),
        )
        for bad in ("/<script>", "/foo%3cbar", "/../etc/passwd", "/%2e%2e/etc/passwd", "/a\r\nb", ""):
            with self.subTest(bad=bad):
                self.assertIsNone(gu.sanitize_upstream_path(bad))

    def test_help_and_bad_args(self):
        self.assertEqual(gu.main(["--help"]), 0)
        self.assertEqual(gu.main(["--bogus"]), 2)

    def test_secondary_role_serves_official_backup_hub_notice(self):
        with tempfile.TemporaryDirectory() as td:
            local_dir = Path(td) / "local"
            local_dir.mkdir(parents=True)
            (local_dir / "gw_role").write_bytes(b"secondary\n")
            srv = gu.GeekServer(("127.0.0.1", 0), gu.GeekHandler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            try:
                with mock.patch.dict(os.environ, {"XH_DATA_DIR": td}, clear=False):
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                    conn.request("GET", "/")
                    resp = conn.getresponse()
                    body = resp.read(2048).decode("utf-8")
                    self.assertEqual(resp.status, 200)
                    self.assertIn("当前中枢为备中枢，请前往主中枢使用家庭自动化功能", body)
                    conn.close()
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=2)

    def test_primary_role_proxy_cache_unix_ws_and_offline_guard(self):
        with tempfile.TemporaryDirectory() as td:
            sock_path = Path(td) / "central_link_server.sock"
            srv = gu.GeekServer(("127.0.0.1", 0), gu.GeekHandler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            try:
                with mock.patch.dict(
                    os.environ,
                    {"XH_GEEK_ROLE": "primary", "XH_CENTRAL_LINK_SOCK": str(sock_path)},
                    clear=False,
                ):
                    # 1. /centrallinkws/ plain GET fallback (when unix socket absent) -> 200 ok
                    c1 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                    c1.request("GET", "/centrallinkws/")
                    r1 = c1.getresponse()
                    self.assertEqual(r1.status, 200)
                    self.assertEqual(r1.read(32), b"ok\n")
                    c1.close()

                    # 2. /centrallinkws/ WebSocket fallback -> 101 Switching Protocols
                    with socket.create_connection(("127.0.0.1", port), timeout=2) as ws:
                        ws.sendall(
                            b"GET /centrallinkws/ HTTP/1.1\r\n"
                            b"Host: 127.0.0.1\r\n"
                            b"Upgrade: websocket\r\n"
                            b"Connection: Upgrade\r\n"
                            b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                        )
                        head = ws.recv(512)
                        self.assertIn(b"101 Switching Protocols", head)
                        self.assertIn(b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", head)

                    # 3. Live UNIX socket proxy to real autoWebConfig_service
                    us_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    us_srv.bind(str(sock_path))
                    us_srv.listen(2)

                    def _mock_autoweb() -> None:
                        conn_u, _ = us_srv.accept()
                        try:
                            req = conn_u.recv(1024)
                            if b"GET /centrallinkws/" in req:
                                conn_u.sendall(
                                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\n\r\nautoweb"
                                )
                        finally:
                            conn_u.close()
                            us_srv.close()

                    ut = threading.Thread(target=_mock_autoweb, daemon=True)
                    ut.start()
                    cu = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                    cu.request("GET", "/centrallinkws/")
                    ru = cu.getresponse()
                    self.assertEqual(ru.status, 200)
                    self.assertEqual(ru.read(32), b"autoweb")
                    cu.close()
                    ut.join(timeout=2)
                    sock_path.unlink(missing_ok=True)

                    # 4. XSS path rejected with 400
                    c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                    c2.request("GET", "/%3cscript%3e")
                    r2 = c2.getresponse()
                    self.assertEqual(r2.status, 400)
                    r2.read(64)
                    c2.close()

                    # 5. POST rejected with 405
                    c3 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                    c3.request("POST", "/", body=b"x")
                    r3 = c3.getresponse()
                    self.assertEqual(r3.status, 405)
                    r3.read(64)
                    c3.close()

                    # 6. Proxied GET hits upstream once and serves second request from RAM cache
                    with mock.patch.object(
                        gu, "fetch_upstream", return_value=(200, "text/html; charset=utf-8", b"<html>geek</html>")
                    ) as m_up:
                        for _ in range(2):
                            c4 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                            c4.request("GET", "/")
                            r4 = c4.getresponse()
                            self.assertEqual(r4.status, 200)
                            self.assertEqual(r4.getheader("x-mijia-geek-version"), "2.0.0")
                            self.assertEqual(r4.read(64), b"<html>geek</html>")
                            c4.close()
                        self.assertEqual(m_up.call_count, 1)

                    # 7. Offline floor returns 503 without dialing upstream
                    with gu._CACHE_LOCK:
                        gu._ASSET_CACHE.clear()
                        gu._CACHE_BYTES = 0
                    with mock.patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
                        c5 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                        c5.request("GET", "/app.js")
                        r5 = c5.getresponse()
                        self.assertEqual(r5.status, 503)
                        r5.read(64)
                        c5.close()
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
