"""Offline unit tests for lan/geek_ui.py (role-aware Geek UI + /centrallinkws/)."""
from __future__ import annotations

import contextlib
import http.client
import os
import socket
import sys
import tempfile
import threading
import time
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

                    # 8. HEAD / matches GET / Content-Length (cached _injected_html_pair) and 304 keeps keep-alive
                    import json

                    with mock.patch.object(gu.ble_config, "load_config", return_value={"geek_auto_login": True}), \
                            mock.patch.object(gu.geek_passcode, "request_geek_passcode", return_value={"code": 0, "passcode": "123456"}):
                        gu._cache_clear()
                        html_body = b"<html><body>" + b"x" * 1500 + b"</body></html>"
                        js_body = b"console.log('" + b"a" * 1500 + b"');"

                        def _fake_fetch(up_path: str):
                            if up_path.endswith(".js"):
                                return 200, "application/javascript", js_body
                            return 200, "text/html; charset=utf-8", html_body

                        with mock.patch.object(gu, "fetch_upstream", side_effect=_fake_fetch):
                            c6 = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                            c6.request("GET", "/", headers={"Accept-Encoding": "gzip"})
                            rg = c6.getresponse()
                            gz_get = rg.read()
                            self.assertEqual(rg.status, 200)
                            self.assertEqual(int(rg.getheader("Content-Length") or -1), len(gz_get))
                            self.assertIn(b"__xh_geek_tries", gu._decode_gzip_capped(gz_get, 1024 * 1024) or b"")

                            c6.request("HEAD", "/", headers={"Accept-Encoding": "gzip"})
                            rh = c6.getresponse()
                            rh.read()
                            self.assertEqual(rh.status, 200)
                            self.assertEqual(int(rh.getheader("Content-Length") or -1), len(gz_get))

                            # Static asset provides ETag; HTTP/1.1 304 keeps TCP connection alive
                            c6.request("GET", "/app.js", headers={"Accept-Encoding": "gzip"})
                            rj = c6.getresponse()
                            rj.read()
                            self.assertEqual(rj.status, 200)
                            js_etag = rj.getheader("ETag")
                            self.assertTrue(js_etag)

                            c6.request("GET", "/app.js", headers={"If-None-Match": js_etag})
                            r304 = c6.getresponse()
                            r304.read()
                            self.assertEqual(r304.status, 304)
                            self.assertEqual((r304.getheader("Connection") or "").lower(), "keep-alive")
                            c6.request("GET", "/__xh_geek_passcode")
                            rpc_anon = c6.getresponse()
                            rpc_anon.read()
                            self.assertEqual(rpc_anon.status, 403)

                            # Anonymous without Origin/CSRF rejected; with CSRF header but no stok -> 401
                            c6.request("GET", "/__xh_geek_passcode", headers={"X-Requested-With": "xiaomihub-geek"})
                            rpc_nostok = c6.getresponse()
                            rpc_nostok.read()
                            self.assertEqual(rpc_nostok.status, 401)

                            # Cross-origin rejected with 403 even with stok + CSRF
                            valid_stok = "a" * 32
                            c6.request(
                                "GET",
                                "/__xh_geek_passcode",
                                headers={
                                    "Origin": "https://evil.example",
                                    "X-Requested-With": "xiaomihub-geek",
                                    "X-Luci-Stok": valid_stok,
                                },
                            )
                            rpc_xorig = c6.getresponse()
                            rpc_xorig.read()
                            self.assertEqual(rpc_xorig.status, 403)

                            # Authenticated same-origin request with valid LuCI session succeeds
                            with mock.patch.object(gu, "_verify_luci_session", return_value=True):
                                c6.request(
                                    "GET",
                                    "/__xh_geek_passcode",
                                    headers={
                                        "X-Requested-With": "xiaomihub-geek",
                                        "X-Luci-Stok": valid_stok,
                                    },
                                )
                                rpc = c6.getresponse()
                                self.assertEqual(rpc.status, 200)
                                self.assertEqual(
                                    json.loads(rpc.read().decode()),
                                    {"code": 0, "passcode": "123456"},
                                )
                            c6.close()

                    # 9. fetch_upstream does not pool connection after corrupt gzip failure
                    with gu._UPSTREAM_LOCK:
                        for c, _exp in gu._UPSTREAM_CONNS:
                            with contextlib.suppress(Exception):
                                c.close()
                        gu._UPSTREAM_CONNS.clear()

                    class _BadGzipConn:
                        def __init__(self) -> None:
                            self.closed = False

                        def request(self, *_a, **_kw) -> None:
                            pass

                        def getresponse(self):
                            return mock.Mock(
                                status=200,
                                will_close=False,
                                getheader=lambda k, d="": "gzip" if k.lower() == "content-encoding" else "text/html",
                                read=lambda _n=None: b"not-valid-gzip",
                            )

                        def close(self) -> None:
                            self.closed = True

                    bad_conn = _BadGzipConn()
                    with mock.patch.object(gu, "_take_upstream_conn", return_value=(bad_conn, False)), \
                            mock.patch.object(gu.ble_config, "load_config", return_value={"offline_mode": False}):
                        code, _ct, _body = gu.fetch_upstream("/bad.html")
                    self.assertEqual(code, 502)
                    self.assertTrue(bad_conn.closed)
                    self.assertEqual(len(gu._UPSTREAM_CONNS), 0)

                    # 10. Secondary standby page includes clickable identity link and geek_cached_count tracks mtime
                    help_body = gu._secondary_help_body("192.168.1.206:8086").decode("utf-8")
                    self.assertIn('href="http://192.168.1.206:18088/identity"', help_body)
                    self.assertIn('<html lang="zh-CN">', help_body)
                    self.assertIn("<main>", help_body)
                    self.assertIn("color-scheme:light dark", help_body)
                    self.assertIn(":focus-visible", help_body)
                    self.assertIn("min-height:44px", help_body)
                    self.assertIn(f"MAX={gu._AUTO_LOGIN_MAX_TRIES};".encode("ascii"), gu._AUTO_LOGIN_SNIPPET)
                    self.assertGreaterEqual(gu.geek_cached_count(), 0)
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=2)

    def test_503_responses_set_no_cache_and_process_request_tracks_conns(self):
        srv = gu.GeekServer(("127.0.0.1", 0), gu.GeekHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            with mock.patch.dict(os.environ, {"XH_GEEK_ROLE": "primary", "XH_OFFLINE": "1"}, clear=False):
                c1 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                c1.request("GET", "/app.js")
                r1 = c1.getresponse()
                r1.read(64)
                self.assertEqual(r1.status, 503)
                self.assertIn("no-store", r1.getheader("Cache-Control") or "")
                self.assertEqual((r1.getheader("Pragma") or "").lower(), "no-cache")
                c1.close()

            with mock.patch.dict(os.environ, {"XH_GEEK_ROLE": "primary"}, clear=False), \
                    mock.patch.object(gu, "MAX_WS_TOTAL", 0):
                with socket.create_connection(("127.0.0.1", port), timeout=2) as ws:
                    ws.sendall(
                        b"GET /centrallinkws/ HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                        b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
                    )
                    head = ws.recv(512).decode("latin-1")
                    self.assertIn("503", head)
                    self.assertIn("no-store", head)
                    self.assertIn("Pragma: no-cache", head)

            deadline = time.monotonic() + 1.0
            while srv._live > 0 and time.monotonic() < deadline:
                time.sleep(0.01)

            dummy_sock = mock.Mock()
            with mock.patch("socketserver.ThreadingMixIn.process_request", side_effect=RuntimeError("boom")):
                with self.assertRaises(RuntimeError):
                    srv.process_request(dummy_sock, ("127.0.0.1", 12345))
            self.assertNotIn(dummy_sock, srv._conns)
            self.assertEqual(srv._live, 0)

            seen_during_spawn: list[bool] = []

            def _check_added(req, _addr):
                seen_during_spawn.append(req in srv._conns)

            with mock.patch("socketserver.ThreadingMixIn.process_request", side_effect=_check_added):
                srv.process_request(dummy_sock, ("127.0.0.1", 12345))
            self.assertEqual(seen_during_spawn, [True])
            with srv._live_lock:
                srv._conns.discard(dummy_sock)
                srv._live = 0
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)

    def test_splice_sockets_handles_large_backpressured_transfer_and_disk_cache_lock(self):
        a1, a2 = socket.socketpair()
        b1, b2 = socket.socketpair()
        payload = os.urandom(256 * 1024)
        received = bytearray()

        def _run_splice():
            try:
                gu._splice_sockets(a2, b1, timeout_s=5.0, idle_s=2.0)
            finally:
                a2.close()
                b1.close()

        def _drain_b2():
            while len(received) < len(payload):
                chunk = b2.recv(8192)
                if not chunk:
                    break
                received.extend(chunk)
            b2.close()

        st = threading.Thread(target=_run_splice, daemon=True)
        rt = threading.Thread(target=_drain_b2, daemon=True)
        st.start()
        rt.start()
        try:
            a1.sendall(payload)
            a1.shutdown(socket.SHUT_WR)
            rt.join(timeout=5.0)
            st.join(timeout=5.0)
        finally:
            with contextlib.suppress(OSError):
                a1.close()
        self.assertEqual(bytes(received), payload)

        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"XH_DATA_DIR": td}, clear=False):
            (Path(td) / "local").mkdir(parents=True, exist_ok=True)
            errs: list[Exception] = []

            def _put(idx: int) -> None:
                try:
                    gu._disk_cache_put(f"/asset_{idx}.js", "application/javascript", f"v={idx};".encode())
                except Exception as exc:
                    errs.append(exc)

            threads = [threading.Thread(target=_put, args=(i,)) for i in range(8)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=2.0)
            self.assertEqual(errs, [])
            self.assertEqual(gu.geek_cached_count(), 8)

    def test_cached_gzip_hit_skips_decompression_for_gzip_clients(self):
        srv = gu.GeekServer(("127.0.0.1", 0), gu.GeekHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        js_body = b"console.log('" + b"z" * 2048 + b"');"
        try:
            with mock.patch.dict(os.environ, {"XH_GEEK_ROLE": "primary"}, clear=False), \
                    mock.patch.object(gu, "fetch_upstream", return_value=(200, "application/javascript", js_body)) as m_up:
                c1 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                c1.request("GET", "/assets/bundle.js", headers={"Accept-Encoding": "gzip"})
                r1 = c1.getresponse()
                r1.read()
                self.assertEqual(r1.status, 200)
                c1.close()
                self.assertEqual(m_up.call_count, 1)

                with mock.patch.object(gu, "_decode_gzip_capped", wraps=gu._decode_gzip_capped) as dec_spy:
                    c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                    c2.request("GET", "/assets/bundle.js", headers={"Accept-Encoding": "gzip"})
                    r2 = c2.getresponse()
                    gz_bytes = r2.read()
                    self.assertEqual(r2.status, 200)
                    self.assertEqual((r2.getheader("Content-Encoding") or "").lower(), "gzip")
                    self.assertEqual(dec_spy.call_count, 0)
                    c2.close()
                    self.assertEqual(gu._decode_gzip_capped(gz_bytes, 1024 * 1024), js_body)

                    c3 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                    c3.request("GET", "/assets/bundle.js", headers={"Accept-Encoding": "identity"})
                    r3 = c3.getresponse()
                    plain_bytes = r3.read()
                    self.assertEqual(r3.status, 200)
                    self.assertIsNone(r3.getheader("Content-Encoding"))
                    self.assertEqual(plain_bytes, js_body)
                    self.assertEqual(dec_spy.call_count, 2)
                    c3.close()
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)

    def test_passcode_endpoint_rate_limited(self):
        srv = gu.GeekServer(("127.0.0.1", 0), gu.GeekHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            with gu._PASSCODE_RATE_LOCK:
                gu._PASSCODE_RATE.clear()
            with mock.patch.dict(os.environ, {"XH_GEEK_ROLE": "primary"}, clear=False), \
                    mock.patch.object(gu.ble_config, "load_config", return_value={"geek_auto_login": True}), \
                    mock.patch.object(gu, "_verify_luci_session", return_value=True), \
                    mock.patch.object(gu.geek_passcode, "request_geek_passcode", return_value={"code": 0, "passcode": "654321"}):
                hdrs = {"X-Requested-With": "xiaomihub-geek", "X-Luci-Stok": "c" * 32}
                statuses = []
                for _ in range(gu._PASSCODE_RATE_MAX + 1):
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                    c.request("GET", "/__xh_geek_passcode", headers=hdrs)
                    r = c.getresponse()
                    r.read()
                    statuses.append(r.status)
                    c.close()
                self.assertEqual(statuses[: gu._PASSCODE_RATE_MAX], [200] * gu._PASSCODE_RATE_MAX)
                self.assertEqual(statuses[-1], 429)
        finally:
            with gu._PASSCODE_RATE_LOCK:
                gu._PASSCODE_RATE.clear()
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
