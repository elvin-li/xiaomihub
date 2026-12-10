"""C23: idle /centrallinkws/ WebSockets are closed, and one peer cannot hold them all."""
from __future__ import annotations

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

WS_REQ = (
    b"GET /centrallinkws/ HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
    b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
)


class _WsBase(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.sock_path = Path(self.td.name) / "cl.sock"
        env = mock.patch.dict(
            os.environ, {"XH_GEEK_ROLE": "primary", "XH_CENTRAL_LINK_SOCK": str(self.sock_path)}, clear=False
        )
        env.start()
        self.addCleanup(env.stop)
        self.srv = gu.GeekServer(("127.0.0.1", 0), gu.GeekHandler)
        self.port = self.srv.server_address[1]
        t = threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        self.addCleanup(self._stop, t)
        self.socks: list[socket.socket] = []
        self.addCleanup(self._close_socks)

    def _stop(self, t: threading.Thread) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        t.join(3.0)

    def _close_socks(self) -> None:
        for s in self.socks:
            try:
                s.close()
            except OSError:
                pass

    def ws(self) -> tuple[socket.socket, bytes]:
        s = socket.create_connection(("127.0.0.1", self.port), timeout=3)
        self.socks.append(s)
        s.sendall(WS_REQ)
        return s, s.recv(512)

    def wait_closed(self, s: socket.socket, within: float) -> bool:
        s.settimeout(within)
        try:
            return s.recv(512) == b""
        except (socket.timeout, TimeoutError):
            return False
        except OSError:
            return True


class StubIdleTests(_WsBase):
    def test_silent_websocket_is_closed_after_the_idle_limit(self) -> None:
        with mock.patch.object(gu, "WS_IDLE_TIMEOUT_S", 0.3):
            s, head = self.ws()
            self.assertIn(b"101 Switching Protocols", head)
            self.assertTrue(self.wait_closed(s, 3.0), "idle websocket still open")  # old code: 24 h

    def test_traffic_keeps_the_websocket_open(self) -> None:
        with mock.patch.object(gu, "WS_IDLE_TIMEOUT_S", 1.5):
            s, head = self.ws()
            self.assertIn(b"101", head)
            for _ in range(15):  # 3 s of traffic, twice the idle limit, a frame every 0.2 s
                time.sleep(0.2)
                s.sendall(b"\x81\x00")
            self.assertTrue(self.wait_closed(s, 6.0))  # then silence closes it


class ProxyIdleTests(_WsBase):
    def test_silent_proxied_websocket_is_closed_after_the_idle_limit(self) -> None:
        us_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(us_srv.close)
        us_srv.bind(str(self.sock_path))
        us_srv.listen(2)
        held: list[socket.socket] = []

        def upstream() -> None:
            conn, _ = us_srv.accept()
            held.append(conn)
            conn.recv(2048)
            conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")

        threading.Thread(target=upstream, daemon=True).start()
        self.addCleanup(lambda: [c.close() for c in held])
        with mock.patch.object(gu, "WS_IDLE_TIMEOUT_S", 0.4):
            s, head = self.ws()
            self.assertIn(b"101", head)
            self.assertTrue(self.wait_closed(s, 3.0), "idle proxied websocket still open")


class PerPeerCapTests(_WsBase):
    def test_one_peer_cannot_hold_more_than_the_cap_and_the_ui_stays_reachable(self) -> None:
        held = []
        for _ in range(gu.MAX_WS_PER_PEER):
            s, head = self.ws()
            self.assertIn(b"101", head)
            held.append(s)
        s5, head5 = self.ws()
        self.assertIn(b"503", head5)  # old code: 101, up to 16 of them
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        c.request("GET", "/centrallinkws/")
        r = c.getresponse()
        self.assertEqual((r.status, r.read(8)), (200, b"ok\n"))
        c.close()
        # Closing one frees its slot (the server notices the EOF, so retry briefly).
        held[0].close()
        deadline = time.monotonic() + 3.0
        head = b""
        while time.monotonic() < deadline:
            s6, head = self.ws()
            if b"101" in head:
                break
            time.sleep(0.05)
        self.assertIn(b"101", head)

    def test_slots_are_released_when_the_websocket_ends(self) -> None:
        with mock.patch.object(gu, "WS_IDLE_TIMEOUT_S", 0.2):
            for _ in range(gu.MAX_WS_PER_PEER * 3):
                s, head = self.ws()
                self.assertIn(b"101", head)
                self.assertTrue(self.wait_closed(s, 3.0))
        self.assertEqual(self.srv._ws_by_peer, {})

    def test_missing_or_invalid_websocket_key_returns_400(self) -> None:
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        c.request(
            "GET",
            "/centrallinkws/",
            headers={"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Key": "invalid"},
        )
        r = c.getresponse()
        r.read(64)
        self.assertEqual(r.status, 400)
        c.close()

    def test_total_ws_cap_reserves_http_slots(self) -> None:
        self.assertGreater(gu.MAX_CONNECTIONS, gu.MAX_WS_TOTAL)
        with mock.patch.object(gu, "MAX_WS_TOTAL", 2):
            self.assertTrue(self.srv.ws_acquire("10.0.0.1"))
            self.assertTrue(self.srv.ws_acquire("10.0.0.2"))
            self.assertFalse(self.srv.ws_acquire("10.0.0.3"))
            self.srv.ws_release("10.0.0.1")
            self.srv.ws_release("10.0.0.2")


if __name__ == "__main__":
    unittest.main()
