"""Offline unit tests for lan/apple_bridge.py."""
from __future__ import annotations

import selectors
import socket
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
for _p in (str(REPO / "lib"), str(REPO / "lan"), str(REPO)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import apple_bridge as mod  # noqa: E402


class AppleBridgeTests(unittest.TestCase):
    def test_refuses_wildcard_and_production_cap(self):
        with self.assertRaises(ValueError):
            mod.resolve_bind_ip("0.0.0.0")
        with self.assertRaises(ValueError):
            mod.resolve_bind_ip("192.168.1.202")
        self.assertEqual(mod.resolve_bind_ip("127.0.0.1"), "127.0.0.1")

    def test_tcp_bridge_roundtrip(self):
        # Backend echo server on loopback
        backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        backend.bind(("127.0.0.1", 0))
        backend.listen(2)
        bport = backend.getsockname()[1]

        def serve_backend():
            conn, _ = backend.accept()
            data = conn.recv(64)
            conn.sendall(b"ECHO:" + data)
            conn.close()
            backend.close()

        bt = threading.Thread(target=serve_backend, daemon=True)
        bt.start()

        stop = threading.Event()
        bridge = mod.TcpBridge("127.0.0.1", 0, bport)
        t = threading.Thread(target=bridge.serve, args=(stop,), daemon=True)
        t.start()
        try:
            with socket.create_connection(("127.0.0.1", bridge.port), timeout=2) as c:
                c.sendall(b"hello")
                c.shutdown(socket.SHUT_WR)
                self.assertEqual(c.recv(64), b"ECHO:hello")
        finally:
            stop.set()
            bridge.close()
            t.join(timeout=2)
            bt.join(timeout=2)

    def test_udp_bridge_roundtrip(self):
        backend = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        backend.bind(("127.0.0.1", 0))
        backend.settimeout(2)
        bport = backend.getsockname()[1]

        def serve_backend():
            data, peer = backend.recvfrom(64)
            backend.sendto(b"UDP:" + data, peer)
            backend.close()

        bt = threading.Thread(target=serve_backend, daemon=True)
        bt.start()

        stop = threading.Event()
        bridge = mod.UdpBridge("127.0.0.1", 0, bport)
        t = threading.Thread(target=bridge.serve, args=(stop,), daemon=True)
        t.start()
        try:
            c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            c.settimeout(2)
            c.sendto(b"ping", ("127.0.0.1", bridge.port))
            reply, _ = c.recvfrom(64)
            c.close()
            self.assertEqual(reply, b"UDP:ping")
        finally:
            stop.set()
            bridge.close()
            t.join(timeout=2)
            bt.join(timeout=2)

    def test_help_exits_zero(self):
        self.assertEqual(mod.main(["--help"]), 0)
        self.assertEqual(mod.main(["bogus"]), 2)

    def test_dynamic_target_resolver_tcp_bridge(self):
        backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        backend.bind(("127.0.0.1", 0))
        backend.listen(2)
        bport = backend.getsockname()[1]

        def serve_backend():
            conn, _ = backend.accept()
            data = conn.recv(64)
            conn.sendall(b"DIRECT:" + data)
            conn.close()
            backend.close()

        bt = threading.Thread(target=serve_backend, daemon=True)
        bt.start()

        stop = threading.Event()
        bridge = mod.TcpBridge("127.0.0.1", 0, 0, target_resolver=lambda: ("127.0.0.1", bport))
        t = threading.Thread(target=bridge.serve, args=(stop,), daemon=True)
        t.start()
        try:
            with socket.create_connection(("127.0.0.1", bridge.port), timeout=2) as c:
                c.sendall(b"mqtt")
                c.shutdown(socket.SHUT_WR)
                self.assertEqual(c.recv(64), b"DIRECT:mqtt")
        finally:
            stop.set()
            bridge.close()
            t.join(timeout=2)
            bt.join(timeout=2)

    def test_valid_lan_ip_and_udp_register_failure_releases_fds(self):
        self.assertEqual(mod._valid_lan_ip("192.168.001.206"), "192.168.1.206")
        self.assertEqual(mod._valid_lan_ip("0.0.0.0"), "")
        self.assertEqual(mod._valid_lan_ip("224.0.0.1"), "")
        self.assertEqual(mod._valid_lan_ip("192.168.1.202"), "")

        fake_sel = mock.MagicMock(spec=selectors.BaseSelector)
        fake_sel.register.side_effect = OSError("epoll full")
        with mock.patch.object(mod.selectors, "DefaultSelector", return_value=fake_sel):
            with self.assertRaises(OSError):
                mod.UdpBridge("127.0.0.1", 0, 15432)
        fake_sel.close.assert_called_once()

    def test_tcp_bridge_close_wakes_active_splice_via_wakeable_event(self):
        backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        backend.bind(("127.0.0.1", 0))
        backend.listen(2)
        bport = backend.getsockname()[1]
        accepted = []

        def serve_backend():
            try:
                conn, _ = backend.accept()
            except OSError:
                return
            accepted.append(conn)
            try:
                conn.sendall(b"READY")
                conn.recv(64)
            except OSError:
                pass

        bt = threading.Thread(target=serve_backend, daemon=True)
        bt.start()
        stop = mod.wake_loop.WakeableEvent()
        bridge = mod.TcpBridge("127.0.0.1", 0, bport)
        self.assertIsInstance(bridge._stop, mod.wake_loop.WakeableEvent)
        t = threading.Thread(target=bridge.serve, args=(stop,), daemon=True)
        t.start()
        try:
            c = socket.create_connection(("127.0.0.1", bridge.port), timeout=2)
            self.addCleanup(c.close)
            self.assertEqual(c.recv(5), b"READY")
            t0 = time.monotonic()
            bridge.close()
            t.join(timeout=1.5)
            self.assertFalse(t.is_alive())
            self.assertLess(time.monotonic() - t0, 1.0)
        finally:
            stop.set()
            bridge.close()
            for sc in accepted:
                sc.close()
            backend.close()
            bt.join(timeout=2)

    def test_tcp_bridge_idle_timeout_and_per_peer_cap(self):
        backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        backend.bind(("127.0.0.1", 0))
        backend.listen(8)
        bport = backend.getsockname()[1]
        accepted: list[socket.socket] = []
        stop = mod.wake_loop.WakeableEvent()

        def serve_backend():
            backend.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = backend.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                accepted.append(conn)

        bt = threading.Thread(target=serve_backend, daemon=True)
        bt.start()
        bridge = mod.TcpBridge("127.0.0.1", 0, bport, idle_timeout=0.15, max_per_peer=1)
        t = threading.Thread(target=bridge.serve, args=(stop,), daemon=True)
        t.start()
        try:
            c1 = socket.create_connection(("127.0.0.1", bridge.port), timeout=2)
            self.addCleanup(c1.close)
            time.sleep(0.05)
            # Second concurrent connection from same peer exceeds max_per_peer=1 and closes immediately
            c2 = socket.create_connection(("127.0.0.1", bridge.port), timeout=2)
            self.addCleanup(c2.close)
            c2.settimeout(1.0)
            self.assertEqual(c2.recv(16), b"")
            # Silent first client expires cleanly after idle_timeout=0.15s
            c1.settimeout(1.5)
            self.assertEqual(c1.recv(16), b"")
        finally:
            stop.set()
            bridge.close()
            for sc in accepted:
                sc.close()
            backend.close()
            bt.join(timeout=2)
            t.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
