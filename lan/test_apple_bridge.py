"""Offline unit tests for lan/apple_bridge.py."""
from __future__ import annotations

import socket
import sys
import threading
import unittest
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
