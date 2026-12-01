"""Unit tests for scripts/apple_supervisor.py."""
from __future__ import annotations

import socket
import sys
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "scripts", ROOT / "lib", ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import apple_supervisor as sup  # noqa: E402
import supervisor as core_sup  # noqa: E402


class AppleSupervisorTests(unittest.TestCase):
    def test_help_and_bad_args(self):
        self.assertEqual(sup.main(["--help"]), 0)
        self.assertEqual(sup.main(["bogus"]), 2)
        self.assertEqual(core_sup.main(["--help"]), 0)
        self.assertEqual(core_sup.main(["bogus"]), 2)

    def test_udp_lan_relay_roundtrip(self):
        # Mock miio_client UDP echo server on loopback
        backend = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        backend.bind(("127.0.0.1", 0))
        backend_port = backend.getsockname()[1]
        backend.settimeout(2.0)

        def echo():
            try:
                data, peer = backend.recvfrom(1024)
                backend.sendto(b"ACK:" + data, peer)
            finally:
                backend.close()

        et = threading.Thread(target=echo, daemon=True)
        et.start()

        relay = sup.UdpLanRelay("127.0.0.1", listen_port=0, target_port=backend_port, listen_host="127.0.0.1")
        stop = threading.Event()
        rt = threading.Thread(target=relay.serve, args=(stop,), daemon=True)
        rt.start()

        deadline = time.monotonic() + 3.0
        while relay._sock is None and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertIsNotNone(relay._sock)
        relay_port = relay._sock.getsockname()[1]

        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.settimeout(2.0)
        try:
            client.sendto(b"hello-miio", ("127.0.0.1", relay_port))
            reply, _ = client.recvfrom(1024)
            self.assertEqual(reply, b"ACK:hello-miio")
        finally:
            client.close()
            stop.set()
            relay.close()
            rt.join(timeout=2.0)
            et.join(timeout=2.0)

    def test_central_tcp_splice_roundtrip_and_client_cap(self):
        backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        backend.bind(("127.0.0.1", 0))
        backend.listen(4)
        bport = backend.getsockname()[1]
        hold = threading.Event()

        def serve_backend():
            conns = []
            try:
                conn1, _ = backend.accept()
                conns.append(conn1)
                data = conn1.recv(64)
                conn1.sendall(b"SPLICE:" + data)
                hold.wait(timeout=2.0)
            finally:
                for c in conns:
                    c.close()
                backend.close()

        bt = threading.Thread(target=serve_backend, daemon=True)
        bt.start()

        splice = core_sup.CentralTcpSplice(
            lambda: ("127.0.0.1", bport),
            listen_port=0,
            listen_host="127.0.0.1",
            max_clients=1,
        )
        stop = threading.Event()
        st = threading.Thread(target=splice.serve, args=(stop,), daemon=True)
        st.start()

        # listen_port is 0 until serve() has bound; wait for the Event, never poll _sock
        self.assertTrue(splice.listening.wait(3.0), "splice never started listening")
        self.assertNotEqual(splice.listen_port, 0)

        try:
            with socket.create_connection(("127.0.0.1", splice.listen_port), timeout=2.0) as c1:
                c1.sendall(b"ping")
                self.assertEqual(c1.recv(64), b"SPLICE:ping")
                # Second simultaneous client exceeds max_clients=1 and is dropped immediately
                with socket.create_connection(("127.0.0.1", splice.listen_port), timeout=2.0) as c2:
                    c2.settimeout(1.0)
                    self.assertEqual(c2.recv(16), b"")
                hold.set()
        finally:
            hold.set()
            stop.set()
            splice.close()
            st.join(timeout=2.0)
            bt.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
