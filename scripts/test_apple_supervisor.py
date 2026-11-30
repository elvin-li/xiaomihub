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


class AppleSupervisorTests(unittest.TestCase):
    def test_help_and_bad_args(self):
        self.assertEqual(sup.main(["--help"]), 0)
        self.assertEqual(sup.main(["bogus"]), 2)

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


if __name__ == "__main__":
    unittest.main()
