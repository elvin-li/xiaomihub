"""Unit tests for lan/central_secondary.py."""
from __future__ import annotations

import json
import os
import socket
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import central_secondary as cs  # noqa: E402


class _FakeTLSSocket:
    def __init__(self, sock: socket.socket):
        self._s = sock

    def settimeout(self, t):
        self._s.settimeout(t)

    def sendall(self, data: bytes):
        self._s.sendall(data)

    def recv(self, n: int) -> bytes:
        return self._s.recv(n)

    def version(self) -> str:
        return "TLSv1.3"

    def close(self):
        self._s.close()


class _FakeSSLContext:
    def wrap_socket(self, sock: socket.socket, server_hostname=None):
        return _FakeTLSSocket(sock)


class CentralSecondaryTests(unittest.TestCase):
    def test_help_and_bad_args_open_no_socket(self):
        self.assertEqual(cs.main(["--help"]), 0)
        self.assertEqual(cs.main(["bogus"]), 2)

    def test_offline_env_refuses(self):
        with mock.patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            self.assertEqual(cs.main([]), 0)
        with mock.patch.dict(os.environ, {"XH_CENTRAL_SECONDARY_OFFLINE": "true"}, clear=False):
            self.assertEqual(cs.main([]), 0)

    def test_build_connect_and_puback(self):
        pkt = cs.build_connect_packet("200000002", keepalive=30)
        self.assertEqual(pkt[0], 0x10)
        self.assertIn(b"MQTT\x04\x02", pkt)
        self.assertTrue(pkt.endswith(b"200000002"))
        self.assertEqual(cs.build_puback_packet(0x1234), b"\x40\x02\x12\x34")

    def test_resolve_did_refuses_production_did(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            id_dir = root / "identity" / "current"
            id_dir.mkdir(parents=True)
            (id_dir / "dinfo.json").write_text(json.dumps({"did": "100000001"}), encoding="utf-8")
            with mock.patch.dict(os.environ, {"IDENTITY_DIR": str(id_dir)}, clear=False):
                self.assertEqual(cs.resolve_did(root), "")
            (id_dir / "dinfo.json").write_text(json.dumps({"did": "200000002"}), encoding="utf-8")
            with mock.patch.dict(os.environ, {"IDENTITY_DIR": str(id_dir)}, clear=False):
                self.assertEqual(cs.resolve_did(root), "200000002")

    def test_resolve_primary_host_prefers_live_file_and_rejects_self(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            d = root / "data" / "local"
            d.mkdir(parents=True)
            (d / "live-primary.ip").write_text("192.168.1.129\n", encoding="utf-8")
            self.assertEqual(cs.resolve_primary_host(root), "192.168.1.129")
            # Self IP must be rejected and fall back
            (d / "live-primary.ip").write_text("192.168.1.206\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"XH_CENTRAL_HOST": "192.168.1.129"}, clear=False):
                self.assertEqual(cs.resolve_primary_host(root), "192.168.1.129")
            # Loopback must be rejected
            (d / "live-primary.ip").write_text("127.0.0.1\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"XH_CENTRAL_HOST": "192.168.1.129"}, clear=False):
                self.assertEqual(cs.resolve_primary_host(root), "192.168.1.129")
            # Negotiated JSON takes precedence with port
            (d / "live-primary.json").write_text(
                json.dumps({"ip": "192.168.1.202", "port": 18884, "did": 100000001}),
                encoding="utf-8",
            )
            self.assertEqual(cs.resolve_primary_endpoint(root), ("192.168.1.202", 18884))

    def test_extract_cn_uid_checks_format(self):
        self.assertEqual(cs._extract_cn_uid("mips.300000001.a9c97573e84ebfaddd35bb70c8ea36755a2a9023.14"), "300000001")
        self.assertEqual(cs._extract_cn_uid("invalid-cn"), "")

    def test_run_session_connect_ping_puback_disconnect(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)

        seen: list[bytes] = []
        stop = threading.Event()

        def broker():
            conn, _ = srv.accept()
            conn.settimeout(3.0)
            try:
                hdr, body = cs.read_mqtt_packet(conn)
                seen.append(bytes([hdr]) + body)
                conn.sendall(b"\x20\x02\x00\x00")
                # Expect SUBSCRIBE "200000002/#"
                shdr, sbody = cs.read_mqtt_packet(conn)
                seen.append(bytes([shdr]) + sbody)
                conn.sendall(b"\x90\x03\x00\x01\x01")
                # Send a QoS-1 PUBLISH with packet_id=7
                topic = b"200000002/test"
                pub_body = struct.pack(">H", len(topic)) + topic + struct.pack(">H", 7) + b"{}"
                conn.sendall(bytes([0x32, len(pub_body)]) + pub_body)
                # Expect PUBACK for packet_id=7
                phdr, pbody = cs.read_mqtt_packet(conn)
                seen.append(bytes([phdr]) + pbody)
                # Expect PINGREQ
                qhdr, qbody = cs.read_mqtt_packet(conn)
                seen.append(bytes([qhdr]) + qbody)
                conn.sendall(b"\xd0\x00")
                stop.set()
                # Expect DISCONNECT
                dhdr, dbody = cs.read_mqtt_packet(conn)
                seen.append(bytes([dhdr]) + dbody)
            finally:
                conn.close()
                srv.close()

        t = threading.Thread(target=broker, daemon=True)
        t.start()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cs.run_session(
                "127.0.0.1", port, "200000002", _FakeSSLContext(), stop,
                root=root, ping_interval=0.05,
            )
        t.join(timeout=3.0)
        self.assertGreaterEqual(len(seen), 4)
        self.assertEqual(seen[0][0], 0x10)
        self.assertIn(b"200000002", seen[0])
        self.assertEqual(seen[1][0], 0x82)
        self.assertIn(b"200000002/#", seen[1])
        self.assertEqual(seen[2], b"\x40\x00\x07")
        self.assertEqual(seen[3], b"\xc0")


if __name__ == "__main__":
    unittest.main()
