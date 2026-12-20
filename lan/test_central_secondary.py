"""Unit tests for lan/central_secondary.py."""
from __future__ import annotations

import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import central_secondary as cs  # noqa: E402


class _FakeTLSSocket:
    def __init__(self, sock: socket.socket, uid: str = "200000002"):
        self._s = sock
        self._uid = uid

    def settimeout(self, t):
        self._s.settimeout(t)

    def sendall(self, data: bytes):
        self._s.sendall(data)

    def recv(self, n: int) -> bytes:
        return self._s.recv(n)

    def getpeercert(self):
        return {"subject": ((("commonName", f"mips.{self._uid}.0123456789abcdef0123456789abcdef01234567.14"),),)}

    def version(self) -> str:
        return "TLSv1.3"

    def close(self):
        self._s.close()


class _FakeSSLContext:
    def __init__(self, peer_uid: str = "200000002"):
        self._peer_uid = peer_uid

    def wrap_socket(self, sock: socket.socket, server_hostname=None):
        return _FakeTLSSocket(sock, uid=self._peer_uid)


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
            (d / "live-primary.ip").write_text("192.168.1.51\n", encoding="utf-8")
            self.assertEqual(cs.resolve_primary_host(root), "192.168.1.51")
            # Self IP must be rejected and fall back
            (d / "live-primary.ip").write_text("192.168.1.206\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"XH_CENTRAL_HOST": "192.168.1.51"}, clear=False):
                self.assertEqual(cs.resolve_primary_host(root), "192.168.1.51")
            # Loopback must be rejected
            (d / "live-primary.ip").write_text("127.0.0.1\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"XH_CENTRAL_HOST": "192.168.1.51"}, clear=False):
                self.assertEqual(cs.resolve_primary_host(root), "192.168.1.51")
            # Negotiated JSON takes precedence with port
            (d / "live-primary.json").write_text(
                json.dumps({"ip": "192.168.1.202", "port": 18884, "did": 100000001}),
                encoding="utf-8",
            )
            self.assertEqual(cs.resolve_primary_endpoint(root), ("192.168.1.202", 18884))

    def test_extract_cn_uid_checks_format(self):
        self.assertEqual(cs._extract_cn_uid("mips.300000001.0123456789abcdef0123456789abcdef01234567.14"), "300000001")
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
                root=root, expected_uid="200000002", ping_interval=0.05,
            )
        t.join(timeout=3.0)
        self.assertGreaterEqual(len(seen), 4)
        self.assertEqual(seen[0][0], 0x10)
        self.assertIn(b"200000002", seen[0])
        self.assertEqual(seen[1][0], 0x82)
        self.assertIn(b"200000002/#", seen[1])
        self.assertEqual(seen[2], b"\x40\x00\x07")
        self.assertEqual(seen[3], b"\xc0")

    def test_read_mqtt_packet_buffered_coalesces_two_packets(self):
        class _FakeSock:
            def __init__(self, payload: bytes) -> None:
                self._chunks = [payload]

            def recv(self, _n: int) -> bytes:
                return self._chunks.pop(0) if self._chunks else b""

            def gettimeout(self):
                return 1.0

            def settimeout(self, _t) -> None:
                return None

        rbuf = bytearray()
        sock = _FakeSock(b"\x20\x02\x00\x00\x90\x03\x00\x01\x01")
        self.assertEqual(cs.read_mqtt_packet(sock, buf=rbuf), (0x20, b"\x00\x00"))
        self.assertEqual(cs.read_mqtt_packet(sock, buf=rbuf), (0x90, b"\x00\x01\x01"))

    def test_serve_forever_reconnects_immediately_when_primary_moved(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cdir = root / "data" / "local" / "central_service"
            cdir.mkdir(parents=True)
            for name in ("ca.crt", "device.crt", "device.key"):
                (cdir / name).write_text("dummy\n", encoding="utf-8")

            stop = threading.Event()
            wait_args: list[float] = []
            orig_wait = stop.wait

            def _rec_wait(timeout=None):
                if timeout is not None:
                    wait_args.append(float(timeout))
                return orig_wait(0.0)

            stop.wait = _rec_wait  # type: ignore[method-assign]
            calls = {"n": 0}

            def _fake_run_session(*_a, **_kw):
                calls["n"] += 1
                if calls["n"] == 1:
                    return True
                orig_wait(0.0)
                # Trigger loop exit on second session without hitting backoff
                stop.set()
                return False

            with (
                mock.patch.dict(os.environ, {"XH_CENTRAL_CERT_DIR": str(cdir), "XH_OFFLINE": ""}, clear=False),
                mock.patch.object(cs.lanplane, "open_gate", return_value=False),
                mock.patch.object(cs.lanplane, "flag", return_value=False),
                mock.patch.object(cs, "resolve_did", return_value="200000002"),
                mock.patch.object(cs, "resolve_primary_endpoint", return_value=("192.0.2.10", 18883)),
                mock.patch.object(cs, "make_ssl_context", return_value=object()),
                mock.patch.object(cs, "_own_cert_uid", return_value="200000002"),
                mock.patch.object(cs, "run_session", side_effect=_fake_run_session),
            ):
                cs.serve_forever(stop, root=root)
            self.assertEqual(calls["n"], 2)
            self.assertEqual(wait_args, [])

    def test_serve_forever_reloads_ssl_context_on_inode_change(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cdir = root / "data" / "local" / "central_service"
            cdir.mkdir(parents=True)
            for name in ("ca.crt", "device.crt", "device.key"):
                (cdir / name).write_text("dummy\n", encoding="utf-8")

            stop = threading.Event()
            orig_wait = stop.wait
            stop.wait = lambda _t=None: orig_wait(0.0)  # type: ignore[method-assign]

            ino = {"val": 1001}
            orig_stat = Path.stat

            def _fake_stat(p: Path, *args, **kwargs):
                st = orig_stat(p, *args, **kwargs)
                if p.parent == cdir:
                    return os.stat_result((
                        st.st_mode,
                        ino["val"],
                        st.st_dev,
                        st.st_nlink,
                        st.st_uid,
                        st.st_gid,
                        st.st_size,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    ))
                return st

            sess_calls = {"n": 0}

            def _fake_run_session(*_a, **_kw):
                sess_calls["n"] += 1
                if sess_calls["n"] == 1:
                    # Same mtime_ns and size, but different st_ino on next iteration
                    ino["val"] = 2002
                    return True
                stop.set()
                return False

            ctx_calls = {"n": 0}

            def _fake_make_ctx(*_a):
                ctx_calls["n"] += 1
                return object()

            with (
                mock.patch.dict(os.environ, {"XH_CENTRAL_CERT_DIR": str(cdir), "XH_OFFLINE": ""}, clear=False),
                mock.patch.object(cs.lanplane, "open_gate", return_value=False),
                mock.patch.object(cs.lanplane, "flag", return_value=False),
                mock.patch.object(cs, "resolve_did", return_value="200000002"),
                mock.patch.object(cs, "resolve_primary_endpoint", return_value=("192.0.2.10", 18883)),
                mock.patch.object(cs, "make_ssl_context", side_effect=_fake_make_ctx),
                mock.patch.object(cs, "_own_cert_uid", return_value="200000002"),
                mock.patch.object(cs, "run_session", side_effect=_fake_run_session),
                mock.patch.object(Path, "stat", _fake_stat),
            ):
                cs.serve_forever(stop, root=root)
            self.assertEqual(sess_calls["n"], 2)
            self.assertEqual(ctx_calls["n"], 2)

    def test_native_mips_relay_forwards_bt_rpc_and_drops_control_topics(self):
        from wire import mips as mips_wire
        from wire import mqtt as mqtt_wire

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)

        stop = threading.Event()
        primary_rx: list[tuple[str, bytes]] = []
        relay_ready = threading.Event()

        def broker():
            conn, _ = srv.accept()
            conn.settimeout(3.0)
            try:
                cs.read_mqtt_packet(conn)
                conn.sendall(b"\x20\x02\x00\x00")
                cs.read_mqtt_packet(conn)
                conn.sendall(b"\x90\x03\x00\x01\x01")
                relay_ready.set()
                buf = bytearray()
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline and len(primary_rx) < 1:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    for pt, fl, body in mqtt_wire.drain_packets(buf):
                        if pt == 3:
                            p = mqtt_wire.parse_publish_body(fl | 0x30, body)
                            if p:
                                primary_rx.append((p[0], p[2]))
                # Inject downlink to Secondary on <did>/btGw/rpcReq
                dl_wire = mips_wire.pack_mips_message(55, b'{"method":"bt_gateway_status"}', version="100000001")
                conn.sendall(mqtt_wire.build_publish("200000002/btGw/rpcReq", dl_wire))
                # Wait for Secondary to cleanly send DISCONNECT after client driver reads downlink
                cs.read_mqtt_packet(conn)
            finally:
                conn.close()
                srv.close()

        t = threading.Thread(target=broker, daemon=True)
        t.start()

        relay_results: dict = {}

        def _client_driver():
            relay_ready.wait(3.0)
            # Wait briefly for run_session to register _ACTIVE_RELAY
            s_cli = None
            for _ in range(40):
                s_cli = cs.open_mips_relay_sock()
                if s_cli is not None:
                    break
                time.sleep(0.02)
            assert s_cli is not None
            s_cli.settimeout(3.0)
            try:
                s_cli.sendall(mqtt_wire.build_connect("bt-gw-test"))
                hdr, _ = cs.read_mqtt_packet(s_cli)
                relay_results["connack"] = hdr
                # Query role locally
                w_role = mips_wire.pack_mips_message(11, b'{"did":"200000002"}', reply_topic="local/bt/initAck")
                s_cli.sendall(mqtt_wire.build_publish("local/central/getRole", w_role))
                _rh, rb = cs.read_mqtt_packet(s_cli)
                _rt, _rp, rpl = mqtt_wire.parse_publish_body(0x30, rb)
                relay_results["role_msg"] = mips_wire.unpack_mips_message(rpl)
                # Disallowed topics must be dropped (never reach primary_rx)
                for bad in ("master/central/challenge", "master/fileSync/test", "master/hotDataSync/k"):
                    s_cli.sendall(mqtt_wire.build_publish(bad, mips_wire.pack_mips_message(12, b"{}")))
                # Allowed BT RPC must forward to Primary with version=did
                s_cli.sendall(
                    mqtt_wire.build_publish(
                        "master/bt/rpcReq",
                        mips_wire.pack_mips_message(13, b'{"method":"local.gateway_info_report"}', reply_topic="local/bt/rpcAckGw"),
                    )
                )
                # Wait for downlink from Primary <did>/btGw/rpcReq -> local/btGw/rpcReq
                dh, db = cs.read_mqtt_packet(s_cli)
                if (dh & 0xF0) == 0x30:
                    relay_results["downlink"] = mqtt_wire.parse_publish_body(dh, db)
                stop.set()
            finally:
                s_cli.close()

        drv = threading.Thread(target=_client_driver, daemon=True)
        drv.start()
        with tempfile.TemporaryDirectory() as td:
            class _RealTlsShim:
                def __init__(self, s: socket.socket) -> None:
                    self._s = s

                def __getattr__(self, name: str):
                    return getattr(self._s, name)

                def version(self) -> str:
                    return "TLSv1.3"

                def getpeercert(self):
                    return {"subject": ((("commonName", "mips.200000002.0123456789abcdef0123456789abcdef01234567.14"),),)}

            class _PlainRealCtx:
                def wrap_socket(self, sock_obj, server_hostname=None):
                    return _RealTlsShim(sock_obj)

            cs.run_session(
                "127.0.0.1", port, "200000002", _PlainRealCtx(), stop,
                root=Path(td), expected_uid="200000002",
            )
        t.join(timeout=3.0)
        drv.join(timeout=3.0)

        self.assertEqual(relay_results.get("connack"), 0x20)
        self.assertEqual(json.loads(relay_results["role_msg"].payload)["result"], 2)
        self.assertEqual(len(primary_rx), 1)
        self.assertEqual(primary_rx[0][0], "local/bt/rpcReq")
        fwd = mips_wire.unpack_mips_message(primary_rx[0][1])
        self.assertEqual(fwd.version, "200000002")
        self.assertEqual(fwd.reply_topic, "200000002/bt/rpcAckGw")
        self.assertEqual(relay_results["downlink"][0], "local/btGw/rpcReq")

    def test_tls_want_read_suback_early_publish_and_empty_live_primary_exit(self) -> None:
        import ssl

        # 1. _recv_nonblocking returns True cleanly on SSLWantReadError without stalling
        class _WantReadSock:
            def recv(self, _n: int) -> bytes:
                raise ssl.SSLWantReadError("TLS 1.3 ticket")

            def pending(self) -> int:
                return 0

            def gettimeout(self) -> float:
                return 0.0

        buf = bytearray()
        self.assertTrue(cs._recv_nonblocking(_WantReadSock(), buf))
        self.assertEqual(buf, bytearray())

        # 2. _read_until_suback acknowledges QoS-1 PUBLISH delivered before SUBACK
        topic = b"200000002/bt/rpcReq"
        pub_body = struct.pack("!H", len(topic)) + topic + struct.pack("!H", 42) + b"{}"
        pub_pkt = bytes([0x32]) + cs.encode_remaining_length(len(pub_body)) + pub_body
        suback_pkt = bytes([0x90, 3, 0, 1, 1])

        class _SeqSock:
            def __init__(self, chunks: list[bytes]) -> None:
                self._chunks = list(chunks)
                self.sent: list[bytes] = []

            def recv(self, _n: int) -> bytes:
                return self._chunks.pop(0) if self._chunks else b""

            def send(self, data: memoryview | bytes) -> int:
                self.sent.append(bytes(data))
                return len(data)

            def gettimeout(self) -> float:
                return 1.0

            def settimeout(self, _t: float) -> None:
                pass

        sq = _SeqSock([pub_pkt + suback_pkt])
        rc, early = cs._read_until_suback(sq, bytearray())
        self.assertEqual(rc, 1)
        self.assertEqual(len(early), 1)
        self.assertEqual(sq.sent, [cs.build_puback_packet(42)])

        # 3. Empty live-primary.ip returns ("", port) without falling back to production.host
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "data" / "local").mkdir(parents=True)
            (root / "data" / "local" / "live-primary.ip").write_text("")
            with mock.patch.object(cs.hubconf, "get", return_value="192.168.1.202"):
                self.assertEqual(cs.resolve_primary_endpoint(root), ("", cs._DEFAULT_PORT))

    def test_uid_fail_closed_and_suback_validation(self) -> None:
        import central_certs

        # 1. _own_cert_uid extracts UID via X.509 parser (not raw regex)
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            self.assertTrue(central_certs.ensure_offline_certs(data_dir, did="200000009"))
            dev_crt = data_dir / "local" / "central_service" / "device.crt"
            self.assertEqual(cs._own_cert_uid(dev_crt), "200000009")

        # 2. run_session rejects missing local UID and mismatched peer UID
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(4)
        self.addCleanup(srv.close)

        def _accept_loop():
            for _ in range(3):
                try:
                    c, _ = srv.accept()
                except OSError:
                    break
                c.close()

        t = threading.Thread(target=_accept_loop, daemon=True)
        t.start()
        stop = threading.Event()
        with self.assertRaises(ConnectionError):
            cs.run_session("127.0.0.1", port, "200000002", _FakeSSLContext("200000002"), stop, expected_uid="")
        with self.assertRaises(ConnectionError):
            cs.run_session("127.0.0.1", port, "200000002", _FakeSSLContext("999999999"), stop, expected_uid="200000002")

        # 3. _read_until_suback rejects wrong packet ID, truncated body, and 0x80
        class _OneSock:
            def __init__(self, data: bytes) -> None:
                self._d = [data]

            def recv(self, _n: int) -> bytes:
                return self._d.pop(0) if self._d else b""

            def settimeout(self, _t: float) -> None:
                pass

        # Wrong packet ID (2 != 1)
        rc, _ = cs._read_until_suback(_OneSock(b"\x90\x03\x00\x02\x00"), bytearray(), expected_packet_id=1)
        self.assertEqual(rc, -1)
        # Truncated SUBACK
        rc, _ = cs._read_until_suback(_OneSock(b"\x90\x02\x00\x01"), bytearray(), expected_packet_id=1)
        self.assertEqual(rc, -1)
        # Failure return code 0x80
        rc, _ = cs._read_until_suback(_OneSock(b"\x90\x03\x00\x01\x80"), bytearray(), expected_packet_id=1)
        self.assertEqual(rc, 0x80)
        # run_session rejects 0x80 SUBACK
        srv2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv2.bind(("127.0.0.1", 0))
        port2 = srv2.getsockname()[1]
        srv2.listen(1)

        def _refuse_sub():
            c, _ = srv2.accept()
            try:
                c.settimeout(2.0)
                cs.read_mqtt_packet(c)
                c.sendall(b"\x20\x02\x00\x00")
                cs.read_mqtt_packet(c)
                c.sendall(b"\x90\x03\x00\x01\x80")
            finally:
                c.close()
                srv2.close()

        t2 = threading.Thread(target=_refuse_sub, daemon=True)
        t2.start()
        with self.assertRaises(ConnectionError):
            cs.run_session("127.0.0.1", port2, "200000002", _FakeSSLContext("200000002"), stop, expected_uid="200000002")
        t2.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
