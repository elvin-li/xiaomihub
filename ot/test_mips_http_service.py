"""Offline unit tests for ot/mips_http_service.py (MIPS binary TLV + MQTT v3.1.1 + HTTP RPCs)."""
from __future__ import annotations

import json
import os
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import mips_http_service as mhs  # noqa: E402


class _MiniMqttBroker:
    """Tiny in-memory MQTT v3.1.1 Unix/TCP broker for deterministic offline tests."""

    def __init__(self, *, split_connack: bool = False) -> None:
        self._split_connack = split_connack
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(8)
        self.port = self._srv.getsockname()[1]
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._clients: list[socket.socket] = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        with self._lock:
            for c in self._clients:
                try:
                    c.close()
                except OSError:
                    pass
            self._clients.clear()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except OSError:
                break
            with self._lock:
                self._clients.append(conn)
            threading.Thread(target=self._client_loop, args=(conn,), daemon=True).start()

    def _broadcast(self, raw_pkt: bytes) -> None:
        with self._lock:
            peers = list(self._clients)
        for p in peers:
            try:
                p.sendall(raw_pkt)
            except OSError:
                pass

    def _client_loop(self, conn: socket.socket) -> None:
        buf = bytearray()
        try:
            while not self._stop.is_set():
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf.extend(chunk)
                while len(buf) >= 2:
                    dec = mhs._mqtt_decode_len(buf, 1)
                    if dec is None:
                        break
                    rem_len, hdr_end = dec
                    pkt_end = hdr_end + rem_len
                    if len(buf) < pkt_end:
                        break
                    raw_pkt = bytes(buf[:pkt_end])
                    first = buf[0] & 0xF0
                    body = bytes(buf[hdr_end:pkt_end])
                    del buf[:pkt_end]
                    if first == 0x10:  # CONNECT -> CONNACK
                        if self._split_connack:
                            conn.sendall(b"\x20\x02")
                            time.sleep(0.02)
                            conn.sendall(b"\x00\x00")
                        else:
                            conn.sendall(b"\x20\x02\x00\x00")
                    elif first == 0x80:  # SUBSCRIBE -> SUBACK
                        pkt_id = struct.unpack_from("!H", body, 0)[0]
                        pos = 2
                        cnt = 0
                        while pos < len(body):
                            tlen = struct.unpack_from("!H", body, pos)[0]
                            pos += 2 + tlen + 1
                            cnt += 1
                        conn.sendall(bytes((0x90, 2 + cnt)) + struct.pack("!H", pkt_id) + (b"\x00" * cnt))
                    elif first == 0xC0:  # PINGREQ -> PINGRESP
                        conn.sendall(b"\xd0\x00")
                    elif first == 0x30:  # PUBLISH -> fan out to all connected clients
                        self._broadcast(raw_pkt)
        except OSError:
            pass


class MipsHttpServiceTests(unittest.TestCase):
    def test_help_and_bad_args(self) -> None:
        self.assertEqual(mhs.main(["--help"]), 0)
        self.assertEqual(mhs.main(["--bogus"]), 2)

    def test_pack_and_unpack_mips_tlv_roundtrip(self) -> None:
        packed = mhs.pack_mips_message(
            0x12345678,
            '{"url":"/home/info"}',
            reply_topic="local/central/rpcReply",
            version="local",
        )
        # Verify exact binary tag order & NUL conventions matching libmipssdk.so.1:
        # Tag 0: len=4, tag=0, id=0x12345678
        self.assertEqual(packed[:9], struct.pack("<IBI", 4, 0, 0x12345678))
        msg = mhs.unpack_mips_message(packed)
        self.assertIsNotNone(msg)
        assert msg is not None
        self.assertEqual(msg.msg_id, 0x12345678)
        self.assertEqual(msg.version, "local")
        self.assertEqual(msg.reply_topic, "local/central/rpcReply")
        self.assertEqual(msg.payload, b'{"url":"/home/info"}')
        # Truncated buffer returns None cleanly
        self.assertIsNone(mhs.unpack_mips_message(packed[:-2]))

    def test_country_base_url_mapping(self) -> None:
        self.assertEqual(mhs.resolve_http_base_url("prc"), "https://product.smarthome.iot.mi.com")
        self.assertEqual(mhs.resolve_http_base_url("cn"), "https://product.smarthome.iot.mi.com")
        self.assertEqual(mhs.resolve_http_base_url("pv"), "https://pv-product.smarthome.iot.mi.com")
        self.assertEqual(mhs.resolve_http_base_url("p1"), "https://pv-product.smarthome.iot.mi.com")
        self.assertEqual(mhs.resolve_http_base_url("st"), "https://st-product.smarthome.iot.mi.com")
        self.assertEqual(mhs.resolve_http_base_url("at"), "https://at-product.smarthome.iot.mi.com")

    def test_end_to_end_mqtt_rpc_token_refresh_and_http_endpoints(self) -> None:
        broker = _MiniMqttBroker()
        stop = threading.Event()
        calls: list[tuple[str, bool, list[str], bytes | None]] = []
        token_seq = [0]

        def fake_https(
            url: str,
            is_post: bool,
            headers: list[str],
            body: bytes | None,
            _ct: float,
            _tt: float,
        ) -> tuple[int, bytes]:
            calls.append((url, is_post, list(headers), body))
            if url == "https://cdn.cnbj1.fds.api.mi-img.com/smarthome-hub/acl.json":
                return 200, b'{"version":46}'
            if url.endswith("/expire-test"):
                return 200, b'{"code":20002,"message":"expired"}'
            return 200, b'{"code":0,"result":{"ok":true}}'

        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"XH_OFFLINE": "0"}, clear=False):
            base = Path(td)
            svc = mhs.MipsHttpService(
                unix_sock=base / "nonexistent.sock",
                tcp_endpoint=("127.0.0.1", broker.port),
                rootfs=base / "rootfs",
                data_dir=base / "data",
                https_requester=fake_https,
            )
            srv_thread = threading.Thread(target=svc.serve_forever, args=(stop,), daemon=True)

            # Peer client simulating `ot_service` + `central_service`
            peer = socket.create_connection(("127.0.0.1", broker.port), timeout=3.0)
            peer.sendall(mhs._mqtt_connect_pkt("peer_test", 30))
            self.assertEqual(peer.recv(4), b"\x20\x02\x00\x00")
            peer.sendall(
                mhs._mqtt_subscribe_pkt(
                    1,
                    [
                        "local/ot/rpcReq",
                        "local/peer/rpcReply",
                        "local/http/serviceReady",
                    ],
                )
            )
            peer.recv(5)
            peer.settimeout(3.0)

            replies: dict[int, bytes] = {}
            ready_evt = threading.Event()

            def peer_reader() -> None:
                buf = bytearray()
                while not stop.is_set():
                    try:
                        chunk = peer.recv(65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf.extend(chunk)
                    while len(buf) >= 2:
                        dec = mhs._mqtt_decode_len(buf, 1)
                        if dec is None:
                            break
                        rem_len, hdr_end = dec
                        pkt_end = hdr_end + rem_len
                        if len(buf) < pkt_end:
                            break
                        first = buf[0] & 0xF0
                        body = bytes(buf[hdr_end:pkt_end])
                        del buf[:pkt_end]
                        if first != 0x30:
                            continue
                        tlen = struct.unpack_from("!H", body, 0)[0]
                        topic = body[2 : 2 + tlen].decode("utf-8")
                        m = mhs.unpack_mips_message(body[2 + tlen :])
                        if m is None:
                            continue
                        if topic == "local/http/serviceReady":
                            ready_evt.set()
                        elif topic == "local/ot/rpcReq":
                            req = json.loads(m.payload.decode("utf-8"))
                            if req.get("method") == "_sync.get_access_token" and m.reply_topic:
                                token_seq[0] += 1
                                exp = mhs._epoch_sec() + 7200
                                rep = json.dumps(
                                    {
                                        "id": req["id"],
                                        "result": {
                                            "accessToken": f"tok_{token_seq[0]}",
                                            "expireTime": exp,
                                        },
                                    }
                                )
                                peer.sendall(
                                    mhs._mqtt_publish_pkt(
                                        m.reply_topic,
                                        mhs.pack_mips_message(m.msg_id, rep),
                                    )
                                )
                            elif req.get("method") == "local.query_country":
                                peer.sendall(
                                    mhs._mqtt_publish_pkt(
                                        "local/ot/rpcDown/local.country",
                                        mhs.pack_mips_message(99, '{"params":"cn"}'),
                                    )
                                )
                        elif topic == "local/peer/rpcReply":
                            replies[m.msg_id] = m.payload

            threading.Thread(target=peer_reader, daemon=True).start()
            srv_thread.start()
            try:
                self.assertTrue(ready_evt.wait(4.0))

                def rpc(topic: str, mid: int, body: str) -> bytes:
                    peer.sendall(
                        mhs._mqtt_publish_pkt(
                            topic,
                            mhs.pack_mips_message(mid, body, reply_topic="local/peer/rpcReply"),
                        )
                    )
                    deadline = time.monotonic() + 3.0
                    while mid not in replies and time.monotonic() < deadline:
                        time.sleep(0.02)
                    return replies[mid]

                # 1. getServiceReady & getServiceStatus
                self.assertEqual(json.loads(rpc("local/http/getServiceReady", 10, "{}")), {"result": True})
                st = json.loads(rpc("local/http/getServiceStatus", 11, "{}"))
                self.assertEqual(st["version"], "v0.0.8")
                self.assertTrue(st["resourceSynced"])

                # 2. local/http/request (CDN acl.json)
                r_acl = json.loads(
                    rpc(
                        "local/http/request",
                        12,
                        '{"url":"https://cdn.cnbj1.fds.api.mi-img.com/smarthome-hub/acl.json"}',
                    )
                )
                self.assertEqual(r_acl, {"code": 200, "body": '{"version":46}'})

                # 3. local/http/request rejects non-https URLs
                r_bad = json.loads(rpc("local/http/request", 13, '{"url":"http://insecure.example.com"}'))
                self.assertIn("error", r_bad)

                # 4. local/http/post with authenticated token_1
                r_post = json.loads(
                    rpc("local/http/post", 14, '{"url":"/hub/topology","body":{"role":"secondary"}}')
                )
                self.assertEqual(r_post, {"code": 0, "result": {"ok": True}})
                self.assertTrue(any("accessToken: tok_1" in h for h in calls[-1][2]))

                # 5. Cloud 20002 triggers automatic token refresh to tok_2
                rpc("local/http/get2", 15, '{"url":"/expire-test"}')
                deadline = time.monotonic() + 3.0
                while token_seq[0] < 2 and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertGreaterEqual(token_seq[0], 2)
            finally:
                stop.set()
                try:
                    peer.close()
                except OSError:
                    pass
                srv_thread.join(timeout=3.0)
                broker.close()

    def test_default_https_requester_close_closes_pooled_conns(self) -> None:
        req = mhs.default_https_requester(ssl.create_default_context())
        fake_sock = mock.MagicMock()
        fake_conn = mock.MagicMock()
        fake_conn.sock = fake_sock
        fake_resp = mock.MagicMock()
        fake_resp.status = 200
        fake_resp.will_close = False
        fake_resp.getheader.return_value = None
        fake_resp.read.side_effect = [b"ok", b""]
        fake_conn.getresponse.return_value = fake_resp

        with (
            mock.patch.object(mhs.socket, "getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]),
            mock.patch.object(mhs, "_PinnedHTTPSConnection", return_value=fake_conn),
        ):
            status, body = req("https://cdn.example.com/a", False, [], None, 2.0, 5.0)
        self.assertEqual((status, body), (200, b"ok"))
        fake_conn.close.assert_not_called()
        req.close()
        self.assertTrue(fake_conn.close.called or fake_sock.close.called)

    def test_default_https_requester_discards_eof_pooled_conn_before_post(self) -> None:
        req = mhs.default_https_requester(ssl.create_default_context())
        s_client, s_peer = socket.socketpair()
        fresh_sock = mock.MagicMock()

        def _make_resp(body: bytes) -> mock.MagicMock:
            resp = mock.MagicMock()
            resp.status = 200
            resp.will_close = False
            resp.getheader.return_value = None
            resp.read.side_effect = [body, b""]
            return resp

        dead_conn = mock.MagicMock()
        dead_conn.sock = s_client
        dead_conn.getresponse.return_value = _make_resp(b"first")

        fresh_conn = mock.MagicMock()
        fresh_conn.sock = fresh_sock
        fresh_conn.getresponse.return_value = _make_resp(b"second")

        try:
            with (
                mock.patch.object(
                    mhs.socket,
                    "getaddrinfo",
                    return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
                ),
                mock.patch.object(mhs, "_PinnedHTTPSConnection", side_effect=[dead_conn, fresh_conn]) as dial_mock,
            ):
                self.assertEqual(req("https://cdn.example.com/a", False, [], None, 2.0, 5.0), (200, b"first"))
                # Peer closes idle pooled connection so select() sees readable EOF.
                s_peer.close()
                self.assertEqual(
                    req("https://cdn.example.com/post", True, [], b"{}", 2.0, 5.0),
                    (200, b"second"),
                )
            self.assertEqual(dial_mock.call_count, 2)
            self.assertEqual(dead_conn.request.call_count, 1)
            self.assertEqual(fresh_conn.request.call_count, 1)
        finally:
            req.close()
            for sock in (s_client, s_peer):
                try:
                    sock.close()
                except OSError:
                    pass

    def test_split_connack_succeeds(self) -> None:
        broker = _MiniMqttBroker(split_connack=True)
        stop = threading.Event()
        peer = socket.create_connection(("127.0.0.1", broker.port), timeout=3.0)
        try:
            peer.sendall(mhs._mqtt_connect_pkt("peer_split", 30))
            ack = bytearray()
            while len(ack) < 4:
                part = peer.recv(4 - len(ack))
                self.assertTrue(part)
                ack.extend(part)
            self.assertEqual(bytes(ack), b"\x20\x02\x00\x00")
            peer.sendall(mhs._mqtt_subscribe_pkt(1, ["local/http/serviceReady"]))
            peer.recv(5)
            peer.settimeout(3.0)

            ready_evt = threading.Event()

            def reader() -> None:
                buf = bytearray()
                while not stop.is_set():
                    try:
                        chunk = peer.recv(4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if b"local/http/serviceReady" in buf:
                        ready_evt.set()
                        break

            threading.Thread(target=reader, daemon=True).start()
            with tempfile.TemporaryDirectory() as td:
                svc = mhs.MipsHttpService(
                    unix_sock=Path(td) / "missing.sock",
                    tcp_endpoint=("127.0.0.1", broker.port),
                    rootfs=Path(td),
                    data_dir=Path(td),
                    https_requester=lambda *_a: (200, b"{}"),
                )
                svc._access_token = "tok_split"
                svc._expire_time = mhs._epoch_sec() + 3600
                t = threading.Thread(target=svc.serve_forever, args=(stop,), daemon=True)
                t.start()
                try:
                    self.assertTrue(ready_evt.wait(4.0))
                finally:
                    stop.set()
                    svc.close()
                    t.join(timeout=3.0)
        finally:
            stop.set()
            try:
                peer.close()
            except OSError:
                pass
            broker.close()

    def test_wake_w_is_nonblocking_and_close_never_blocks_on_full_pipe(self) -> None:
        broker = _MiniMqttBroker()
        stop = threading.Event()
        connected = threading.Event()
        with tempfile.TemporaryDirectory() as td:
            svc = mhs.MipsHttpService(
                unix_sock=Path(td) / "missing.sock",
                tcp_endpoint=("127.0.0.1", broker.port),
                rootfs=Path(td),
                data_dir=Path(td),
                https_requester=lambda *_a: (200, b"{}"),
            )
            svc._access_token = "tok_nb"
            svc._expire_time = mhs._epoch_sec() + 3600
            orig_boot = svc._bootstrap_after_connect

            def _boot(s_evt, c_evt):
                connected.set()
                orig_boot(s_evt, c_evt)

            svc._bootstrap_after_connect = _boot  # type: ignore[method-assign]
            t = threading.Thread(target=svc.serve_forever, args=(stop,), daemon=True)
            t.start()
            try:
                self.assertTrue(connected.wait(3.0))
                wake_w = svc._wake_w
                self.assertIsNotNone(wake_w)
                assert wake_w is not None
                self.assertEqual(wake_w.gettimeout(), 0.0)
                # Fill the socketpair buffer until non-blocking send raises BlockingIOError.
                for _ in range(256):
                    try:
                        wake_w.send(b"x" * 4096)
                    except BlockingIOError:
                        break
                t0 = time.monotonic()
                svc.close()
                self.assertLess(time.monotonic() - t0, 0.5)
            finally:
                stop.set()
                svc.close()
                t.join(timeout=3.0)
                broker.close()

    def test_bad_or_short_connack_sleeps_once_and_closes_socket(self) -> None:
        for reply in (b"\x20\x02", b"\x20\x02\x00\x05"):
            with self.subTest(reply=reply):
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(("127.0.0.1", 0))
                srv.listen(4)
                port = srv.getsockname()[1]
                stop_srv = threading.Event()
                accepted = 0

                def _accept_bad():
                    nonlocal accepted
                    while not stop_srv.is_set():
                        try:
                            srv.settimeout(0.2)
                            c, _ = srv.accept()
                        except TimeoutError:
                            continue
                        except OSError:
                            break
                        accepted += 1
                        try:
                            c.recv(1024)
                            c.sendall(reply)
                        except OSError:
                            pass
                        finally:
                            c.close()

                at = threading.Thread(target=_accept_bad, daemon=True)
                at.start()
                waits: list[tuple[float, bool]] = []
                real_evt = threading.Event()

                class _RecordingStop:
                    def is_set(self) -> bool:
                        return real_evt.is_set()

                    def set(self) -> None:
                        real_evt.set()

                    def wait(self, timeout=None):
                        waits.append((float(timeout), svc._sock is None))
                        real_evt.set()
                        return True

                with tempfile.TemporaryDirectory() as td:
                    svc = mhs.MipsHttpService(
                        unix_sock=Path(td) / "missing.sock",
                        tcp_endpoint=("127.0.0.1", port),
                        rootfs=Path(td),
                        data_dir=Path(td),
                        https_requester=lambda *_a: (200, b"{}"),
                    )
                    try:
                        rc = svc.serve_forever(_RecordingStop(), wake_via_close=True)  # type: ignore[arg-type]
                        self.assertEqual(rc, 0)
                        self.assertEqual(accepted, 1)
                        self.assertEqual(len(waits), 1)
                        self.assertGreaterEqual(waits[0][0], 1.0)
                        self.assertTrue(waits[0][1], "socket must be closed before backoff sleep")
                    finally:
                        stop_srv.set()
                        srv.close()
                        at.join(timeout=2.0)

    def test_init_thread_joined_on_disconnect_and_shutdown(self) -> None:
        broker = _MiniMqttBroker()
        stop = threading.Event()
        init_started = threading.Event()
        init_exited = threading.Event()
        init_threads: list[threading.Thread] = []

        with tempfile.TemporaryDirectory() as td:
            svc = mhs.MipsHttpService(
                unix_sock=Path(td) / "missing.sock",
                tcp_endpoint=("127.0.0.1", broker.port),
                rootfs=Path(td),
                data_dir=Path(td),
                https_requester=lambda *_a: (200, b"{}"),
            )

            def _slow_bootstrap(_s_evt, c_evt):
                init_threads.append(threading.current_thread())
                init_started.set()
                c_evt.wait(5.0)
                init_exited.set()

            svc._bootstrap_after_connect = _slow_bootstrap  # type: ignore[method-assign]
            t = threading.Thread(target=svc.serve_forever, args=(stop,), daemon=True)
            t.start()
            try:
                self.assertTrue(init_started.wait(3.0))
                stop.set()
                svc.close()
                t.join(timeout=3.0)
                self.assertFalse(t.is_alive())
                self.assertTrue(init_exited.is_set())
                self.assertEqual(len(init_threads), 1)
                self.assertFalse(init_threads[0].is_alive())
            finally:
                stop.set()
                svc.close()
                t.join(timeout=3.0)
                broker.close()

    def test_default_https_requester_bounds_dns_and_multi_address_dial(self) -> None:
        release_dns = threading.Event()
        self.addCleanup(release_dns.set)
        ctx = ssl.create_default_context()
        req = mhs.default_https_requester(ctx)

        def slow_dns(*_a, **_kw):
            release_dns.wait(5.0)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

        with mock.patch.object(mhs.socket, "getaddrinfo", side_effect=slow_dns):
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                req("https://slow.example.invalid/ping", False, [], None, 0.2, 0.15)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.0)
        release_dns.set()

        # After deadline expires during multi-address dial, remaining addresses must NOT be dialed
        dialed: list[str] = []

        class _SlowFailConn:
            def __init__(self, host, *, peer_ip, timeout, **_kw):
                self.peer_ip = peer_ip
                self.timeout = timeout
                self.sock = None

            def connect(self):
                dialed.append(self.peer_ip)
                time.sleep(0.25)
                raise OSError("connect failed")

            def close(self):
                pass

        with mock.patch.object(
            mhs.socket,
            "getaddrinfo",
            return_value=[
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.35", 443)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.36", 443)),
            ],
        ), mock.patch.object(mhs, "_PinnedHTTPSConnection", _SlowFailConn):
            with self.assertRaises(TimeoutError):
                req("https://multi.example.invalid/ping", False, [], None, 0.2, 0.15)
        self.assertEqual(dialed, ["93.184.216.34"])


if __name__ == "__main__":
    unittest.main()
