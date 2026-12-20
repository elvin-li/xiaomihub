#!/usr/bin/env python3
"""Unit tests for shared stdlib primitives: safeio, net.*, wire.mqtt."""
from __future__ import annotations

import http.server
import os
import selectors
import socket
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

LIB_DIR = Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

from wire import mqtt as mqtt_wire  # noqa: E402
import safeio  # noqa: E402
from net import tcp_splice, wake_loop  # noqa: E402


class SafeioTests(unittest.TestCase):
    def test_read_bytes_capped_truncate_and_symlink_safety(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            exact = base / "exact.bin"
            exact.write_bytes(b"12345")
            self.assertEqual(safeio.read_bytes_capped(exact, 5), b"12345")

            over = base / "over.bin"
            over.write_bytes(b"123456")
            self.assertIsNone(safeio.read_bytes_capped(over, 5, truncate=False))
            self.assertEqual(safeio.read_bytes_capped(over, 5, truncate=True), b"12345")

            link = base / "link.bin"
            link.symlink_to(exact)
            self.assertIsNone(safeio.read_bytes_capped(link, 10, follow_symlinks=False))
            self.assertEqual(safeio.read_bytes_capped(link, 10, follow_symlinks=True), b"12345")

    def test_read_json_and_atomic_writes_and_parse_bool(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "cfg.json"
            safeio.atomic_write_json(p, {"ok": True, "n": 7}, mode=0o600)
            self.assertEqual(safeio.read_json_capped(p), {"ok": True, "n": 7})
            if os.name == "posix":
                self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
            safeio.atomic_write_bytes(p, b"[1,2]")
            self.assertIsNone(safeio.read_json_capped(p, expect_dict=True))
            self.assertEqual(safeio.read_json_capped(p, expect_dict=False), [1, 2])

        self.assertIs(safeio.parse_bool("yes"), True)
        self.assertIs(safeio.parse_bool("OFF"), False)
        self.assertIsNone(safeio.parse_bool("maybe"))
        self.assertIsNone(safeio.parse_bool(2))

    def test_atomic_write_short_circuits_identical_and_enforces_mode_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            p = base / "state.json"
            safeio.atomic_write_json(p, {"a": 1, "b": "x"}, mode=0o600)
            st0 = os.lstat(p)

            # Identical write preserves (st_ino, st_mtime_ns)
            safeio.atomic_write_json(p, {"b": "x", "a": 1}, mode=0o600)
            st1 = os.lstat(p)
            self.assertEqual((st1.st_ino, st1.st_mtime_ns), (st0.st_ino, st0.st_mtime_ns))

            # Identical text/bytes writes also short-circuit
            raw = p.read_bytes()
            safeio.atomic_write_text(p, raw.decode("utf-8"), mode=0o600)
            st2 = os.lstat(p)
            self.assertEqual((st2.st_ino, st2.st_mtime_ns), (st0.st_ino, st0.st_mtime_ns))

            # Drifted mode is repaired without replacing the inode
            if os.name == "posix":
                os.chmod(p, 0o644)
                self.assertEqual(os.stat(p).st_mode & 0o777, 0o644)
                safeio.atomic_write_bytes(p, raw, mode=0o600)
                st3 = os.lstat(p)
                self.assertEqual(st3.st_mode & 0o777, 0o600)
                self.assertEqual((st3.st_ino, st3.st_mtime_ns), (st0.st_ino, st0.st_mtime_ns))

            # skip_if_unchanged=False forces atomic replacement (new inode on POSIX)
            safeio.atomic_write_bytes(p, raw, mode=0o600, skip_if_unchanged=False)
            st4 = os.lstat(p)
            if os.name == "posix":
                self.assertNotEqual(st4.st_ino, st0.st_ino)
            self.assertEqual(p.read_bytes(), raw)

            # Changed bytes replace atomically
            safeio.atomic_write_bytes(p, b'{"a":2}\n', mode=0o600)
            st5 = os.lstat(p)
            if os.name == "posix":
                self.assertNotEqual(st5.st_ino, st4.st_ino)
            self.assertEqual(p.read_bytes(), b'{"a":2}\n')

            # Symlink target with identical bytes is still refused
            link = base / "link.json"
            link.symlink_to(p)
            with self.assertRaises(OSError):
                safeio.atomic_write_bytes(link, b'{"a":2}\n', mode=0o600)

            # 2 MiB identical file short-circuits (under 4 MiB limit)
            big = base / "big.bin"
            big_data = b"x" * (2 * 1024 * 1024)
            safeio.atomic_write_bytes(big, big_data, mode=0o600)
            st_big0 = os.lstat(big)
            safeio.atomic_write_bytes(big, big_data, mode=0o600)
            st_big1 = os.lstat(big)
            self.assertEqual((st_big1.st_ino, st_big1.st_mtime_ns), (st_big0.st_ino, st_big0.st_mtime_ns))


class TcpSpliceTests(unittest.TestCase):
    def test_tune_socket_and_splice_transfer(self) -> None:
        a1, a2 = socket.socketpair()
        b1, b2 = socket.socketpair()
        try:
            # Verify tune_socket applies options safely on INET TCP and doesn't crash on UNIX
            s_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s_srv.bind(("127.0.0.1", 0))
            s_srv.listen(1)
            s_cli = socket.create_connection(("127.0.0.1", s_srv.getsockname()[1]), timeout=2.0)
            s_acc, _ = s_srv.accept()
            try:
                tcp_splice.tune_socket(s_acc, keepalive=True, nodelay=True)
                self.assertTrue(bool(s_acc.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY)))
                self.assertTrue(bool(s_acc.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)))
            finally:
                tcp_splice.close_sock(s_cli)
                tcp_splice.close_sock(s_acc)
                tcp_splice.close_sock(s_srv)

            def _run() -> None:
                tcp_splice.splice(a2, b1)

            t = threading.Thread(target=_run, daemon=True)
            t.start()
            a1.sendall(b"hello-splice")
            a1.shutdown(socket.SHUT_WR)
            got_b = b""
            while True:
                c = b2.recv(64)
                if not c:
                    break
                got_b += c
            b2.close()
            t.join(timeout=2.0)
            self.assertFalse(t.is_alive())
            self.assertEqual(got_b, b"hello-splice")
        finally:
            tcp_splice.close_sock(a1)
            tcp_splice.close_sock(a2)
            tcp_splice.close_sock(b1)
            tcp_splice.close_sock(b2)

    def test_splice_stops_with_plain_threading_event(self) -> None:
        a1, a2 = socket.socketpair()
        b1, b2 = socket.socketpair()
        stop = threading.Event()
        try:
            t = threading.Thread(target=tcp_splice.splice, args=(a2, b1, stop), daemon=True)
            t.start()
            time.sleep(0.05)
            t0 = time.monotonic()
            stop.set()
            t.join(timeout=1.5)
            self.assertFalse(t.is_alive())
            self.assertLess(time.monotonic() - t0, 1.0)
        finally:
            tcp_splice.close_sock(a1)
            tcp_splice.close_sock(a2)
            tcp_splice.close_sock(b1)
            tcp_splice.close_sock(b2)

    def test_splice_spawns_zero_helper_threads_and_wakes_via_wakeable_event(self) -> None:
        a1, a2 = socket.socketpair()
        b1, b2 = socket.socketpair()
        stop = wake_loop.WakeableEvent()
        threads_observed: list[int] = []
        try:
            a1.settimeout(2.0)
            b2.settimeout(2.0)
            baseline = threading.active_count()

            def _run() -> None:
                tcp_splice.splice(a2, b1, stop, abort_on_eof=False, half_close_timeout=2.0)

            t = threading.Thread(target=_run, daemon=True)
            t.start()
            # Give selector loop time to enter sel.select(); count must equal baseline + 1 (only t itself!)
            time.sleep(0.05)
            threads_observed.append(threading.active_count())
            self.assertEqual(threads_observed[0], baseline + 1)

            a1.sendall(b"ping")
            self.assertEqual(b2.recv(16), b"ping")
            a1.shutdown(socket.SHUT_WR)
            self.assertEqual(b2.recv(16), b"")  # SHUT_WR half-close propagated
            b2.sendall(b"pong")
            self.assertEqual(a1.recv(16), b"pong")

            t0 = time.monotonic()
            stop.set()
            t.join(timeout=1.5)
            self.assertFalse(t.is_alive())
            self.assertLess(time.monotonic() - t0, 1.0)
        finally:
            tcp_splice.close_sock(a1)
            tcp_splice.close_sock(a2)
            tcp_splice.close_sock(b1)
            tcp_splice.close_sock(b2)


class _DummyHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return


class _WakeServer(wake_loop.WakeableHTTPServerMixin, socketserver.ThreadingMixIn, http.server.HTTPServer):
    def __init__(self) -> None:
        self._init_wake()
        super().__init__(("127.0.0.1", 0), _DummyHandler)


class WakeLoopTests(unittest.TestCase):
    def test_wake_pipe_poke_drain_close(self) -> None:
        wp = wake_loop.WakePipe()
        sel = selectors.DefaultSelector()
        try:
            assert wp.r is not None
            sel.register(wp.r, selectors.EVENT_READ)
            self.assertEqual(sel.select(timeout=0.0), [])
            wp.poke()
            events = sel.select(timeout=1.0)
            self.assertEqual(len(events), 1)
            wp.drain()
            self.assertEqual(sel.select(timeout=0.0), [])
        finally:
            sel.close()
            wp.close()
            wp.close()

    def test_early_shutdown_before_serve_forever_does_not_hang(self) -> None:
        srv = _WakeServer()
        try:
            srv.shutdown()
            t0 = time.monotonic()
            srv.serve_forever()
            self.assertLess(time.monotonic() - t0, 1.0)
        finally:
            srv.server_close()


class MqttWireTests(unittest.TestCase):
    def test_remaining_length_and_drain_packets_and_buffered_read(self) -> None:
        for val in (0, 1, 127, 128, 16383, 16384, 268435455):
            enc = mqtt_wire.encode_remaining_length(val)
            self.assertEqual(mqtt_wire.decode_remaining_length(enc, 0), (val, len(enc)))
        with self.assertRaises(ValueError):
            mqtt_wire.decode_remaining_length(b"\x80\x80\x80\x80\x01", 0)

        p1 = mqtt_wire.build_publish("t/1", b"one")
        p2 = mqtt_wire.build_publish("t/2", b"two")
        buf = bytearray(p1 + p2[:3])
        frames = mqtt_wire.drain_packets(buf)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0][0], 3)
        self.assertEqual(buf, bytearray(p2[:3]))
        buf.extend(p2[3:])
        frames2 = mqtt_wire.drain_packets(buf)
        self.assertEqual(len(frames2), 1)
        self.assertEqual(len(buf), 0)

        class _OneShotCoalescedSock:
            def __init__(self, data: bytes) -> None:
                self._chunks = [data]

            def recv(self, _n: int) -> bytes:
                return self._chunks.pop(0) if self._chunks else b""

        rbuf = bytearray()
        sock = _OneShotCoalescedSock(p1 + p2)
        self.assertEqual(mqtt_wire.read_packet_buffered(sock, rbuf), p1)
        self.assertEqual(mqtt_wire.read_packet_buffered(sock, rbuf), p2)


class ConfinedWriteAndMipsBoundsTests(unittest.TestCase):
    def test_confined_write_blocks_parent_and_leaf_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "rootfs"
            outside = Path(td) / "outside"
            root.mkdir()
            outside.mkdir()
            # Parent symlink: rootfs/tmp -> outside
            (root / "tmp").symlink_to(outside)
            with self.assertRaises(OSError):
                safeio.confined_write_bytes(root, ("tmp", "stunnel", "serverpsk.txt"), b"secret", mode=0o600)
            self.assertFalse((outside / "stunnel").exists())
            with self.assertRaises(OSError):
                safeio.confined_mkdir(root, "tmp", "file_sync")
            self.assertFalse((outside / "file_sync").exists())
            # Valid confined write succeeds
            out = safeio.confined_write_bytes(root, ("etc", "sub", "ok.conf"), b"hello", mode=0o600)
            self.assertEqual(out.read_bytes(), b"hello")
            # Leaf symlink rejected
            (root / "etc" / "sub" / "link.conf").symlink_to(outside / "pwn")
            with self.assertRaises(OSError):
                safeio.confined_write_bytes(root, ("etc", "sub", "link.conf"), b"evil", mode=0o600)
            self.assertFalse((outside / "pwn").exists())

    def test_mips_extract_json_objects_enforces_buf_objects_and_params_caps(self) -> None:
        from wire import mips as mips_wire

        big = b'{"id":1,"pad":"' + (b"a" * (mips_wire.MAX_BUFFER_BYTES + 100)) + b'"}'
        with self.assertRaises(ValueError):
            mips_wire.extract_json_objects(big)
        many_params = (
            b'{"id":1,"params":[' + b",".join(b"1" for _ in range(mips_wire.MAX_PARAMS_ITEMS + 1)) + b"]}"
        )
        with self.assertRaises(ValueError):
            mips_wire.extract_json_objects(many_params)
        many_objs = b"".join(b'{"id":1}' for _ in range(mips_wire.MAX_OBJECTS_PER_BATCH + 1))
        with self.assertRaises(ValueError):
            mips_wire.extract_json_objects(many_objs)


if __name__ == "__main__":
    unittest.main()
