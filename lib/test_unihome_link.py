"""Offline unit tests for lib/unihome_link.py (native UniHome link v1 server)."""
from __future__ import annotations

import json
import os
import secrets
import socket
import sqlite3
import stat
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_ROOT = Path(__file__).resolve().parents[1]
for _p in (_ROOT / "lib", _ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import unihome_link as ul  # noqa: E402


def _recv_frame(sock: socket.socket, dec: ul.FrameDecoder, timeout: float = 2.0) -> tuple[int, int, object]:
    sock.settimeout(timeout)
    deadline = time.monotonic() + timeout
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("timed out waiting for frame")
        sock.settimeout(rem)
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("peer closed")
        frames = dec.feed(chunk)
        if frames:
            if len(frames) > 1:
                raise AssertionError(f"unexpected extra frames in single test read: {len(frames)}")
            return frames[0]


def _recv_frames(sock: socket.socket, dec: ul.FrameDecoder, count: int, timeout: float = 2.0) -> list[tuple[int, int, object]]:
    out: list[tuple[int, int, object]] = []
    deadline = time.monotonic() + timeout
    while len(out) < count:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError(f"got {len(out)}/{count} frames")
        sock.settimeout(rem)
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("peer closed")
        out.extend(dec.feed(chunk))
    return out


def _handshake(sock: socket.socket, *, key: bytes = b"") -> tuple[ul.FrameDecoder, bool]:
    dec = ul.FrameDecoder()
    cnonce = secrets.token_bytes(ul.NONCE_LEN)
    sock.sendall(ul.encode_frame(ul.HELLO, 0, [ul.VERSION, "test-client", cnonce, 0]))
    ftype, _seq, body = _recv_frame(sock, dec)
    assert ftype == ul.WELCOME, f"expected WELCOME, got {ftype}: {body}"
    ver, _sname, snonce, need_auth, sproof = body
    assert ver == ul.VERSION
    proof = None
    if key:
        assert sproof == ul.server_proof(key, cnonce, snonce)
        proof = ul.client_proof(key, cnonce, snonce)
    else:
        assert not need_auth
    sock.sendall(ul.encode_frame(ul.AUTH, 0, [proof]))
    ftype, _seq, body = _recv_frame(sock, dec)
    assert ftype == ul.READY, f"expected READY, got {ftype}: {body}"
    return dec, bool(proof)


class TestUnihomeLinkCodec(unittest.TestCase):
    def test_value_roundtrip_and_limits(self) -> None:
        sample = {
            "none": None,
            "bools": [True, False],
            "ints": [0, 1, 63, 64, -1, -123456789, (1 << 62) - 1],
            "float": 23.5,
            "str": "客厅灯",
            "bytes": b"\x00\x01\xff",
        }
        raw = ul.encode_value(sample)
        self.assertEqual(ul.decode_value(raw), sample)
        with self.assertRaises(ul.CodecError):
            ul.decode_value(raw + b"\x00")
        with self.assertRaises(ul.CodecError):
            ul.decode_value(b"\x3f")  # unknown tag

    def test_dec_rejects_out_of_range_signed_int64(self) -> None:
        self.assertEqual(ul.decode_value(ul.encode_value((1 << 63) - 1)), (1 << 63) - 1)
        self.assertEqual(ul.decode_value(ul.encode_value(-(1 << 63))), -(1 << 63))
        for bad in (1 << 63, -(1 << 63) - 1):
            raw = bytes([ul.T_INT]) + ul.enc_uvarint(ul._zz(bad))
            with self.subTest(bad=bad):
                with self.assertRaises(ul.CodecError):
                    ul.decode_value(raw)

    def test_frame_decoder_streaming(self) -> None:
        f1 = ul.encode_frame(ul.PING, 7)
        f2 = ul.encode_frame(ul.PROPS, 0, [[0, 2, 1, True]])
        dec = ul.FrameDecoder()
        got: list[tuple[int, int, object]] = []
        for b in f1 + f2:
            got.extend(dec.feed(bytes([b])))
        self.assertEqual(got, [(ul.PING, 7, None), (ul.PROPS, 0, [[0, 2, 1, True]])])

    def test_frame_decoder_multiframe_bytes_bytearray_and_shrink_4k(self) -> None:
        f1 = ul.encode_frame(ul.PROPS, 1, {"s": "hello", "b": b"\xaa\xbb", "n": 42})
        f2 = ul.encode_frame(ul.PING, 200)
        f3 = ul.encode_frame(ul.PONG, 201)
        stream = f1 + f2 + f3

        # Split across bytes and bytearray boundaries so both buffered and unbuffered paths decode
        dec = ul.FrameDecoder()
        got = dec.feed(stream[:5])
        self.assertEqual(got, [])
        got.extend(dec.feed(bytearray(stream[5:len(f1) + 1])))
        got.extend(dec.feed(stream[len(f1) + 1:]))
        self.assertEqual(
            got,
            [
                (ul.PROPS, 1, {"s": "hello", "b": b"\xaa\xbb", "n": 42}),
                (ul.PING, 200, None),
                (ul.PONG, 201, None),
            ],
        )
        self.assertIs(type(got[0][2]["b"]), bytes)

        # >4096 B drained buffer shrinks back to fresh empty bytearray
        big = ul.encode_frame(ul.PROPS, 9, {"blob": "x" * 5000})
        self.assertGreater(len(big), 4096)
        dec2 = ul.FrameDecoder()
        self.assertEqual(dec2.feed(big[:2000]), [])
        old_buf = dec2._buf
        res = dec2.feed(big[2000:])
        self.assertEqual(res, [(ul.PROPS, 9, {"blob": "x" * 5000})])
        self.assertEqual(len(dec2._buf), 0)
        self.assertIsNot(dec2._buf, old_buf)
        self.assertLessEqual(dec2._buf.__sizeof__(), 4096)

    def test_encode_decode_bool_int_subclass_str_dict_roundtrip(self) -> None:
        class _SubInt(int):
            pass

        class _SubStr(str):
            pass

        class _SubDict(dict):
            pass

        payload = _SubDict(
            {
                "b_true": True,
                "b_false": False,
                "fix_int": 17,
                "neg_int": -999999,
                "sub_int": _SubInt(12345),
                "sub_bool_int_zero": _SubInt(0),
                "sub_bool_int_one": _SubInt(1),
                _SubStr("sub_key"): _SubStr("值"),
                "buf": bytearray(b"xyz"),
            }
        )
        raw = ul.encode_value(payload)
        decoded = ul.decode_value(raw)
        self.assertEqual(
            decoded,
            {
                "b_true": True,
                "b_false": False,
                "fix_int": 17,
                "neg_int": -999999,
                "sub_int": 12345,
                "sub_bool_int_zero": 0,
                "sub_bool_int_one": 1,
                "sub_key": "值",
                "buf": b"xyz",
            },
        )
        self.assertIs(decoded["b_true"], True)
        self.assertIs(decoded["b_false"], False)
        self.assertIs(type(decoded["sub_bool_int_zero"]), int)
        self.assertIs(type(decoded["sub_bool_int_one"]), int)
        self.assertIs(type(decoded["buf"]), bytes)

        # dec_uvarint and decode_frame_inner honor explicit limit
        with self.assertRaises(ul.CodecError):
            ul.dec_uvarint(b"\x80\x01", 0, 1)
        frame = ul.encode_frame(ul.PROPS, 150, [1, "ok"])
        n, hdr_len = ul.dec_uvarint(frame, 0)
        self.assertEqual(
            ul.decode_frame_inner(b"xx" + frame[hdr_len:] + b"yy", 2, 2 + n),
            (ul.PROPS, 150, [1, "ok"]),
        )

    def test_frame_decoder_rejects_10_byte_all_continuation_varint(self) -> None:
        with self.assertRaises(ul.CodecError):
            ul.FrameDecoder().feed(b"\x80" * 10)

        dec = ul.FrameDecoder()
        self.assertEqual(dec.feed(b"\x80" * 9), [])
        with self.assertRaises(ul.CodecError):
            dec.feed(b"\x80")

        dec2 = ul.FrameDecoder()
        self.assertEqual(dec2.feed(b"\x80" * 9), [])
        with self.assertRaises(ul.CodecError):
            dec2.feed(b"\x01")

    def test_dec_uvarint_rejects_u64_overflow(self) -> None:
        self.assertEqual(ul.dec_uvarint(b"\xff" * 9 + b"\x01", 0), ((1 << 64) - 1, 10))
        for bad in (b"\x80" * 9 + b"\x02", b"\xff" * 9 + b"\x02", b"\x80" * 10):
            with self.assertRaisesRegex(ul.CodecError, "varint overflow"):
                ul.dec_uvarint(bad, 0)
        with self.assertRaisesRegex(ul.CodecError, "varint overflow"):
            ul.decode_frame_inner(b"\x05" + b"\x80" * 9 + b"\x02")


class TestUnihomeLinkConfig(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="xh_link_cfg_")
        self.cfg_file = Path(self._tmp.name) / "unihome-link.json"
        self._env = mock.patch.dict(
            os.environ,
            {
                "XH_UNIHOME_LINK_CONFIG_PATH": str(self.cfg_file),
                "XH_OFFLINE": "1",
            },
        )
        self._env.start()
        ul.close()

    def tearDown(self) -> None:
        ul.close()
        self._env.stop()
        self._tmp.cleanup()

    def test_config_0600_key_redaction_and_validation(self) -> None:
        st = ul.save_config({"enabled": True, "host": "127.0.0.1", "tcp_port": 18089, "key": "secret-lan-key"})
        self.assertTrue(st["has_key"])
        self.assertNotIn("key", st)
        self.assertFalse(st["status"]["running"])  # XH_OFFLINE=1 blocks start
        mode = stat.S_IMODE(self.cfg_file.stat().st_mode)
        self.assertEqual(mode, 0o600)

        # Empty key keeps stored key; clear_key clears it
        st2 = ul.save_config({"key": ""})
        self.assertTrue(st2["has_key"])
        st3 = ul.save_config({"clear_key": True})
        self.assertFalse(st3["has_key"])

        for bad in (
            {"host": "-bad-host"},
            {"host": 123},
            {"tcp_port": 70000},
            {"tcp_port": True},
            {"socket_path": "relative/path.sock"},
            {"socket_path": 123},
            {"enabled": "maybe"},
            {"clear_key": "maybe"},
            {"enabled": True, "host": "", "tcp_port": 0, "socket_path": ""},
        ):
            with self.assertRaises(ValueError):
                ul.save_config(bad)

    def test_socket_path_rejects_parent_traversal_and_root_only(self) -> None:
        for bad_sock in ("../link.sock", "/tmp/../link.sock", "///"):
            with self.subTest(socket_path=bad_sock):
                with self.assertRaises(ValueError):
                    ul.save_config({"socket_path": bad_sock})

        self.cfg_file.write_text(
            json.dumps({"enabled": False, "socket_path": "/tmp/../evil.sock"}),
            encoding="utf-8",
        )
        loaded = ul.load_raw_config()
        self.assertEqual(loaded["socket_path"], "")

    def test_clear_key_false_and_ctrl_only_key_preserve_secret(self) -> None:
        ul.save_config({"enabled": False, "key": "keep-me-123"})
        st1 = ul.save_config({"clear_key": "false"})
        self.assertTrue(st1["has_key"])
        # X-05: control characters in keys are rejected instead of silently stripped
        with self.assertRaisesRegex(ValueError, "control"):
            ul.save_config({"key": "\r\n\t"})
        with self.assertRaisesRegex(ValueError, "control"):
            ul.save_config({"key": "abc\x00def"})
        raw = json.loads(self.cfg_file.read_text(encoding="utf-8"))
        self.assertEqual(raw["key"], "keep-me-123")

    def test_link06_require_auth_on_unix_without_key_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "require_auth_on_unix"):
            ul.save_config({"enabled": True, "require_auth_on_unix": True, "key": ""})
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": True,
            "server_name": "xh-noauth",
        })
        with mock.patch.dict(os.environ, {"XH_OFFLINE": "", "XH_UNIHOME_LINK_OFFLINE": ""}):
            self.assertFalse(srv.start())
        self.assertIn("require_auth_on_unix", srv.public_state()["status"]["error"])

    def test_link07_surrogate_rejected_and_save_config_thread_safe(self) -> None:
        with self.assertRaisesRegex(ValueError, "surrogate"):
            ul._clean_text("bad\ud800text")
        for bad in (
            {"server_name": "xh\ud800"},
            {"host": "bad\ud800"},
            {"socket_path": "/tmp/bad\ud800.sock"},
            {"key": "sec\ud800ret"},
        ):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "surrogate"):
                ul.save_config(bad)

        # LINK-11: concurrent save_config() produces valid JSON without losing updates
        errors: list[BaseException] = []

        def _writer(idx: int) -> None:
            try:
                ul.save_config({"enabled": False, "server_name": f"hub-{idx}"})
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_writer, args=(i,)) for i in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5.0)
        self.assertEqual(errors, [])
        raw = json.loads(self.cfg_file.read_text(encoding="utf-8"))
        self.assertTrue(raw["server_name"].startswith("hub-"))

    def test_non_loopback_tcp_requires_non_empty_key(self) -> None:
        for bad_host in ("0.0.0.0", "[::]", "192.168.1.10", "hub.local"):
            with self.subTest(host=bad_host), self.assertRaisesRegex(ValueError, "key"):
                ul.save_config({"enabled": True, "host": bad_host, "tcp_port": 18089, "key": ""})

        # Non-loopback with non-empty key succeeds, and clear_key is refused while active
        st = ul.save_config({"enabled": True, "host": "0.0.0.0", "tcp_port": 18089, "key": "lan-secret"})
        self.assertTrue(st["has_key"])
        with self.assertRaisesRegex(ValueError, "key"):
            ul.save_config({"clear_key": True})
        raw = json.loads(self.cfg_file.read_text(encoding="utf-8"))
        self.assertEqual(raw["key"], "lan-secret")

        # Loopback hosts and TCP-disabled unix-only configs remain allowed without key
        for ok_host in ("127.0.0.1", "[::1]", "localhost"):
            with self.subTest(loopback_host=ok_host):
                st_ok = ul.save_config(
                    {"enabled": True, "host": ok_host, "tcp_port": 18089, "clear_key": True}
                )
                self.assertFalse(st_ok["has_key"])

        st_unix = ul.save_config(
            {
                "enabled": True,
                "host": "0.0.0.0",
                "tcp_port": 0,
                "socket_path": "/tmp/xiaomihub/test-link.sock",
                "clear_key": True,
            }
        )
        self.assertFalse(st_unix["has_key"])


class TestUnihomeLinkServer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="xh_link_srv_")
        self._env = mock.patch.dict(
            os.environ,
            {
                "XH_OFFLINE": "",
                "XH_UNIHOME_LINK_OFFLINE": "",
                "XH_DEVINFO_DB_PATH": "",
                "XH_DATA_DIR": self._tmp.name,
            },
        )
        self._env.start()
        with ul.ha_mqtt._DEVINFO_CACHE_LOCK:
            ul.ha_mqtt._DEVINFO_CACHE_KEY = None
            ul.ha_mqtt._DEVINFO_CACHE_DATA = {}
            ul.ha_mqtt._DEVINFO_LAST_STAT_AT = 0.0
        self._logs = mock.patch.object(ul, "_link_log", lambda _m: None)
        self._logs.start()

    def tearDown(self) -> None:
        self._logs.stop()
        self._env.stop()
        self._tmp.cleanup()

    def test_disabled_spawns_zero_threads(self) -> None:
        before = threading.active_count()
        srv = ul.UniHomeLinkServer({"enabled": False, "host": "127.0.0.1", "tcp_port": 0, "socket_path": "", "key": "", "require_auth_on_unix": False, "server_name": "xh-test"})
        self.assertFalse(srv.start())
        self.assertEqual(srv.bound_tcp_port, 0)
        self.assertEqual(threading.active_count(), before)

    def test_plaintext_tcp_push_get_set_action(self) -> None:
        cmds: list[dict] = []
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-test",
        })
        srv.set_mesh_command_handler(lambda rpc: (cmds.append(rpc), True)[1])
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())
        port = srv.bound_tcp_port
        self.assertGreater(port, 0)

        # Seed one BLE sensor (read-only) and one Mesh light (writable)
        srv.publish_mibeacon(did="ble.1001", pdid=1371, rssi=-58, objs=[(0x100D, struct.pack("<hH", 246, 512)), (0x1019, b"\x00")])
        srv.publish_mesh_props(did="200000101", pdid=6657, rssi=-49, props=[{"siid": 2, "piid": 1, "value": False}])

        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            dec, authed = _handshake(s)
            self.assertFalse(authed)

            # PING / PONG
            s.sendall(ul.encode_frame(ul.PING, 1))
            self.assertEqual(_recv_frame(s, dec), (ul.PONG, 1, None))

            # SUB snapshot
            s.sendall(ul.encode_frame(ul.SUB, 2, None))
            ftype, seq, snap = _recv_frame(s, dec)
            self.assertEqual((ftype, seq), (ul.RESULT, 2))
            self.assertTrue(snap["bridge_online"])
            dids = {rec[1]: rec for rec in snap["devices"]}
            self.assertIn("ble.1001", dids)
            self.assertIn("200000101", dids)
            ble_ref = dids["ble.1001"][0]
            mesh_ref = dids["200000101"][0]

            # GET decoded MiBeacon siid=90 props + Mesh prop + unknown
            s.sendall(ul.encode_frame(ul.GET, 3, [
                [ble_ref, 90, 1],   # temperature
                [ble_ref, 90, 2],   # humidity
                [ble_ref, 90, 5],   # opening -> True
                [ble_ref, 90, 11],  # rssi
                [mesh_ref, 2, 1],
                ["no.such.did", 2, 1],
            ]))
            ftype, seq, res = _recv_frame(s, dec)
            self.assertEqual((ftype, seq), (ul.RESULT, 3))
            self.assertEqual(res, [
                [24.6, 0],
                [51.2, 0],
                [True, 0],
                [-58, 0],
                [False, 0],
                [None, ul.ERR_NOT_FOUND],
            ])

            # SET writable mesh device + read-only BLE device + unknown
            s.sendall(ul.encode_frame(ul.SET, 4, [
                [mesh_ref, 2, 1, True],
                [ble_ref, 90, 1, 20.0],
                ["missing", 2, 1, True],
            ]))
            got = _recv_frames(s, dec, 2)
            by_type = {f[0]: f for f in got}
            self.assertEqual(by_type[ul.RESULT], (ul.RESULT, 4, [0, ul.ERR_READONLY, ul.ERR_NOT_FOUND]))
            self.assertEqual(by_type[ul.PROPS], (ul.PROPS, 0, [[mesh_ref, 2, 1, True]]))
            self.assertEqual(len(cmds), 1)
            self.assertEqual(cmds[0]["method"], "set_properties")
            self.assertEqual(cmds[0]["params"][0]["did"], "200000101")

            # ACTION on mesh device
            s.sendall(ul.encode_frame(ul.ACTION, 5, [mesh_ref, 2, 1, [1]]))
            ftype, seq, res = _recv_frame(s, dec)
            self.assertEqual((ftype, seq, res), (ul.RESULT, 5, {"code": 0, "out": []}))
            self.assertEqual(cmds[-1]["method"], "action")

            # Live push of new mesh props + event
            srv.publish_mesh_props(
                did="200000101",
                pdid=6657,
                rssi=-47,
                props=[{"siid": 2, "piid": 2, "value": 80}],
                events=[{"siid": 3, "eiid": 1, "arguments": [{"piid": 1, "value": 1}]}],
            )
            pushed = _recv_frames(s, dec, 2)
            self.assertEqual(pushed[0][0], ul.PROPS)
            self.assertIn([mesh_ref, 2, 2, 80], pushed[0][2])
            self.assertEqual(pushed[1], (ul.EVENT, 0, [mesh_ref, 3, 1, [{"piid": 1, "value": 1}]]))

            # Unknown request type returns E_UNKNOWN_TYPE and keeps stream open
            s.sendall(ul.encode_frame(0x70, 6, None))
            ftype, seq, err = _recv_frame(s, dec)
            self.assertEqual((ftype, seq, err[0]), (ul.ERROR, 6, ul.E_UNKNOWN_TYPE))
            s.sendall(ul.encode_frame(ul.BYE, 0))

    def test_mesh_writable_toggle_updates_devices_and_rejects_writes(self) -> None:
        cmds: list[dict] = []
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-test",
        })
        srv.set_mesh_command_handler(lambda rpc: (cmds.append(rpc), True)[1])
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())
        srv.register_mesh_devices([("200000101", 6657)])

        with socket.create_connection(("127.0.0.1", srv.bound_tcp_port), timeout=2.0) as s:
            dec, _ = _handshake(s)
            s.sendall(ul.encode_frame(ul.SUB, 1, None))
            _, _, snap = _recv_frame(s, dec)
            ref = snap["devices"][0][0]
            self.assertTrue(snap["devices"][0][6]["writable"])

            srv.set_mesh_writable(False)
            ftype, _, devs = _recv_frame(s, dec)
            self.assertEqual(ftype, ul.DEVICES)
            self.assertFalse(devs[0][6]["writable"])

            s.sendall(ul.encode_frame(ul.SET, 2, [[ref, 2, 1, True]]))
            self.assertEqual(_recv_frame(s, dec), (ul.RESULT, 2, [ul.ERR_READONLY]))
            self.assertEqual(cmds, [])

            srv.set_mesh_writable(True)
            ftype, _, devs2 = _recv_frame(s, dec)
            self.assertEqual(ftype, ul.DEVICES)
            self.assertTrue(devs2[0][6]["writable"])

            s.sendall(ul.encode_frame(ul.SET, 3, [[ref, 2, 1, True]]))
            got = _recv_frames(s, dec, 2)
            self.assertEqual({f[0]: f for f in got}[ul.RESULT], (ul.RESULT, 3, [0]))
            self.assertEqual(len(cmds), 1)

            srv.register_ble_device(did="ble.keep", pdid=1371, rssi=-55)
            ftype, _, kept = _recv_frame(s, dec)
            self.assertEqual(ftype, ul.DEVICES)
            self.assertEqual(srv.clear_mesh_devices(), 1)
            ftype2, _, devs3 = _recv_frame(s, dec)
            self.assertEqual(ftype2, ul.DEVICES)
            self.assertEqual([d[1] for d in devs3], ["ble.keep"])
            s.sendall(ul.encode_frame(ul.BYE, 0))

    def test_hmac_auth_tcp_and_unix_socket(self) -> None:
        sock_path = str(Path(self._tmp.name) / "sub" / "link.sock")
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": sock_path,
            "key": "shared-secret-key",
            "require_auth_on_unix": False,
            "server_name": "xh-auth",
        })
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())
        port = srv.bound_tcp_port
        self.assertEqual(srv.bound_unix_path, sock_path)
        self.assertTrue(stat.S_ISSOCK(os.stat(sock_path).st_mode))

        # TCP with valid key succeeds
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            _dec, authed = _handshake(s, key=b"shared-secret-key")
            self.assertTrue(authed)

        # TCP with wrong key rejected with E_AUTH
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            dec = ul.FrameDecoder()
            cnonce = secrets.token_bytes(ul.NONCE_LEN)
            s.sendall(ul.encode_frame(ul.HELLO, 0, [ul.VERSION, "bad", cnonce, 0]))
            ftype, _seq, body = _recv_frame(s, dec)
            self.assertEqual(ftype, ul.WELCOME)
            self.assertTrue(body[3])  # auth_required on TCP
            s.sendall(ul.encode_frame(ul.AUTH, 0, [b"\x00" * 32]))
            ftype, _seq, err = _recv_frame(s, dec)
            self.assertEqual((ftype, err[0]), (ul.ERROR, ul.E_AUTH))

        # Unix socket allows keyless local peer when require_auth_on_unix=False
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as us:
            us.settimeout(2.0)
            us.connect(sock_path)
            _dec, authed = _handshake(us, key=b"")
            self.assertFalse(authed)

        srv.stop()
        self.assertFalse(os.path.exists(sock_path))

    def test_devinfo_db_enriches_names_preseeds_ble_and_refuses_symlink(self) -> None:
        db_path = Path(self._tmp.name) / "devInfo.db"
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                "CREATE TABLE device_v4("
                "did TEXT NOT NULL PRIMARY KEY, dev_name TEXT, room_name TEXT, "
                "model TEXT, pdid TEXT, urn TEXT, connect_type TEXT, online TEXT)"
            )
            conn.executemany(
                "INSERT INTO device_v4 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        '"blt.3.night1"',
                        '"走廊夜灯"',
                        '"走廊"',
                        '"yeelink.light.nl1"',
                        '"2038"',
                        '"urn:miot-spec-v2:device:night-light:0000A0AB:yeelink-nl1:1"',
                        "6",
                        "true",
                    ),
                    (
                        '"blt.3.sleep1"',
                        '"儿童房温湿度计"',
                        '"儿童房"',
                        '"miaomiaoce.sensor_ht.t2"',
                        '"1371"',
                        '"urn:miot-spec-v2:device:temperature-humidity-sensor:0000A00A:miaomiaoce-t2:1"',
                        "6",
                        "false",
                    ),
                    (
                        '"200000202"',
                        '"餐厅灯带"',
                        '"餐厅"',
                        '"linju.switch.sw0a01"',
                        '"12261"',
                        '"urn:miot-spec-v2:device:switch:0000A003:linju-sw0a01:1"',
                        "16",
                        "true",
                    ),
                    (
                        '"300000303"',
                        '"客厅空调"',
                        '"客厅"',
                        '"xiaomi.aircondition.mc1"',
                        '"999"',
                        '"urn:miot-spec-v2:device:air-conditioner:0000A004:xiaomi-mc1:1"',
                        "8",
                        "true",
                    ),
                ],
            )
            conn.commit()
        finally:
            conn.close()

        # Symlinked devInfo.db must be refused
        sym_path = Path(self._tmp.name) / "link.db"
        os.symlink(db_path, sym_path)
        self.assertEqual(ul.ha_mqtt.load_devinfo_catalog(sym_path), (None, {}))

        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-devinfo",
            "devinfo_db": str(db_path),
        })
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())
        port = srv.bound_tcp_port

        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            dec, _ = _handshake(s)
            s.sendall(ul.encode_frame(ul.SUB, 1, None))
            ftype, seq, snap = _recv_frame(s, dec)
            self.assertEqual((ftype, seq), (ul.RESULT, 1))
            dids = {rec[1]: rec for rec in snap["devices"]}
            # Standard BLE devices pre-seeded; Mesh/Wi-Fi are not pre-seeded
            self.assertEqual(set(dids), {"blt.3.night1", "blt.3.sleep1"})
            self.assertEqual(dids["blt.3.night1"][2:6], ["yeelink.light.nl1", "走廊夜灯", "ble", True])
            self.assertEqual(dids["blt.3.night1"][6]["room"], "走廊")
            self.assertIn("yeelink-nl1", dids["blt.3.night1"][6]["urn"])
            self.assertEqual(dids["blt.3.sleep1"][2:6], ["miaomiaoce.sensor_ht.t2", "儿童房温湿度计", "ble", False])

            # Live beacon flips pre-seeded offline BLE device online and keeps real name
            sleep_ref = dids["blt.3.sleep1"][0]
            srv.publish_mibeacon(did="blt.3.sleep1", pdid=1371, rssi=-55, objs=[(0x100A, b"\x5a")])
            pushed = _recv_frames(s, dec, 2)
            self.assertEqual(pushed[0], (ul.AVAIL, 0, [[sleep_ref, True]]))
            self.assertEqual(pushed[1][0], ul.PROPS)

            # Mapped Mesh device gets enriched with real Chinese name/model/room/urn
            srv.publish_mesh_props(did="200000202", pdid=12261, rssi=-48, props=[{"siid": 2, "piid": 1, "value": True}])
            pushed2 = _recv_frames(s, dec, 2)
            self.assertEqual(pushed2[0][0], ul.DEVICES)
            mesh_dids = {rec[1]: rec for rec in pushed2[0][2]}
            self.assertIn("200000202", mesh_dids)
            self.assertEqual(mesh_dids["200000202"][2:6], ["linju.switch.sw0a01", "餐厅灯带", "mesh", True])
            self.assertEqual(mesh_dids["200000202"][6]["room"], "餐厅")
            self.assertIn("linju-sw0a01", mesh_dids["200000202"][6]["urn"])

    def test_stop_sends_bye_to_ready_clients(self) -> None:
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-bye",
        })
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())
        port = srv.bound_tcp_port
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            dec, _ = _handshake(s)
            srv.stop()
            ftype, seq, _body = _recv_frame(s, dec)
            self.assertEqual((ftype, seq), (ul.BYE, 0))

    def test_register_mesh_device_and_batch_register_mesh_devices(self) -> None:
        db_path = Path(self._tmp.name) / "devInfo_mesh.db"
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                "CREATE TABLE device_v4("
                "did TEXT NOT NULL PRIMARY KEY, dev_name TEXT, room_name TEXT, "
                "model TEXT, pdid TEXT, urn TEXT, connect_type TEXT, online TEXT)"
            )
            rows = [
                (
                    '"blt.3.bleonly"',
                    '"门窗传感器"',
                    '"玄关"',
                    '"isa.magnet.dw2hl"',
                    '"2443"',
                    '"urn:miot-spec-v2:device:magnet-sensor:0000A016:isa-dw2hl:1"',
                    "6",
                    "true",
                ),
                (
                    '"200001001"',
                    '"主卧筒灯"',
                    '"主卧"',
                    '"yeelink.light.ml2"',
                    '"3169"',
                    '"urn:miot-spec-v2:device:light:0000A001:yeelink-ml2:1"',
                    "16",
                    "false",
                ),
                (
                    '"200001002"',
                    '"书房开关"',
                    '"书房"',
                    '"linju.switch.sw0a01"',
                    '"12261"',
                    '"urn:miot-spec-v2:device:switch:0000A003:linju-sw0a01:1"',
                    "16",
                    "true",
                ),
            ]
            conn.executemany("INSERT INTO device_v4 VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)
            conn.commit()
        finally:
            conn.close()

        cmds: list[dict] = []
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-mesh-batch",
            "devinfo_db": str(db_path),
        })
        srv.set_mesh_command_handler(lambda rpc: (cmds.append(rpc), True)[1])
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())
        port = srv.bound_tcp_port

        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            dec, _ = _handshake(s)
            s.sendall(ul.encode_frame(ul.SUB, 1, None))
            ftype, seq, snap = _recv_frame(s, dec)
            self.assertEqual((ftype, seq), (ul.RESULT, 1))
            # Only connect_type == 6 is pre-seeded by _sync_devinfo_locked
            self.assertEqual({rec[1] for rec in snap["devices"]}, {"blt.3.bleonly"})

            # 1) Single register_mesh_device enriches from devInfo.db (ignoring devInfo offline=false)
            srv.register_mesh_device(did="200001001", pdid=3169, rssi=-62)
            ftype, seq, devs_body = _recv_frame(s, dec)
            self.assertEqual((ftype, seq), (ul.DEVICES, 0))
            by_did = {rec[1]: rec for rec in devs_body}
            self.assertIn("200001001", by_did)
            rec1 = by_did["200001001"]
            self.assertEqual(rec1[2:6], ["yeelink.light.ml2", "主卧筒灯", "mesh", True])
            self.assertTrue(rec1[6]["writable"])
            self.assertEqual(rec1[6]["room"], "主卧")
            self.assertIn("yeelink-ml2", rec1[6]["urn"])

            # Immediate SET command routes to _mesh_cmd_handler before any publish_mesh_props
            mesh1_ref = rec1[0]
            s.sendall(ul.encode_frame(ul.SET, 2, [[mesh1_ref, 2, 1, True]]))
            got_set1 = _recv_frames(s, dec, 2)
            by_t1 = {f[0]: f for f in got_set1}
            self.assertEqual(by_t1[ul.RESULT], (ul.RESULT, 2, [0]))
            self.assertEqual(by_t1[ul.PROPS], (ul.PROPS, 0, [[mesh1_ref, 2, 1, True]]))
            self.assertEqual(len(cmds), 1)
            self.assertEqual(cmds[0]["method"], "set_properties")
            self.assertEqual(cmds[0]["params"], [{"did": "200001001", "siid": 2, "piid": 1, "value": True}])

            # 2) Batch register_mesh_devices: 34 total Mesh devices (1 already registered + 33 new + empties)
            tx_before = srv.public_state()["status"]["frames_tx"]
            batch = [("", 999), ("   ", 0), ("200001001", 3169), ("200001002", 12261)] + [
                (f"200001{idx:03d}", 6657 if idx % 2 else 0) for idx in range(3, 35)
            ]
            registered_n = srv.register_mesh_devices(batch)
            self.assertEqual(registered_n, 33)
            tx_after = srv.public_state()["status"]["frames_tx"]
            # Exactly ONE broadcast frame (DEVICES) emitted for the entire 33-new-device batch!
            self.assertEqual(tx_after - tx_before, 1)

            ftype, seq, batch_devs = _recv_frame(s, dec)
            self.assertEqual((ftype, seq), (ul.DEVICES, 0))
            all_by_did = {rec[1]: rec for rec in batch_devs}
            self.assertEqual(len(all_by_did), 35)  # 1 BLE + 34 Mesh

            rec2 = all_by_did["200001002"]
            self.assertEqual(rec2[2:6], ["linju.switch.sw0a01", "书房开关", "mesh", True])
            self.assertTrue(rec2[6]["writable"])
            self.assertEqual(rec2[6]["room"], "书房")
            self.assertIn("linju-sw0a01", rec2[6]["urn"])

            # Uncataloged Mesh entries get clean placeholders and writable=True
            self.assertEqual(all_by_did["200001003"][2:6], ["miot.mesh.6657", "Mesh 6657", "mesh", True])
            self.assertTrue(all_by_did["200001003"][6]["writable"])
            self.assertEqual(all_by_did["200001004"][2:6], ["miot.mesh", "Mesh Device", "mesh", True])
            self.assertTrue(all_by_did["200001004"][6]["writable"])

            # Idempotent re-run emits ZERO frames and returns 0
            self.assertEqual(srv.register_mesh_devices(batch), 0)
            self.assertEqual(srv.public_state()["status"]["frames_tx"], tx_after)

            # Immediate SET on batch-registered Mesh devices routes straight to _mesh_cmd_handler
            mesh2_ref = rec2[0]
            s.sendall(ul.encode_frame(ul.SET, 3, [[mesh2_ref, 2, 1, False], ["200001034", 2, 1, True]]))
            got_set2 = _recv_frames(s, dec, 2)
            by_t2 = {f[0]: f for f in got_set2}
            self.assertEqual(by_t2[ul.RESULT], (ul.RESULT, 3, [0, 0]))
            self.assertEqual(len(cmds), 3)
            self.assertEqual(cmds[1]["params"], [{"did": "200001002", "siid": 2, "piid": 1, "value": False}])
            self.assertEqual(cmds[2]["params"], [{"did": "200001034", "siid": 2, "piid": 1, "value": True}])

            # Flipping two offline Mesh devices online in one batch emits a SINGLE AVAIL frame
            with srv._lock:
                srv._devices["200001002"].online = False
                srv._devices["200001003"].online = False
            tx_pre_avail = srv.public_state()["status"]["frames_tx"]
            self.assertEqual(
                srv.register_mesh_devices([("200001002", 12261), ("200001003", 6657)]),
                2,
            )
            self.assertEqual(srv.public_state()["status"]["frames_tx"] - tx_pre_avail, 1)
            ftype, seq, avail_body = _recv_frame(s, dec)
            self.assertEqual(
                (ftype, seq, avail_body),
                (ul.AVAIL, 0, [[mesh2_ref, True], [all_by_did["200001003"][0], True]]),
            )

        # Offline env blocks registration cleanly
        with mock.patch.dict(os.environ, {"XH_OFFLINE": "1"}):
            self.assertEqual(srv.register_mesh_devices([("200009999", 3169)]), 0)

    def test_register_ble_device_before_start_and_nonfinite_set_and_isolation(self) -> None:
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-test",
        })
        # Before start(): _devinfo_last_check == 0.0 must not call removed _sync_devinfo_locked
        srv.register_ble_device(did="blt.3.prestart", pdid=2038, rssi=-60)
        srv.register_mesh_device(did="200009001", pdid=3169, rssi=-61)
        srv.set_mesh_writable(True)
        srv.set_mesh_command_handler(lambda rpc: True)
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())
        port = srv.bound_tcp_port

        with (
            socket.create_connection(("127.0.0.1", port), timeout=2.0) as s1,
            socket.create_connection(("127.0.0.1", port), timeout=2.0) as s2,
        ):
            dec1, _ = _handshake(s1)
            dec2, _ = _handshake(s2)

            # Non-finite float in SET returns ERR_UNREADABLE
            s1.sendall(
                ul.encode_frame(
                    ul.SET,
                    11,
                    [["200009001", 2, 2, float("nan")], ["200009001", 2, 2, float("inf")]],
                )
            )
            ftype, seq, codes = _recv_frame(s1, dec1)
            self.assertEqual((ftype, seq, codes), (ul.RESULT, 11, [ul.ERR_UNREADABLE, ul.ERR_UNREADABLE]))

            # CodecError inside _handle_frame drops only s1 while s2 keeps serving
            with mock.patch.object(srv, "_handle_set", side_effect=ul.CodecError("bad codec payload")):
                s1.sendall(ul.encode_frame(ul.SET, 12, [["200009001", 2, 1, True]]))
                ftype, seq, err_body = _recv_frame(s1, dec1)
                self.assertEqual(ftype, ul.ERROR)
                self.assertEqual(err_body[0], ul.E_BAD_REQUEST)

            s2.sendall(ul.encode_frame(ul.PING, 99))
            self.assertEqual(_recv_frame(s2, dec2), (ul.PONG, 99, None))

    def test_handshake_timeout_drops_idle_unauthenticated_client(self) -> None:
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-test",
        })
        self.addCleanup(srv.stop)
        with mock.patch.object(ul, "_HANDSHAKE_TIMEOUT_S", 0.15):
            self.assertTrue(srv.start())
            port = srv.bound_tcp_port
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as idle:
                idle.settimeout(2.0)
                deadline = time.monotonic() + 1.5
                closed = False
                while time.monotonic() < deadline:
                    chunk = idle.recv(64)
                    if not chunk:
                        closed = True
                        break
                self.assertTrue(closed, "idle unauthenticated client was not dropped after handshake timeout")
            self.assertEqual(srv.public_state()["status"]["error"], "")

    def test_broadcast_devices_locked_no_recursion_when_subscribed(self) -> None:
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-test",
        })
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())
        srv.register_mesh_device(did="200009002", pdid=3169, rssi=-55)
        with srv._lock:
            srv._subscribed_count = 0
            self.assertFalse(srv._broadcast_devices_locked())
            srv._subscribed_count = 1
            outbox_before = len(srv._outbox)
            self.assertTrue(srv._broadcast_devices_locked())
            self.assertEqual(len(srv._outbox), outbox_before + 1)
            dec = ul.FrameDecoder()
            frames = dec.feed(srv._outbox[-1])
            self.assertEqual(len(frames), 1)
            self.assertEqual(frames[0][0], ul.DEVICES)
            self.assertEqual({rec[1] for rec in frames[0][2]}, {"200009002"})

    def test_mesh_cmd_handler_exception_returns_error_without_dropping_client(self) -> None:
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-test",
        })
        srv.register_mesh_device(did="200009003", pdid=3169, rssi=-52)
        srv.set_mesh_writable(True)

        def _boom(_rpc: dict) -> bool:
            raise RuntimeError("handler exploded")

        srv.set_mesh_command_handler(_boom)
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())
        with socket.create_connection(("127.0.0.1", srv.bound_tcp_port), timeout=2.0) as s:
            dec, _ = _handshake(s)
            s.sendall(ul.encode_frame(ul.SET, 21, [["200009003", 2, 1, True]]))
            self.assertEqual(_recv_frame(s, dec), (ul.RESULT, 21, [-1]))
            s.sendall(ul.encode_frame(ul.ACTION, 22, ["200009003", 2, 1, []]))
            ftype, seq, err_body = _recv_frame(s, dec)
            self.assertEqual(ftype, ul.ERROR)
            self.assertEqual(seq, 22)
            self.assertEqual(err_body[1], "mesh command failed")
            s.sendall(ul.encode_frame(ul.PING, 23))
            self.assertEqual(_recv_frame(s, dec), (ul.PONG, 23, None))

    def test_action_rejects_unknown_readonly_and_inactive_handler(self):
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-test",
        })
        srv.register_mesh_device(did="200009010", pdid=4101, rssi=-50)
        srv.register_ble_device(did="blt.3.ro", pdid=2038, rssi=-60)
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())
        with socket.create_connection(("127.0.0.1", srv.bound_tcp_port), timeout=2.0) as s:
            dec, _ = _handshake(s)
            # Unknown device
            s.sendall(ul.encode_frame(ul.ACTION, 30, ["no.such.did", 2, 1, []]))
            ftype, seq, body = _recv_frame(s, dec)
            self.assertEqual((ftype, seq), (ul.ERROR, 30))
            self.assertEqual(body[1], "unknown device")

            # Read-only BLE device
            s.sendall(ul.encode_frame(ul.ACTION, 31, ["blt.3.ro", 2, 1, []]))
            ftype, seq, body = _recv_frame(s, dec)
            self.assertEqual((ftype, seq), (ul.ERROR, 31))
            self.assertEqual(body[1], "device is read-only")

            # Mesh writable toggled False -> read-only
            srv.set_mesh_writable(False)
            s.sendall(ul.encode_frame(ul.ACTION, 32, ["200009010", 2, 1, []]))
            ftype, seq, body = _recv_frame(s, dec)
            self.assertEqual((ftype, seq), (ul.ERROR, 32))
            self.assertEqual(body[1], "device is read-only")

            # Mesh writable True but handler=None -> inactive
            srv.set_mesh_writable(True)
            s.sendall(ul.encode_frame(ul.ACTION, 33, ["200009010", 2, 1, []]))
            ftype, seq, body = _recv_frame(s, dec)
            self.assertEqual((ftype, seq), (ul.ERROR, 33))
            self.assertEqual(body[1], "mesh command handler inactive")

    def test_burst_300_devices_coalesces_broadcasts_and_large_sub_chunks_cleanly(self):
        db_path = Path(self._tmp.name) / "locked_devInfo.db"
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                "CREATE TABLE device_v4("
                "did TEXT NOT NULL PRIMARY KEY, dev_name TEXT, room_name TEXT, "
                "model TEXT, pdid TEXT, urn TEXT, connect_type TEXT, online TEXT)"
            )
            conn.commit()
        finally:
            conn.close()

        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-coalesce",
            "devinfo_db": str(db_path),
        })
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())

        # Hold an EXCLUSIVE SQLite lock on devInfo.db: control-thread publish_mibeacon must NOT block 500ms!
        locker = sqlite3.connect(str(db_path), timeout=0.1)
        self.addCleanup(locker.close)
        locker.isolation_level = None
        locker.execute("BEGIN EXCLUSIVE")
        try:
            with socket.create_connection(("127.0.0.1", srv.bound_tcp_port), timeout=2.0) as s:
                dec = ul.FrameDecoder(max_frame=1 << 20)
                cnonce = secrets.token_bytes(ul.NONCE_LEN)
                s.sendall(ul.encode_frame(ul.HELLO, 0, [ul.VERSION, "test", cnonce, 0]))
                _recv_frame(s, dec)
                s.sendall(ul.encode_frame(ul.AUTH, 0, [b""]))
                _recv_frame(s, dec)
                s.sendall(ul.encode_frame(ul.SUB, 1, None))
                _recv_frame(s, dec)

                t0 = time.monotonic()
                for idx in range(300):
                    srv.register_ble_device(did=f"blt.3.b{idx:04d}", pdid=1371, rssi=-60)
                reg_elapsed = time.monotonic() - t0
                self.assertLess(reg_elapsed, 0.25)

                # Drain coalesced DEVICES frame(s): total wire bytes must be << 200 KB (was 3.31 MB!)
                s.settimeout(0.25)
                rx_bytes = 0
                last_devs = []
                deadline = time.monotonic() + 1.5
                while time.monotonic() < deadline and len(last_devs) < 300:
                    try:
                        chunk = s.recv(65536)
                    except TimeoutError:
                        continue
                    if not chunk:
                        break
                    rx_bytes += len(chunk)
                    for ft, _sq, bd in dec.feed(chunk):
                        if ft == ul.DEVICES and isinstance(bd, list):
                            last_devs = bd
                self.assertEqual(len(last_devs), 300)
                self.assertLess(rx_bytes, 200_000)
        finally:
            locker.execute("ROLLBACK")

        # Populate > 9,000 props across 300 devices (32 props each = 9,600 > 8,192 chunk) and verify legacy 1 MiB SUB decoder
        with srv._lock:
            for d in srv._devices.values():
                for piid in range(1, 33):
                    d.props[(2, piid)] = piid * 10
        with socket.create_connection(("127.0.0.1", srv.bound_tcp_port), timeout=2.0) as s2:
            legacy_dec = ul.FrameDecoder(max_frame=1 << 20)
            cnonce = secrets.token_bytes(ul.NONCE_LEN)
            s2.sendall(ul.encode_frame(ul.HELLO, 0, [ul.VERSION, "test2", cnonce, 0]))
            _recv_frame(s2, legacy_dec)
            s2.sendall(ul.encode_frame(ul.AUTH, 0, [b""]))
            _recv_frame(s2, legacy_dec)
            s2.sendall(ul.encode_frame(ul.SUB, 7, None))
            ft0, sq0, snap0 = _recv_frame(s2, legacy_dec)
            self.assertEqual((ft0, sq0), (ul.RESULT, 7))
            self.assertEqual(len(snap0["devices"]), 300)
            total_props = len(snap0["props"])
            while total_props < 9600:
                ft_p, _sq_p, more_p = _recv_frame(s2, legacy_dec)
                self.assertEqual(ft_p, ul.PROPS)
                total_props += len(more_p)
            self.assertEqual(total_props, 9600)

    def test_preauth_4k_cap_prop_diffing_standalone_offline_keys_and_512k_chunks(self) -> None:
        from offline import store as offline_store
        import ble_config

        # Standalone offline-keys.json loads BLE devices even with no devInfo.db
        offline_store.import_key_payload(
            {
                "devices": [
                    {
                        "did": "blt.3.standalone1",
                        "mac": "AA:BB:CC:DD:EE:01",
                        "pdid": 152,
                        "name": "StandTemp",
                        "model": "miaomiaoce.sensor_ht.t2",
                        "beaconkey": "11" * 16,
                    }
                ]
            },
            merge=False,
        )
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-upgrade",
            "devinfo_db": str(Path(self._tmp.name) / "nonexistent_devInfo.db"),
        })
        self.assertFalse(srv.is_active())
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())
        self.assertTrue(srv.is_active())

        # ble_config change listener wakes running server cleanly
        with mock.patch.object(srv, "_wake") as m_wake, mock.patch.object(ble_config.lanplane, "open_gate", return_value=False):
            ble_config.save_config({"rssi_min": -88})
            m_wake.assert_called()

        with socket.create_connection(("127.0.0.1", srv.bound_tcp_port), timeout=2.0) as s:
            dec = ul.FrameDecoder(max_frame=ul.MAX_FRAME)
            cnonce = secrets.token_bytes(ul.NONCE_LEN)
            s.sendall(ul.encode_frame(ul.HELLO, 0, [ul.VERSION, "cli", cnonce, 0]))
            _recv_frame(s, dec)
            s.sendall(ul.encode_frame(ul.AUTH, 0, [b""]))
            _recv_frame(s, dec)

            # Standalone BLE device loaded and SUB cache hit on identical _state_rev
            s.sendall(ul.encode_frame(ul.SUB, 1, None))
            ft, sq, snap = _recv_frame(s, dec)
            self.assertEqual((ft, sq), (ul.RESULT, 1))
            dids = {rec[1]: rec[0] for rec in snap["devices"]}
            self.assertIn("blt.3.standalone1", dids)
            ref = dids["blt.3.standalone1"]

            # PROPS value diffing: first temp pushes, duplicate temp skips, action always pushes, RSSI doesn't dirty devices
            srv.publish_mibeacon(did="blt.3.standalone1", pdid=152, rssi=-60, objs=[(0x1004, struct.pack("<H", 235))])
            f_temp = _recv_frame(s, dec)
            self.assertEqual(f_temp[0], ul.PROPS)
            self.assertIn([ref, 90, 1, 23.5], f_temp[2])

            # Same temp + same rssi -> no PROPS frame pushed
            srv.publish_mibeacon(did="blt.3.standalone1", pdid=152, rssi=-60, objs=[(0x1004, struct.pack("<H", 235))])
            # Volatile rssi update does NOT set _devices_dirty
            srv.publish_mibeacon(did="blt.3.standalone1", pdid=152, rssi=-62, objs=[(0x1004, struct.pack("<H", 235))])
            f_rssi_only = _recv_frame(s, dec)
            self.assertEqual(f_rssi_only, (ul.PROPS, 0, [[ref, 90, 11, -62]]))
            with srv._lock:
                self.assertFalse(srv._devices_dirty)

            # Stateless action ALWAYS pushes even with identical payload
            srv.publish_mibeacon(did="blt.3.standalone1", pdid=152, rssi=-62, objs=[(0x4E01, b"\x01")])
            f_act1 = _recv_frame(s, dec)
            srv.publish_mibeacon(did="blt.3.standalone1", pdid=152, rssi=-62, objs=[(0x4E01, b"\x01")])
            f_act2 = _recv_frame(s, dec)
            self.assertEqual(f_act1[2], [[ref, 90, 10, "single"]])
            self.assertEqual(f_act2[2], [[ref, 90, 10, "single"]])

            # SUB snapshot cache hit skips encode_value
            rev_before = srv._state_rev
            s.sendall(ul.encode_frame(ul.SUB, 2, None))
            ft2, sq2, snap2 = _recv_frame(s, dec)
            self.assertEqual((ft2, sq2), (ul.RESULT, 2))
            self.assertEqual(srv._state_rev, rev_before)
            self.assertIsNotNone(srv._sub_cache)

        # Pre-auth frame > 4096 bytes is rejected with E_PROTOCOL
        with socket.create_connection(("127.0.0.1", srv.bound_tcp_port), timeout=2.0) as s_bad:
            dec_bad = ul.FrameDecoder()
            oversized_preauth = ul.encode_frame(ul.HELLO, 0, [ul.VERSION, "x" * 5000, secrets.token_bytes(16), 0])
            self.assertGreater(len(oversized_preauth), 4096)
            s_bad.sendall(oversized_preauth)
            ft_err, _sq_err, err_body = _recv_frame(s_bad, dec_bad)
            self.assertEqual(ft_err, ul.ERROR)
            self.assertEqual(err_body[0], ul.E_PROTOCOL)

        # Large >512 KiB SUB snapshot chunks every frame <= 512 KiB
        big_props = [[1, 2, i, "x" * 1000] for i in range(700)]
        head_b, tail_b = ul._encode_sub_snapshot(True, [[1, "d", "m", "n", "mesh", True, {}]], big_props)
        head_frame = ul._encode_frame_preencoded(ul.RESULT, 9, head_b)
        self.assertLessEqual(len(head_frame), ul._SUB_FRAME_MAX_BYTES)
        self.assertTrue(tail_b)
        chunk_dec = ul.FrameDecoder()
        raw_frames = chunk_dec.feed(head_frame + tail_b)
        self.assertGreaterEqual(len(raw_frames), 2)
        for off_idx in range(len(raw_frames)):
            self.assertIn(raw_frames[off_idx][0], (ul.RESULT, ul.PROPS))

        # Concurrent _drain_outbound vs dict mutation never raises RuntimeError
        srv.register_mesh_device(did="20001", pdid=6657, rssi=-50)
        with srv._lock:
            dev = srv._devices["20001"]
            dev.extra["k0"] = 0
        errors: list[BaseException] = []
        stop_race = threading.Event()

        def _mutator() -> None:
            i = 0
            while not stop_race.is_set() and i < 500:
                with srv._lock:
                    dev.extra[f"k{i % 20}"] = i
                    srv._devices_dirty = True
                    srv._devices_dirty_since = 0.0
                    srv._subscribed_count = 1
                i += 1

        mt = threading.Thread(target=_mutator, daemon=True)
        mt.start()
        try:
            for _ in range(200):
                try:
                    srv._drain_outbound(time.monotonic(), allow_wait=False)
                except BaseException as exc:
                    errors.append(exc)
        finally:
            stop_race.set()
            mt.join(timeout=2.0)
        self.assertEqual(errors, [])

    def test_ensure_device_preserves_identity_capability_and_writable_authority(self) -> None:
        srv = ul.UniHomeLinkServer()
        with srv._lock:
            srv._devinfo_catalog["d_mesh"] = {
                "name": "次卧吸顶灯",
                "model": "lemesh.light.wy0d02",
                "room": "次卧",
                "urn": "urn:miot-spec-v2:device:light:0000A001:lemesh-wy0d02:1",
                "pdid": 3169,
            }
            dev, _ = srv._ensure_device_locked(
                did="d_mesh",
                model="miot.mesh.3169",
                name="Mesh 3169",
                protocol="mesh",
                writable=True,
                pdid=3169,
            )
            self.assertEqual(dev.name, "次卧吸顶灯")
            self.assertEqual(dev.model, "lemesh.light.wy0d02")
            self.assertEqual(dev.protocol, "mesh")
            self.assertTrue(dev.writable)
            self.assertEqual(dev.extra.get("room"), "次卧")

            # Passive BLE sighting and placeholder catalog entry must not clobber identity, protocol, or writable
            srv._apply_catalog_entry_locked(dev, {"name": "BLE 3169", "model": "miot.ble.3169", "room": ""})
            dev2, _ = srv._ensure_device_locked(
                did="d_mesh",
                model="miot.ble.3169",
                name="BLE 3169",
                protocol="ble",
                writable=False,
                pdid=0,
            )
            self.assertIs(dev2, dev)
            self.assertEqual(dev.name, "次卧吸顶灯")
            self.assertEqual(dev.model, "lemesh.light.wy0d02")
            self.assertEqual(dev.protocol, "mesh")
            self.assertTrue(dev.writable)
            self.assertEqual(dev.extra.get("room"), "次卧")
            self.assertEqual(dev.extra.get("pdid"), 3169)

    def test_siid0_mibeacon_eid_does_not_dedup_stateless_events(self) -> None:
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-siid0",
        })
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())

        with socket.create_connection(("127.0.0.1", srv.bound_tcp_port), timeout=2.0) as s:
            dec, _ = _handshake(s)
            srv.register_ble_device(did="blt.3.btn1", pdid=2443, rssi=-50)
            s.sendall(ul.encode_frame(ul.SUB, 1, None))
            ft, sq, snap = _recv_frame(s, dec)
            self.assertEqual((ft, sq), (ul.RESULT, 1))
            ref = {rec[1]: rec[0] for rec in snap["devices"]}["blt.3.btn1"]

            # Repeated identical siid=0 passthrough EIDs must all push without state dedup
            for eid, payload in (
                (0x1002, b"\x01"),
                (0x4A0C, b"\x01"),
                (0x5606, b"\x01\x02"),
                (0x0006, b"\x01\x00\x00\x00\x00"),
            ):
                srv.publish_mibeacon(did="blt.3.btn1", pdid=2443, rssi=-50, objs=[(eid, payload)])
                f1 = _recv_frame(s, dec)
                rev_after_first = srv._state_rev
                srv.publish_mibeacon(did="blt.3.btn1", pdid=2443, rssi=-50, objs=[(eid, payload)])
                f2 = _recv_frame(s, dec)
                self.assertEqual(f1[0], ul.PROPS)
                self.assertIn([ref, 0, eid, payload.hex()], f1[2])
                self.assertEqual(f2, (ul.PROPS, 0, [[ref, 0, eid, payload.hex()]]))
                self.assertEqual(srv._state_rev, rev_after_first)

            # Decoded stateful sensor EID (e.g. temperature 0x1004) still deduplicates identical values
            srv.publish_mibeacon(did="blt.3.btn1", pdid=2443, rssi=-50, objs=[(0x1004, struct.pack("<h", 215))])
            f_temp = _recv_frame(s, dec)
            self.assertEqual(f_temp, (ul.PROPS, 0, [[ref, 90, 1, 21.5]]))
            srv.publish_mibeacon(did="blt.3.btn1", pdid=2443, rssi=-50, objs=[(0x1004, struct.pack("<h", 215))])
            srv.publish_mibeacon(did="blt.3.btn1", pdid=2443, rssi=-50, objs=[(0x4A0C, b"\x01")])
            f_next = _recv_frame(s, dec)
            self.assertEqual(f_next, (ul.PROPS, 0, [[ref, 0, 0x4A0C, "01"]]))

    def test_siid0_mibeacon_eid_live_only_not_replayed_in_sub_snapshot(self) -> None:
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-siid0-noreplay",
        })
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())
        srv.register_ble_device(did="blt.3.btn2", pdid=2443, rssi=-50)

        with socket.create_connection(("127.0.0.1", srv.bound_tcp_port), timeout=2.0) as s1:
            dec1, _ = _handshake(s1)
            s1.sendall(ul.encode_frame(ul.SUB, 1, None))
            ft, sq, snap1 = _recv_frame(s1, dec1)
            self.assertEqual((ft, sq), (ul.RESULT, 1))
            ref = {rec[1]: rec[0] for rec in snap1["devices"]}["blt.3.btn2"]

            # Live updates deliver both stateless siid=0 EIDs and decoded stateful siid=90 props
            srv.publish_mibeacon(
                did="blt.3.btn2",
                pdid=2443,
                rssi=-48,
                objs=[(0x4A0C, b"\x01"), (0x5606, b"\x01\x02"), (0x1004, struct.pack("<h", 225))],
            )
            live = _recv_frame(s1, dec1)
            self.assertEqual(live[0], ul.PROPS)
            self.assertIn([ref, 0, 0x4A0C, "01"], live[2])
            self.assertIn([ref, 0, 0x5606, "0102"], live[2])
            self.assertIn([ref, 90, 1, 22.5], live[2])
            self.assertIn([ref, 90, 11, -48], live[2])

        # Server state must not persist stateless siid=0 EIDs in LinkDevice.props
        dev = srv._devices["blt.3.btn2"]
        self.assertNotIn((0, 0x4A0C), dev.props)
        self.assertNotIn((0, 0x5606), dev.props)
        self.assertEqual(dev.props.get((90, 1)), 22.5)

        # Reconnecting client issuing SUB must not replay siid=0 events in snap['props']
        with socket.create_connection(("127.0.0.1", srv.bound_tcp_port), timeout=2.0) as s2:
            dec2, _ = _handshake(s2)
            s2.sendall(ul.encode_frame(ul.SUB, 2, None))
            ft2, sq2, snap2 = _recv_frame(s2, dec2)
            self.assertEqual((ft2, sq2), (ul.RESULT, 2))
            self.assertEqual([p for p in snap2["props"] if p[1] == 0], [])
            self.assertIn([ref, 90, 1, 22.5], snap2["props"])
            self.assertIn([ref, 90, 11, -48], snap2["props"])

    def test_set_and_action_handler_none_return_readonly_inactive(self) -> None:
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-set-none",
        })
        srv.register_mesh_device(did="200009011", pdid=4101, rssi=-50)
        srv.register_ble_device(did="blt.3.ro2", pdid=2038, rssi=-60)
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())

        with socket.create_connection(("127.0.0.1", srv.bound_tcp_port), timeout=2.0) as s:
            dec, _ = _handshake(s)
            # handler is None -> SET returns ERR_READONLY (-4003), matching ACTION's inactive error
            s.sendall(
                ul.encode_frame(
                    ul.SET,
                    40,
                    [["200009011", 2, 1, True], ["blt.3.ro2", 90, 1, 1.0], ["missing", 2, 1, True]],
                )
            )
            self.assertEqual(_recv_frame(s, dec), (ul.RESULT, 40, [ul.ERR_READONLY, ul.ERR_READONLY, ul.ERR_NOT_FOUND]))

            s.sendall(ul.encode_frame(ul.ACTION, 41, ["200009011", 2, 1, []]))
            ft, sq, body = _recv_frame(s, dec)
            self.assertEqual((ft, sq), (ul.ERROR, 41))
            self.assertEqual(body, [ul.E_BAD_REQUEST, "mesh command handler inactive"])

            # Once handler is installed and later removed, SET falls back to ERR_READONLY again
            srv.set_mesh_command_handler(lambda _rpc: False)
            s.sendall(ul.encode_frame(ul.SET, 42, [["200009011", 2, 1, True]]))
            self.assertEqual(_recv_frame(s, dec), (ul.RESULT, 42, [-1]))
            srv.set_mesh_command_handler(None)
            s.sendall(ul.encode_frame(ul.SET, 43, [["200009011", 2, 1, True]]))
            self.assertEqual(_recv_frame(s, dec), (ul.RESULT, 43, [ul.ERR_READONLY]))

    def test_server_rejects_10_byte_varint_wire_frame(self) -> None:
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-varint",
        })
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())
        with socket.create_connection(("127.0.0.1", srv.bound_tcp_port), timeout=2.0) as s:
            dec, _ = _handshake(s)
            s.sendall(b"\x80" * 10)
            ft, sq, body = _recv_frame(s, dec)
            self.assertEqual((ft, sq), (ul.ERROR, 0))
            self.assertEqual(body[0], ul.E_PROTOCOL)

    def test_open_listeners_refuses_non_loopback_tcp_without_key(self) -> None:
        sock_path = str(Path(self._tmp.name) / "link.sock")
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "0.0.0.0",
            "tcp_port": 18089,
            "socket_path": sock_path,
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-sec",
        })
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())
        self.assertEqual(srv.bound_tcp_port, 0)
        self.assertEqual(srv.bound_unix_path, sock_path)
        self.assertEqual(srv.public_state()["status"]["error"], "refusing non-loopback tcp listener without key")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as us:
            us.settimeout(2.0)
            us.connect(sock_path)
            _dec, authed = _handshake(us, key=b"")
            self.assertFalse(authed)

    def test_link01_structured_set_and_action_results_propagate(self) -> None:
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-link01",
        })
        srv.register_mesh_device(did="200010001", pdid=3169, rssi=-50)
        self.addCleanup(srv.stop)

        def _handler(rpc: dict):
            if rpc["method"] == "set_properties":
                return {
                    "result": [
                        {"did": "200010001", "siid": 2, "piid": 1, "code": 0},
                        {"did": "200010001", "siid": 2, "piid": 2, "code": -4004},
                    ]
                }
            return {"result": {"code": -4002, "out": []}}

        srv.set_mesh_command_handler(_handler)
        self.assertTrue(srv.start())
        with socket.create_connection(("127.0.0.1", srv.bound_tcp_port), timeout=2.0) as s:
            dec, _ = _handshake(s)
            s.sendall(ul.encode_frame(ul.SET, 10, [["200010001", 2, 1, True], ["200010001", 2, 2, 50]]))
            self.assertEqual(_recv_frame(s, dec), (ul.RESULT, 10, [0, -4004]))
            # Failed property (code=-4004) must NOT be persisted in dev.props
            self.assertEqual(srv._devices["200010001"].props.get((2, 1)), True)
            self.assertNotIn((2, 2), srv._devices["200010001"].props)

            s.sendall(ul.encode_frame(ul.ACTION, 11, ["200010001", 2, 1, []]))
            self.assertEqual(_recv_frame(s, dec), (ul.RESULT, 11, {"code": -4002, "out": []}))

    def test_link02_and_08_byte_budgets_and_sub_snapshot_strict_512k(self) -> None:
        # LINK-08: single 600 KiB prop must NOT emit an oversized >512 KiB tail frame
        oversized = [[1, 2, 1, "a" * (600 * 1024)], [1, 2, 2, "ok"]]
        head_b, tail_b = ul._encode_sub_snapshot(True, [[1, "d", "m", "n", "mesh", True, {}]], oversized)
        head_frame = ul._encode_frame_preencoded(ul.RESULT, 1, head_b)
        self.assertLessEqual(len(head_frame), ul._SUB_FRAME_MAX_BYTES)
        self.assertLessEqual(len(tail_b), ul._SUB_FRAME_MAX_BYTES)
        dec = ul.FrameDecoder()
        frames = dec.feed(head_frame + tail_b)
        all_props = []
        for ft, _sq, body in frames:
            if ft == ul.RESULT:
                all_props.extend(body["props"])
            elif ft == ul.PROPS:
                all_props.extend(body)
        self.assertEqual(all_props, [[1, 2, 2, "ok"]])

        # LINK-02: per-value 64 KiB budget rejects oversized property in _set_prop_locked
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-budget",
        })
        srv.register_mesh_device(did="d_budget", pdid=3169, rssi=-50)
        with srv._lock:
            dev = srv._devices["d_budget"]
            self.assertFalse(srv._set_prop_locked(dev, (2, 1), "x" * (ul._MAX_VALUE_BYTES + 100)))
            self.assertNotIn((2, 1), dev.props)
            self.assertTrue(srv._set_prop_locked(dev, (2, 2), "ok"))
            self.assertGreater(srv._total_state_bytes, 0)

    def test_link03_negotiated_frame_auth_and_replay_rejection(self) -> None:
        import hmac

        key = b"session-hmac-secret-key"
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": key.decode("utf-8"),
            "require_auth_on_unix": False,
            "server_name": "xh-fauth",
        })
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())
        port = srv.bound_tcp_port

        def _auth_handshake(sock: socket.socket):
            dec = ul.FrameDecoder()
            cnonce = secrets.token_bytes(ul.NONCE_LEN)
            sock.sendall(ul.encode_frame(ul.HELLO, 0, [ul.VERSION, "test-auth", cnonce, ul.FEATURE_FRAME_AUTH]))
            ft, _sq, body = _recv_frame(sock, dec)
            self.assertEqual(ft, ul.WELCOME)
            self.assertGreaterEqual(len(body), 6)
            self.assertTrue(body[5] & ul.FEATURE_FRAME_AUTH)
            snonce = body[2]
            self.assertTrue(hmac.compare_digest(body[4], ul.server_proof(key, cnonce, snonce)))
            sock.sendall(ul.encode_frame(ul.AUTH, 0, [ul.client_proof(key, cnonce, snonce)]))
            ft2, _sq2, rbody = _recv_frame(sock, dec)
            self.assertEqual(ft2, ul.READY)
            self.assertTrue(rbody[0] & ul.FEATURE_FRAME_AUTH)
            return ul.derive_session_mac_keys(key, cnonce, snonce)

        def _recv_auth(sock: socket.socket, rdec: ul._RawFrameDecoder, s2c_key: bytes, last_seq: int):
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    raise EOFError("closed")
                payloads = rdec.feed(chunk)
                if payloads:
                    new_seq, inner = ul.unwrap_auth_frame(s2c_key, ul.MAC_DIR_S2C, last_seq, payloads[0])
                    return new_seq, ul.decode_frame_inner(inner)

        # Valid authenticated PING/PONG and SUB
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            c2s_key, s2c_key = _auth_handshake(s)
            rdec = ul._RawFrameDecoder()
            ping1 = ul.wrap_auth_frame(c2s_key, ul.MAC_DIR_C2S, 1, ul._strip_frame_len(ul.encode_frame(ul.PING, 7)))
            s.sendall(ping1)
            s_seq, frame = _recv_auth(s, rdec, s2c_key, 0)
            self.assertEqual(s_seq, 1)
            self.assertEqual(frame, (ul.PONG, 7, None))

            # Replay exact ping1 (seq=1) -> server closes session immediately
            s.sendall(ping1)
            self.assertEqual(s.recv(1024), b"")

        # Tampered HMAC tag closes session immediately
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as s:
            c2s_key, _s2c_key = _auth_handshake(s)
            good = bytearray(
                ul.wrap_auth_frame(c2s_key, ul.MAC_DIR_C2S, 1, ul._strip_frame_len(ul.encode_frame(ul.PING, 1)))
            )
            good[-1] ^= 0xFF
            s.sendall(bytes(good))
            self.assertEqual(s.recv(1024), b"")

    def test_link04_05_09_10_offline_action_overflow_and_meta_rev(self) -> None:
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "127.0.0.1",
            "tcp_port": 0,
            "_allow_ephemeral_port": True,
            "socket_path": "",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-misc",
        })
        self.addCleanup(srv.stop)
        self.assertTrue(srv.start())
        srv.register_ble_device(did="blt.3.act1", pdid=2443, rssi=-60)

        # LINK-10: pdid / rssi update bumps meta_changed and _state_rev
        with srv._lock:
            rev0 = srv._state_rev
            _dev, chg_rssi = srv._ensure_device_locked(
                did="blt.3.act1", model="miot.ble.2443", name="BLE 2443", protocol="ble", writable=False, pdid=2443, rssi=-45
            )
            self.assertTrue(chg_rssi)
            self.assertGreater(srv._state_rev, rev0)

        # LINK-05: stateless action (90, 10) pushes live every time, never enters SUB snapshot
        with socket.create_connection(("127.0.0.1", srv.bound_tcp_port), timeout=2.0) as s:
            dec, _ = _handshake(s)
            s.sendall(ul.encode_frame(ul.SUB, 1, None))
            _ft, _sq, snap = _recv_frame(s, dec)
            ref = {rec[1]: rec[0] for rec in snap["devices"]}["blt.3.act1"]

            srv.publish_mips_props(
                did="blt.3.act1",
                props=[{"siid": 90, "piid": 10, "value": "single"}],
                protocol="ble",
            )
            self.assertEqual(_recv_frame(s, dec), (ul.PROPS, 0, [[ref, 90, 10, "single"]]))
            srv.publish_mips_props(
                did="blt.3.act1",
                props=[{"siid": 90, "piid": 10, "value": "single"}],
                protocol="ble",
            )
            self.assertEqual(_recv_frame(s, dec), (ul.PROPS, 0, [[ref, 90, 10, "single"]]))
            self.assertNotIn((90, 10), srv._devices["blt.3.act1"].props)

            # LINK-04: offline and removal emit versioned AVAIL / DEVICES
            rev_before_off = srv._state_rev
            self.assertTrue(srv.set_device_online("blt.3.act1", False))
            self.assertGreater(srv._state_rev, rev_before_off)
            self.assertEqual(_recv_frame(s, dec), (ul.AVAIL, 0, [[ref, False]]))
            self.assertTrue(srv.remove_device("blt.3.act1"))
            ft_del, _sq_del, devs_del = _recv_frame(s, dec)
            self.assertEqual(ft_del, ul.DEVICES)
            self.assertEqual(devs_del, [])

            # LINK-09: outbox overflow triggers resync disconnect instead of silent drop
            with srv._lock:
                srv._outbox_bytes = ul._MAX_OUTBOX_BYTES
                srv._broadcast_locked(ul.BRIDGE, [False])
            srv._wake()
            self.assertGreaterEqual(srv.public_state()["status"]["outbox_overflows"], 1)
            ft_ov, _sq_ov, body_ov = _recv_frame(s, dec)
            self.assertEqual(ft_ov, ul.ERROR)
            self.assertEqual(body_ov[0], ul.E_BUSY)

        # Reconnect SUB snapshot must NOT contain stateless action (90, 10)
        srv.register_ble_device(did="blt.3.act2", pdid=2443, rssi=-50)
        srv.publish_mips_props(
            did="blt.3.act2",
            props=[{"siid": 90, "piid": 10, "value": "double"}],
            protocol="ble",
        )
        with socket.create_connection(("127.0.0.1", srv.bound_tcp_port), timeout=2.0) as s2:
            dec2, _ = _handshake(s2)
            s2.sendall(ul.encode_frame(ul.SUB, 2, None))
            _ft2, _sq2, snap2 = _recv_frame(s2, dec2)
            self.assertEqual([p for p in snap2["props"] if (p[1], p[2]) == (90, 10)], [])

    def test_link07_start_returns_false_on_bind_failure(self) -> None:
        bad_dir = str(Path(self._tmp.name) / "missing_file_as_dir")
        Path(bad_dir).write_text("not a dir", encoding="utf-8")
        srv = ul.UniHomeLinkServer({
            "enabled": True,
            "host": "",
            "tcp_port": 0,
            "socket_path": f"{bad_dir}/link.sock",
            "key": "",
            "require_auth_on_unix": False,
            "server_name": "xh-failbind",
        })
        self.addCleanup(srv.stop)
        self.assertFalse(srv.start())
        self.assertTrue(srv.public_state()["status"]["error"])


if __name__ == "__main__":
    unittest.main()
