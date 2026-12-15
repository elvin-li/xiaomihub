"""Offline tests for ot/mock_ot.py's wire half. Never reach Xiaomi cloud.

Named _wire and not test_mock_ot.py, which is what this file was: discovered
with `-s ot` and no top-level directory, its module name is the bare basename,
and PYTHONPATH puts $ROOT/lib ahead of it -- so `import test_mock_ot` resolved
to lib/test_mock_ot.py and unittest answered

  ImportError: 'test_mock_ot' module incorrectly imported from '/work/lib'.
     Expected '/work/ot'.

Two files in two discovered roots cannot share a basename unless the roots are
packages under one top-level directory, and lan/ and scripts/ are not (they
have no __init__.py, so `-t "$ROOT"` refuses them outright). The name is also
the more accurate one: this file is reply_for()'s answers, their framing and
the socket they go out on, while lib/test_mock_ot.py covers the same module
from the identity store and the supervisor's side. Four case names appear in
both, on different fixtures -- this file's build a fresh module against a
per-case identity directory, that file's reuse a class-level one.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import socket
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DID = "1990000423"
# Long enough to clear mock_ot._MIN_SECRET_LEN, shaped like a real one.
FAKE_TOKEN = "aabbccddeeff00112233445566778899"
DUMMY_CERT = "-----BEGIN CERTIFICATE-----\nMOCKCERT\n-----END CERTIFICATE-----"
DUMMY_CA = "-----BEGIN CERTIFICATE-----\nMOCKCA\n-----END CERTIFICATE-----"

_ENV_KEYS = (
    "IDENTITY_DIR",
    "EXTERNAL_DIR",
    "XIAOMIHUB_LIB",
    "MOCK_OT_HOST",
    "MOCK_OT_PORTS",
    "SIDECAR_LAN_IP",
)


def _load_mock_ot(identity_dir: Path, external_dir: Path):
    os.environ["IDENTITY_DIR"] = str(identity_dir)
    os.environ["EXTERNAL_DIR"] = str(external_dir)
    os.environ["XIAOMIHUB_LIB"] = str(REPO / "lib")
    os.environ["MOCK_OT_HOST"] = "127.0.0.1"
    spec = importlib.util.spec_from_file_location(
        "mock_ot_otpkg_under_test", REPO / "ot" / "mock_ot.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _fresh(case: unittest.TestCase, dinfo=None, secrets=None, certs=None):
    saved = {key: os.environ.get(key) for key in _ENV_KEYS}

    def _restore():
        for key, val in saved.items():
            if val is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = val

    case.addCleanup(_restore)
    tmp = tempfile.TemporaryDirectory()
    case.addCleanup(tmp.cleanup)
    root = Path(tmp.name)
    ident = root / "identity" / "current"
    ident.mkdir(parents=True)
    if dinfo is not None:
        (ident / "dinfo.json").write_text(json.dumps(dinfo), encoding="utf-8")
    if secrets is not None:
        (ident / "secrets.json").write_text(json.dumps(secrets), encoding="utf-8")
    if certs:
        cdir = root / "data" / "local" / "central_service"
        cdir.mkdir(parents=True)
        if "cert" in certs and certs["cert"] is not None:
            (cdir / "device.crt").write_text(certs["cert"], encoding="utf-8")
        if "ca" in certs and certs["ca"] is not None:
            (cdir / "ca.crt").write_text(certs["ca"], encoding="utf-8")
    mod = _load_mock_ot(ident, root / "external")
    return mod, root


@contextlib.contextmanager
def _captured_log():
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        yield buf


def _mqtt_wrap(obj: dict, req_id: int = 1) -> bytes:
    """Xiaomi binary MQTT wrapper: hex 0400000000 + id_u32le + 06 + … + JSON."""
    payload = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return (
        bytes.fromhex("0400000000")
        + req_id.to_bytes(4, "little")
        + b"\x06"
        + (3).to_bytes(4, "little")
        + b"local"
        + len(payload).to_bytes(2, "big")
        + (2).to_bytes(4, "little")
        + payload
    )


class ReplyForTests(unittest.TestCase):
    def test_query_did_returns_store_did_int(self):
        mod, _root = _fresh(self, dinfo={"did": DID, "model": "xiaomi.router.rd08"})
        reply = mod.reply_for({"method": "local.query_did", "id": 4})
        self.assertEqual(reply["id"], 4)
        self.assertEqual(reply["method"], "local.did")
        self.assertEqual(reply["params"], int(DID))
        self.assertNotIn("result", reply)

    def test_query_did_empty_when_store_has_no_did(self):
        mod, _root = _fresh(self, dinfo={"model": "xiaomi.router.rd08"})
        reply = mod.reply_for({"method": "local.query_did"})
        self.assertEqual(reply["method"], "local.did")
        self.assertEqual(reply["params"], 0)
        self.assertNotIn("id", reply)
        self.assertNotIn("result", reply)

    def test_query_did_zero_when_did_is_not_unsigned_int(self):
        for raw in ("not-a-did", "-1"):
            with self.subTest(did=raw):
                mod, _root = _fresh(self, dinfo={"did": raw, "model": "xiaomi.router.rd08"})
                reply = mod.reply_for({"method": "local.query_did", "id": 4})
                self.assertEqual(reply["id"], 4)
                self.assertEqual(reply["method"], "local.did")
                self.assertEqual(reply["params"], 0)

    def test_query_status_is_local_status_cloud_connected_when_bound(self):
        mod, _root = _fresh(self, dinfo={"did": DID, "bound": True})
        reply = mod.reply_for(
            {"method": "local.query_status", "params": {}, "id": 4}
        )
        self.assertEqual(reply["id"], 4)
        self.assertEqual(reply["method"], "local.status")
        self.assertEqual(reply["params"], "cloud_connected")
        self.assertNotIn("result", reply)

    def test_query_status_is_cloud_retry_when_unbound(self):
        mod, _root = _fresh(self, dinfo={"did": DID, "bound": False})
        reply = mod.reply_for({"method": "local.query_status", "id": 4})
        self.assertEqual(reply["id"], 4)
        self.assertEqual(reply["method"], "local.status")
        self.assertEqual(reply["params"], "cloud_retry")

    def test_query_country_returns_store_country(self):
        mod, _root = _fresh(
            self, dinfo={"did": DID}, secrets={"country": "cn"}
        )
        reply = mod.reply_for(
            {"method": "local.query_country", "params": {}, "id": 4}
        )
        self.assertEqual(reply["id"], 4)
        self.assertEqual(reply["method"], "local.country")
        self.assertEqual(reply["params"], "cn")
        self.assertNotIn("result", reply)
        self.assertEqual(list(reply.keys()), ["id", "method", "params"])

    def test_query_country_accepts_sg_and_prc(self):
        for cc in ("sg", "prc"):
            with self.subTest(cc=cc):
                mod, _root = _fresh(
                    self, dinfo={"did": DID}, secrets={"country": cc}
                )
                reply = mod.reply_for({"method": "local.query_country", "id": 1})
                self.assertEqual(reply["params"], cc)
                self.assertEqual(reply["method"], "local.country")

    def test_query_country_falls_back_to_cn_when_missing_or_not_letters(self):
        for secrets in (
            None,
            {},
            {"country": ""},
            {"country": "12"},
            {"country": "toolongcc"},
            {"country": "cn-1"},
            {"country": 1},
        ):
            with self.subTest(secrets=secrets):
                mod, _root = _fresh(self, dinfo={"did": DID}, secrets=secrets)
                with _captured_log() as buf:
                    reply = mod.reply_for(
                        {"method": "local.query_country", "id": 4}
                    )
                self.assertEqual(reply["id"], 4)
                self.assertEqual(reply["method"], "local.country")
                self.assertEqual(reply["params"], "cn")
                self.assertNotIn("unhandled method", buf.getvalue())

    def test_query_country_value_is_not_logged(self):
        mod, _root = _fresh(
            self, dinfo={"did": DID}, secrets={"country": "sg"}
        )
        with _captured_log() as buf:
            reply = mod.reply_for({"method": "local.query_country", "id": 1})
        self.assertEqual(reply["params"], "sg")
        self.assertNotIn("sg", buf.getvalue())
        self.assertNotIn("unhandled method", buf.getvalue())

    def test_get_homeroom_info_is_empty_result_without_method(self):
        mod, _root = _fresh(self, dinfo={"did": DID})
        with _captured_log() as buf:
            reply = mod.reply_for(
                {"method": "_sync.get_homeroom_info", "id": 5}
            )
        self.assertEqual(reply["id"], 5)
        self.assertEqual(reply["result"], {})
        self.assertNotIn("method", reply)
        self.assertEqual(list(reply.keys()), ["id", "result"])
        self.assertNotIn("unhandled method", buf.getvalue())

    def test_get_homeroom_info_missing_id_is_not_invented(self):
        mod, _root = _fresh(self, dinfo={"did": DID})
        reply = mod.reply_for({"method": "_sync.get_homeroom_info"})
        self.assertEqual(reply, {"result": {}})
        self.assertNotIn("method", reply)
        self.assertNotIn("id", reply)

    def test_get_access_token_returns_store_token(self):
        mod, _root = _fresh(
            self, dinfo={"did": DID}, secrets={"token": FAKE_TOKEN}
        )
        with _captured_log() as buf:
            reply = mod.reply_for(
                {"method": "_sync.get_access_token", "params": {}, "id": 8}
            )
        self.assertEqual(reply["id"], 8)
        self.assertNotIn("method", reply)
        self.assertEqual(list(reply.keys()), ["id", "result"])
        result = reply["result"]
        self.assertIsInstance(result, dict)
        self.assertEqual(list(result.keys()), ["accessToken"])
        self.assertTrue(
            result.get("accessToken") == FAKE_TOKEN,
            "accessToken did not match the store token",
        )
        logged = buf.getvalue()
        self.assertNotIn("unhandled method", logged)
        self.assertNotIn(FAKE_TOKEN, logged)
        self.assertNotIn("accessToken", logged)

    def test_get_access_token_missing_token_is_empty_result(self):
        for secrets in (None, {}, {"token": ""}):
            with self.subTest(secrets=secrets):
                mod, _root = _fresh(self, dinfo={"did": DID}, secrets=secrets)
                with _captured_log() as buf:
                    reply = mod.reply_for(
                        {"method": "_sync.get_access_token", "id": 8}
                    )
                self.assertEqual(reply["id"], 8)
                self.assertEqual(reply["result"], {})
                self.assertNotIn("method", reply)
                self.assertNotIn("accessToken", reply["result"])
                logged = buf.getvalue()
                self.assertNotIn("unhandled method", logged)
                self.assertNotIn(FAKE_TOKEN, logged)

    def test_get_access_token_missing_id_is_not_invented(self):
        mod, _root = _fresh(
            self, dinfo={"did": DID}, secrets={"token": FAKE_TOKEN}
        )
        with _captured_log() as buf:
            reply = mod.reply_for({"method": "_sync.get_access_token"})
        self.assertNotIn("id", reply)
        self.assertNotIn("method", reply)
        self.assertEqual(list(reply.keys()), ["result"])
        self.assertTrue(
            reply.get("result", {}).get("accessToken") == FAKE_TOKEN,
            "accessToken did not match the store token",
        )
        self.assertNotIn(FAKE_TOKEN, buf.getvalue())

    def test_device_get_cert_missing_files_is_code_minus_1(self):
        mod, _root = _fresh(self, dinfo={"did": DID})
        reply = mod.reply_for({"method": "_sync.device_get_cert", "id": 7})
        self.assertEqual(reply["id"], 7)
        self.assertNotIn("method", reply)
        self.assertEqual(list(reply.keys()), ["id", "result"])
        self.assertEqual(reply["result"], {"code": -1})
        self.assertNotIn("cert", reply["result"])
        self.assertNotIn("ca", reply["result"])

    def test_device_get_cert_one_file_missing_does_not_invent_ca(self):
        mod, _root = _fresh(
            self, dinfo={"did": DID}, certs={"cert": DUMMY_CERT}
        )
        reply = mod.reply_for({"method": "_sync.device_get_cert"})
        self.assertNotIn("method", reply)
        self.assertNotIn("id", reply)
        self.assertEqual(reply["result"], {"code": -1})
        self.assertNotIn("ca", reply["result"])
        self.assertNotIn("cert", reply["result"])

    def test_device_get_cert_returns_pems_from_identity_relative_dir(self):
        mod, root = _fresh(
            self,
            dinfo={"did": DID},
            certs={"cert": DUMMY_CERT, "ca": DUMMY_CA},
        )
        self.assertEqual(
            mod._central_service_dir(),
            root / "data" / "local" / "central_service",
        )
        reply = mod.reply_for({"method": "_sync.device_get_cert", "id": 2})
        self.assertEqual(reply["id"], 2)
        self.assertNotIn("method", reply)
        self.assertEqual(list(reply.keys()), ["id", "result"])
        self.assertEqual(reply["result"]["code"], 0)
        self.assertEqual(reply["result"]["cert"], DUMMY_CERT)
        self.assertEqual(reply["result"]["ca"], DUMMY_CA)
        self.assertNotIn("cert", reply)
        self.assertNotIn("ca", reply)


class FramingTests(unittest.TestCase):
    def test_take_request_strips_binary_prefix_without_newline(self):
        mod, _root = _fresh(self, dinfo={"did": DID})
        wrapped = _mqtt_wrap({"id": 1, "method": "local.query_did"}, req_id=0x0A)
        brace = wrapped.find(b"{")
        # id 0x0A is a newline sitting in the binary prefix, before `{`.
        self.assertEqual(wrapped[5:9], b"\x0a\x00\x00\x00")
        self.assertIn(b"\n", wrapped[:brace])
        self.assertNotIn(b"\n", wrapped[brace:])
        obj, rest, skipped = mod._take_request(wrapped)
        self.assertIsNone(skipped)
        self.assertEqual(rest, b"")
        self.assertEqual(obj["method"], "local.query_did")
        self.assertEqual(obj["id"], 1)

    def test_take_request_keeps_incomplete_json(self):
        mod, _root = _fresh(self, dinfo={"did": DID})
        buf = bytes.fromhex("0400000000") + b'{"method":"local.query_did"'
        obj, rest, skipped = mod._take_request(buf)
        self.assertIsNone(obj)
        self.assertIsNone(skipped)
        self.assertEqual(rest, buf)

    def test_take_request_newline_helper_still_parses(self):
        mod, _root = _fresh(self, dinfo={"did": DID})
        line = b'{"method":"_internal.hello","id":3}\n'
        obj, rest, skipped = mod._take_request(line)
        self.assertIsNone(skipped)
        self.assertEqual(rest, b"\n")
        self.assertEqual(obj["method"], "_internal.hello")
        self.assertEqual(obj["id"], 3)
        empty, rest2, skipped2 = mod._take_request(rest)
        self.assertIsNone(empty)
        self.assertEqual(skipped2, b"")
        self.assertEqual(rest2, b"")

    def test_take_request_skips_binary_0x7b_in_header_without_deadlock(self):
        mod, _root = _fresh(self, dinfo={"did": DID})
        wrapped = _mqtt_wrap({"id": 12, "method": "local.query_did"}, req_id=0x7B)
        self.assertEqual(wrapped[5], 0x7B)
        obj, rest, skipped = mod._take_request(wrapped)
        self.assertIsNone(skipped)
        self.assertEqual(rest, b"")
        self.assertEqual(obj["method"], "local.query_did")
        self.assertEqual(obj["id"], 12)

    def test_take_request_does_not_smuggle_dict_inside_array_prefix(self):
        mod, _root = _fresh(self, dinfo={"did": DID})
        for payload in (
            b'[{"method":"local.query_did","id":1}]\n',
            b'[{"method":"local.query_did","id":1}',
        ):
            obj, _rest, skipped = mod._take_request(payload)
            self.assertFalse(isinstance(obj, dict), f"smuggled dict from {payload!r}")
            self.assertIsNone(skipped)

        obj, rest, skipped = mod._take_request(b'[]\n{"method":"local.info","id":2}\n')
        self.assertEqual(obj, [])
        self.assertEqual(rest, b'\n{"method":"local.info","id":2}\n')
        self.assertIsNone(skipped)

    def test_main_honors_preset_shutdown_and_clears_in_finally(self):
        mod, _root = _fresh(self, dinfo={"did": DID})
        mod.PORTS = [0]
        mod._SHUTDOWN.set()
        with _captured_log() as buf:
            rc = mod.main()
        self.assertEqual(rc, 0)
        self.assertFalse(mod._SHUTDOWN.is_set())
        self.assertIn("stop signal arrived before startup", buf.getvalue())


class SocketTests(unittest.TestCase):
    @contextlib.contextmanager
    def _running(self, mod):
        with _captured_log() as buf:
            srv = mod.serve_tcp(0)
            try:
                yield srv, buf
            finally:
                srv.shutdown()
                srv.server_close()

    def _connect(self, srv):
        host, port = srv.server_address[:2]
        conn = socket.create_connection((host, port), timeout=5)
        self.addCleanup(conn.close)
        return conn

    def _recv_json_obj(self, conn: socket.socket) -> dict:
        buf = b""
        decoder = json.JSONDecoder()
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                self.fail(f"connection closed before a JSON object, buf={buf!r}")
            buf += chunk
            brace = buf.find(b"{")
            if brace < 0:
                continue
            try:
                obj, _end = decoder.raw_decode(buf[brace:].decode("utf-8"))
            except (ValueError, UnicodeError):
                continue
            if not isinstance(obj, dict):
                self.fail(f"non-object JSON: {obj!r}")
            return obj

    def _recv_exact(self, conn: socket.socket, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                break
            buf += chunk
        return buf

    def test_binary_prefix_query_did_without_newline(self):
        mod, _root = _fresh(self, dinfo={"did": DID, "model": "xiaomi.router.rd08"})
        with self._running(mod) as (srv, _buf):
            conn = self._connect(srv)
            conn.sendall(_mqtt_wrap({"id": 11, "method": "local.query_did"}))
            reply = self._recv_json_obj(conn)
        self.assertEqual(reply["id"], 11)
        self.assertEqual(reply["method"], "local.did")
        self.assertEqual(reply["params"], int(DID))

    def test_raw_json_query_did_reply_has_no_newline(self):
        mod, _root = _fresh(self, dinfo={"did": DID, "model": "xiaomi.router.rd08"})
        req_id = 1244331363
        req = (
            '{"id":%d,"method":"local.query_did","params":{}}' % req_id
        ).encode()
        expected = (
            '{"id":%d,"method":"local.did","params":%d}' % (req_id, int(DID))
        ).encode()
        with self._running(mod) as (srv, _buf):
            conn = self._connect(srv)
            conn.sendall(req)
            got = self._recv_exact(conn, len(expected))
            conn.settimeout(0.2)
            extra = b""
            with contextlib.suppress(socket.timeout, TimeoutError):
                extra = conn.recv(64)
        self.assertEqual(got, expected)
        self.assertEqual(extra, b"")

    def test_raw_json_query_status_reply_has_no_newline(self):
        mod, _root = _fresh(
            self, dinfo={"did": DID, "bound": True, "model": "xiaomi.router.rd08"}
        )
        req_id = 1244331363
        req = (
            '{"method":"local.query_status","params":{},"id":%d}' % req_id
        ).encode()
        expected = (
            '{"id":%d,"method":"local.status","params":"cloud_connected"}'
            % req_id
        ).encode()
        with self._running(mod) as (srv, _buf):
            conn = self._connect(srv)
            conn.sendall(req)
            got = self._recv_exact(conn, len(expected))
            conn.settimeout(0.2)
            extra = b""
            with contextlib.suppress(socket.timeout, TimeoutError):
                extra = conn.recv(64)
        self.assertEqual(got, expected)
        self.assertEqual(extra, b"")

    def test_raw_json_query_country_reply_has_no_newline(self):
        mod, _root = _fresh(
            self,
            dinfo={"did": DID, "model": "xiaomi.router.rd08"},
            secrets={"country": "cn"},
        )
        req_id = 434743951
        req = (
            '{"id":%d,"method":"local.query_country","params":{}}' % req_id
        ).encode()
        expected = (
            '{"id":%d,"method":"local.country","params":"cn"}' % req_id
        ).encode()
        with self._running(mod) as (srv, buf):
            conn = self._connect(srv)
            conn.sendall(req)
            got = self._recv_exact(conn, len(expected))
            conn.settimeout(0.2)
            extra = b""
            with contextlib.suppress(socket.timeout, TimeoutError):
                extra = conn.recv(64)
        self.assertEqual(got, expected)
        self.assertEqual(extra, b"")
        logged = buf.getvalue()
        self.assertNotIn("unhandled method", logged)

    def test_raw_json_get_homeroom_info_reply_has_no_newline(self):
        mod, _root = _fresh(self, dinfo={"did": DID})
        req_id = 383976852
        req = (
            '{"id":%d,"method":"_sync.get_homeroom_info","params":{}}' % req_id
        ).encode()
        expected = ('{"id":%d,"result":{}}' % req_id).encode()
        with self._running(mod) as (srv, buf):
            conn = self._connect(srv)
            conn.sendall(req)
            got = self._recv_exact(conn, len(expected))
            conn.settimeout(0.2)
            extra = b""
            with contextlib.suppress(socket.timeout, TimeoutError):
                extra = conn.recv(64)
        self.assertEqual(got, expected)
        self.assertEqual(extra, b"")
        logged = buf.getvalue()
        self.assertNotIn("unhandled method", logged)
        self.assertNotIn('"method"', got.decode())

    def test_raw_json_get_access_token_reply_has_no_newline(self):
        mod, _root = _fresh(
            self,
            dinfo={"did": DID, "model": "xiaomi.router.rd08"},
            secrets={"token": FAKE_TOKEN},
        )
        req_id = 434743951
        req = (
            '{"id":%d,"method":"_sync.get_access_token","params":{}}' % req_id
        ).encode()
        expected = (
            '{"id":%d,"result":{"accessToken":"%s"}}' % (req_id, FAKE_TOKEN)
        ).encode()
        with self._running(mod) as (srv, buf):
            conn = self._connect(srv)
            conn.sendall(req)
            got = self._recv_exact(conn, len(expected))
            conn.settimeout(0.2)
            extra = b""
            with contextlib.suppress(socket.timeout, TimeoutError):
                extra = conn.recv(64)
        if got != expected:
            self.fail(
                "get_access_token no-newline reply did not match expected bytes"
                f" (got {len(got)}, expected {len(expected)}; token omitted)"
            )
        self.assertEqual(extra, b"")
        logged = buf.getvalue()
        self.assertNotIn("unhandled method", logged)
        self.assertNotIn(FAKE_TOKEN, logged)
        self.assertNotIn(b'"method"', got)

    def test_raw_json_device_get_cert_reply_has_no_newline(self):
        mod, _root = _fresh(self, dinfo={"did": DID})
        req_id = 383976852
        req = (
            '{"id":%d,"method":"_sync.device_get_cert",'
            '"params":{"csr":"MOCKCSR","device_type":14}}' % req_id
        ).encode()
        expected = ('{"id":%d,"result":{"code":-1}}' % req_id).encode()
        with self._running(mod) as (srv, buf):
            conn = self._connect(srv)
            conn.sendall(req)
            got = self._recv_exact(conn, len(expected))
            conn.settimeout(0.2)
            extra = b""
            with contextlib.suppress(socket.timeout, TimeoutError):
                extra = conn.recv(64)
        self.assertEqual(got, expected)
        self.assertEqual(extra, b"")
        logged = buf.getvalue()
        self.assertNotIn("unhandled method", logged)
        self.assertNotIn('"method"', got.decode())
        self.assertNotIn("MOCKCSR", logged)

    def test_newline_internal_hello_still_ok(self):
        mod, _root = _fresh(self, dinfo={"did": DID})
        with self._running(mod) as (srv, _buf):
            fh = self._connect(srv).makefile("rwb")
            fh.write(b'{"method":"_internal.hello","id":5}\n')
            fh.flush()
            raw = fh.readline()
        self.assertTrue(raw.endswith(b"\n"), raw)
        reply = json.loads(raw)
        self.assertEqual(reply["id"], 5)
        self.assertEqual(reply["method"], "_internal.hello")
        self.assertEqual(reply["result"], "ok")

    def test_missing_cert_files_over_tcp_are_code_minus_1(self):
        mod, _root = _fresh(self, dinfo={"did": DID})
        with self._running(mod) as (srv, _buf):
            fh = self._connect(srv).makefile("rwb")
            fh.write(b'{"method":"_sync.device_get_cert","id":9}\n')
            fh.flush()
            reply = json.loads(fh.readline())
        self.assertEqual(reply["id"], 9)
        self.assertNotIn("method", reply)
        self.assertEqual(list(reply.keys()), ["id", "result"])
        self.assertEqual(reply["result"], {"code": -1})
        self.assertNotIn("cert", reply["result"])
        self.assertNotIn("ca", reply["result"])

    def test_cert_pem_is_not_logged(self):
        mod, _root = _fresh(
            self,
            dinfo={"did": DID},
            certs={"cert": DUMMY_CERT, "ca": DUMMY_CA},
        )
        with self._running(mod) as (srv, buf):
            fh = self._connect(srv).makefile("rwb")
            fh.write(b'{"method":"_sync.device_get_cert","id":1}\n')
            fh.flush()
            reply = json.loads(fh.readline())
        self.assertEqual(reply["id"], 1)
        self.assertNotIn("method", reply)
        self.assertEqual(reply["result"]["code"], 0)
        self.assertEqual(reply["result"]["cert"], DUMMY_CERT)
        self.assertEqual(reply["result"]["ca"], DUMMY_CA)
        logged = buf.getvalue()
        self.assertNotIn("MOCKCERT", logged)
        self.assertNotIn("MOCKCA", logged)
        self.assertNotIn("BEGIN CERTIFICATE", logged)
        self.assertNotIn(DUMMY_CERT, logged)

    def test_newline_less_flood_without_json_still_closes(self):
        mod, _root = _fresh(self, dinfo={"did": DID})
        with self._running(mod) as (srv, _buf):
            conn = self._connect(srv)
            fh = conn.makefile("rwb")
            blob = b"x" * (mod._MAX_LINE + 8192)
            with contextlib.suppress(OSError):
                conn.sendall(blob)
            leftover = fh.readline()
            self.assertEqual(leftover, b"", "server kept buffering an unterminated line")
            fh2 = self._connect(srv).makefile("rwb")
            fh2.write(b'{"method":"_internal.hello","id":8}\n')
            fh2.flush()
            reply = json.loads(fh2.readline())
        self.assertEqual(reply["id"], 8)
        self.assertEqual(reply["result"], "ok")


if __name__ == "__main__":
    unittest.main()
