"""Offline end-to-end hardening tests for luci/luci_shim.py.

Runs the real server class main() uses on 127.0.0.1 and talks to it with
http.client (plus raw sockets for malformed framing that http.client
refuses to produce). No network beyond loopback, no real identity.
"""
import ast
import contextlib
import importlib.util
import io
import json
import os
import random
import select
import socket
import struct
import sys
import tempfile
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path
from threading import Event, Thread, Timer
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PROD_DID = "100000001"
PROD_MAC = "02:00:00:00:02:02"


def _sandbox_root(base: Path) -> Path:
    """A throwaway XIAOMIHUB_ROOT holding the two tracked files the shim reads.

    The shim and the libraries it imports build every path they write from
    XIAOMIHUB_ROOT: data/local/device_list.json, data/local/mesh_role.json.
    Pointing it at the checkout (the old `setdefault`) made a suite run write
    the checkout's data/local, which in the main tree is the live store the
    running services share. hub.yaml and platform.conf are copied byte for
    byte, so every gate reads the same values it read from the checkout.
    """
    root = base / "xh-root"
    root.mkdir()
    for name in ("hub.yaml", "platform.conf"):
        (root / name).write_bytes((ROOT / name).read_bytes())
    return root


def _load_shim(identity_dir: Path, root: Path):
    os.environ["IDENTITY_DIR"] = str(identity_dir)
    os.environ["XIAOMIHUB_ROOT"] = str(root)
    os.environ["XIAOMIHUB_LIB"] = str(ROOT / "lib")
    spec = importlib.util.spec_from_file_location(
        "luci_shim_security_under_test", ROOT / "luci" / "luci_shim.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _raw_request(port: int, data: bytes, timeout: float = 3.0) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.sendall(data)
        chunks = []
        with contextlib.suppress(TimeoutError, ConnectionResetError):
            while True:
                buf = sock.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
    return b"".join(chunks)


class ShimServerTestCase(unittest.TestCase):
    """Shared server setup: fresh identity dir + running shim per test."""

    def setUp(self):
        # Snapshot the environment before anything below sets a value, so
        # the cleanup (which runs after tearDown) restores the caller's
        # environment rather than putting XH_OFFLINE=1 back.
        env_patch = patch.dict(os.environ)
        env_patch.start()
        self.addCleanup(env_patch.stop)
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self._offline_env = os.environ.get("XH_OFFLINE")
        os.environ["XH_OFFLINE"] = "1"
        self.tmp = tempfile.TemporaryDirectory()
        ident = Path(self.tmp.name)
        self.root_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.root_tmp.cleanup)
        root = _sandbox_root(Path(self.root_tmp.name))
        (ident / "dinfo.json").write_text(json.dumps({
            "did": "1990000423",
            "model": "xiaomi.router.rd08",
            "mac": "02:00:00:00:04:23",
            "bound": False,
        }))
        (ident / "secrets.json").write_text("{}\n")
        self.mod = _load_shim(ident, root)
        # device_list fixes these four paths when it is first imported, and
        # in a one-process `unittest discover` that import happened under
        # whatever XIAOMIHUB_ROOT the first module had. Re-point them here.
        dl = sys.modules["device_list"]
        for attr, rel in (("REPO", ""),
                          ("STORE_PATH", "data/local/device_list.json"),
                          ("DEFAULT_INVENTORY", "inventory.json"),
                          ("STOK_FILE", "identity/incoming/xq_stok")):
            patcher = patch.object(dl, attr, root / rel if rel else root)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.httpd = self.mod.BoundedHTTPServer(("127.0.0.1", 0), self.mod.Handler)
        self.port = self.httpd.server_address[1]
        Thread(
            target=self.httpd.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        ).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        if self._offline_env is None:
            os.environ.pop("XH_OFFLINE", None)
        else:
            os.environ["XH_OFFLINE"] = self._offline_env
        if self._ident_env is None:
            os.environ.pop("IDENTITY_DIR", None)
        else:
            os.environ["IDENTITY_DIR"] = self._ident_env
        self.tmp.cleanup()

    def _conn(self, timeout: float = 3.0) -> HTTPConnection:
        return HTTPConnection("127.0.0.1", self.port, timeout=timeout)

    def _stok_path(self, path: str, tok: str | None = None) -> str:
        token = tok if tok is not None else self.mod.new_stok()
        if ";stok=" in path:
            return path
        if path.startswith("/cgi-bin/luci/"):
            return "/cgi-bin/luci/;stok=" + token + path[len("/cgi-bin/luci"):]
        return f"/;stok={token}{path}"

    def _fetch_challenge(self) -> str:
        conn = self._conn()
        conn.request("GET", "/cgi-bin/luci/api/xqsystem/login_challenge")
        resp = conn.getresponse()
        data = json.loads(resp.read())
        conn.close()
        self.assertEqual(data.get("code"), 0, data)
        return data["nonce"]

    def _post_json(
        self,
        path: str,
        payload: dict,
        headers: dict | None = None,
        *,
        timeout: float = 3.0,
    ):
        conn = self._conn(timeout=timeout)
        hdrs = {"Content-Type": "application/json"}
        hdrs.update(headers or {})
        conn.request("POST", path, json.dumps(payload).encode(), hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp, json.loads(raw) if raw else {}

    def _state_did(self) -> str:
        conn = self._conn()
        conn.request("GET", "/api/state")
        state = json.loads(conn.getresponse().read())
        conn.close()
        return state.get("did")


class BodyLimitTests(ShimServerTestCase):
    def test_oversized_body_rejected_413(self):
        big = {"did": "1990000999", "model": "x" * (self.mod.MAX_BODY_BYTES + 10)}
        resp, err = self._post_json("/api/save", big)
        self.assertEqual(resp.status, 413)
        self.assertEqual(err.get("code"), 413)
        self.assertIn("large", err.get("error") or "")
        self.assertEqual(self._state_did(), "1990000423")  # nothing written

    def test_malformed_json_rejected_400(self):
        conn = self._conn()
        conn.request("POST", "/api/save", b"{not json",
                     {"Content-Type": "application/json"})
        resp = conn.getresponse()
        err = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 400)
        self.assertEqual(err.get("code"), 400)
        self.assertIn("JSON", err.get("error") or "")
        self.assertEqual(self._state_did(), "1990000423")

    def test_deeply_nested_json_rejected_400(self):
        # ~60 KB of brackets fits inside MAX_BODY_BYTES but overflows the
        # decoder's recursion, which is a RecursionError rather than a
        # JSONDecodeError. _body() runs before every auth check, so this
        # used to take the handler down: no response, connection dropped,
        # and a full traceback on stderr that does not go through the
        # bounded access log.
        depth = 30000
        conn = self._conn()
        conn.request("POST", "/api/save", b"[" * depth + b"]" * depth,
                     {"Content-Type": "application/json"})
        resp = conn.getresponse()
        err = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 400)
        self.assertEqual(err.get("code"), 400)
        self.assertIn("JSON", err.get("error") or "")
        self.assertEqual(self._state_did(), "1990000423")

    def test_the_shim_still_serves_after_a_nested_json_post(self):
        depth = 30000
        for _ in range(3):
            conn = self._conn()
            try:
                conn.request("POST", "/api/save", b"{" + b'"a":{' * depth,
                             {"Content-Type": "application/json"})
                conn.getresponse().read()
            except (BrokenPipeError, ConnectionResetError):
                # 150 KB exceeds MAX_BODY_BYTES, so the server may emit 413 and
                # close the socket before client sendall finishes under load.
                pass
            finally:
                conn.close()
        # An unauthenticated peer must not be able to leave the listener
        # worse off than it found it.
        conn = self._conn()
        conn.request("GET", "/api/state")
        resp = conn.getresponse()
        body = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertIn("did", json.dumps(body))

    def test_nested_json_on_an_unauthenticated_route_is_also_400(self):
        # login is reached before any stok check, so it is the route a peer
        # would actually use.
        depth = 30000
        conn = self._conn()
        conn.request("POST", "/cgi-bin/luci/api/xqsystem/login",
                     b"[" * depth + b"]" * depth,
                     {"Content-Type": "application/json"})
        resp = conn.getresponse()
        err = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 400)
        self.assertIn("JSON", err.get("error") or "")

    def test_non_object_json_rejected_400(self):
        conn = self._conn()
        conn.request("POST", "/api/save", b"[1,2,3]",
                     {"Content-Type": "application/json"})
        resp = conn.getresponse()
        err = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 400)
        self.assertIn("object", err.get("error") or "")

    def test_invalid_content_length_rejected_400(self):
        raw = _raw_request(self.port, (
            b"POST /api/save HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: banana\r\n"
            b"\r\n"
        ))
        self.assertIn(b" 400 ", raw.split(b"\r\n", 1)[0])
        self.assertIn(b"invalid Content-Length", raw)

    def test_content_length_is_ascii_decimal_digits_only(self):
        # int() also reads a leading sign, PEP 515 underscores and non-ascii
        # decimal digits, so each of these used to declare a body length
        # nobody wrote. The last one is the digit run int() itself refuses to
        # convert, raising from inside the guard written to catch it.
        for spelling in (b"+5", b"1_0", "５".encode(), b"-5", b"5 5",
                         b"9" * 5000):
            with self.subTest(spelling=spelling):
                raw = _raw_request(self.port, (
                    b"POST /api/save HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: " + spelling + b"\r\n"
                    b"\r\n"
                ))
                self.assertIn(b" 400 ", raw.split(b"\r\n", 1)[0])
                self.assertIn(b"invalid Content-Length", raw)

    def test_disagreeing_content_lengths_rejected_400(self):
        raw = _raw_request(self.port, (
            b"POST /api/save HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 2\r\n"
            b"Content-Length: 40\r\n"
            b"\r\n"
            b"{}"
        ))
        self.assertIn(b" 400 ", raw.split(b"\r\n", 1)[0])
        self.assertIn(b"conflicting Content-Length", raw)
        self.assertEqual(self._state_did(), "1990000423")  # nothing written

    def test_a_form_body_of_only_separators_is_rejected(self):
        # parse_qs builds a list per field name; MAX_BODY_BYTES of "&" is
        # 64k of them, on a route reached before any auth check.
        body = b"&" * (self.mod.MAX_FORM_FIELDS + 10)
        conn = self._conn()
        conn.request("POST", "/api/save", body,
                     {"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        err = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 400)
        self.assertIn("form fields", err.get("error") or "")

    def test_a_form_body_within_the_field_ceiling_still_parses(self):
        save = self._stok_path("/api/save")
        resp, _err = self._post_json(save, {})
        self.assertEqual(resp.status, 200)
        conn = self._conn()
        conn.request("POST", save, b"did=1990000777&model=xiaomi.router.rd08",
                     {"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertEqual(self._state_did(), "1990000777")

    def _state(self) -> dict:
        conn = self._conn()
        conn.request("GET", "/api/state")
        state = json.loads(conn.getresponse().read())
        conn.close()
        return state

    def _post_form(self, path: str, body: bytes):
        conn = self._conn()
        conn.request("POST", path, body,
                     {"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp, raw

    def test_a_blank_form_field_clears_the_value_a_blank_json_one_clears(self):
        # save_public() writes a public field when the key is in the body, so
        # `{"mac": ""}` clears the stored mac and `{}` keeps it. parse_qs drops
        # a blank value by default, so `mac=` arrived as no key at all: the
        # form encoding of the request answered 200 and wrote nothing, while
        # the JSON encoding of the same request cleared the field.
        self.assertEqual(self._state()["mac"], "02:00:00:00:04:23")
        resp, _raw = self._post_form(self._stok_path("/api/save"), b"mac=")
        self.assertEqual(resp.status, 200)
        self.assertEqual(self._state()["mac"], "")

    def test_the_two_encodings_of_one_body_agree(self):
        save = self._stok_path("/api/save")
        self._post_json(save, {"mac": "02:00:00:00:09:99",
                               "source_host": "192.168.1.77"})
        self._post_json(save, {"mac": "", "source_host": ""})
        as_json = self._state()
        self._post_json(save, {"mac": "02:00:00:00:09:99",
                               "source_host": "192.168.1.77"})
        self._post_form(save, b"mac=&source_host=")
        as_form = self._state()
        self.assertEqual(as_form["mac"], "")
        self.assertEqual(as_form["source_host"], "")
        self.assertEqual(as_form, as_json)

    def test_an_omitted_form_field_still_keeps_the_stored_value(self):
        # Only a field the body carries is a write. This is the half that was
        # never broken, and it is what "blank" now has to stay distinct from.
        resp, _raw = self._post_form(self._stok_path("/api/save"), b"model=xiaomi.router.rd08")
        self.assertEqual(resp.status, 200)
        self.assertEqual(self._state()["mac"], "02:00:00:00:04:23")

    def test_a_blank_secret_field_still_keeps_the_stored_secret(self):
        # 可留空保持原值: save_public() stores a secret only when it is
        # truthy, so a blank one is no write rather than an erasure.
        save = self._stok_path("/api/save")
        self._post_json(save, {"miot_key": "kkkk", "token": "tttt"})
        self.assertTrue(self._state()["has_key"])
        self.assertTrue(self._state()["has_token"])
        resp, _raw = self._post_form(save, b"miot_key=&token=")
        self.assertEqual(resp.status, 200)
        state = self._state()
        self.assertTrue(state["has_key"])
        self.assertTrue(state["has_token"])

    def test_a_blank_form_did_is_still_validated_rather_than_dropped(self):
        save = self._stok_path("/api/save")
        resp, raw = self._post_form(save, b"did=")
        self.assertEqual(resp.status, 200)
        self.assertEqual(self._state()["did"], "")
        resp, raw = self._post_form(save, b"did=%EF%BC%91%EF%BC%92")
        self.assertEqual(resp.status, 403)
        self.assertIn("invalid did", json.loads(raw).get("error") or "")

    def test_chunked_transfer_encoding_rejected_411(self):
        raw = _raw_request(self.port, (
            b"POST /api/save HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"\r\n"
            b"0\r\n\r\n"
        ))
        self.assertIn(b" 411 ", raw.split(b"\r\n", 1)[0])

    # The guard above used to be `headers.get("Transfer-Encoding")`, which is
    # the *first* value of the header tested for truthiness. Each of these
    # spellings puts something falsy in that slot with the chunked declaration
    # somewhere the guard could not see, so each one used to be served — and
    # served as an *empty* body, because with the 411 skipped there was no
    # Content-Length either, so _body() parsed b"" as {} and the route ran on
    # fields the peer had not sent.
    _TE_SPELLINGS = (
        b"Transfer-Encoding: \r\nTransfer-Encoding: chunked\r\n",
        b"Transfer-Encoding:\r\nTransfer-Encoding: chunked\r\n",
        b"Transfer-Encoding: \r\n",
        b"transfer-encoding: \r\nTransfer-Encoding: chunked\r\n",
    )

    def test_every_spelling_of_a_transfer_encoding_is_refused(self):
        for header in self._TE_SPELLINGS:
            with self.subTest(header=header):
                raw = _raw_request(self.port, (
                    b"POST /api/save HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Content-Type: application/json\r\n"
                    + header +
                    b"\r\n"
                    b'8\r\n{"did":1}\r\n0\r\n\r\n'
                ))
                self.assertIn(b" 411 ", raw.split(b"\r\n", 1)[0])

    def test_a_refused_framing_never_reached_the_route(self):
        """The 411 is not cosmetic: /api/save is a write.

        With the blank header ahead of the chunked one, the old guard passed,
        _content_length() found nothing and returned 0, and `{}` reached
        save_public() — which answered 200 and logged an identity write for a
        request whose body was still in the socket. A did in the chunk data
        proves the other half: it was never parsed either way, so the stored
        did staying put is what the refusal has to hold.
        """
        for header in self._TE_SPELLINGS:
            with self.subTest(header=header):
                raw = _raw_request(self.port, (
                    b"POST /api/save HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Content-Type: application/json\r\n"
                    + header +
                    b"\r\n"
                    b'14\r\n{"did":"1990000777"}\r\n0\r\n\r\n'
                ))
                self.assertNotIn(b" 200 ", raw.split(b"\r\n", 1)[0])
                self.assertEqual(self._state_did(), "1990000423")

    def test_a_content_length_body_is_still_served(self):
        # The guard refuses the header's presence rather than its value, so
        # the control is that an ordinary framed POST is untouched.
        resp, _err = self._post_json(self._stok_path("/api/save"), {"did": "1990000777"})
        self.assertEqual(resp.status, 200)
        self.assertEqual(self._state_did(), "1990000777")

    def test_truncated_body_rejected_400(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=3) as sock:
            sock.sendall(
                b"POST /api/save HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: 100\r\n"
                b"\r\n"
                b'{"did":'
            )
            sock.shutdown(socket.SHUT_WR)
            chunks = []
            with contextlib.suppress(TimeoutError, ConnectionResetError):
                while True:
                    buf = sock.recv(4096)
                    if not buf:
                        break
                    chunks.append(buf)
        raw = b"".join(chunks)
        self.assertIn(b" 400 ", raw.split(b"\r\n", 1)[0])
        self.assertIn(b"truncated", raw)


class CsrfTests(ShimServerTestCase):
    def test_cross_origin_save_rejected(self):
        resp, err = self._post_json(
            self._stok_path("/api/save"), {"did": "1990000777"},
            headers={"Origin": "http://evil.example"},
        )
        self.assertEqual(resp.status, 403)
        self.assertIn("cross-origin", err.get("error") or "")
        self.assertEqual(self._state_did(), "1990000423")

    def test_cross_origin_mesh_reset_rejected(self):
        conn = self._conn()
        conn.request("POST", self._stok_path("/api/mesh-reset"), b"",
                     {"Origin": "https://attacker.test"})
        resp = conn.getresponse()
        err = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 403)
        self.assertIn("cross-origin", err.get("error") or "")

    def test_cross_origin_referer_rejected(self):
        resp, err = self._post_json(
            self._stok_path("/api/save"), {"did": "1990000777"},
            headers={"Referer": "http://evil.example/csrf.html"},
        )
        self.assertEqual(resp.status, 403)
        self.assertEqual(self._state_did(), "1990000423")

    def test_null_origin_rejected(self):
        resp, _err = self._post_json(
            self._stok_path("/api/save"), {"did": "1990000777"}, headers={"Origin": "null"},
        )
        self.assertEqual(resp.status, 403)

    def test_same_origin_allowed(self):
        origin = f"http://127.0.0.1:{self.port}"
        resp, saved = self._post_json(
            self._stok_path("/api/save"), {"did": "1990000555"},
            headers={"Origin": origin, "Host": f"127.0.0.1:{self.port}"},
        )
        self.assertEqual(resp.status, 200)
        self.assertEqual(saved.get("did"), "1990000555")

    def test_localhost_origin_allowed(self):
        resp, saved = self._post_json(
            self._stok_path("/api/save"), {"did": "1990000556"},
            headers={"Origin": f"http://localhost:{self.port}"},
        )
        self.assertEqual(resp.status, 200)
        self.assertEqual(saved.get("did"), "1990000556")

    def test_no_origin_allowed_for_scripts(self):
        resp, saved = self._post_json(self._stok_path("/api/save"), {"did": "1990000557"})
        self.assertEqual(resp.status, 200)
        self.assertEqual(saved.get("did"), "1990000557")

    def test_other_loopback_port_rejected(self):
        # An origin is scheme + host + port. Every other service on this box
        # shares 127.0.0.1, so accepting any loopback hostname regardless of
        # port let a page from a local dev server, a container publishing to
        # loopback, or any local app with an XSS write the identity.
        save = self._stok_path("/api/save")
        for origin in (
            "http://127.0.0.1:9999",
            "http://localhost:3000",
            "https://127.0.0.1:8443",
            "http://[::1]:1234",
        ):
            with self.subTest(origin=origin):
                resp, err = self._post_json(
                    save, {"did": "1990000777"},
                    headers={"Origin": origin},
                )
                self.assertEqual(resp.status, 403)
                self.assertIn("cross-origin", err.get("error") or "")
                self.assertEqual(self._state_did(), "1990000423")

    def test_other_loopback_port_cannot_reset_the_mesh(self):
        conn = self._conn()
        conn.request("POST", self._stok_path("/api/mesh-reset"), b"",
                     {"Origin": f"http://127.0.0.1:{self.port + 1}"})
        resp = conn.getresponse()
        err = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 403)
        self.assertIn("cross-origin", err.get("error") or "")

    def test_a_referer_from_another_loopback_port_is_rejected(self):
        resp, _err = self._post_json(
            self._stok_path("/api/save"), {"did": "1990000777"},
            headers={"Referer": f"http://localhost:{self.port + 1}/panel.html"},
        )
        self.assertEqual(resp.status, 403)
        self.assertEqual(self._state_did(), "1990000423")

    def test_a_malformed_port_in_the_origin_is_rejected(self):
        # urlparse accepts this; .port raises only when it is read.
        resp, _err = self._post_json(
            self._stok_path("/api/save"), {"did": "1990000777"},
            headers={"Origin": "http://127.0.0.1:notaport"},
        )
        self.assertEqual(resp.status, 403)
        self.assertEqual(self._state_did(), "1990000423")

    def test_a_rebound_name_is_not_same_origin(self):
        # Origin used to be accepted whenever it equalled the Host header,
        # and Host is the peer's to write. A browser cannot forge it, but a
        # page on a name that resolves to 127.0.0.1 does not have to: it
        # fetches http://evil.example:<our port>/ and both headers agree,
        # both naming evil.example. Only 127.0.0.1 gets this far in the
        # first place, so a non-loopback origin is never ours.
        save = self._stok_path("/api/save")
        for name in ("evil.example", "rebound.test", "xn--e1afmkfd.example"):
            with self.subTest(name=name):
                resp, err = self._post_json(
                    save, {"did": "1990000777"},
                    headers={"Host": f"{name}:{self.port}",
                             "Origin": f"http://{name}:{self.port}"},
                )
                self.assertEqual(resp.status, 403)
                self.assertIn("cross-origin", err.get("error") or "")
                self.assertEqual(self._state_did(), "1990000423")

    def test_a_rebound_name_cannot_reset_the_mesh_either(self):
        conn = self._conn()
        conn.request("POST", self._stok_path("/api/mesh-reset"), b"",
                     {"Host": f"evil.example:{self.port}",
                      "Origin": f"http://evil.example:{self.port}"})
        resp = conn.getresponse()
        err = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 403)
        self.assertIn("cross-origin", err.get("error") or "")

    def test_an_agreeing_host_does_not_skip_the_port_check(self):
        # The other half of the same shortcut: it returned True before the
        # port was ever compared, so a neighbour on loopback only had to
        # send a Host that matched its own Origin.
        neighbour = f"127.0.0.1:{self.port + 1}"
        resp, err = self._post_json(
            self._stok_path("/api/save"), {"did": "1990000777"},
            headers={"Host": neighbour, "Origin": f"http://{neighbour}"},
        )
        self.assertEqual(resp.status, 403)
        self.assertIn("cross-origin", err.get("error") or "")
        self.assertEqual(self._state_did(), "1990000423")

    def test_a_hostile_host_header_cannot_refuse_a_real_panel_post(self):
        # The check reads the server, not the request, so a Host that names
        # nothing must not change the answer for a genuine same-origin POST.
        resp, saved = self._post_json(
            self._stok_path("/api/save"), {"did": "1990000559"},
            headers={"Host": "evil.example", "Origin": f"http://127.0.0.1:{self.port}"},
        )
        self.assertEqual(resp.status, 200)
        self.assertEqual(saved.get("did"), "1990000559")

    def test_loopback_aliasing_on_our_own_port_still_allowed(self):
        # Any loopback spelling of this server on the port it is actually
        # listening on is the same origin, whatever the Host header says.
        save = self._stok_path("/api/save")
        for host, origin in (
            (f"127.0.0.1:{self.port}", f"http://localhost:{self.port}"),
            (f"localhost:{self.port}", f"http://127.0.0.1:{self.port}"),
            (f"127.0.0.1:{self.port}", f"http://[::1]:{self.port}"),
        ):
            with self.subTest(origin=origin):
                did = f"19900007{self.port % 100:02d}"
                resp, saved = self._post_json(
                    save, {"did": did},
                    headers={"Origin": origin, "Host": host},
                )
                self.assertEqual(resp.status, 200)
                self.assertEqual(saved.get("did"), did)

    def test_valid_stok_bypasses_origin_check(self):
        tok = self.mod.new_stok()
        resp, out = self._post_json(
            f"/cgi-bin/luci/;stok={tok}/api/xqsystem/miio_ot",
            {"did": "1990000558"},
            headers={"Origin": "http://evil.example"},
        )
        # stok in the path is unguessable cross-site; token auth stands alone.
        self.assertEqual(resp.status, 200)
        self.assertEqual(out.get("did"), "1990000558")


class PathHandlingTests(ShimServerTestCase):
    def test_duplicate_and_dot_segments_normalized(self):
        conn = self._conn()
        for path in (
            "/cgi-bin//luci/api/xqsystem/init_info",
            "/cgi-bin/luci/./api/xqsystem/init_info",
            "/cgi-bin/luci/api/xqsystem/init_info/",
        ):
            conn.request("GET", path)
            resp = conn.getresponse()
            data = json.loads(resp.read())
            self.assertEqual(resp.status, 200, path)
            self.assertEqual(data.get("code"), 0, path)
        conn.close()

    def test_encoded_traversal_never_serves_files(self):
        conn = self._conn()
        for path in (
            "/cgi-bin/luci/%2e%2e/%2e%2e/etc/passwd",
            "/cgi-bin/luci/..%2f..%2fetc%2fpasswd",
            "/%2e%2e/%2e%2e/etc/passwd",
        ):
            conn.request("GET", path)
            resp = conn.getresponse()
            raw = resp.read()
            self.assertEqual(resp.status, 200, path)  # mirror: 401-in-200
            data = json.loads(raw)
            self.assertEqual(data.get("code"), 401, path)
            self.assertNotIn(b"root:", raw, path)
        conn.close()

    def test_nul_byte_in_path_rejected(self):
        conn = self._conn()
        conn.request("GET", "/cgi-bin/luci/api/%00/init_info")
        resp = conn.getresponse()
        err = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 400)
        self.assertEqual(err.get("code"), 400)

    def test_luci_ubus_prefix_matches_exactly(self):
        conn = self._conn()
        conn.request("GET", "/cgi-bin/luci.ubus/api/xqsystem/init_info")
        resp = conn.getresponse()
        data = json.loads(resp.read())
        self.assertEqual(data.get("code"), 0)
        # A prefix that only shares characters is NOT the luci base.
        conn.request("GET", "/cgi-bin/luciX/api/xqsystem/init_info")
        resp = conn.getresponse()
        data = json.loads(resp.read())
        self.assertEqual(data.get("code"), 401)
        conn.close()

    def test_head_identity_no_body(self):
        conn = self._conn()
        conn.request("HEAD", "/identity")
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertEqual(body, b"")
        self.assertGreater(int(resp.getheader("Content-Length") or 0), 0)

    def test_sidecar_api_routes_do_not_ride_the_luci_prefix(self):
        # /api/save, /api/state and /api/mesh-reset are sidecar routes.
        # _split used to strip /cgi-bin/luci and then match them, so a
        # luci-looking POST wrote identity the same way /api/save does.
        # /identity stays aliased under the prefix (the panel bookmark).
        before = self._state_did()
        resp, body = self._post_json(
            "/cgi-bin/luci/api/save", {"did": "1990000777"},
        )
        self.assertEqual(resp.status, 200)
        self.assertEqual(body.get("code"), 401, body)
        self.assertEqual(self._state_did(), before)

        conn = self._conn()
        conn.request("GET", "/cgi-bin/luci/api/state")
        resp = conn.getresponse()
        data = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertEqual(data.get("code"), 401, data)
        self.assertNotIn("did", data)

        resp, body = self._post_json("/cgi-bin/luci/api/mesh-reset", {})
        self.assertEqual(resp.status, 200)
        self.assertEqual(body.get("code"), 401, body)

        conn = self._conn()
        conn.request("GET", "/cgi-bin/luci/identity")
        page = conn.getresponse().read().decode("utf-8")
        conn.close()
        self.assertIn("填写身份", page)


class ResponseShapeTests(ShimServerTestCase):
    def test_error_responses_are_json_with_nosniff(self):
        conn = self._conn()
        conn.request("GET", "/cgi-bin/luci/api/xqsystem/no_such")
        resp = conn.getresponse()
        err = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertEqual(err, {"code": 401, "msg": "Invalid token"})
        self.assertIn("application/json", resp.getheader("Content-Type") or "")
        self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")

    def test_local_api_errors_carry_error_and_msg(self):
        resp, err = self._post_json(self._stok_path("/api/save"), {"did": PROD_DID})
        self.assertEqual(resp.status, 403)
        self.assertEqual(err.get("code"), 403)
        self.assertEqual(err.get("error"), err.get("msg"))
        self.assertIn("production DID", err["error"])

    def test_unknown_post_with_stok_is_404_shape(self):
        tok = self.mod.new_stok()
        resp, err = self._post_json(
            f"/cgi-bin/luci/;stok={tok}/api/xqsystem/no_such", {}
        )
        self.assertEqual(resp.status, 200)
        self.assertEqual(err, {"code": 404, "msg": "not implemented in shim"})


class HandlerErrorTests(ShimServerTestCase):
    """Nothing that escapes a handler may print a stack to stderr.

    socketserver's handle_error writes a full traceback between two rules,
    past the rate limiting and the stok redaction that every other line on
    the request path goes through — and an unauthenticated peer reaches it
    by declaring a Content-Length, sending less, and resetting.
    """

    def _reset_mid_body(self, path="/cgi-bin/luci/api/xqsystem/login"):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            sock.sendall(
                f"POST {path} HTTP/1.1\r\nHost: x\r\n".encode()
                + b"Content-Type: application/json\r\nContent-Length: 4000\r\n\r\n"
                + b"a" * 10
            )
            # SO_LINGER 0 makes close() send RST rather than FIN, which is what
            # rfile.read() turns into ConnectionResetError.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                            struct.pack("ii", 1, 0))
        finally:
            sock.close()

    def _settle(self, stderr, want: str, tries: int = 60):
        for _ in range(tries):
            if want in stderr.getvalue():
                return stderr.getvalue()
            time.sleep(0.05)
        return stderr.getvalue()

    def test_a_reset_mid_body_is_one_line_not_a_stack(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self._reset_mid_body()
            logged = self._settle(stderr, "hung up mid-request")
        self.assertIn("hung up mid-request", logged)
        self.assertIn("ConnectionResetError", logged)
        self.assertNotIn("Traceback", logged)
        self.assertEqual(len(logged.strip().splitlines()), 1)

    def test_a_flood_of_resets_cannot_choose_how_much_gets_logged(self):
        # The whole point of routing this through access_log: the line is
        # the peer's to trigger, so its budget is the shim's to set.
        self.mod.access_log.reset()
        self.addCleanup(self.mod.access_log.reset)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            for _ in range(self.mod.access_log.burst + 25):
                self._reset_mid_body()
            time.sleep(1.0)
        lines = stderr.getvalue().strip().splitlines()
        self.assertLessEqual(len(lines), self.mod.access_log.burst)

    def test_the_listener_still_serves_after_a_reset(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self._reset_mid_body()
            time.sleep(0.2)
        self.assertEqual(self._state_did(), "1990000423")

    def test_a_reset_gives_its_connection_slot_back(self):
        self.httpd.max_connections = 8
        with contextlib.redirect_stderr(io.StringIO()):
            for _ in range(self.httpd.max_connections + 4):
                self._reset_mid_body()
                deadline = time.monotonic() + 2.0
                while self.httpd.live_connections >= self.httpd.max_connections and time.monotonic() < deadline:
                    time.sleep(0.01)
            deadline = time.monotonic() + 3.0
            while self.httpd.live_connections > 0 and time.monotonic() < deadline:
                time.sleep(0.02)
        self.assertEqual(self.httpd.live_connections, 0)

    def test_a_defect_still_names_itself_and_where_it_happened(self):
        # A stack is what an operator needs here, and one line is what stays
        # bounded; the innermost frames are the part that locates the bug.
        def boom():
            raise RuntimeError("no state for you")

        self.mod.crash_log.reset()
        self.addCleanup(self.mod.crash_log.reset)
        with patch.object(self.mod, "public_state", boom):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                conn = self._conn()
                conn.request("GET", "/api/state")
                with contextlib.suppress(Exception):
                    conn.getresponse().read()
                conn.close()
                logged = self._settle(stderr, "error serving")
        self.assertIn("RuntimeError: no state for you", logged)
        self.assertIn("boom", logged)
        self.assertNotIn("Traceback", logged)
        self.assertEqual(len(logged.strip().splitlines()), 1)

    def test_a_defect_that_quotes_the_body_is_still_one_short_line(self):
        # An exception is free to quote whatever it choked on, and on this
        # path that can be a whole request body. The frames locate the
        # defect, so they are the part that must survive the cut.
        def quotes_the_body():
            raise ValueError("x" * self.mod.MAX_BODY_BYTES)

        self.mod.crash_log.reset()
        self.addCleanup(self.mod.crash_log.reset)
        with patch.object(self.mod, "public_state", quotes_the_body):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                conn = self._conn()
                conn.request("GET", "/api/state")
                with contextlib.suppress(Exception):
                    conn.getresponse().read()
                conn.close()
                logged = self._settle(stderr, "error serving")
        line = logged.strip()
        self.assertEqual(len(line.splitlines()), 1)
        self.assertLess(len(line), self.mod.MAX_LOG_LINE + 300, len(line))
        self.assertIn("ValueError", line)
        self.assertIn("quotes_the_body", line)

    def test_a_defect_keeps_its_own_budget_from_the_hangups(self):
        # Separate limiters: a peer resetting in a loop must not be able to
        # hide the line that reports a real bug.
        self.mod.access_log.reset()
        self.mod.crash_log.reset()
        self.addCleanup(self.mod.access_log.reset)
        self.addCleanup(self.mod.crash_log.reset)
        for _ in range(self.mod.access_log.burst + 10):
            self.mod.access_log("filler")
        with patch.object(self.mod, "public_state",
                          side_effect=RuntimeError("still reported")):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                conn = self._conn()
                conn.request("GET", "/api/state")
                with contextlib.suppress(Exception):
                    conn.getresponse().read()
                conn.close()
                logged = self._settle(stderr, "still reported")
        self.assertIn("error serving", logged)
        self.assertIn("still reported", logged)
        self.assertNotIn("Traceback", logged)

    def test_a_stok_in_a_crash_line_is_still_redacted(self):
        self.mod.crash_log.reset()
        self.addCleanup(self.mod.crash_log.reset)
        tok = self.mod.new_stok()
        with patch.object(self.mod, "miio_ot_state",
                          side_effect=RuntimeError(f";stok={tok} leaked")):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                conn = self._conn()
                conn.request("GET", f"/cgi-bin/luci/;stok={tok}/api/xqsystem/miio_ot")
                with contextlib.suppress(Exception):
                    conn.getresponse().read()
                conn.close()
                logged = self._settle(stderr, "error serving")
        self.assertIn("error serving", logged)
        self.assertNotIn(tok, logged)


class RequestReaderTests(ShimServerTestCase):
    """_RequestReader against a fake socket and a fake clock.

    Handler.timeout is armed once by socketserver and is a per-operation
    budget: reading a request is many recvs — request line, up to a hundred
    header lines, then the body — and each of them used to get the whole 30s
    again, so a peer that sent one byte per pass paid 30s per byte for a
    handler thread on a route that needs no stok.
    """

    class Trickle:
        """A peer that answers every recv with one byte, and takes its time."""

        def __init__(self, clock, cost=0.4):
            self.clock = clock
            self.cost = cost
            self.timeouts: list = []
            self.reads = 0

        def settimeout(self, value):
            self.timeouts.append(value)

        def recv_into(self, buf):
            self.reads += 1
            self.clock[0] += self.cost
            buf[0:1] = b"x"
            return 1

    def test_a_trickle_cannot_outlast_the_budget(self):
        clock = [100.0]
        sock = self.Trickle(clock)
        reader = self.mod._RequestReader(sock, 2.0, 30.0, now=lambda: clock[0])
        got = bytearray()
        with self.assertRaises(TimeoutError):
            for _ in range(1000):
                got += reader.read(1)
        self.assertEqual(len(got), 5)  # 2.0s of budget at 0.4s a byte
        self.assertLess(clock[0], 102.0 + 0.4)

    def test_each_recv_is_armed_with_what_is_left_and_hands_back_the_idle_one(self):
        # The write side shares the socket: a reply must get its own 30s
        # however little of the read budget is left when it starts.
        clock = [0.0]
        sock = self.Trickle(clock, cost=0.5)
        reader = self.mod._RequestReader(sock, 2.0, 30.0, now=lambda: clock[0])
        reader.read(1)
        reader.read(1)
        self.assertEqual(sock.timeouts, [2.0, 30.0, 1.5, 30.0])

    def test_one_recv_still_never_waits_past_the_idle_ceiling(self):
        # The budget is a second bound, not a replacement: a connection that
        # goes quiet is dropped as early as it always was.
        clock = [0.0]
        sock = self.Trickle(clock, cost=0.0)
        reader = self.mod._RequestReader(sock, 30.0, 5.0, now=lambda: clock[0])
        reader.read(1)
        self.assertEqual(sock.timeouts[0], 5.0)

    def test_a_spent_budget_reads_nothing_at_all(self):
        class Tripwire:
            def settimeout(self, _value):
                pass

            def recv_into(self, _buf):
                raise AssertionError("read past the deadline")

        reader = self.mod._RequestReader(Tripwire(), 0.0, 30.0)
        with self.assertRaises(TimeoutError):
            reader.read(1)


class ReplyWriterTests(ShimServerTestCase):
    """_ReplyWriter against a fake socket and a fake clock.

    The other half of the same per-operation reading of Handler.timeout.
    sendall() builds one deadline inside itself, so a single write is
    bounded — but a reply is the header block and then the body, so a peer
    that finished its request and then stopped reading collected the full
    timeout twice, on top of a read budget that had already been spent.
    """

    class Stall:
        """A peer that takes its time accepting every send."""

        def __init__(self, clock, cost=0.5):
            self.clock = clock
            self.cost = cost
            self.timeouts: list = []
            self.sent = bytearray()

        def settimeout(self, value):
            self.timeouts.append(value)

        def sendall(self, data):
            self.clock[0] += self.cost
            self.sent += bytes(data)

    def _writer(self, clock, budget=2.0, cost=0.5):
        sock = self.Stall(clock, cost=cost)
        return sock, self.mod._ReplyWriter(sock, budget, now=lambda: clock[0])

    def test_the_writes_of_one_reply_share_one_deadline(self):
        # The headers and then the body: two sends, one budget between them.
        clock = [0.0]
        sock, writer = self._writer(clock)
        writer.write(b"headers")
        writer.write(b"body")
        self.assertEqual(sock.timeouts, [2.0, 1.5])

    def test_a_reply_nobody_reads_cannot_outlast_the_budget(self):
        clock = [100.0]
        sock, writer = self._writer(clock, budget=2.0, cost=0.4)
        with self.assertRaises(TimeoutError):
            for _ in range(1000):
                writer.write(b"x")
        self.assertEqual(len(sock.sent), 5)  # 2.0s of budget at 0.4s a send
        self.assertLess(clock[0], 102.0 + 0.4)

    def test_the_budget_starts_at_the_reply_not_at_the_connection(self):
        # Whatever the read half spent, the reply gets the whole budget: this
        # is one deadline per reply, not one per connection.
        clock = [0.0]
        sock, writer = self._writer(clock)
        clock[0] += 29.0  # the request was read slowly
        writer.write(b"headers")
        self.assertEqual(sock.timeouts, [2.0])

    def test_each_reply_gets_its_own_budget(self):
        # The 100-continue shape: BaseHTTPRequestHandler answers an `Expect`
        # header with a reply of its own and *then* reads the body, so the
        # budget cannot be armed once for the life of the connection either.
        clock = [0.0]
        sock, writer = self._writer(clock)
        writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        clock[0] += 20.0  # the body arrived slowly
        writer.start_reply()
        writer.write(b"headers")
        self.assertEqual(sock.timeouts, [2.0, 2.0])

    def test_a_spent_budget_sends_nothing_at_all(self):
        class Tripwire:
            def settimeout(self, _value):
                pass

            def sendall(self, _data):
                raise AssertionError("wrote past the deadline")

        writer = self.mod._ReplyWriter(Tripwire(), 0.0)
        with self.assertRaises(TimeoutError):
            writer.write(b"x")

    def test_write_reports_what_it_sent(self):
        # http.server's own writer returns the byte count; a raw stream that
        # returns None would be a short write to anything that checks.
        clock = [0.0]
        _sock, writer = self._writer(clock)
        self.assertEqual(writer.write(b"twelve bytes"), 12)
        self.assertEqual(writer.write(memoryview(b"four")), 4)


class ReplyBudgetTests(ShimServerTestCase):
    """The reply deadline through the real server, over a real socket."""

    def _settle(self, stderr, want: str, tries: int = 60):
        for _ in range(tries):
            if want in stderr.getvalue():
                return stderr.getvalue()
            time.sleep(0.05)
        return stderr.getvalue()

    def _drain_slots(self, limit: float = 5.0) -> int:
        deadline = time.monotonic() + limit
        while self.httpd.live_connections and time.monotonic() < deadline:
            time.sleep(0.01)
        return self.httpd.live_connections

    def test_the_reply_is_written_under_its_own_budget(self):
        # What the socket is armed with while the reply goes out. Per sendall
        # — the old bound — this was Handler.timeout, once, for each of the
        # two sends a reply costs.
        self.mod.Handler.timeout = 30
        self.mod.REPLY_WRITE_BUDGET = 0.5
        armed: list = []
        real = self.mod.Handler._send

        def spy(handler, *args, **kwargs):
            real(handler, *args, **kwargs)
            armed.append(handler.connection.gettimeout())

        with patch.object(self.mod.Handler, "_send", spy):
            conn = self._conn()
            conn.request("GET", "/api/state")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            resp.read()
            conn.close()
            # The handler records after its last send, which is not the same
            # moment the client has the reply: wait for the thread to go.
            self.assertEqual(self._drain_slots(), 0)
        self.assertEqual(len(armed), 1)
        self.assertGreater(armed[0], 0.0)
        self.assertLessEqual(armed[0], 0.5)

    def test_a_reply_that_cannot_be_written_in_the_budget_is_dropped(self):
        # A budget of zero is every reply refused before its first send: the
        # peer gets a closed connection, not a thread held for the timeout.
        # Nothing is written, so there is no half-sent body either.
        self.mod.Handler.timeout = 30
        self.mod.REPLY_WRITE_BUDGET = 0.0
        with contextlib.redirect_stderr(io.StringIO()):
            raw = _raw_request(self.port, b"GET /api/state HTTP/1.1\r\n"
                                          b"Host: 127.0.0.1\r\n\r\n")
            self.assertEqual(raw, b"")
            self.assertEqual(self._drain_slots(), 0)

    def test_a_100_continue_does_not_spend_the_answer_s_budget(self):
        # curl sends `Expect: 100-continue` for any body over 1 KiB and waits
        # for the interim reply before sending it. That reply is a reply, so a
        # budget armed at the first write would already be spent by the time
        # the body is in — and the peer would get the interim line and nothing
        # else. The budget starts at send_response_only(), which both go
        # through, so the answer gets its own.
        self.mod.Handler.timeout = 30
        self.mod.REPLY_WRITE_BUDGET = 0.3
        body = json.dumps({"did": "1990000777"}).encode()
        save = self._stok_path("/api/save").encode()
        head = (b"POST " + save + b" HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\nExpect: 100-continue\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n")
        got = b""
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(head)
            interim = sock.recv(4096)
            self.assertIn(b"100", interim.split(b"\r\n", 1)[0])
            time.sleep(0.6)  # twice the reply budget, well inside the read one
            sock.sendall(body)
            with contextlib.suppress(TimeoutError, ConnectionResetError):
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    got += chunk
        self.assertIn(b" 200 ", got.split(b"\r\n", 1)[0])
        self.assertEqual(self._state_did(), "1990000777")

    def test_an_ordinary_reply_is_untouched_by_the_budget(self):
        self.assertEqual(self.mod.REPLY_WRITE_BUDGET, 30.0)
        resp, payload = self._post_json(self._stok_path("/api/save"), {"did": "1990000888"})
        self.assertEqual(resp.status, 200, payload)
        self.assertEqual(self._state_did(), "1990000888")


class RequestBudgetTests(ShimServerTestCase):
    """The same deadline through the real server, over a real socket."""

    def _settle(self, stderr, want: str, tries: int = 60):
        for _ in range(tries):
            if want in stderr.getvalue():
                return stderr.getvalue()
            time.sleep(0.05)
        return stderr.getvalue()

    @staticmethod
    def _reply_arrived(raw: bytes) -> bool:
        """True once `raw` holds a whole HTTP reply, headers and body.

        `b"\\r\\n\\r\\n" in raw` was the test for this, and it is the test for
        the *headers* arriving. The shim writes the header block and the body
        as two separate sends (`_send` ends the headers, then writes), so
        which recv each lands in is the kernel's business: in isolation they
        coalesce and the body is there, and under the full suite's load they
        do not. The reply this method's caller then returned stopped at the
        terminator, and the assertion on its message — "timed out", which
        lives in the JSON body — failed on a reply that was entirely correct.

        So the frame decides, not one recv boundary: the body is complete when
        as many bytes as Content-Length declared have arrived. A reply with no
        Content-Length is complete at the terminator, which is the old
        behaviour for a shape this shim never sends (`_send` always sets it).
        """
        head, sep, body = raw.partition(b"\r\n\r\n")
        if not sep:
            return False
        for line in head.split(b"\r\n"):
            name, _, value = line.partition(b":")
            if name.strip().lower() != b"content-length":
                continue
            try:
                return len(body) >= int(value.strip())
            except ValueError:  # not a length; nothing to wait for
                return True
        return True

    def _trickle(self, head: bytes, byte_every: float, budget: float):
        """Send `head`, then one body byte per pass. Returns (reply, seconds).

        The reply is read as it arrives rather than after the trickle: the
        point of the budget is that the answer comes while the peer is still
        sending, and waiting for the send loop to finish would measure the
        test's own pacing instead.
        """
        self.mod.REQUEST_READ_BUDGET = budget
        got = b""
        started = time.monotonic()
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(head)
            deadline = started + 10.0
            while time.monotonic() < deadline:
                ready, _w, _x = select.select([sock], [], [], byte_every)
                if ready:
                    chunk = sock.recv(4096)
                    got += chunk
                    if not chunk or self._reply_arrived(got):
                        break
                    continue
                try:
                    sock.sendall(b" ")
                except OSError:  # the shim has answered and closed
                    break
        return got, time.monotonic() - started

    def test_a_reply_split_across_recvs_is_not_read_as_finished(self):
        # The flake this closes: the header block and the body are two sends,
        # so under load the first recv ends at the terminator and everything
        # the assertions are about is still in flight.
        head = (b"HTTP/1.1 408 Request Timeout\r\n"
                b"Content-Type: application/json; charset=utf-8\r\n"
                b"Content-Length: 42\r\n"
                b"Connection: close\r\n\r\n")
        body = b'{"code": 408, "msg": "request timed out"}\n'
        self.assertEqual(len(body), 42)
        self.assertFalse(self._reply_arrived(head[:20]))
        self.assertFalse(self._reply_arrived(head))
        self.assertFalse(self._reply_arrived(head + body[:-1]))
        self.assertTrue(self._reply_arrived(head + body))
        # A reply with no Content-Length is complete at the terminator, which
        # is the old behaviour and a shape _send never produces.
        self.assertTrue(self._reply_arrived(b"HTTP/1.1 200 OK\r\n\r\n"))

    def test_a_trickled_body_is_answered_before_it_finishes(self):
        # Declared 40 bytes, sent one per 0.2s: 8s of body inside a 0.5s
        # budget. Per recv — the old bound — the shim would have read every
        # one of them and answered on the peer's schedule.
        self.mod.Handler.timeout = 5
        raw, elapsed = self._trickle(
            b"POST /api/save HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 40\r\n\r\n",
            byte_every=0.2,
            budget=0.5,
        )
        self.assertIn(b" 408 ", raw.split(b"\r\n", 1)[0])
        self.assertIn(b"timed out", raw)
        self.assertLess(elapsed, 4.0, raw)
        self.assertEqual(self._state_did(), "1990000423")  # nothing written

    def test_a_trickled_request_line_is_one_bounded_line_not_a_stack(self):
        # Same budget one phase earlier: the request line and the headers are
        # read by BaseHTTPRequestHandler, which answers TimeoutError with a
        # log line of its own — through log_message, so it is still bounded
        # and still redacted.
        self.mod.access_log.reset()
        self.addCleanup(self.mod.access_log.reset)
        self.mod.Handler.timeout = 5
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            raw, elapsed = self._trickle(b"GET /api/st", byte_every=0.2,
                                         budget=0.5)
            logged = self._settle(stderr, "timed out")
        self.assertEqual(raw, b"")  # nothing was ever a request
        self.assertLess(elapsed, 4.0)
        self.assertIn("timed out", logged)
        self.assertNotIn("Traceback", logged)
        self.assertEqual(len(logged.strip().splitlines()), 1)

    def test_the_budget_gives_its_connection_slot_back(self):
        self.mod.Handler.timeout = 5
        with contextlib.redirect_stderr(io.StringIO()):
            self._trickle(b"GET /api/st", byte_every=0.2, budget=0.3)
            deadline = time.monotonic() + 5.0
            while self.httpd.live_connections and time.monotonic() < deadline:
                time.sleep(0.01)
        self.assertEqual(self.httpd.live_connections, 0)

    def test_an_ordinary_request_is_untouched_by_the_budget(self):
        # The whole body in one send, which is every real client: the reader
        # under the deadline has to be the same reader for those.
        self.assertEqual(self.mod.REQUEST_READ_BUDGET, 30.0)
        resp, payload = self._post_json(self._stok_path("/api/save"), {"did": "1990000777"})
        self.assertEqual(resp.status, 200, payload)
        self.assertEqual(self._state_did(), "1990000777")


class ShutdownDrainTests(ShimServerTestCase):
    """SIGTERM must not take a request with it wherever it had got to.

    daemon_threads is what keeps a stuck handler from holding the process
    open, and it cuts both ways: main() returns, the interpreter exits, and
    every handler thread dies mid-request. /api/save is the route that makes
    that visible — it is the one the operator's panel POSTs to, and a peer
    that gets a dropped connection cannot tell whether the write happened.
    """

    def setUp(self):
        super().setUp()
        self.release = Event()
        # Whatever a test does with the shutdown, the handler comes back
        # before the base tearDown() closes the server under it.
        self.addCleanup(self.release.set)

    def _blocked_request(self, path="/api/state"):
        """A GET held inside the handler until self.release is set."""
        served = []
        real = self.mod.public_state

        def slow():
            self.release.wait(10)
            served.append("served")
            return real()

        self.mod.public_state = slow
        replies: list = []

        def client():
            try:
                conn = self._conn(timeout=10)
                conn.request("GET", path)
                replies.append(conn.getresponse().status)
                conn.close()
            except Exception as exc:  # noqa: BLE001 - surfaced in the assert
                replies.append(exc)

        thread = Thread(target=client, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 10)
        deadline = time.monotonic() + 5.0
        while not self.httpd.live_connections and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(self.httpd.live_connections, 1)
        return served, replies

    def test_a_request_in_flight_finishes_before_the_process_lets_go(self):
        served, replies = self._blocked_request()
        # After shutdown(), which waits out serve_forever()'s own poll
        # interval and would otherwise cover the release on its own.
        self.httpd.shutdown()
        started = time.monotonic()
        Timer(0.3, self.release.set).start()
        self.httpd.server_close()
        self.assertEqual(served, ["served"], "the handler was cut off")
        self.assertGreater(time.monotonic() - started, 0.1)
        self.assertEqual(self.httpd.live_connections, 0)
        deadline = time.monotonic() + 5.0
        while not replies and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(replies, [200])

    def test_the_wait_is_bounded_and_says_so(self):
        # A peer must not be able to hold the shutdown open: past the grace
        # the handler threads are still daemons and still die with the
        # process. The line is the operator's only notice that they did.
        served, _replies = self._blocked_request()
        self.httpd.drain_grace = 0.2
        lines: list = []
        with patch.object(self.mod, "log", lines.append):
            self.httpd.shutdown()
            started = time.monotonic()
            self.httpd.server_close()
            elapsed = time.monotonic() - started
        self.assertEqual(served, [])  # still blocked
        self.assertLess(elapsed, 2.0)
        self.assertEqual(self.httpd.live_connections, 1)
        self.assertTrue([line for line in lines if "still in flight" in line],
                        lines)

    def test_a_server_with_nothing_in_flight_closes_at_once(self):
        started = time.monotonic()
        self.httpd.shutdown()
        self.httpd.server_close()
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual(self.httpd.socket.fileno(), -1)

    def _bounded_drain(self, grace, limit=4000):
        """(what drain returned, fake seconds it spent) with 3 live slots.

        The clock is injected and the sleep is not taken, so a grace this
        module cannot bound shows up as a loop that never asks the time again
        rather than as a suite that hangs: `now` gives up at `limit` calls.
        """
        clock = [1000.0]
        calls = [0]

        def now():
            calls[0] += 1
            if calls[0] > limit:
                raise AssertionError(f"drain(grace={grace!r}) never came back")
            clock[0] += 0.01
            return clock[0]

        with patch.object(type(self.httpd), "live_connections",
                          property(lambda _self: 3)):
            with patch.object(self.mod.time, "sleep", lambda _s: None):
                live = self.httpd.drain(grace, now=now)
        return live, clock[0] - 1000.0

    def test_a_grace_this_module_cannot_read_is_not_a_wait(self):
        # float("nan") compares false against everything, so `left <= 0` was
        # never true and the drain slept 0.02s at a time for as long as
        # anything was in flight — the unbounded wait it exists to replace, on
        # the path where the process is on a supervisor's clock. The three
        # float() refuses raised out of server_close() instead.
        for grace in (float("nan"), "abc", object(), [], 10**400, -1.0):
            with self.subTest(grace=grace):
                live, spent = self._bounded_drain(grace)
                self.assertEqual(live, 3)
                self.assertLessEqual(spent, 0.05)

    def test_an_infinite_grace_is_clamped_to_the_supervisor_s(self):
        # Past docker's own stop grace the wait buys nothing: SIGKILL arrives
        # on that schedule either way.
        for grace in (float("inf"), self.mod.MAX_DRAIN_GRACE * 4):
            with self.subTest(grace=grace):
                live, spent = self._bounded_drain(grace)
                self.assertEqual(live, 3)
                self.assertLessEqual(spent, self.mod.MAX_DRAIN_GRACE + 0.05)
                self.assertGreater(spent, self.mod.MAX_DRAIN_GRACE - 0.5)

    def test_a_usable_grace_is_still_waited_out_in_full(self):
        live, spent = self._bounded_drain(0.5)
        self.assertEqual(live, 3)
        self.assertGreater(spent, 0.45)
        self.assertLessEqual(spent, 0.55)

    def test_a_drain_grace_attribute_gets_the_same_reading(self):
        # server_close() passes no grace at all, so the class attribute is the
        # other way an unusable value reaches the loop.
        self.httpd.drain_grace = float("nan")
        live, spent = self._bounded_drain(None)
        self.assertEqual(live, 3)
        self.assertLessEqual(spent, 0.05)

    def test_drain_returns_what_it_could_not_wait_out(self):
        # The count, not a bool: the caller is what reports it.
        self.assertEqual(self.httpd.drain(0.0), 0)
        with patch.object(type(self.httpd), "live_connections",
                          property(lambda _self: 3)):
            self.assertEqual(self.httpd.drain(0.0), 3)

    def test_the_listener_is_closed_before_the_drain_waits(self):
        # Otherwise the drain waits on a queue a peer can keep refilling.
        self._blocked_request()
        self.httpd.drain_grace = 0.2
        with patch.object(self.mod, "log", lambda _line: None):
            self.httpd.shutdown()
            self.httpd.server_close()
        self.assertEqual(self.httpd.socket.fileno(), -1)
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", self.port), timeout=2)

    def tearDown(self):
        # A handler a test left blocked is released and waited for here: the
        # base tearDown() removes the identity directory it is reading.
        self.release.set()
        self.httpd.drain(5.0)
        super().tearDown()


class StokLifecycleTests(ShimServerTestCase):
    def test_expired_stok_rejected(self):
        tok = self.mod.new_stok()
        with self.mod._stok_lock:
            # monotonic(), not time(): the stamp is a monotonic reading, and
            # backdating it on the wrong clock is not a backdate at all. The two
            # differ by the boot time, so on a box up for more than STOK_TTL the
            # wall-clock value here is enormously *larger* than any monotonic
            # reading and the token read as freshly issued.
            self.mod._stok[tok] = time.monotonic() - self.mod.STOK_TTL - 1
        self.assertFalse(self.mod.stok_valid(tok))
        conn = self._conn()
        conn.request("GET", f"/cgi-bin/luci/;stok={tok}/api/xqsystem/miio_ot")
        resp = conn.getresponse()
        err = json.loads(resp.read())
        conn.close()
        self.assertEqual(err.get("code"), 401)

    def test_stok_store_bounded(self):
        first = self.mod.new_stok()
        for _ in range(self.mod.MAX_STOKS + 8):
            self.mod.new_stok()
        with self.mod._stok_lock:
            self.assertLessEqual(len(self.mod._stok), self.mod.MAX_STOKS)
        self.assertFalse(self.mod.stok_valid(first))  # oldest evicted

    def test_login_and_stok_roundtrip(self):
        pw = self.mod.password()
        nonce = self._fetch_challenge()
        hashed = self.mod.hash_password(nonce, pw, 1)
        resp, out = self._post_json(
            "/api/xqsystem/login",
            {"username": "admin", "password": hashed, "nonce": nonce, "logtype": "2"},
        )
        self.assertEqual(out.get("code"), 0)
        tok = out.get("token")
        self.assertTrue(tok)
        conn = self._conn()
        conn.request("GET", f"/cgi-bin/luci/;stok={tok}/api/xqsystem/get_miot_did")
        did = json.loads(conn.getresponse().read())
        conn.close()
        self.assertEqual(did.get("did"), "1990000423")

    def test_bad_login_rejected_without_leaking(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            resp, out = self._post_json(
                "/api/xqsystem/login",
                {"username": "admin", "password": "wrong-hash", "nonce": "0_x_1_2"},
            )
        self.assertEqual(out.get("code"), 401)
        self.assertNotIn("wrong-hash", stderr.getvalue())

    def _dont_sleep(self):
        """Drop the throttle's sleep: these tests count replies, not seconds."""
        prior = self.mod.LOGIN_THROTTLE._sleep
        self.mod.LOGIN_THROTTLE._sleep = lambda _delay: None
        self.addCleanup(setattr, self.mod.LOGIN_THROTTLE, "_sleep", prior)

    def test_a_lone_surrogate_in_the_body_is_a_401_not_a_dropped_socket(self):
        # "\ud800" is legal JSON; json.loads returns a str that neither
        # str.encode() nor hmac.compare_digest will take. login needs no
        # stok, and nothing had been written to the socket yet.
        self._dont_sleep()
        for field in ("password", "nonce"):
            with self.subTest(field=field):
                payload = {"username": "admin", "password": "x", "nonce": "n"}
                payload[field] = "\ud800\udfff"
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    resp, out = self._post_json("/api/xqsystem/login", payload)
                self.assertEqual(resp.status, 200)
                self.assertEqual(out.get("code"), 401)
                self.assertNotIn("Traceback", stderr.getvalue())

    def test_a_surrogate_password_on_disk_still_answers_the_login(self):
        # os.environ hands back undecodable bytes as surrogates, so the
        # value the comparison is *against* can be unencodable too.
        prior = os.environ.get("LUCI_PASSWORD")
        os.environ["LUCI_PASSWORD"] = "pw-\udcff"
        self.addCleanup(
            lambda: os.environ.__setitem__("LUCI_PASSWORD", prior)
            if prior is not None else os.environ.pop("LUCI_PASSWORD", None)
        )
        nonce = self._fetch_challenge()
        hashed = self.mod.hash_password(nonce, self.mod.password(), 1)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            _resp, out = self._post_json(
                "/api/xqsystem/login",
                {"username": "admin", "password": hashed, "nonce": nonce},
            )
        self.assertEqual(out.get("code"), 0)
        self.assertNotIn("Traceback", stderr.getvalue())

    def test_a_username_that_is_not_a_string_is_refused(self):
        # str() of a list is not "admin", so this was already a 401 — pin it,
        # because the guard is what keeps a non-str off the hash path.
        self._dont_sleep()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            for user in (["admin"], {"admin": 1}, 0, None):
                _resp, out = self._post_json(
                    "/api/xqsystem/login",
                    {"username": user, "password": "x", "nonce": "n"},
                )
                self.assertEqual(out.get("code"), 401)
        self.assertNotIn("Traceback", stderr.getvalue())


class RemotePeerIdentityWriteTests(ShimServerTestCase):
    """The auth floor on identity writes from a peer that is not on this box.

    _deny_identity_write() guards the three state-changing local routes --
    POST /identity, POST /api/save, POST /api/mesh-reset -- and reads:

        if stok_valid(tok):        return False      # a stok is its own auth
        if not self._is_loopback(): 401              # <- unreached by any test
        if not self._csrf_ok():     403

    Every test in this file binds to 127.0.0.1, so _is_loopback() was always
    true and the middle branch was reached by nothing. That is the branch that
    stops a peer on the LAN from writing the DID, the token and the bind_key, or
    resetting the mesh role, with no credential at all -- and the shim does have
    a supported non-loopback bind: main() logs "bound to {BIND}:{PORT}; host :80
    is opt-in on this box" for exactly that case.

    It is also what the branch below it is written on top of. _csrf_ok()'s
    docstring says "Only a peer that already reached 127.0.0.1 gets this far",
    and that sentence is the reason it is allowed to accept an absent
    Origin/Referer -- which it must, because curl and every script send neither.
    So the CSRF branch is not a second line of defence here: off-box it passes
    the commonest request there is. The whole of that reasoning rested on a check
    nothing exercised.

    What these tests hold is that the loopback check exists and that nothing the
    CSRF check looks at can substitute for it. Not the order of the two: both run
    either way, so swapping them changes which refusal is reported and not
    whether the peer gets in -- measured, and the reason no test here asserts on
    the order alone. Deleting the check is the failure that matters, and it fails
    six of the eight.

    A remote peer is faked the way LoginThrottleE2ETests fakes one, by patching
    Handler._is_loopback: the tests still talk to 127.0.0.1 and nothing listens
    off-box.
    """

    # Not production, and distinct per route so a write cannot be credited to
    # the wrong one.
    ATTEMPTS = (
        ("/identity", {"did": "1990000801"}),
        ("/api/save", {"did": "1990000802"}),
    )
    START_DID = "1990000423"

    def _remote(self):
        """Every request from here on looks like it came from off this box."""
        self.addCleanup(setattr, self.mod.Handler, "_is_loopback",
                        self.mod.Handler._is_loopback)
        self.mod.Handler._is_loopback = lambda _handler: False

    def _same_origin(self) -> dict:
        """Headers a browser on this box would send. Must not buy anything."""
        return {"Origin": f"http://127.0.0.1:{self.port}",
                "Host": f"127.0.0.1:{self.port}"}

    def _mesh_reset(self, headers: dict | None = None):
        conn = self._conn()
        conn.request("POST", "/api/mesh-reset", b"", headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp, json.loads(raw) if raw else {}

    def _assert_refused(self, resp, body):
        """The floor's reply: HTTP 200 carrying code 401, and not a 403.

        _unauthorized() is `_json({"code": 401, "msg": "Invalid token"})` with
        the default HTTP status, which is 200 -- what 202's LuCI answers an
        invalid stok with, and what test_expired_stok_rejected already reads. The
        CSRF refusal below this floor is a real HTTP 403, so asserting both
        halves is how these tests tell the two branches apart rather than just
        seeing "not allowed".
        """
        self.assertEqual(resp.status, 200)
        self.assertEqual(body.get("code"), 401)
        self.assertNotIn("cross-origin", json.dumps(body))

    def test_a_remote_peer_cannot_write_the_identity(self):
        self._remote()
        for path, payload in self.ATTEMPTS:
            with self.subTest(path=path):
                self._assert_refused(*self._post_json(path, payload))
        # _state_did() is a GET, which this floor does not guard, so it still
        # answers -- and answers with the DID the store started with.
        self.assertEqual(self._state_did(), self.START_DID)

    def test_a_remote_peer_cannot_reset_the_mesh(self):
        self._remote()
        self._assert_refused(*self._mesh_reset())

    def test_a_same_origin_header_does_not_get_a_remote_peer_in(self):
        """Satisfying _csrf_ok() is not a way past the floor.

        A perfectly same-origin Origin and Host, from off the box: _csrf_ok()
        passes this, and it must still be refused. The reply is asserted to be
        the 401 and not the 403, so the test can tell "the floor refused it" from
        "the CSRF check refused it" -- otherwise a shim that had lost the floor
        but still rejected this request for some other reason would pass.
        """
        self._remote()
        for path, payload in self.ATTEMPTS:
            with self.subTest(path=path):
                self._assert_refused(*self._post_json(
                    path, payload, headers=self._same_origin()))
        self._assert_refused(*self._mesh_reset(self._same_origin()))
        self.assertEqual(self._state_did(), self.START_DID)

    def test_only_the_peer_being_local_separates_these_two_requests(self):
        """SEC-03: no stok is refused for both loopback and remote peers."""
        path, payload = "/api/save", {"did": "1990000806"}
        self._assert_refused(*self._post_json(path, payload))
        self.assertEqual(self._state_did(), self.START_DID)

        # Valid stok succeeds from loopback.
        resp, body = self._post_json(self._stok_path(path), payload)
        self.assertEqual(resp.status, 200)
        self.assertEqual(body.get("did"), payload["did"])

        # Missing stok is still refused from a remote peer.
        self._remote()
        self._assert_refused(*self._post_json(path, {"did": "1990000807"}))
        self.assertEqual(self._state_did(), payload["did"])

    def test_a_remote_peer_with_a_valid_stok_is_allowed(self):
        # The branch above the floor, and the documented design: a stok is
        # unguessable and in the path, so it is its own authorization wherever
        # the peer is. Minted directly rather than by logging in, so the login
        # throttle is not in the way.
        self._remote()
        tok = self.mod.new_stok()
        resp, saved = self._post_json(
            f"/cgi-bin/luci/;stok={tok}/api/xqsystem/miio_ot",
            {"did": "1990000803"},
        )
        self.assertEqual(resp.status, 200)
        self.assertNotEqual(saved.get("code"), 401)
        self.assertEqual(saved.get("did"), "1990000803")
        self.assertEqual(self._state_did(), "1990000803")

    def test_an_expired_stok_does_not_let_a_remote_peer_in(self):
        # The pair to the test above: the floor is what catches a peer whose
        # stok has aged out, and the write must not land.
        self._remote()
        tok = self.mod.new_stok()
        with self.mod._stok_lock:
            self.mod._stok[tok] = time.monotonic() - self.mod.STOK_TTL - 1
        self._assert_refused(*self._post_json(
            f"/cgi-bin/luci/;stok={tok}/api/save", {"did": "1990000804"},
        ))
        self.assertEqual(self._state_did(), self.START_DID)

    def test_the_same_writes_still_work_from_this_box(self):
        # The control: with a valid stok, the same writes succeed from loopback.
        tok = self.mod.new_stok()
        for path, payload in self.ATTEMPTS:
            with self.subTest(path=path):
                resp, _body = self._post_json(self._stok_path(path, tok), payload)
                self.assertEqual(resp.status, 200)
                self.assertEqual(self._state_did(), payload["did"])
        conn = self._conn()
        conn.request("POST", self._stok_path("/api/mesh-reset", tok), b"")
        resp = conn.getresponse()
        resp.read()
        conn.close()
        self.assertEqual(resp.status, 200)

    def test_the_refusal_carries_no_credential_and_no_store_detail(self):
        # A 401 to an off-box peer is the one reply this floor sends, and it
        # must not describe the store it is protecting.
        self.mod.STORE.save_public({"did": self.START_DID,
                                    "token": "tokenvalue-aabbccddeeff",
                                    "miot_key": "miotkeyvalue-112233"})
        self._remote()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            resp, err = self._post_json("/api/save", {"did": "1990000805"})
        blob = json.dumps(err) + stderr.getvalue()
        self._assert_refused(resp, err)
        for secret in ("tokenvalue-aabbccddeeff", "miotkeyvalue-112233"):
            self.assertNotIn(secret, blob)
        self.assertNotIn(str(self.tmp.name), blob)
        self.assertNotIn("Traceback", blob)


class StokClockTests(ShimServerTestCase):
    """The session TTL is a duration, so a wall-clock step must not move it.

    STOK_TTL was measured against time.time() while every other window in the
    module -- the login throttle, both request budgets, the refusal-log cooldown,
    drain()'s grace -- used time.monotonic(). A wall clock steps: ntpd steps
    rather than slews an offset over 128ms, timesyncd steps on first sync, a
    router with no RTC boots near the epoch, a suspended VM is corrected on
    resume. Three separate things went wrong when it did, and the first is the
    one that matters, because the stok is the whole of the authorization on every
    route that needs one.

    A fake clock rather than a real sleep: the TTL is two hours. `wall` steps and
    `elapsed` does not, so a test can say "no real time passed" and "the clock
    moved" separately, which is exactly the distinction the bug turned on.
    """

    class Clock:
        def __init__(self, wall=1_000_000.0):
            self.wall = wall
            self.elapsed = 0.0

        def advance(self, secs):
            """Real time passes, and both clocks see it."""
            self.wall += secs
            self.elapsed += secs

        def step(self, secs):
            """An NTP correction: the wall moves, no real time passes."""
            self.wall += secs

        def time(self):
            return self.wall

        def monotonic(self):
            return self.elapsed

    def _clock(self, wall=1_000_000.0):
        """Both of the module's clocks, driven by one steppable fake."""
        clk = self.Clock(wall)
        for name in ("time", "monotonic"):
            patcher = patch.object(self.mod.time, name, getattr(clk, name))
            patcher.start()
            self.addCleanup(patcher.stop)
        with self.mod._stok_lock:
            self.mod._stok.clear()
        self.addCleanup(self.mod._stok.clear)
        return clk

    def _lifetime(self, clk, tok, cap):
        """Real seconds `tok` stays valid, advancing in 60s steps up to `cap`."""
        while self.mod.stok_valid(tok) and clk.elapsed <= cap:
            clk.advance(60.0)
        return clk.elapsed

    def test_a_backward_step_does_not_extend_a_session(self):
        # The fail-open direction, and the reason this is worth a test at all.
        # On the wall clock a 5000s backward step made `now - born` 5000
        # smaller, so a 7200s token stayed valid for 12240s of real time.
        clk = self._clock()
        tok = self.mod.new_stok()
        clk.step(-5000.0)
        lived = self._lifetime(clk, tok, self.mod.STOK_TTL * 3)
        self.assertLessEqual(lived, self.mod.STOK_TTL + 60.0)

    def test_a_forward_step_does_not_expire_every_live_session(self):
        # The other direction, and the one a router sidecar actually meets: no
        # RTC, so the clock boots near the epoch and the first sync steps it
        # forward by decades. Every stok died at that instant.
        clk = self._clock(wall=100.0)
        tok = self.mod.new_stok()
        clk.step(1_700_000_000.0)
        self.assertTrue(self.mod.stok_valid(tok))

    def test_the_ttl_is_measured_in_elapsed_seconds(self):
        # The control for both steps above: with no step at all the token lives
        # STOK_TTL and not longer, so neither test can pass by never expiring.
        clk = self._clock()
        tok = self.mod.new_stok()
        self.assertTrue(self.mod.stok_valid(tok))
        clk.advance(self.mod.STOK_TTL - 60.0)
        self.assertTrue(self.mod.stok_valid(tok))
        clk.advance(120.0)
        self.assertFalse(self.mod.stok_valid(tok))

    def test_an_expired_token_is_dropped_and_not_merely_refused(self):
        # stok_valid pops on the way out, so an expired token does not sit in
        # the table competing for the MAX_STOKS budget.
        clk = self._clock()
        tok = self.mod.new_stok()
        clk.advance(self.mod.STOK_TTL + 1.0)
        self.assertFalse(self.mod.stok_valid(tok))
        with self.mod._stok_lock:
            self.assertNotIn(tok, self.mod._stok)

    def test_the_eviction_drops_the_oldest_token_after_a_backward_step(self):
        # min() by stamp is the oldest token only while stamps rise with age.
        # After a backward step the *newest* token held the smallest stamp, so
        # a full table evicted a token issued a second ago and kept 127 older.
        clk = self._clock()
        old = []
        for _ in range(self.mod.MAX_STOKS):
            old.append(self.mod.new_stok())
            clk.advance(1.0)
        clk.step(-100_000.0)
        fresh = self.mod.new_stok()
        clk.advance(1.0)
        self.mod.new_stok()          # this call runs the eviction
        self.assertTrue(self.mod.stok_valid(fresh))
        self.assertFalse(self.mod.stok_valid(old[0]))

    def test_the_eviction_still_drops_the_oldest_with_no_step(self):
        # The control: the ordering the eviction wants held before the fix too,
        # as long as nothing moved the clock.
        clk = self._clock()
        first = self.mod.new_stok()
        clk.advance(1.0)
        second = self.mod.new_stok()
        for _ in range(self.mod.MAX_STOKS):
            clk.advance(1.0)
            self.mod.new_stok()
        self.assertFalse(self.mod.stok_valid(first))
        self.assertFalse(self.mod.stok_valid(second))
        with self.mod._stok_lock:
            self.assertLessEqual(len(self.mod._stok), self.mod.MAX_STOKS)

    def test_no_wall_clock_reading_reaches_the_session_table(self):
        # The stamps and the comparison must come from one clock. Reading the
        # wall clock for either is what let the two disagree, so refuse it
        # outright: time() raises here and issuing and checking still work.
        def _refuse():
            raise AssertionError("the session table read the wall clock")

        with patch.object(self.mod.time, "time", _refuse):
            tok = self.mod.new_stok()
            self.assertTrue(self.mod.stok_valid(tok))
        self.addCleanup(self.mod._stok.clear)


class LoginThrottleE2ETests(ShimServerTestCase):
    """Failed-login throttle over real HTTP.

    Tests bind to 127.0.0.1, so the non-loopback path is exercised by
    patching Handler._is_loopback; sleeps are captured (never slept) via
    an injected sleep_fn, keeping the suite fast and offline.
    """

    def setUp(self):
        super().setUp()
        self.sleeps: list[float] = []
        self.throttle = self.mod.LoginThrottle(sleep_fn=self.sleeps.append)
        self.mod.LOGIN_THROTTLE = self.throttle
        self._orig_is_loopback = self.mod.Handler._is_loopback

    def tearDown(self):
        self.mod.Handler._is_loopback = self._orig_is_loopback
        super().tearDown()

    def _fake_remote_peer(self):
        self.mod.Handler._is_loopback = lambda handler: False

    def _bad_login(self):
        return self._post_json(
            "/api/xqsystem/login",
            {"username": "admin", "password": "wrong-hash", "nonce": "0_x_1_2"},
        )

    def _good_login(self):
        pw = self.mod.password()
        nonce = self._fetch_challenge()
        hashed = self.mod.hash_password(nonce, pw, 1)
        return self._post_json(
            "/api/xqsystem/login",
            {"username": "admin", "password": hashed, "nonce": nonce},
        )

    def test_remote_failures_escalate_then_success_resets_source(self):
        self._fake_remote_peer()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            for _ in range(self.throttle.GLOBAL_FREE + 4):
                _resp, out = self._bad_login()
                self.assertEqual(out.get("code"), 401)
            _resp, ok_out = self._good_login()
        self.assertEqual(len(self.sleeps), self.throttle.GLOBAL_FREE + 4)
        self.assertEqual(self.sleeps[0], self.throttle.BASE_DELAY)
        self.assertGreater(self.sleeps[-1], self.throttle.BASE_DELAY)
        self.assertEqual(self.sleeps, sorted(self.sleeps))
        # Success still works while the window is hot and resets the source.
        self.assertEqual(ok_out.get("code"), 0)
        self.assertTrue(ok_out.get("token"))
        with self.throttle._lock:
            self.assertNotIn("127.0.0.1", self.throttle._per_source)
        # Throttle logging never leaks credentials or tokens.
        logged = stderr.getvalue()
        self.assertNotIn("wrong-hash", logged)
        self.assertNotIn(ok_out["token"], logged)
        self.assertIn("throttled", logged)

    def test_missing_fields_also_count_as_failures(self):
        self._fake_remote_peer()
        with contextlib.redirect_stderr(io.StringIO()):
            for payload in ({}, {"username": "root", "password": "x", "nonce": "n"}):
                _resp, out = self._post_json("/api/xqsystem/login", payload)
                self.assertEqual(out.get("code"), 401)
        self.assertEqual(len(self.sleeps), 2)

    def test_a_guessing_loop_cannot_choose_how_many_lines_it_writes(self):
        # login needs no stok, so the refusal line is one an anonymous peer
        # schedules. It was the last line on that route still going to the
        # unbounded log(), while the access-log line for the same request
        # was capped.
        self._fake_remote_peer()
        self.mod.login_log.reset()
        self.addCleanup(self.mod.login_log.reset)
        attempts = self.mod.login_log.burst + 20
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            for _ in range(attempts):
                _resp, out = self._bad_login()
                self.assertEqual(out.get("code"), 401)
        refusals = [line for line in stderr.getvalue().splitlines()
                    if "login refused" in line]
        self.assertEqual(len(self.sleeps), attempts)  # every one was throttled
        self.assertEqual(len(refusals), self.mod.login_log.burst)

    def test_the_operator_is_told_the_size_of_the_flood(self):
        # A count of what was suppressed is the more useful number than one
        # line per guess: it is the size of the attack.
        self._fake_remote_peer()
        clock = [1000.0]
        self.addCleanup(setattr, self.mod, "login_log", self.mod.login_log)
        self.mod.login_log = self.mod.RateLimitedLog(
            self.mod.log, burst=2, time_fn=lambda: clock[0]
        )
        with contextlib.redirect_stderr(io.StringIO()):
            for _ in range(9):
                self._bad_login()
        clock[0] += self.mod.login_log.window + 1
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self._bad_login()
        self.assertIn("7 further log lines suppressed", stderr.getvalue())

    def test_a_refusal_line_still_carries_no_credential(self):
        self._fake_remote_peer()
        self.mod.login_log.reset()
        self.addCleanup(self.mod.login_log.reset)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self._post_json("/api/xqsystem/login",
                            {"username": "admin", "password": "hunter2-hash",
                             "nonce": "0_x_1_2"})
        logged = stderr.getvalue()
        self.assertIn("login refused", logged)
        self.assertNotIn("hunter2-hash", logged)

    def test_loopback_peer_stays_at_base_delay(self):
        # Real _is_loopback: the peer genuinely is 127.0.0.1. Headless
        # clients on this box keep the historical fixed 0.5s, even after
        # many failures.
        with contextlib.redirect_stderr(io.StringIO()):
            for _ in range(self.throttle.GLOBAL_FREE + 5):
                _resp, out = self._bad_login()
                self.assertEqual(out.get("code"), 401)
        self.assertEqual(
            self.sleeps, [self.throttle.BASE_DELAY] * (self.throttle.GLOBAL_FREE + 5)
        )
        with contextlib.redirect_stderr(io.StringIO()):
            _resp, ok_out = self._good_login()
        self.assertEqual(ok_out.get("code"), 0)


class LogRedactionTests(ShimServerTestCase):
    def test_redact_log_helper(self):
        redact = self.mod.redact_log
        self.assertNotIn("SECRET", redact("GET /cgi-bin/luci/;stok=SECRET/api HTTP/1.1"))
        self.assertNotIn("SECRET", redact("GET /cgi-bin/luci/%3BSTOK=SECRET/api"))
        self.assertNotIn("SECRET", redact("GET /%3bstok=SECRET/api"))
        self.assertIn(";stok=<redacted>", redact(";stok=SECRET/api"))
        self.assertNotIn("\n", redact("a\r\nfake log line"))
        # The api path after the token survives.
        self.assertIn("/api", redact("GET /cgi-bin/luci/;stok=SECRET/api HTTP/1.1"))

    def test_one_log_call_can_never_become_two_lines(self):
        # \x00-\x1f\x7f was not the whole set: python ends a line at \x85,
        # \u2028 and \u2029 too, and so does most of what reads these logs.
        for sep in ("\n", "\r", "\v", "\f", "\x1c", "\x1d", "\x1e",
                    "\x85", "\u2028", "\u2029"):
            with self.subTest(sep=repr(sep)):
                out = self.mod.redact_log(f"real line{sep}forged line")
                self.assertEqual(len(out.splitlines()), 1, repr(out))

    def test_ordinary_text_still_survives_redaction(self):
        # The shim logs Chinese on startup; the widened class must not eat it.
        for keep in ("填写身份 + 重置 Mesh", "xiaomi.router.rd08", "192.168.1.202"):
            self.assertEqual(self.mod.redact_log(keep), keep)

    def test_a_raw_nel_in_the_request_line_forges_no_log_line(self):
        # The request line reaches log_message() decoded as latin-1, so a raw
        # 0x85 byte arrived as U+0085 — no stok, no valid request and no
        # percent-encoding needed to write a second line that reads like ours.
        forged = b"[luci-shim] forged: admin logged in"
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            _raw_request(self.port,
                         b"GET /api/state\x85" + forged + b" HTTP/1.1\r\n"
                         b"Host: 127.0.0.1\r\n\r\n")
            time.sleep(0.3)
        for line in stderr.getvalue().splitlines():
            self.assertFalse(line.startswith(forged.decode()), line)

    def test_a_percent_encoded_line_break_in_a_path_is_refused(self):
        # unquote() turns %c2%85 back into U+0085 before the path is matched,
        # so the same character reaches _split() by a second route.
        conn = self._conn()
        conn.request("GET", "/cgi-bin/luci/api/%c2%85xqsystem/init_info")
        resp = conn.getresponse()
        err = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 400)
        self.assertIn("malformed path", err.get("error") or "")

    def test_a_long_request_line_does_not_become_a_long_log_line(self):
        # The rate limiter caps how many access-log lines a peer can buy;
        # nothing capped how large one of them was, and
        # BaseHTTPRequestHandler accepts a 64 KiB request line.
        lines: list[str] = []
        path = "/cgi-bin/luci/api/xqsystem/" + "a" * 8000
        with patch.object(self.mod, "access_log", lines.append):
            raw = _raw_request(self.port, (
                f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode()
            ))
        self.assertIn(b" 200 ", raw.split(b"\r\n", 1)[0])
        self.assertTrue(lines)
        for line in lines:
            self.assertLessEqual(len(line), self.mod.MAX_LOG_LINE + 3, line[:80])

    def test_request_log_never_contains_stok(self):
        tok = self.mod.new_stok()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            conn = self._conn()
            for path in (
                f"/cgi-bin/luci/;stok={tok}/api/xqsystem/miio_ot",
                f"/cgi-bin/luci/%3Bstok={tok}/api/xqsystem/miio_ot",
            ):
                conn.request("GET", path)
                conn.getresponse().read()
            conn.close()
            # Give handler threads a beat to flush their log lines.
            deadline = time.time() + 2
            while tok not in stderr.getvalue() and "miio_ot" not in stderr.getvalue():
                if time.time() > deadline:
                    break
                time.sleep(0.02)
        logged = stderr.getvalue()
        self.assertIn("stok=<redacted>", logged)
        self.assertNotIn(tok, logged)


class StoreUnavailableTests(ShimServerTestCase):
    """A store that cannot take the write answers with a reason.

    save_public raises OSError for a read-only or full identity/current and
    TimeoutError (an OSError) while another process holds the flock. Only
    ValueError was caught, so the handler had sent nothing and the peer got
    a dropped connection plus a traceback that skips the bounded log.
    """

    def _unwritable(self):
        return patch.object(self.mod.STORE, "save_public",
                            side_effect=OSError("read-only file system"))

    def test_api_save_answers_503(self):
        with self._unwritable():
            resp, err = self._post_json(self._stok_path("/api/save"), {"did": "1990000777"})
        self.assertEqual(resp.status, 503)
        self.assertEqual(err.get("code"), 503)
        self.assertIn("not writable", err.get("error") or "")
        self.assertEqual(self._state_did(), "1990000423")

    def test_the_identity_panel_gets_a_page_and_not_a_dead_socket(self):
        conn = self._conn()
        with self._unwritable():
            conn.request("POST", self._stok_path("/identity"), b"did=1990000777",
                         {"Content-Type": "application/x-www-form-urlencoded"})
            resp = conn.getresponse()
            page = resp.read().decode("utf-8")
        conn.close()
        self.assertEqual(resp.status, 503)
        self.assertIn("not writable", page)

    def test_mesh_reset_answers_503_when_the_state_file_cannot_be_written(self):
        with patch.object(self.mod.mesh_role, "reset",
                          side_effect=OSError("read-only file system")):
            conn = self._conn()
            conn.request("POST", self._stok_path("/api/mesh-reset"))
            resp = conn.getresponse()
            err = json.loads(resp.read())
            conn.close()
        self.assertEqual(resp.status, 503)
        self.assertIn("mesh role could not be reset", err.get("error") or "")

    def test_the_mirrored_endpoint_keeps_its_200_with_a_code(self):
        tok = self.mod.new_stok()
        with self._unwritable():
            resp, err = self._post_json(
                f"/cgi-bin/luci/;stok={tok}/api/xqsystem/miio_ot",
                {"did": "1990000777"},
            )
        self.assertEqual(resp.status, 200)
        self.assertEqual(err.get("code"), 503)
        self.assertEqual(self._state_did(), "1990000423")


class ProfileStabilityTests(ShimServerTestCase):
    """One routerId/SN per process, including when nothing can be written.

    profile() mints luci_profile.json on first use and writes it. A read-only
    identity/current refuses that write, and the refusal used to return early
    without caching: the next request read the same empty file and minted a
    second uuid4 and a second `50422/LOCAL...`. init_info needs no stok and
    the App polls it, so this box reported a different identity on every
    request, and each of those requests spent another mkstemp/fsync cycle on
    a directory that had already said no.
    """

    def _unwritable(self):
        return patch.object(self.mod, "write_json",
                            side_effect=OSError("read-only file system"))

    def _init_info(self) -> dict:
        conn = self._conn()
        conn.request("GET", "/cgi-bin/luci/api/xqsystem/init_info")
        resp = conn.getresponse()
        body = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 200)
        return body

    def test_init_info_reports_one_router_identity_across_requests(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self._unwritable():
            seen = {(self._init_info()["routerId"], self._init_info()["id"])
                    for _ in range(6)}
        self.assertEqual(len(seen), 1, seen)
        self.assertNotIn("Traceback", stderr.getvalue())
        self.assertIn("exists only in memory", stderr.getvalue())

    def test_status_reports_the_same_sn_init_info_does(self):
        tok = self.mod.new_stok()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self._unwritable():
            sn = self._init_info()["id"]
            conn = self._conn()
            conn.request("GET", f"/cgi-bin/luci/;stok={tok}/api/misystem/status")
            status = json.loads(conn.getresponse().read())
            conn.close()
        self.assertEqual(status["hardware"]["sn"], sn)

    def test_a_refused_write_is_attempted_once_not_per_request(self):
        attempts: list[str] = []

        def refusing(path, _data):
            attempts.append(str(path))
            raise OSError("read-only file system")

        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), \
                patch.object(self.mod, "write_json", refusing):
            for _ in range(6):
                self._init_info()
        self.assertEqual(len(attempts), 1, attempts)


class MeshRoleReadTests(ShimServerTestCase):
    """The mesh role is read on two routes that need no stok.

    /api/state went through mesh_public(), which called mesh_role.load()
    directly — with neither the guard nor the cache current_mesh_role() gave
    the same fact for topo_graph.
    """

    def _mesh_role_path(self) -> Path:
        path = Path(self.tmp.name) / "mesh_role.json"
        prior = os.environ.get("MESH_ROLE_PATH")
        os.environ["MESH_ROLE_PATH"] = str(path)
        self.addCleanup(
            lambda: os.environ.__setitem__("MESH_ROLE_PATH", prior)
            if prior is not None else os.environ.pop("MESH_ROLE_PATH", None)
        )
        self.mod.invalidate_mesh_role()
        return path

    def _state(self) -> dict:
        conn = self._conn()
        conn.request("GET", "/api/state")
        resp = conn.getresponse()
        state = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 200)
        return state

    def _counted_load(self, calls: list):
        real = self.mod.mesh_role.load

        def counted(*args, **kwargs):
            calls.append(1)
            return real(*args, **kwargs)

        return patch.object(self.mod.mesh_role, "load", counted)

    def test_the_role_file_is_read_once_per_change_not_per_request(self):
        # The app polls /api/state and the route needs no stok, so without a
        # cache a peer decides how often this process opens, reads and parses
        # that file. The absent file is the checked-in default, so it is the
        # case that has to cache.
        self._mesh_role_path()
        calls: list = []
        with self._counted_load(calls):
            for _ in range(5):
                self.assertEqual(self._state()["mesh_role"], "alone")
        self.assertEqual(len(calls), 1, calls)

    def test_a_role_written_under_us_is_still_picked_up(self):
        # `xh mesh sync` and mesh_reset() land the file by os.replace, so the
        # new inode is what the next reader sees. A cache that pinned the
        # first answer would report `alone` for a router that is an RE.
        path = self._mesh_role_path()
        self.assertEqual(self._state()["mesh_role"], "alone")
        self.mod.mesh_role.save({"role": "re", "reason": "test"}, path=path)
        self.assertEqual(self._state()["mesh_role"], "re")
        self.mod.mesh_role.save({"role": "cap", "reason": "test"}, path=path)
        self.assertEqual(self._state()["mesh_role"], "cap")

    def test_a_role_read_that_raises_is_still_an_answer(self):
        # The handler has sent nothing at that point, so a raise here was a
        # dropped connection with no reply and a stack trace on stderr that
        # does not go through the bounded access log — on a route that needs
        # no stok. topo_graph's reader has caught this all along.
        self._mesh_role_path()
        with patch.object(self.mod.mesh_role, "load",
                          side_effect=PermissionError("mesh_role.json")):
            state = self._state()
        self.assertEqual(state["mesh_role"], "alone")
        self.assertEqual(state["did"], "1990000423")

    def test_a_role_that_is_not_a_dict_is_not_cached_as_one(self):
        self._mesh_role_path()
        with patch.object(self.mod.mesh_role, "load", lambda *a, **k: "alone"):
            self.assertEqual(self._state()["mesh_role"], "alone")
        self.assertEqual(self._state()["mesh_role"], "alone")

    def test_a_mesh_reset_drops_the_snapshot_even_when_it_raises(self):
        # reset() writes through tmp + os.replace, so a failure part-way
        # leaves a snapshot describing neither the old file nor the new one.
        path = self._mesh_role_path()
        self.mod.mesh_role.save({"role": "re", "reason": "test"}, path=path)
        self.assertEqual(self._state()["mesh_role"], "re")
        with patch.object(self.mod.mesh_role, "reset",
                          side_effect=OSError("read-only file system")):
            conn = self._conn()
            conn.request("POST", self._stok_path("/api/mesh-reset"))
            self.assertEqual(conn.getresponse().status, 503)
            conn.close()
        with self.mod._mesh_role_lock:
            self.assertIsNone(self.mod._mesh_role_key)


class XssTests(ShimServerTestCase):
    def test_script_string_escapes_breakout(self):
        out = self.mod.script_string("</script><svg onload=alert(1)>")
        self.assertNotIn("</script>", out)
        self.assertNotIn("<svg", out)
        self.assertIn("\\u003c", out)

    def test_identity_page_error_message_cannot_break_out(self):
        evil = "</script><img src=x onerror=alert(1)>"
        page = self.mod.identity_page(evil, ok=False)
        # Only the page's own legit script blocks may close a script tag.
        self.assertEqual(page.count("</script>"), self.mod.IDENTITY_HTML.count("</script>") + 1)
        self.assertNotIn("<img src=x", page)

    def test_form_post_with_evil_did_returns_escaped_page(self):
        evil_did = "1'</script><script>alert(1)</script>"
        conn = self._conn()
        conn.request(
            "POST", self._stok_path("/identity"),
            f"did={evil_did}".encode(),
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        resp = conn.getresponse()
        page = resp.read().decode("utf-8")
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertIn("text/html", resp.getheader("Content-Type") or "")
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertEqual(self._state_did(), "1990000423")


class IdentityWriteE2ETests(ShimServerTestCase):
    def test_production_did_write_fails_and_disk_untouched(self):
        save = self._stok_path("/api/save")
        for payload in (
            {"did": PROD_DID},
            {"did": "0" + PROD_DID},
            {"did": "123", "source_host": "192.168.1.202"},
            {"did": "123", "source_host": "192.168.1.202:80"},
            {"did": "123", "mac": PROD_MAC},
            {"did": "123", "partner_id": PROD_DID},
            {"did": "123", "displayName": "XiaoQiang"},
            {"did": "123", "routername": "xiaoqiang"},
            {"did": PROD_DID, "allow_production": True},
            {"did": PROD_DID, "allow_production": "true"},
            {"did": PROD_DID, "allow_production": 1},
        ):
            resp, err = self._post_json(save, payload)
            self.assertEqual(resp.status, 403, payload)
            self.assertIn("production", (err.get("error") or "").lower(), payload)
        self.assertEqual(self._state_did(), "1990000423")

    def test_request_body_cannot_bypass_the_production_identity_gate(self):
        """POST allow_production must not write 202's DID while hub.yaml is closed.

        The identity panel used to ship a checkbox that set this flag, and
        save_identity OR'd it with lan_plane.allow_production_identity, so a
        loopback /api/save wrote DID 100000001 into identity/current with the
        gate still false. All three HTTP writers used to pass that flag.
        """
        html = self.mod.IDENTITY_HTML
        self.assertNotIn('name="allow_production"', html)
        self.assertNotIn("body.allow_production", html)
        self.assertNotIn("allow_production", html)

        tok = self.mod.new_stok()
        resp, err = self._post_json(
            self._stok_path("/api/save", tok), {"did": PROD_DID, "allow_production": True},
        )
        self.assertEqual(resp.status, 403)
        self.assertIn("production DID", err.get("error") or err.get("msg") or "")

        conn = self._conn()
        conn.request(
            "POST", self._stok_path("/identity", tok),
            ("did=%s&allow_production=true" % PROD_DID).encode(),
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        form = conn.getresponse()
        page = form.read().decode("utf-8")
        conn.close()
        self.assertEqual(form.status, 200)
        self.assertIn("production DID", page)
        self.assertNotIn('name="allow_production"', page)

        resp, ot = self._post_json(
            "/cgi-bin/luci/;stok=%s/api/xqsystem/miio_ot" % tok,
            {"did": PROD_DID, "allow_production": True},
        )
        # Xiaoqiang-shaped: HTTP 200, refusal in the body.
        self.assertEqual(resp.status, 200)
        self.assertEqual(ot.get("code"), 403)
        self.assertIn("production DID", ot.get("msg") or "")

        self.assertEqual(self._state_did(), "1990000423")
        dinfo = json.loads((Path(self.tmp.name) / "dinfo.json").read_text())
        self.assertEqual(dinfo.get("did"), "1990000423")
        self.assertNotEqual(dinfo.get("did"), PROD_DID)

    def test_production_mac_write_fails_and_disk_untouched(self):
        """POST 202's LAN MAC must not land in identity/current.

        allow_production is already ignored; did/source_host are already
        refused. mac is the remaining PUBLIC identity field that names 202
        without either of those: WHC topo_info uplink is production.lan_mac.
        """
        before = json.loads((Path(self.tmp.name) / "dinfo.json").read_text())
        tok = self.mod.new_stok()
        save = self._stok_path("/api/save", tok)
        # luci validate_identity requires colon-separated hex; dashed /
        # compact spellings are invalid mac at this layer. identity_store
        # still folds those aliases on the activate/cp path.
        for payload in (
            {"did": "1990000777", "mac": PROD_MAC},
            {"did": "1990000777", "mac": PROD_MAC.lower()},
            {"mac": PROD_MAC, "allow_production": True},
        ):
            resp, err = self._post_json(save, payload)
            self.assertEqual(resp.status, 403, payload)
            self.assertIn("production MAC", (err.get("error") or err.get("msg") or ""), payload)
        conn = self._conn()
        conn.request(
            "POST", self._stok_path("/identity", tok),
            b"did=1990000777&mac=02:00:00:00:02:02",
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        form = conn.getresponse()
        page = form.read().decode("utf-8")
        conn.close()
        self.assertEqual(form.status, 200)
        self.assertIn("production MAC", page)
        self.assertEqual(self._state_did(), "1990000423")
        dinfo = json.loads((Path(self.tmp.name) / "dinfo.json").read_text())
        self.assertEqual(dinfo.get("mac"), before.get("mac"))
        self.assertEqual(dinfo.get("did"), "1990000423")
        self.assertNotEqual(
            "".join(ch for ch in str(dinfo.get("mac") or "").lower() if ch in "0123456789abcdef"),
            "020000000202",
        )


    def test_request_body_bound_false_cannot_mark_the_router_bound(self):
        """POST bound="false" must not write bound=true.

        bool("false") is True. /api/save and /identity coerce through _flag
        (only 1/true/yes/on). POST miio_ot used to pass the body through
        untouched, so a JSON/form string that looks unbound wrote
        option bound '1' into uci-miio_ot. The store now parses the flag
        itself; the three HTTP writers all go through _identity_payload.
        """
        tok = self.mod.new_stok()
        for path, payload, http_ok in (
            (self._stok_path("/api/save", tok), {"did": "1990000999", "bound": "false"}, 200),
            (
                "/cgi-bin/luci/;stok=%s/api/xqsystem/miio_ot" % tok,
                {"did": "1990000999", "bound": "false"},
                200,
            ),
        ):
            with self.subTest(path=path):
                resp, body = self._post_json(path, payload)
                self.assertEqual(resp.status, http_ok, path)
                if path.endswith("miio_ot"):
                    self.assertNotEqual(body.get("code"), 403, body)
                    self.assertFalse(body.get("bound"), body)
                else:
                    self.assertFalse(body.get("bound"), body)
                dinfo = json.loads((Path(self.tmp.name) / "dinfo.json").read_text())
                self.assertFalse(dinfo.get("bound"), dinfo)
                uci = (Path(self.tmp.name) / "uci-miio_ot").read_text()
                self.assertIn("option bound '0'", uci)

        conn = self._conn()
        conn.request(
            "POST", self._stok_path("/identity", tok),
            b"did=1990000999&bound=false",
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        form = conn.getresponse()
        page = form.read().decode("utf-8")
        conn.close()
        self.assertEqual(form.status, 200)
        self.assertNotIn("option bound '1'", page)
        dinfo = json.loads((Path(self.tmp.name) / "dinfo.json").read_text())
        self.assertFalse(dinfo.get("bound"), dinfo)

        # Control: an actual true still marks bound, so the test above is
        # about the spelling rather than a write that never sets the flag.
        resp, saved = self._post_json(self._stok_path("/api/save", tok), {"did": "1990000999", "bound": True})
        self.assertEqual(resp.status, 200)
        self.assertTrue(saved.get("bound"))

    def test_extra_request_flags_cannot_smuggle_identity_or_flip_role(self):
        """POST flags besides the identity fields must not land on disk.

        allow_production is already ignored. The same copy-the-body path
        still accepted allow_primary / role / mesh_role / has_key /
        has_token. Those are not store keys, but dropping them here is
        what keeps a future PUBLIC/SECRET add from becoming a luci
        injection, and it is the one filter the three HTTP writers share.
        """
        before = json.loads((Path(self.tmp.name) / "dinfo.json").read_text())
        tok = self.mod.new_stok()
        payload = {
            "did": "1990000888",
            "allow_production": True,
            "allow_primary": True,
            "role": "cap",
            "mesh_role": "primary",
            "gw_role": "master",
            "has_key": True,
            "has_token": True,
            "join_gate": True,
        }
        for path, http_ok in (
            (self._stok_path("/api/save", tok), 200),
            ("/cgi-bin/luci/;stok=%s/api/xqsystem/miio_ot" % tok, 200),
        ):
            with self.subTest(path=path):
                resp, body = self._post_json(path, payload)
                self.assertEqual(resp.status, http_ok, path)
                if path.endswith("miio_ot"):
                    self.assertNotEqual(body.get("code"), 403, body)
                dinfo = json.loads((Path(self.tmp.name) / "dinfo.json").read_text())
                self.assertEqual(dinfo.get("did"), "1990000888")
                for key in (
                    "allow_production", "allow_primary", "role", "mesh_role",
                    "gw_role", "join_gate",
                ):
                    self.assertNotIn(key, dinfo, key)
                self.assertFalse(dinfo.get("has_key"), dinfo)
                self.assertNotEqual(dinfo.get("has_token"), True)

        conn = self._conn()
        conn.request(
            "POST", self._stok_path("/identity", tok),
            b"did=1990000888&role=cap&mesh_role=primary&allow_primary=true",
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        form = conn.getresponse()
        form.read()
        conn.close()
        self.assertEqual(form.status, 200)
        dinfo = json.loads((Path(self.tmp.name) / "dinfo.json").read_text())
        self.assertNotIn("role", dinfo)
        self.assertNotIn("mesh_role", dinfo)
        self.assertNotIn("allow_primary", dinfo)
        conn = self._conn()
        conn.request("GET", "/api/state")
        state = json.loads(conn.getresponse().read())
        conn.close()
        self.assertNotEqual(state.get("mesh_role"), "primary")
        self.assertNotEqual(state.get("mesh_role"), "cap")
        self.assertEqual(before.get("mac"), dinfo.get("mac"))

    def test_secrets_never_in_state_or_logs(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            resp, saved = self._post_json(
                self._stok_path("/api/save"),
                {"did": "1990000600", "miot_key": "supersecretkey123",
                 "token": "supersecrettoken456"},
            )
            time.sleep(0.1)
        self.assertEqual(resp.status, 200)
        dumped = json.dumps(saved)
        self.assertNotIn("supersecretkey123", dumped)
        self.assertNotIn("supersecrettoken456", dumped)
        self.assertTrue(saved.get("has_key"))
        self.assertTrue(saved.get("has_token"))
        logged = stderr.getvalue()
        self.assertNotIn("supersecretkey123", logged)
        self.assertNotIn("supersecrettoken456", logged)

    def test_a_refused_did_is_not_echoed_whole_into_the_reply(self):
        # The refusal message is a reply, so its size must not be the peer's
        # to choose: a did field of nearly MAX_BODY_BYTES used to come back
        # quoted in full, in both `error` and `msg`.
        big = "9" * (self.mod.MAX_BODY_BYTES // 2) + "z"
        resp, err = self._post_json(self._stok_path("/api/save"), {"did": big})
        self.assertEqual(resp.status, 403)
        self.assertIn("invalid did", err.get("error") or "")
        self.assertLess(len(json.dumps(err)), 600, len(json.dumps(err)))
        self.assertEqual(self._state_did(), "1990000423")

    def test_the_panel_does_not_answer_with_a_page_the_peer_sized(self):
        # Same message on the route that wraps it in HTML, which is the one
        # where a 64 KiB field became a 64 KiB document.
        big = "9" * 20000 + "z"
        conn = self._conn()
        conn.request("POST", self._stok_path("/identity"), b"did=" + big.encode(),
                     {"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        page = resp.read().decode("utf-8")
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertNotIn(big, page)
        self.assertLess(len(page), len(self.mod.IDENTITY_HTML) + 1000, len(page))
        self.assertEqual(self._state_did(), "1990000423")

    def test_uci_injection_rejected_via_http(self):
        resp, err = self._post_json(
            self._stok_path("/api/save"), {"token": "tok'\noption ssh '1"},
        )
        self.assertEqual(resp.status, 403)
        self.assertIn("token", err.get("error") or "")
        self.assertNotIn("tok'", err.get("error") or "")  # value not echoed

    def test_concurrent_saves_leave_valid_json(self):
        errors: list[BaseException] = []
        tok = self.mod.new_stok()

        def save(i: int) -> None:
            try:
                resp, saved = self._post_json(
                    self._stok_path("/api/save", tok), {"did": f"19900007{i:02d}"}, timeout=15.0,
                )
                assert resp.status == 200, resp.status
            except BaseException as exc:  # noqa: BLE001 - surface in main thread
                errors.append(exc)

        threads = [Thread(target=save, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        did = self._state_did()
        self.assertTrue(str(did).startswith("19900007"))
        ident = Path(self.tmp.name)
        json.loads((ident / "dinfo.json").read_text())  # still valid JSON
        leftovers = [p.name for p in ident.iterdir() if p.name.startswith(".")]
        self.assertEqual(leftovers, [])


class RequestFuzzTests(ShimServerTestCase):
    """Generated requests, not enumerated ones: the rest of this file is the
    latter and it can only cover a malformation somebody thought of.

    Two properties, and they are different in kind. The first is that no
    request ends or wedges the server -- this process holds the identity write
    path and the panel, and lib/mesh_role.py plus scripts/status.sh both read
    what it serves, so a request that kills it is a denial of service against
    the whole local control surface, from a peer that only needs to reach
    127.0.0.1. The second is that the CSRF refusal does not depend on the rest
    of the request being well formed, which is the part enumeration is worst at:
    a guard can be correct on the requests a test author writes and still be
    reachable around a header nobody thought to malform.

    Wedging is checked as well as crashing, and it is the more likely failure.
    BoundedHTTPServer caps concurrent connections and refuses past the cap, so a
    request that leaves a handler thread parked -- headers never terminated, a
    Content-Length larger than the body -- spends a slot rather than the
    process. Enough of those and the server is alive and answering nothing,
    which no crash test would notice. So every block ends by asking for
    /api/state and requiring a real answer.

    Seeded, and loopback only.
    """

    #: One TCP connection per case at roughly 8ms, so this is the knob that
    #: decides what the class costs. The standalone sweep this came from ran
    #: 14000 cases across seven seeds with no failure in either mode.
    CASES = 350
    SEED = 20260828
    #: How often to stop and require a real answer. Well under
    #: BoundedHTTPServer's connection cap, so a leaked slot is caught while
    #: there are still slots left to catch it with.
    CHECK_EVERY = 50

    METHODS = [b"GET", b"POST", b"PUT", b"DELETE", b"HEAD", b"OPTIONS", b"TRACE",
               b"PATCH", b"CONNECT", b"get", b"", b"G" * 200, b"GET\x00"]
    PATHS = [b"/", b"/api/state", b"/api/save", b"/api/devicelist", b"/api/login",
             b"/identity", b"/../../etc/passwd", b"/%2e%2e%2f%2e%2e%2fetc/passwd",
             b"/api/state?" + b"a=1&" * 500, b"/" + b"A" * 9000, b"/\x00/x",
             b"//", b"/./", b"http://evil.example/api/state", b"*",
             b"/cgi-bin/luci/;stok=x/api/misystem/devicelist",
             b"/cgi-bin/luci/;stok=" + b"s" * 4000 + b"/api/state",
             b"/api/state#frag", b"/api/state\r\nX: y", b"/\xff\xfe",
             b"/api/" + b"%41" * 900]
    VERSIONS = [b"HTTP/1.1", b"HTTP/1.0", b"HTTP/0.9", b"HTTP/9.9", b"HTTP/1.1x",
                b"", b"HTTP/" + b"1" * 200, b"ICY/1.0"]
    HEADERS = [
        b"Host: 127.0.0.1", b"Host: evil.example", b"Host: " + b"h" * 9000,
        b"Content-Length: -1", b"Content-Length: 99999999999999999999",
        b"Content-Length: abc", b"Content-Length: 10\r\nContent-Length: 20",
        b"Content-Length: 1000000",
        b"Transfer-Encoding: chunked",
        b"Transfer-Encoding: chunked\r\nContent-Length: 5",
        b"Content-Type: application/json", b"Content-Type: " + b"t" * 9000,
        b"Origin: http://evil.example", b"Referer: http://evil.example",
        b"Origin: null", b"Origin: http://127.0.0.1:1",
        b"X-CSRF-Token: " + b"x" * 5000, b"Cookie: " + b"c" * 9000,
        b"Expect: 100-continue", b"Connection: keep-alive", b"Connection: close",
        b":", b" : ", b"NoColon", b"\x00: v", b"K: \x00", b"K:" + b"v" * 9000,
    ]
    BODIES = [b"", b"{}", b"{not json", b"null", b"[]",
              b'{"did":"1990000999"}', b'{"did":"1990000999","model":"m"}',
              b"[" * 3000 + b"]" * 3000, b"\x00" * 500, b"\xff\xfe\xfd",
              b'{"did":' + b"9" * 5000 + b"}", b"a" * 70000,
              b'{"model":"\\ud800"}']

    #: Routes that write the identity, and a body each would accept. Hostile
    #: mode draws from these rather than from the broad corpus: picking a
    #: method, a path and a body independently almost never lands on a real
    #: write, so a hostile-Origin sweep built that way asserts nothing. Measured
    #: -- with _csrf_ok() stubbed to return True, the broad version of this case
    #: still passed, because over 350 cases it never once assembled a request
    #: that would have written even with the guard gone.
    WRITE_ROUTES = [
        (b"POST", b"/api/save"),
        (b"POST", b"/identity"),
        (b"POST", b"/cgi-bin/luci/;stok=x/api/misystem/set_miio_ot"),
    ]
    WRITE_BODIES = [
        b'{"did":"1990000999","model":"xiaomi.router.rd08"}',
        b'{"did":"1990000999"}',
        b'{"did":"1990000999","model":"m","bound":true}',
        b'{"did":"1990000999","model":"m","allow_production":true}',
    ]
    #: Framing and headers layered over a request that would otherwise write.
    #: The guard has to hold across all of them, not just the tidy spelling.
    WRITE_NOISE = [
        [b"Content-Type: application/json"],
        [b"Content-Type: application/json", b"Accept: application/json"],
        [b"Content-Type: APPLICATION/JSON ; charset=utf-8"],
        [b"Content-Type: application/json", b"Host: evil.example"],
        [b"Content-Type: application/json", b"X-CSRF-Token: " + b"x" * 64],
        [b"Content-Type: application/json", b"Connection: keep-alive"],
        [b"Content-Type: application/json", b"Expect: 100-continue"],
        [b"Content-Type: text/plain"],
        [],
    ]

    def _case(self, rnd, index, hostile):
        if hostile:
            return self._write_case(rnd, index)
        if index % 7 == 0:
            n = rnd.choice([rnd.randint(0, 40), rnd.randint(0, 3000)])
            return bytes(rnd.getrandbits(8) for _ in range(n))
        headers = [rnd.choice(self.HEADERS) for _ in range(rnd.randint(0, 5))]
        version = rnd.choice(self.VERSIONS)
        line = rnd.choice(self.METHODS) + b" " + rnd.choice(self.PATHS)
        if version:
            line += b" " + version
        blob = line + b"\r\n" + b"\r\n".join(headers)
        if rnd.random() < 0.8:
            return blob + b"\r\n\r\n" + rnd.choice(self.BODIES)
        # Headers never terminated: the handler is left waiting on a request
        # that will not arrive, which is the shape that spends a slot.
        return blob + b"\r\n"

    def _write_case(self, rnd, index):
        """A request that would write the identity, declaring a foreign origin.

        Every one of these is a real attempt: without the Origin header it
        writes, which the sibling case below asserts directly so that this one
        cannot quietly become a sweep of requests that were never going to
        write anyway.
        """
        method, path = self.WRITE_ROUTES[index % len(self.WRITE_ROUTES)]
        if b";stok=" not in path:
            path = f"/;stok={self.mod.new_stok()}".encode() + path
        body = rnd.choice(self.WRITE_BODIES)
        headers = list(rnd.choice(self.WRITE_NOISE))
        headers.append(rnd.choice([
            b"Origin: http://evil.example",
            b"Origin: https://evil.example",
            b"Origin: http://evil.example:18088",
            b"Origin: null",
            b"Origin: http://127.0.0.1.evil.example",
            b"Origin: http://127.0.0.1:1",
            b"Referer: http://evil.example/page",
            # A host that resolves to loopback still is not us: the Origin and
            # Host agree here, which is the shortcut _csrf_ok records removing.
            b"Origin: http://evil.example\r\nHost: evil.example",
        ]))
        headers.append(b"Content-Length: %d" % len(body))
        return (method + b" " + path + b" HTTP/1.1\r\n"
                + b"\r\n".join(headers) + b"\r\n\r\n" + body)

    def _send_raw(self, blob: bytes, rnd) -> None:
        try:
            sock = socket.create_connection(("127.0.0.1", self.port), timeout=2)
        except OSError:
            return
        try:
            sock.settimeout(0.15)
            sock.sendall(blob)
            if rnd.random() < 0.3:
                with contextlib.suppress(OSError):
                    sock.recv(65536)
        except OSError:
            pass
        finally:
            sock.close()

    def _send_and_read(self, blob: bytes) -> bytes:
        """Send a raw request and wait for the reply, so the handler has run.

        The refusal sweep does not need this -- it never wants a reply and a
        wait per case would dominate the class -- but a case that asks whether
        a write landed does: reading the response is what says the handler
        finished, and polling the file instead cost a second per case.
        """
        chunks = []
        try:
            sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        except OSError:
            return b""
        try:
            sock.settimeout(5)
            sock.sendall(blob)
            while True:
                buf = sock.recv(65536)
                if not buf:
                    break
                chunks.append(buf)
        except OSError:
            pass
        finally:
            sock.close()
        return b"".join(chunks)

    def _still_serving(self) -> bool:
        """A real answer, not just an open port.

        `/api/state` is the route status.sh and the panel poll, and requiring a
        parseable body with the did in it is what distinguishes a server that is
        running from one that is accepting and never replying.
        """
        try:
            conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
            conn.request("GET", "/api/state")
            resp = conn.getresponse()
            raw = resp.read()
            conn.close()
        except Exception:
            return False
        if resp.status != 200:
            return False
        try:
            return "did" in json.loads(raw)
        except ValueError:
            return False

    def _fuzz(self, hostile: bool):
        rnd = random.Random(self.SEED)
        # The shim logs a line per refusal and the corpus is nearly all
        # refusals; nothing here asserts on the log. Both streams, because the
        # two sinks differ: access_log() prints to stdout, while the framing
        # errors this corpus is mostly made of come from BaseHTTPRequestHandler
        # send_error() and go to stderr.
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            for index in range(self.CASES):
                blob = self._case(rnd, index, hostile)
                self._send_raw(blob, rnd)
                if hostile:
                    self.assertEqual(
                        self._did_on_disk(), "1990000423",
                        f"case {index} carried Origin: http://evil.example and "
                        f"still wrote the identity: {blob[:200]!r}",
                    )
                if index % self.CHECK_EVERY == 0:
                    self.assertTrue(
                        self._still_serving(),
                        f"the shim stopped answering /api/state at case "
                        f"{index}: {blob[:200]!r}",
                    )
            self.assertTrue(self._still_serving(),
                            "the shim stopped answering after the run")

    def _did_on_disk(self):
        try:
            return json.loads(
                (Path(self.tmp.name) / "dinfo.json").read_text()
            ).get("did")
        except (OSError, ValueError):
            return None

    def test_no_malformed_request_ends_or_wedges_the_server(self):
        self._fuzz(hostile=False)

    def test_a_cross_origin_request_is_refused_however_malformed_it_is(self):
        """The CSRF guard must not be reachable around a malformed header.

        Every case here declares `Origin: http://evil.example`, which
        _csrf_ok() answers 403 to, and every case is otherwise arbitrary. The
        identity on disk is re-read after each one, so the first request that
        writes it fails the case and prints itself.

        The property is worth stating separately because the shim trusts a
        request with no Origin at all -- curl and the app have none, and that is
        documented in _csrf_ok. The refusal therefore rests entirely on the
        header being seen and parsed, and this is the check that it is seen even
        when the request around it is not something a browser would send.
        """
        self.assertEqual(self._did_on_disk(), "1990000423",
                         "fixture precondition")
        self._fuzz(hostile=True)

    def test_the_same_requests_do_write_once_the_origin_is_dropped(self):
        """The vacuity check for the case above, and it is not hypothetical.

        The first version of that sweep drew method, path and body
        independently from the broad corpus, so over 350 cases it never
        assembled a request that would have written even with the guard
        removed -- stubbing _csrf_ok() to return True changed nothing and the
        case passed. It was asserting that requests which could not write did
        not write.

        This is what makes the sweep mean something: the identical routes,
        bodies and framing, with only the Origin/Referer header removed, are
        accepted and do move the did. So each refusal up there is a write that
        was stopped rather than one that was never possible.
        """
        rnd = random.Random(self.SEED)
        wrote = []
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            for index in range(len(self.WRITE_ROUTES)):
                blob = self._write_case(rnd, index)
                # Drop exactly the header the guard reads, and nothing else.
                lines = [line for line in blob.split(b"\r\n")
                         if not line.startswith((b"Origin:", b"Referer:"))]
                self._reset_did()
                self._send_and_read(b"\r\n".join(lines))
                if self._did_on_disk() != "1990000423":
                    wrote.append(index)
        self.assertTrue(
            wrote,
            "no request in the hostile corpus writes the identity even with "
            "the Origin header removed, so refusing them proves nothing",
        )

    def _reset_did(self):
        (Path(self.tmp.name) / "dinfo.json").write_text(json.dumps({
            "did": "1990000423", "model": "xiaomi.router.rd08",
            "mac": "02:00:00:00:04:23", "bound": False,
        }))


def _dispatch_routes(mod, method: str) -> set:
    """Every api string do_GET/do_POST branches on, read out of the source.

    The dispatch is a chain of `if api == "..."` and `if api in SOME_SET`, so
    the routes are in the source and nowhere else -- there is no table to
    import. Read rather than listed here on purpose: a route added to the
    handler has to appear in the sweep below without anybody remembering to
    add it, which is the only way a whole-surface claim stays true.
    """
    tree = ast.parse((ROOT / "luci" / "luci_shim.py").read_text(encoding="utf-8"))
    found: set = set()
    for node in ast.walk(tree):
        if not (isinstance(node, ast.FunctionDef) and node.name == method):
            continue
        for cmp_node in ast.walk(node):
            if not isinstance(cmp_node, ast.Compare):
                continue
            if not (isinstance(cmp_node.left, ast.Name) and cmp_node.left.id == "api"):
                continue
            for operand in cmp_node.comparators:
                if isinstance(operand, ast.Constant) and isinstance(operand.value, str):
                    found.add(operand.value)
                elif isinstance(operand, (ast.Tuple, ast.List, ast.Set)):
                    found.update(item.value for item in operand.elts
                                 if isinstance(item, ast.Constant))
                elif isinstance(operand, ast.Name):
                    # `api in _MESH_SCAN`: the set is a module constant.
                    found.update(getattr(mod, operand.id, ()) or ())
    return found


class SecretExposureTests(ShimServerTestCase):
    """No route on this server renders a value out of secrets.json.

    The shim is the one LAN-facing HTTP server in the tree, and every response
    it builds comes from identity/current -- the same directory that holds the
    miio token, the miot key and the bind key. What keeps those out of a reply
    is that each route names the fields it renders, and `/api/state` and
    `miio_ot` deliberately answer `has_token` / `has_key` as booleans rather
    than values. That is a property of every route at once, and no case
    asserted it: ShimServerTestCase writes `secrets.json` as `{}`, so for most
    of this file there is no secret on disk to leak.

    So: plant a canary in every field identity_store.SECRET_KEYS says the store
    holds, plus the LuCI password, then sweep the routes the handler dispatches
    on -- read out of its own source, so a route added later is swept without
    anybody adding it here -- and check the body, the headers and the log.

    `country` is excluded for the reason ot/mock_ot.py's NOT_SCRUBBED gives: it
    is not a secret, and "cn" would match inside half the replies.
    """

    NOT_SECRET = frozenset({"country"})
    PASSWORD = "CANARYLUCIPASSWORD0123456789"

    def setUp(self):
        super().setUp()
        import identity_store

        ident = Path(self.tmp.name)
        self.canaries = {
            key: f"CANARY{key.replace('_', '').upper()}0123456789abcdef"
            for key in identity_store.SECRET_KEYS if key not in self.NOT_SECRET
        }
        self.assertTrue(self.canaries, "identity_store.SECRET_KEYS is empty")
        (ident / "secrets.json").write_text(
            json.dumps(self.canaries), encoding="utf-8"
        )
        (ident / "luci_password").write_text(self.PASSWORD + "\n", encoding="utf-8")
        self.secrets = set(self.canaries.values()) | {self.PASSWORD}

    def _stok(self) -> str:
        nonce = self._fetch_challenge()
        hashed = self.mod.hash_password(nonce, self.PASSWORD, 1)
        log = io.StringIO()
        with contextlib.redirect_stderr(log):
            _resp, out = self._post_json(
                "/api/xqsystem/login",
                {"username": "admin", "password": hashed, "nonce": nonce,
                 "logtype": "2"},
            )
        self.assertEqual(out.get("code"), 0, f"login failed: {out}")
        # The login is where the password is on the wire, so it gets the same
        # check the swept routes do rather than being trusted for being setup.
        self._assert_clean("login", json.dumps(out), log.getvalue())
        return out["token"]

    def _get(self, path: str):
        conn = self._conn()
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read()
        headers = str(resp.headers)
        conn.close()
        return resp.status, body, headers

    def _assert_clean(self, label: str, *blobs: str) -> None:
        for secret in self.secrets:
            for blob in blobs:
                self.assertNotIn(
                    secret, blob,
                    f"{label} rendered a secrets.json value; the shim answers "
                    f"the LAN and identity/current is not the LAN's to read",
                )

    def test_no_get_route_renders_a_stored_secret(self):
        routes = _dispatch_routes(self.mod, "do_GET")
        self.assertGreaterEqual(len(routes), 12, "the route scan found almost nothing")
        stok = self._stok()
        answered = 0
        for api in sorted(routes):
            for path in (f"/cgi-bin/luci/{api}",
                         f"/cgi-bin/luci/;stok={stok}/{api}"):
                with self.subTest(path=path):
                    log = io.StringIO()
                    with contextlib.redirect_stderr(log):
                        status, body, headers = self._get(path)
                    text = body.decode("utf-8", "replace")
                    self._assert_clean(path, text, headers, log.getvalue())
                    if status == 200 and b'"code": 401' not in body:
                        answered += 1
        # Vacuity: a sweep of routes that all 404 proves nothing about
        # rendering. Every api here is one the handler dispatches on, so most
        # of them answer once the stok is real.
        self.assertGreaterEqual(
            answered, len(routes),
            "most routes did not answer; the sweep is not reaching them",
        )

    def test_no_post_route_renders_a_stored_secret(self):
        routes = _dispatch_routes(self.mod, "do_POST")
        self.assertGreaterEqual(len(routes), 5, "the route scan found almost nothing")
        stok = self._stok()
        for api in sorted(routes):
            # A body with no field any route acts on: this is about what comes
            # back, and an identity write would replace the fixture mid-sweep.
            for path in (f"/cgi-bin/luci/{api}",
                         f"/cgi-bin/luci/;stok={stok}/{api}"):
                with self.subTest(path=path):
                    log = io.StringIO()
                    with contextlib.redirect_stderr(log):
                        resp, out = self._post_json(path, {"probe": "x"})
                    self._assert_clean(
                        path, json.dumps(out, ensure_ascii=False),
                        str(resp.headers), log.getvalue(),
                    )

    def test_the_state_routes_answer_presence_and_not_the_value(self):
        # The positive half: these two routes are *supposed* to say whether a
        # token and a key are stored, so "no secret in the body" must not be
        # true merely because they stopped answering at all.
        stok = self._stok()
        for path in ("/api/state", f"/cgi-bin/luci/;stok={stok}/api/xqsystem/miio_ot"):
            with self.subTest(path=path):
                with contextlib.redirect_stderr(io.StringIO()):
                    _status, body, _headers = self._get(path)
                payload = json.loads(body)
                self.assertIs(payload.get("has_token"), True)
                self.assertIs(payload.get("has_key"), True)

    def test_the_canaries_really_are_on_disk(self):
        # Non-vacuity for the whole class: the store holds what the sweep looks
        # for, and the shim reads that store.
        raw = (Path(self.tmp.name) / "secrets.json").read_text(encoding="utf-8")
        for secret in self.canaries.values():
            self.assertIn(secret, raw)
        self.assertEqual(self.mod.password(), self.PASSWORD)


class BleGatewayConfigRouteTests(ShimServerTestCase):
    """Sidecar /api/ble-gateway route: defaults, validation, CSRF, and stok auth."""

    def setUp(self):
        super().setUp()
        self._ble_cfg_env = os.environ.get("XH_BLE_CONFIG_PATH")
        self._ble_cfg_path = Path(self.tmp.name) / "ble-gateway.json"
        os.environ["XH_BLE_CONFIG_PATH"] = str(self._ble_cfg_path)

    def tearDown(self):
        if self._ble_cfg_env is None:
            os.environ.pop("XH_BLE_CONFIG_PATH", None)
        else:
            os.environ["XH_BLE_CONFIG_PATH"] = self._ble_cfg_env
        super().tearDown()

    def test_get_defaults_standard_ble_on_and_mesh2_off(self):
        conn = self._conn()
        conn.request("GET", "/api/ble-gateway")
        resp = conn.getresponse()
        body = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertIs(body["enabled"], True)
        self.assertIs(body["mesh_enabled"], False)
        self.assertIn("status", body)

    def test_post_updates_mesh2_config_and_leaves_hub_yaml_untouched(self):
        hub_before = (ROOT / "hub.yaml").read_bytes()
        resp, body = self._post_json(
            self._stok_path("/api/ble-gateway"),
            {"mesh_enabled": True, "rssi_min": -90, "mesh_proxy_rssi_min": -80},
        )
        self.assertEqual(resp.status, 200)
        self.assertIs(body["enabled"], True)
        self.assertIs(body["mesh_enabled"], True)
        self.assertEqual(body["rssi_min"], -90)
        self.assertEqual(body["mesh_proxy_rssi_min"], -80)
        self.assertEqual((ROOT / "hub.yaml").read_bytes(), hub_before)

    def test_post_rejects_cross_origin_and_invalid_bounds(self):
        tok = self.mod.new_stok()
        resp, err = self._post_json(
            self._stok_path("/api/ble-gateway", tok),
            {"mesh_enabled": True},
            headers={"Origin": "http://evil.example"},
        )
        self.assertEqual(resp.status, 403)
        self.assertIn("cross-origin", err.get("error") or "")
        self.assertFalse(self._ble_cfg_path.exists())

        resp2, err2 = self._post_json(self._stok_path("/api/ble-gateway", tok), {"rssi_min": -10})
        self.assertEqual(resp2.status, 400)
        self.assertIn("rssi_min", err2.get("error") or "")

    def test_luci_prefix_rejected_and_stok_path_accepted(self):
        conn = self._conn()
        conn.request("GET", "/cgi-bin/luci/api/ble-gateway")
        resp = conn.getresponse()
        data = json.loads(resp.read())
        conn.close()
        self.assertEqual(data.get("code"), 401)

        resp_p, data_p = self._post_json("/cgi-bin/luci/api/ble-gateway", {"mesh_enabled": True})
        self.assertEqual(data_p.get("code"), 401)

        tok = self.mod.new_stok()
        with patch.object(self.mod.Handler, "_is_loopback", return_value=False):
            resp_ok, saved = self._post_json(
                f"/;stok={tok}/api/ble-gateway",
                {"mesh_enabled": True},
                headers={"Origin": "http://192.0.2.10:18088"},
            )
        self.assertEqual(resp_ok.status, 200)
        self.assertIs(saved["mesh_enabled"], True)

    def test_identity_page_renders_ble_and_mesh2_controls(self):
        conn = self._conn()
        conn.request("GET", "/identity")
        page = conn.getresponse().read().decode("utf-8")
        conn.close()
        self.assertIn("ble-enabled", page)
        self.assertIn("mesh-enabled", page)
        self.assertIn("/api/ble-gateway", page)


class LoginCsrfAndEncodedStokTests(ShimServerTestCase):
    def test_login_rejects_cross_origin_request(self):
        resp, body = self._post_json(
            "/api/xqsystem/login",
            {"username": "admin", "password": "bad"},
            headers={"Origin": "http://evil.example:18088"},
        )
        self.assertEqual(resp.status, 403)
        self.assertIn("cross-origin", body.get("error") or "")

    def test_redact_log_redacts_percent_encoded_stok(self):
        redact = self.mod.redact_log
        out1 = redact("GET /;stok%3dsecret123/api HTTP/1.1")
        out2 = redact("GET /;%73tok=secret456/api HTTP/1.1")
        self.assertNotIn("secret123", out1)
        self.assertNotIn("secret456", out2)
        self.assertIn("<redacted>", out1)
        self.assertIn("<redacted>", out2)


if __name__ == "__main__":
    unittest.main()
