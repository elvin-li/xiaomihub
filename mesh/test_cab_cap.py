"""Offline tests for the inverted cab_meshd CAP session.

Injected reader/writer only. Nothing binds :19553 or dials production.
Uses FAKE_SEED from the RE join tests; never production hmac material.
"""
from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from mesh.backends.xiaomi_cab import (
    AUTH_BODY_LEN,
    AUTH_REPLY_OK,
    MSG_AUTH_REPLY,
    MSG_AUTH_REQ,
    MSG_SYNC_REPLY,
    MSG_SYNC_REQ,
    SYNC_REPLY_BODY,
    WIRED_SYNC_LEN,
    WIRED_SYNC_PLACEHOLDER,
    WIRED_SYNC_PREFIX,
    CabHandshakeProfile,
    CapJoinOutcome,
    XiaomiCabBackend,
    cap_listen_target,
    decode_frame,
    encode_frame,
    make_auth_req,
    verify_auth_hmac,
    wired_sync_request,
)
from mesh.test_cab_frame import CAP_MAC, FAKE_MAC, FAKE_SEED

_MOD = "mesh.backends.xiaomi_cab"
RE_ID = "eab0d828a09ccc"
CAP_ID = "0123456789abcd"

CAP_PROFILE = CabHandshakeProfile(
    hmac_seed=FAKE_SEED,
    expected_cap_id_sha256="ab" * 32,
    re_mac=FAKE_MAC,
    cap_mac=CAP_MAC,
)

_HOLD_PATCHER = None


def setUpModule():
    global _HOLD_PATCHER
    _HOLD_PATCHER = patch.dict(os.environ, {"XH_CAB_HOLD_S": "0"}, clear=False)
    _HOLD_PATCHER.start()


def tearDownModule():
    if _HOLD_PATCHER is not None:
        _HOLD_PATCHER.stop()


def _re_auth(mac=FAKE_MAC, ident=RE_ID, seed=FAKE_SEED):
    return make_auth_req(ident, mac, seed, cap=False)


def _re_chunks(mac=FAKE_MAC, ident=RE_ID):
    return [
        encode_frame(MSG_AUTH_REQ, _re_auth(mac=mac, ident=ident)),
        encode_frame(MSG_AUTH_REPLY, AUTH_REPLY_OK),
        encode_frame(MSG_SYNC_REPLY, SYNC_REPLY_BODY),
    ]


def _handle(chunks, *, profile=CAP_PROFILE, extra_env=None, backend=None):
    sent = []
    iterator = iter(chunks)
    env = {"XH_OFFLINE": "", "XH_MESH_OFFLINE": ""}
    if extra_env:
        env.update(extra_env)
    box = backend if backend is not None else XiaomiCabBackend()
    with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
        with patch(f"{_MOD}.CabHandshakeProfile.load", return_value=profile):
            with patch.dict(os.environ, env, clear=False):
                outcome = box.handle_re(
                    reader=lambda _n: next(iterator, b""), writer=sent.append
                )
    return sent, outcome


def _no_socket(*_a, **_k):
    raise AssertionError("tests must stay offline: socket.socket was called")


class WiredSyncTests(unittest.TestCase):
    def test_placeholder_is_exactly_512_and_nul_padded(self):
        body = wired_sync_request(None)
        self.assertEqual(len(body), WIRED_SYNC_LEN)
        self.assertEqual(len(body), 512)
        self.assertTrue(body.startswith(WIRED_SYNC_PREFIX))
        self.assertEqual(body[len(WIRED_SYNC_PREFIX) :], b"\x00" * (
            WIRED_SYNC_LEN - len(WIRED_SYNC_PREFIX)
        ))
        self.assertEqual(body, WIRED_SYNC_PLACEHOLDER)

    def test_profile_override_used_when_long_enough(self):
        override = b"W" * 800
        profile = CabHandshakeProfile(
            hmac_seed=FAKE_SEED, expected_cap_id_sha256="ab" * 32, sync_request=override
        )
        self.assertEqual(wired_sync_request(profile), override)

    def test_short_profile_sync_falls_back(self):
        profile = CabHandshakeProfile(
            hmac_seed=FAKE_SEED,
            expected_cap_id_sha256="ab" * 32,
            sync_request=b"short",
        )
        self.assertEqual(wired_sync_request(profile), WIRED_SYNC_PLACEHOLDER)


class HandleReTests(unittest.TestCase):
    def test_gate_closed_sends_nothing(self):
        sent = []
        with patch(f"{_MOD}.lanplane.open_gate", return_value=False):
            with self.assertRaisesRegex(RuntimeError, "gate"):
                XiaomiCabBackend().handle_re(
                    reader=lambda _n: b"", writer=sent.append
                )
        self.assertEqual(sent, [])

    def test_complete_inverted_exchange(self):
        with patch(f"{_MOD}.secrets.token_hex", return_value=CAP_ID):
            sent, outcome = _handle(_re_chunks())
        self.assertEqual(
            outcome,
            CapJoinOutcome(re_mac=FAKE_MAC, stage="sync_reply_received"),
        )
        self.assertEqual(len(sent), 3)
        self.assertEqual(decode_frame(sent[0]), (MSG_AUTH_REPLY, AUTH_REPLY_OK))
        msg1, cap_auth = decode_frame(sent[1])
        self.assertEqual(msg1, MSG_AUTH_REQ)
        self.assertEqual(len(cap_auth), AUTH_BODY_LEN)
        self.assertTrue(verify_auth_hmac(cap_auth, FAKE_SEED, cap=True))
        self.assertFalse(verify_auth_hmac(cap_auth, FAKE_SEED, cap=False))
        self.assertEqual(cap_auth[144:161], CAP_MAC.encode("ascii"))
        msg2, sync_body = decode_frame(sent[2])
        self.assertEqual(msg2, MSG_SYNC_REQ)
        self.assertEqual(len(sync_body), 512)
        self.assertEqual(sync_body, WIRED_SYNC_PLACEHOLDER)

    def test_bad_hmac_sends_no_auth_reply(self):
        bogus = b"B" * AUTH_BODY_LEN
        chunks = [
            encode_frame(MSG_AUTH_REQ, bogus),
            encode_frame(MSG_AUTH_REPLY, AUTH_REPLY_OK),
            encode_frame(MSG_SYNC_REPLY, SYNC_REPLY_BODY),
        ]
        sent = []
        iterator = iter(chunks)
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.CabHandshakeProfile.load", return_value=CAP_PROFILE):
                with self.assertRaisesRegex(RuntimeError, "HMAC"):
                    XiaomiCabBackend().handle_re(
                        reader=lambda _n: next(iterator, b""), writer=sent.append
                    )
        self.assertEqual(sent, [])

    def test_injected_still_requires_the_gate(self):
        sent = []
        chunks = iter(_re_chunks())
        with patch(f"{_MOD}.lanplane.open_gate", return_value=False) as gate:
            with self.assertRaisesRegex(RuntimeError, "cab_meshd_cap"):
                XiaomiCabBackend().handle_re(
                    reader=lambda _n: next(chunks, b""), writer=sent.append
                )
        gate.assert_called()
        self.assertEqual(sent, [])

    def test_offline_refuses_injected_transport(self):
        sent = []
        sock = MagicMock()
        with patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
                with self.assertRaisesRegex(RuntimeError, "XH_OFFLINE"):
                    XiaomiCabBackend().handle_re(
                        reader=lambda _n: b"", writer=sent.append
                    )
                with self.assertRaisesRegex(RuntimeError, "offline"):
                    XiaomiCabBackend().serve(sock=sock)
        self.assertEqual(sent, [])
        sock.sendall.assert_not_called()

    def test_re_mac_is_not_used_as_cap_mac(self):
        profile = CabHandshakeProfile(
            hmac_seed=FAKE_SEED,
            expected_cap_id_sha256="ab" * 32,
            re_mac=FAKE_MAC,
        )
        sent = []
        with tempfile.TemporaryDirectory() as tmp:
            ident = Path(tmp) / "identity" / "current"
            ident.mkdir(parents=True)
            (ident / "dinfo.json").write_text("{}", encoding="utf-8")
            env = {k: v for k, v in os.environ.items() if k != "XH_CAB_MAC"}
            env["IDENTITY_DIR"] = str(ident)
            env["XIAOMIHUB_ROOT"] = tmp
            env["XH_OFFLINE"] = ""
            env["XH_MESH_OFFLINE"] = ""
            with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
                with patch(f"{_MOD}.CabHandshakeProfile.load", return_value=profile):
                    with patch.dict(os.environ, env, clear=True):
                        with self.assertRaisesRegex(RuntimeError, "a MAC is required"):
                            XiaomiCabBackend().handle_re(
                                reader=lambda _n: b"", writer=sent.append
                            )
        self.assertEqual(sent, [])

    def test_identity_mac_is_used_when_cap_mac_unset(self):
        profile = CabHandshakeProfile(
            hmac_seed=FAKE_SEED, expected_cap_id_sha256="ab" * 32
        )
        ident_mac = "02:00:00:00:00:0a"
        with tempfile.TemporaryDirectory() as tmp:
            ident = Path(tmp) / "identity" / "current"
            ident.mkdir(parents=True)
            (ident / "dinfo.json").write_text(
                json.dumps({"mac": ident_mac, "did": "1990000423"}),
                encoding="utf-8",
            )
            with patch(f"{_MOD}.secrets.token_hex", return_value=CAP_ID):
                sent, outcome = _handle(
                    _re_chunks(),
                    profile=profile,
                    extra_env={
                        "IDENTITY_DIR": str(ident),
                        "XIAOMIHUB_ROOT": tmp,
                        "XH_CAB_MAC": "",
                    },
                )
        cap_auth = decode_frame(sent[1])[1]
        self.assertEqual(cap_auth[144:161], ident_mac.encode("ascii"))
        self.assertNotIn(b"1990000423", b"".join(sent))
        self.assertEqual(outcome.re_mac, FAKE_MAC)

    def test_wrong_first_frame_sends_nothing(self):
        sent = []
        chunks = iter([encode_frame(MSG_SYNC_REQ, WIRED_SYNC_PLACEHOLDER)])
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.CabHandshakeProfile.load", return_value=CAP_PROFILE):
                with self.assertRaisesRegex(RuntimeError, "AUTH_REQ"):
                    XiaomiCabBackend().handle_re(
                        reader=lambda _n: next(chunks, b""), writer=sent.append
                    )
        self.assertEqual(sent, [])

    def test_serve_injected_reader_writer(self):
        sent = []
        chunks = iter(_re_chunks())
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.CabHandshakeProfile.load", return_value=CAP_PROFILE):
                with patch(f"{_MOD}.secrets.token_hex", return_value=CAP_ID):
                    outcome = XiaomiCabBackend().serve(
                        reader=lambda _n: next(chunks, b""), writer=sent.append
                    )
        self.assertEqual(outcome.stage, "sync_reply_received")
        self.assertEqual(len(sent), 3)
        self.assertEqual(len(decode_frame(sent[2])[1]), 512)

    def test_injected_does_not_sleep_by_default(self):
        with patch(f"{_MOD}.time.sleep") as slept:
            with patch.dict(os.environ, {"XH_CAB_HOLD_S": ""}, clear=False):
                _handle(_re_chunks())
        slept.assert_not_called()

    def test_no_seed_in_written_frames(self):
        sent, _outcome = _handle(_re_chunks())
        wire = b"".join(sent)
        self.assertNotIn(FAKE_SEED.encode("ascii"), wire)

    def test_profile_sync_request_is_sent_when_long_enough(self):
        override = b"Q" * 800
        profile = CabHandshakeProfile(
            hmac_seed=FAKE_SEED,
            expected_cap_id_sha256="ab" * 32,
            cap_mac=CAP_MAC,
            sync_request=override,
        )
        sent, _outcome = _handle(_re_chunks(), profile=profile)
        self.assertEqual(decode_frame(sent[2]), (MSG_SYNC_REQ, override))
        self.assertEqual(len(decode_frame(sent[2])[1]), 800)


class ServeBindTests(unittest.TestCase):
    def test_gate_closed_opens_no_socket(self):
        with patch(f"{_MOD}.lanplane.open_gate", return_value=False):
            with patch(f"{_MOD}.socket.socket", side_effect=_no_socket) as sock:
                with self.assertRaisesRegex(RuntimeError, "cab_meshd_cap"):
                    XiaomiCabBackend().serve()
        sock.assert_not_called()

    def test_offline_opens_no_socket(self):
        with patch.dict(os.environ, {"XH_MESH_OFFLINE": "1"}, clear=False):
            with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
                with patch(f"{_MOD}.socket.socket", side_effect=_no_socket) as sock:
                    with self.assertRaisesRegex(RuntimeError, "XH_MESH_OFFLINE"):
                        XiaomiCabBackend().serve()
        sock.assert_not_called()

    def test_missing_certs_no_bind(self):
        env = {
            "XH_OFFLINE": "",
            "XH_MESH_OFFLINE": "",
            "XH_CAB_CAP_CERT": "",
            "XH_CAB_CAP_KEY": "",
        }
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch.dict(os.environ, env, clear=False):
                with patch(f"{_MOD}.socket.socket", side_effect=_no_socket) as sock:
                    with self.assertRaisesRegex(RuntimeError, "XH_CAB_CAP_CERT"):
                        XiaomiCabBackend().serve()
        sock.assert_not_called()

    def test_group_readable_cert_refuses_before_bind(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert = Path(tmp) / "c.pem"
            key = Path(tmp) / "k.pem"
            cert.write_text("x", encoding="utf-8")
            key.write_text("x", encoding="utf-8")
            os.chmod(cert, 0o644)
            os.chmod(key, 0o600)
            with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
                with patch.dict(
                    os.environ,
                    {
                        "XH_OFFLINE": "",
                        "XH_MESH_OFFLINE": "",
                        "XH_CAB_CAP_CERT": str(cert),
                        "XH_CAB_CAP_KEY": str(key),
                    },
                    clear=False,
                ):
                    with patch(f"{_MOD}.socket.socket", side_effect=_no_socket) as sock:
                        with self.assertRaisesRegex(RuntimeError, "owner-only"):
                            XiaomiCabBackend().serve()
        sock.assert_not_called()

    def test_injected_listen_handles_one(self):
        conn = MagicMock()
        frames = _re_chunks()
        conn.recv.side_effect = frames
        listen = MagicMock()
        listen.accept.return_value = (conn, ("127.0.0.1", 9))
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.CabHandshakeProfile.load", return_value=CAP_PROFILE):
                with patch(f"{_MOD}.socket.socket", side_effect=_no_socket):
                    outcome = XiaomiCabBackend().serve(listen=listen)
        self.assertEqual(outcome.stage, "sync_reply_received")
        self.assertEqual(outcome.re_mac, FAKE_MAC)
        self.assertEqual(conn.sendall.call_count, 3)
        conn.close.assert_called()
        listen.close.assert_not_called()

    def test_injected_listen_holds_then_closes(self):
        conn = MagicMock()
        conn.recv.side_effect = _re_chunks()
        listen = MagicMock()
        listen.accept.return_value = (conn, ("127.0.0.1", 9))
        slept = []
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.CabHandshakeProfile.load", return_value=CAP_PROFILE):
                with patch(f"{_MOD}.time.sleep", side_effect=slept.append):
                    with patch.dict(os.environ, {"XH_CAB_HOLD_S": ""}, clear=False):
                        XiaomiCabBackend().serve(listen=listen)
        self.assertEqual(slept, [15.0])
        conn.close.assert_called()

    def test_serve_does_not_dial_self_host(self):
        sent = []
        chunks = iter(_re_chunks())
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.CabHandshakeProfile.load", return_value=CAP_PROFILE):
                with patch(f"{_MOD}.socket.create_connection", side_effect=_no_socket):
                    XiaomiCabBackend(host="192.168.1.202").serve(
                        reader=lambda _n: next(chunks, b""), writer=sent.append
                    )
        self.assertEqual(len(sent), 3)


class CapListenTargetTests(unittest.TestCase):
    def test_default_is_loopback_19553(self):
        env = {"XH_CAB_CAP_BIND": "", "XH_CAB_CAP_PORT": ""}
        with patch.dict(os.environ, env, clear=False):
            host, port = cap_listen_target()
        self.assertEqual(host, "127.0.0.1")
        self.assertEqual(port, 19553)

    def test_gate_closed_refuses_wildcard(self):
        with patch(f"{_MOD}.lanplane.open_gate", return_value=False):
            with patch.object(__import__("socket").socket, "bind") as bound:
                with self.assertRaisesRegex(RuntimeError, "non-loopback"):
                    cap_listen_target("0.0.0.0", 19553)
        bound.assert_not_called()

    def test_offline_refuses_non_loopback(self):
        with patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
                with self.assertRaisesRegex(RuntimeError, "offline"):
                    cap_listen_target("192.0.2.1", 19553)

    def test_loopback_address_from_listen_target_when_offline(self):
        # listen_target itself allows loopback while offline (tbus policy);
        # serve() still refuses the session.
        with patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            self.assertEqual(
                cap_listen_target("127.0.0.1", 19553), ("127.0.0.1", 19553)
            )

    def test_production_cap_is_refused_even_with_gate_open(self):
        """A CAP listener on the live CAP address would contest 中枢."""
        aliases = (
            "192.168.1.202",
            "3232235978",
            "0xc0.0xa8.0x1.0xca",
            "::ffff:192.168.1.202",
        )
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch.object(__import__("socket").socket, "bind") as bound:
                for host in aliases:
                    with self.subTest(host=host):
                        with self.assertRaisesRegex(RuntimeError, "production CAP"):
                            cap_listen_target(host, 19553)
        bound.assert_not_called()

    def test_sidecar_bind_remains_allowed_with_gate_open(self):
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.offline_mode", return_value=False):
                self.assertEqual(
                    cap_listen_target("192.168.1.206", 19553),
                    ("192.168.1.206", 19553),
                )


class ProfileCapFieldsTests(unittest.TestCase):
    def _write(self, tmp, document, mode=0o600):
        path = Path(tmp) / "handshake.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        os.chmod(path, mode)
        return path

    def _base(self):
        return {
            "version": 1,
            "hmac_seed": FAKE_SEED,
            "expected_cap_id_sha256": "ab" * 32,
        }

    def test_cap_mac_is_canonicalized(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = self._base()
            doc["cap_mac"] = "AA-BB-CC-DD-EE-FF"
            loaded = CabHandshakeProfile.load(self._write(tmp, doc))
        self.assertEqual(loaded.cap_mac, "aa:bb:cc:dd:ee:ff")

    def test_bad_sync_request_does_not_crash_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = self._base()
            doc["sync_request_b64"] = base64.b64encode(b"short").decode("ascii")
            loaded = CabHandshakeProfile.load(self._write(tmp, doc))
        self.assertEqual(loaded.sync_request, b"")
        self.assertEqual(wired_sync_request(loaded), WIRED_SYNC_PLACEHOLDER)

    def test_valid_sync_request_is_kept(self):
        payload = b"Z" * 512
        with tempfile.TemporaryDirectory() as tmp:
            doc = self._base()
            doc["sync_request_b64"] = base64.b64encode(payload).decode("ascii")
            loaded = CabHandshakeProfile.load(self._write(tmp, doc))
        self.assertEqual(loaded.sync_request, payload)

    def test_wrong_type_sync_request_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = self._base()
            doc["sync_request_b64"] = 123
            loaded = CabHandshakeProfile.load(self._write(tmp, doc))
        self.assertEqual(loaded.sync_request, b"")


class MeshctlCapTests(unittest.TestCase):
    def test_help_documents_the_gate_and_bind_env(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                from mesh.meshctl import main

                main(["cap", "--help"])
        self.assertEqual(ctx.exception.code, 0)
        text = out.getvalue()
        self.assertIn("cab_meshd_cap", text)
        self.assertIn("XH_CAB_CAP_BIND", text)
        self.assertIn("XH_CAB_CAP_PORT", text)
        self.assertIn("127.0.0.1", text)
        self.assertIn("hub.yaml", text)
        self.assertEqual(err.getvalue(), "")

    def test_gate_closed_exit_2_no_serve(self):
        from mesh.meshctl import main

        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"XH_OFFLINE": "", "XH_MESH_OFFLINE": ""}, clear=False):
            with patch("mesh.meshctl.lanplane.open_gate", return_value=False):
                with patch.object(XiaomiCabBackend, "serve") as serve:
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = main(["cap"])
        self.assertEqual(rc, 2)
        serve.assert_not_called()
        self.assertEqual(out.getvalue(), "")
        self.assertIn("cap refused", err.getvalue())
        self.assertIn("cab_meshd_cap", err.getvalue())

    def test_offline_exit_2_no_serve(self):
        from mesh.meshctl import main

        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            with patch("mesh.meshctl.lanplane.open_gate", return_value=True):
                with patch.object(XiaomiCabBackend, "serve") as serve:
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = main(["cap"])
        self.assertEqual(rc, 2)
        serve.assert_not_called()
        self.assertIn("cap refused", err.getvalue())
        self.assertIn("XH_OFFLINE", err.getvalue())

    def test_gate_open_prints_outcome(self):
        from mesh.meshctl import main

        fake = CapJoinOutcome(re_mac=FAKE_MAC, stage="sync_reply_received")
        out, err = io.StringIO(), io.StringIO()
        with patch("mesh.meshctl.lanplane.open_gate", return_value=True):
            with patch.object(XiaomiCabBackend, "serve", return_value=fake):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = main(["cap"])
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["stage"], "sync_reply_received")
        self.assertEqual(payload["re_mac"], FAKE_MAC)
        self.assertNotIn("topology_verified", payload)
        self.assertNotIn(FAKE_SEED, out.getvalue())
        self.assertNotIn(FAKE_SEED, err.getvalue())

    def test_resolve_re_mac_skips_identity_when_explicit_or_env_present(self):
        from mesh.backends.xiaomi_cab import resolve_re_mac

        with patch("mesh.backends.xiaomi_cab._mac_from_identity", side_effect=AssertionError("should not read dinfo")):
            self.assertEqual(resolve_re_mac(explicit=FAKE_MAC), FAKE_MAC)
            with patch.dict(os.environ, {"XH_CAB_MAC": "02:11:22:33:44:55"}, clear=False):
                self.assertEqual(resolve_re_mac(), "02:11:22:33:44:55")


if __name__ == "__main__":
    unittest.main()
