"""The cab_meshd frame header: encode/decode bounds, and join over it.

The header is community-observed and the handshake ids are in-repo (see
mesh/backends/xiaomi_cab.py), so the decoder's job is to refuse anything it
does not fully understand rather than to guess. These are bounds tests on
`decode_frame` — every input is a header this repo constructs, byte for byte,
and nothing here is a captured or replayed cab_meshd body.

The offline switches are cleared for the whole file; see
mesh/test_cab_socket.py setUpModule for why that is not tidiness. The frame
cases below are pure, but JoinTests drives `join()`, which refuses on the
switch before it writes a byte.
"""
import base64
import hashlib
import hmac
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from mesh.backends.xiaomi_cab import (
    AUTH_BODY_LEN,
    AUTH_REPLY_OK,
    COMMON_LEN,
    COMMON_ZERO,
    FRAME_REV,
    FRAME_VER,
    HDR_LEN,
    MSG_AUTH_REPLY,
    MSG_AUTH_REQ,
    MSG_SYNC_REPLY,
    MSG_SYNC_REQ,
    OFFLINE_ENV_VARS,
    SYNC_REPLY_BODY,
    CabHandshakeProfile,
    JoinOutcome,
    XiaomiCabBackend,
    canonicalize_mac,
    decode_frame,
    encode_frame,
    hold_seconds,
    hmac_key,
    make_auth_req,
    verify_auth_hmac,
)

# Fake 32-char ascii hex seed. Never the production cab_meshd seed.
FAKE_SEED = "a" * 32
FAKE_MAC = "02:00:00:00:00:01"
CAP_MAC = "02:00:00:00:00:02"
AUTH_REQUEST = b"A" * 163  # legacy replay; join must not send this
AUTH_REPLY = AUTH_REPLY_OK
CAP_ID_TEXT = "0123456789abcd"
CAP_ID = CAP_ID_TEXT.encode("ascii") + b"\x00\x00"
CAP_AUTH = make_auth_req(CAP_ID_TEXT, CAP_MAC, FAKE_SEED, cap=True)
SYNC_REQUEST = b"C" * 512
SYNC_REPLY = SYNC_REPLY_BODY
PROFILE = CabHandshakeProfile(
    hmac_seed=FAKE_SEED,
    auth_request=AUTH_REQUEST,
    auth_reply=AUTH_REPLY,
    sync_reply=b"\x01" + b"D" * 28 + b"\x00" * 3,
    expected_cap_id_sha256=hashlib.sha256(CAP_ID).hexdigest(),
    re_mac=FAKE_MAC,
)

_CLEAN_ENV = {name: "" for name in OFFLINE_ENV_VARS}
_ENV_PIN = None


def setUpModule():
    global _ENV_PIN
    _ENV_PIN = patch.dict(os.environ, _CLEAN_ENV, clear=False)
    _ENV_PIN.start()


def tearDownModule():
    _ENV_PIN.stop()


def _header(ver=FRAME_VER, rev=FRAME_REV, length=0, msg_type=0, sequence=0):
    return struct.pack("!BBHHH", ver, rev, length, msg_type, sequence)


def _exchange_chunks(sync_body=SYNC_REQUEST, cap_auth=CAP_AUTH):
    return [
        encode_frame(MSG_AUTH_REPLY, AUTH_REPLY),
        encode_frame(MSG_AUTH_REQ, cap_auth),
        encode_frame(MSG_SYNC_REQ, sync_body),
    ]


def _assert_generated_re_auth(test, body, mac=FAKE_MAC, seed=FAKE_SEED):
    test.assertEqual(len(body), AUTH_BODY_LEN)
    test.assertNotEqual(body, AUTH_REQUEST)
    test.assertTrue(verify_auth_hmac(body, seed, cap=False))
    test.assertFalse(verify_auth_hmac(body, seed, cap=True))
    test.assertEqual(body[144:161], mac.encode("ascii"))
    proof = body[16:144].rstrip(b"\x00")
    ident = body[:16].rstrip(b"\x00")
    test.assertEqual(
        base64.b64decode(proof, validate=True),
        hmac.new(hmac_key(seed, cap=False), ident, hashlib.sha256).digest(),
    )


class FrameTests(unittest.TestCase):
    def test_roundtrip_uses_eight_byte_header_and_common_area(self):
        raw = encode_frame(MSG_AUTH_REQ, b"ping")
        self.assertEqual(HDR_LEN, 8)
        self.assertEqual(COMMON_LEN, 36)
        self.assertEqual(raw[:2], b"\x10\x01")
        self.assertEqual(raw[HDR_LEN:HDR_LEN + COMMON_LEN], COMMON_ZERO)
        self.assertEqual(len(raw), HDR_LEN + COMMON_LEN + 4)
        self.assertEqual(decode_frame(raw), (MSG_AUTH_REQ, b"ping"))

    def test_capture_message_ids_are_fixed(self):
        self.assertEqual(
            (MSG_AUTH_REQ, MSG_AUTH_REPLY, MSG_SYNC_REQ, MSG_SYNC_REPLY),
            (4, 5, 6, 7),
        )

    def test_largest_payload_roundtrips(self):
        raw = encode_frame(MSG_SYNC_REQ, b"\x00" * 0xFFFF)
        msg_type, body = decode_frame(raw)
        self.assertEqual(msg_type, MSG_SYNC_REQ)
        self.assertEqual(len(body), 0xFFFF)

    def test_short_prefix_is_refused(self):
        raw = encode_frame(MSG_AUTH_REPLY, b"")
        for size in range(HDR_LEN + COMMON_LEN):
            with self.subTest(size=size), self.assertRaisesRegex(ValueError, "short frame"):
                decode_frame(raw[:size])

    def test_truncated_and_trailing_payload_are_refused(self):
        raw = encode_frame(MSG_AUTH_REPLY, b"abcdefgh")
        with self.assertRaisesRegex(ValueError, "truncated body"):
            decode_frame(raw[:-1])
        with self.assertRaisesRegex(ValueError, "trailing bytes"):
            decode_frame(raw + b"x")

    def test_wrong_version_sequence_or_common_area_is_refused(self):
        with self.assertRaisesRegex(ValueError, "version mismatch"):
            decode_frame(_header(ver=0) + COMMON_ZERO)
        with self.assertRaisesRegex(ValueError, "sequence"):
            decode_frame(_header(sequence=1) + COMMON_ZERO)
        with self.assertRaisesRegex(ValueError, "common area"):
            decode_frame(_header() + b"\x01" + b"\x00" * 35)

    def test_encode_bounds(self):
        for bad in (-1, 0x10000):
            with self.subTest(msg_type=bad), self.assertRaises(ValueError):
                encode_frame(bad)
        with self.assertRaises(ValueError):
            encode_frame(MSG_AUTH_REQ, b"x" * 0x10000)
        with self.assertRaises(ValueError):
            encode_frame(MSG_AUTH_REQ, sequence=0x10000)
        with self.assertRaises(ValueError):
            encode_frame(MSG_AUTH_REQ, common=b"")


class JoinTests(unittest.TestCase):
    def _join(self, chunks, *, profile=PROFILE):
        sent = []
        iterator = iter(chunks)
        with patch("mesh.backends.xiaomi_cab.lanplane.open_gate", return_value=True):
            with patch(
                "mesh.backends.xiaomi_cab.CabHandshakeProfile.load",
                return_value=profile,
            ):
                outcome = XiaomiCabBackend().join(
                    reader=lambda _n: next(iterator, b""), writer=sent.append
                )
        self.assertEqual(
            outcome,
            JoinOutcome(stage="sync_reply_sent", topology_verified=False),
        )
        return sent

    def test_gate_closed_sends_nothing(self):
        sent = []
        with patch("mesh.backends.xiaomi_cab.lanplane.open_gate", return_value=False):
            with self.assertRaisesRegex(RuntimeError, "gate"):
                XiaomiCabBackend().join(reader=lambda _n: b"", writer=sent.append)
        self.assertEqual(sent, [])

    def test_complete_mutual_auth_and_sync_exchange(self):
        sent = self._join(_exchange_chunks())
        self.assertEqual(len(sent), 3)
        msg0, body0 = decode_frame(sent[0])
        self.assertEqual(msg0, MSG_AUTH_REQ)
        _assert_generated_re_auth(self, body0)
        self.assertEqual(decode_frame(sent[1]), (MSG_AUTH_REPLY, AUTH_REPLY_OK))
        self.assertEqual(decode_frame(sent[2]), (MSG_SYNC_REPLY, SYNC_REPLY_BODY))

    def test_join_does_not_replay_profile_auth_request(self):
        sent = self._join(_exchange_chunks())
        _type, body = decode_frame(sent[0])
        self.assertNotEqual(body, PROFILE.auth_request)
        self.assertNotEqual(body, AUTH_REQUEST)

    def test_injected_join_with_x_key_cap_auth_and_800_byte_sync(self):
        cap_auth = make_auth_req("eab0d828a09ccc", CAP_MAC, FAKE_SEED, cap=True)
        self.assertTrue(verify_auth_hmac(cap_auth, FAKE_SEED, cap=True))
        profile = CabHandshakeProfile(
            hmac_seed=FAKE_SEED,
            expected_cap_id_sha256=hashlib.sha256(cap_auth[:16]).hexdigest(),
            re_mac=FAKE_MAC,
        )
        sent = self._join(
            _exchange_chunks(sync_body=b"C" * 800, cap_auth=cap_auth),
            profile=profile,
        )
        self.assertEqual(len(sent), 3)
        _assert_generated_re_auth(self, decode_frame(sent[0])[1])
        self.assertEqual(decode_frame(sent[1]), (MSG_AUTH_REPLY, AUTH_REPLY_OK))
        self.assertEqual(decode_frame(sent[2]), (MSG_SYNC_REPLY, SYNC_REPLY_BODY))

    def test_auth_reply_status_zero_is_refused(self):
        replies = _exchange_chunks()
        replies[0] = encode_frame(MSG_AUTH_REPLY, b"\x00" + b"\x00" * 31)
        with self.assertRaisesRegex(RuntimeError, "rejected auth"):
            self._join(replies)

    def test_auth_reply_wrong_length_is_refused(self):
        replies = _exchange_chunks()
        replies[0] = encode_frame(MSG_AUTH_REPLY, b"\x01" + b"\x00" * 15)
        with self.assertRaisesRegex(RuntimeError, "not 32 bytes"):
            self._join(replies)

    def test_auth_reply_status_one_with_nonzero_tail_is_accepted(self):
        replies = _exchange_chunks()
        replies[0] = encode_frame(MSG_AUTH_REPLY, b"\x01" + b"\xff" * 31)
        sent = self._join(replies)
        self.assertEqual(decode_frame(sent[1]), (MSG_AUTH_REPLY, AUTH_REPLY_OK))

    def test_cap_auth_hmac_mismatch_is_refused(self):
        # MESH-02: HMAC and expected_cap_id_sha256 must always be enforced,
        # regardless of XH_CAB_DEBUG.
        bogus = CAP_ID + base64.b64encode(b"B" * 32) + b"\x00" * 84 + CAP_MAC.encode("ascii").ljust(19, b"\x00")
        self.assertFalse(verify_auth_hmac(bogus, FAKE_SEED, cap=True))
        sent = []
        with patch.dict(os.environ, {"XH_CAB_DEBUG": ""}, clear=False):
            with patch("mesh.backends.xiaomi_cab.lanplane.open_gate", return_value=True):
                with patch(
                    "mesh.backends.xiaomi_cab.CabHandshakeProfile.load",
                    return_value=PROFILE,
                ):
                    with self.assertRaisesRegex(RuntimeError, "HMAC mismatch"):
                        iterator = iter(_exchange_chunks(cap_auth=bogus))
                        XiaomiCabBackend().join(
                            reader=lambda _n: next(iterator, b""), writer=sent.append
                        )
        # Only RE's initial AUTH_REQ was sent; AUTH_REPLY_OK must NOT be sent.
        self.assertEqual(len(sent), 1)
        self.assertEqual(decode_frame(sent[0])[0], MSG_AUTH_REQ)

    def test_cap_auth_fingerprint_mismatch_is_refused(self):
        wrong_cap = make_auth_req("fedcba98765432", CAP_MAC, FAKE_SEED, cap=True)
        self.assertTrue(verify_auth_hmac(wrong_cap, FAKE_SEED, cap=True))
        sent = []
        with patch.dict(os.environ, {"XH_CAB_DEBUG": ""}, clear=False):
            with patch("mesh.backends.xiaomi_cab.lanplane.open_gate", return_value=True):
                with patch(
                    "mesh.backends.xiaomi_cab.CabHandshakeProfile.load",
                    return_value=PROFILE,
                ):
                    with self.assertRaisesRegex(RuntimeError, "fingerprint mismatch"):
                        iterator = iter(_exchange_chunks(cap_auth=wrong_cap))
                        XiaomiCabBackend().join(
                            reader=lambda _n: next(iterator, b""), writer=sent.append
                        )
        self.assertEqual(len(sent), 1)

    def test_cap_auth_empty_or_tampered_mac_is_refused(self):
        # Empty MAC slot
        empty_mac = CAP_AUTH[:144] + b"\x00" * 19
        self.assertFalse(verify_auth_hmac(empty_mac, FAKE_SEED, cap=True))
        # Tampered trailing byte in MAC slot
        tampered_mac = CAP_AUTH[:-1] + b"X"
        self.assertFalse(verify_auth_hmac(tampered_mac, FAKE_SEED, cap=True))
        # Mismatched expected_mac
        self.assertFalse(
            verify_auth_hmac(CAP_AUTH, FAKE_SEED, cap=True, expected_mac="02:00:00:00:00:99")
        )
        self.assertTrue(
            verify_auth_hmac(CAP_AUTH, FAKE_SEED, cap=True, expected_mac=CAP_MAC)
        )

    def test_cap_auth_fingerprint_is_required(self):
        replies = _exchange_chunks()
        replies[1] = encode_frame(MSG_AUTH_REQ, b"wrong" * 33)
        with self.assertRaisesRegex(RuntimeError, "not 163 bytes"):
            self._join(replies)

    def test_short_sync_is_refused(self):
        replies = _exchange_chunks()
        replies[2] = encode_frame(MSG_SYNC_REQ, b"short")
        with self.assertRaisesRegex(RuntimeError, "short sync"):
            self._join(replies)

    def test_wrong_order_is_refused(self):
        with self.assertRaisesRegex(RuntimeError, "AUTH_REPLY"):
            self._join([encode_frame(MSG_SYNC_REQ, SYNC_REQUEST)])

    def test_fragmented_frames_are_reassembled(self):
        wire = b"".join(_exchange_chunks())
        chunks = iter(wire[index:index + 1] for index in range(len(wire)))
        sent = []
        with patch("mesh.backends.xiaomi_cab.lanplane.open_gate", return_value=True):
            with patch(
                "mesh.backends.xiaomi_cab.CabHandshakeProfile.load",
                return_value=PROFILE,
            ):
                outcome = XiaomiCabBackend().join(
                    reader=lambda _n: next(chunks, b""), writer=sent.append
                )
        self.assertEqual(len(sent), 3)
        self.assertEqual(
            outcome,
            JoinOutcome(stage="sync_reply_sent", topology_verified=False),
        )

    def test_injected_join_does_not_sleep_by_default(self):
        with patch("mesh.backends.xiaomi_cab.time.sleep") as slept:
            with patch.dict(os.environ, {"XH_CAB_HOLD_S": ""}, clear=False):
                self._join(_exchange_chunks())
        slept.assert_not_called()


class AuthReqTests(unittest.TestCase):
    def test_captured_id_hmac_roundtrip_is_q_key_not_production_bytes(self):
        ident = "eab0d828a09ccc"
        body = make_auth_req(ident, FAKE_MAC, FAKE_SEED)
        self.assertNotEqual(body, AUTH_REQUEST)
        proof = body[16:144].rstrip(b"\x00")
        digest = base64.b64decode(proof, validate=True)
        expected = hmac.new(
            b"q" + FAKE_SEED.encode("ascii")[1:],
            ident.encode("ascii"),
            hashlib.sha256,
        ).digest()
        self.assertEqual(digest, expected)
        self.assertTrue(verify_auth_hmac(body, FAKE_SEED, cap=False))

    def test_known_answer_layout_with_fake_seed(self):
        ident = "abcd1234ef5678"
        body = make_auth_req(ident, FAKE_MAC, FAKE_SEED)
        self.assertEqual(len(body), AUTH_BODY_LEN)
        self.assertEqual(body[:16], ident.encode("ascii") + b"\x00\x00")
        expected_b64 = base64.b64encode(
            hmac.new(
                b"q" + FAKE_SEED.encode("ascii")[1:],
                ident.encode("ascii"),
                hashlib.sha256,
            ).digest()
        )
        self.assertEqual(len(expected_b64), 44)
        self.assertEqual(body[16:60], expected_b64)
        self.assertEqual(body[16:144].rstrip(b"\x00"), expected_b64)
        self.assertEqual(body[60:144], b"\x00" * 84)
        self.assertEqual(body[144:161], FAKE_MAC.encode("ascii"))
        self.assertEqual(body[161:], b"\x00\x00")

    def test_cap_x_key_verifies_and_q_key_does_not(self):
        ident = "abcd1234ef5678"
        re_body = make_auth_req(ident, FAKE_MAC, FAKE_SEED, cap=False)
        cap_body = make_auth_req(ident, CAP_MAC, FAKE_SEED, cap=True)
        self.assertTrue(verify_auth_hmac(re_body, FAKE_SEED, cap=False))
        self.assertFalse(verify_auth_hmac(re_body, FAKE_SEED, cap=True))
        self.assertTrue(verify_auth_hmac(cap_body, FAKE_SEED, cap=True))
        self.assertFalse(verify_auth_hmac(cap_body, FAKE_SEED, cap=False))
        self.assertNotEqual(re_body[16:60], cap_body[16:60])

    def test_hmac_key_overwrites_first_character(self):
        self.assertEqual(hmac_key(FAKE_SEED, cap=False)[:1], b"q")
        self.assertEqual(hmac_key(FAKE_SEED, cap=True)[:1], b"x")
        self.assertEqual(hmac_key(FAKE_SEED, cap=False)[1:], FAKE_SEED.encode("ascii")[1:])

    def test_hmac_covers_id_not_mac(self):
        ident = "abcd1234ef5678"
        a = make_auth_req(ident, "02:00:00:00:00:01", FAKE_SEED)
        b = make_auth_req(ident, "02:00:00:00:00:02", FAKE_SEED)
        self.assertEqual(a[:144], b[:144])
        self.assertNotEqual(a[144:161], b[144:161])


class MacCanonicalizeTests(unittest.TestCase):
    def test_colon_hyphen_and_bare_hex_fold(self):
        want = "aa:bb:cc:dd:ee:ff"
        for raw in (
            "AA:BB:CC:DD:EE:FF",
            "aa-bb-cc-dd-ee-ff",
            "aabbccddeeff",
            "  aa:bb:cc:dd:ee:ff  ",
        ):
            with self.subTest(raw=raw):
                self.assertEqual(canonicalize_mac(raw), want)

    def test_junk_is_empty(self):
        for raw in ("", None, "gg:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee", "not-a-mac"):
            with self.subTest(raw=raw):
                self.assertEqual(canonicalize_mac(raw), "")


class ResolveMacTests(unittest.TestCase):
    def test_backend_mac_wins(self):
        sent = []
        chunks = iter(_exchange_chunks())
        profile = CabHandshakeProfile(
            hmac_seed=FAKE_SEED,
            re_mac="02:00:00:00:00:99",
            expected_cap_id_sha256=hashlib.sha256(CAP_ID).hexdigest(),
        )
        with patch("mesh.backends.xiaomi_cab.lanplane.open_gate", return_value=True):
            with patch(
                "mesh.backends.xiaomi_cab.CabHandshakeProfile.load",
                return_value=profile,
            ):
                with patch.dict(os.environ, {"XH_CAB_MAC": "02:00:00:00:00:88"}, clear=False):
                    XiaomiCabBackend(mac="02:00:00:00:00:07").join(
                        reader=lambda _n: next(chunks, b""), writer=sent.append
                    )
        body = decode_frame(sent[0])[1]
        self.assertEqual(body[144:161], b"02:00:00:00:00:07")

    def test_identity_mac_is_used_when_nothing_else_is_set(self):
        sent = []
        chunks = iter(_exchange_chunks())
        profile = CabHandshakeProfile(
            hmac_seed=FAKE_SEED,
            expected_cap_id_sha256=hashlib.sha256(CAP_ID).hexdigest(),
        )
        with tempfile.TemporaryDirectory() as tmp:
            ident = Path(tmp) / "identity" / "current"
            ident.mkdir(parents=True)
            (ident / "dinfo.json").write_text(
                json.dumps({"mac": "02:00:00:00:00:0a", "did": "1990000423"}),
                encoding="utf-8",
            )
            with patch("mesh.backends.xiaomi_cab.lanplane.open_gate", return_value=True):
                with patch(
                    "mesh.backends.xiaomi_cab.CabHandshakeProfile.load",
                    return_value=profile,
                ):
                    env = {k: v for k, v in os.environ.items() if k != "XH_CAB_MAC"}
                    env["IDENTITY_DIR"] = str(ident)
                    env["XIAOMIHUB_ROOT"] = tmp
                    with patch.dict(os.environ, env, clear=True):
                        XiaomiCabBackend().join(
                            reader=lambda _n: next(chunks, b""), writer=sent.append
                        )
        body = decode_frame(sent[0])[1]
        self.assertEqual(body[144:161], b"02:00:00:00:00:0a")
        self.assertNotIn(b"1990000423", b"".join(sent))

    def test_missing_mac_raises_before_any_write(self):
        sent = []
        profile = CabHandshakeProfile(
            hmac_seed=FAKE_SEED,
            expected_cap_id_sha256=hashlib.sha256(CAP_ID).hexdigest(),
        )
        with tempfile.TemporaryDirectory() as tmp:
            ident = Path(tmp) / "identity" / "current"
            ident.mkdir(parents=True)
            (ident / "dinfo.json").write_text("{}", encoding="utf-8")
            with patch("mesh.backends.xiaomi_cab.lanplane.open_gate", return_value=True):
                with patch(
                    "mesh.backends.xiaomi_cab.CabHandshakeProfile.load",
                    return_value=profile,
                ):
                    env = {k: v for k, v in os.environ.items() if k != "XH_CAB_MAC"}
                    env["IDENTITY_DIR"] = str(ident)
                    env["XIAOMIHUB_ROOT"] = tmp
                    with patch.dict(os.environ, env, clear=True):
                        with self.assertRaisesRegex(RuntimeError, "a MAC is required"):
                            XiaomiCabBackend().join(
                                reader=lambda _n: b"", writer=sent.append
                            )
        self.assertEqual(sent, [])


class HoldSecondsTests(unittest.TestCase):
    def test_default_is_fifteen_only_when_socket_is_owned(self):
        with patch.dict(os.environ, {"XH_CAB_HOLD_S": ""}, clear=False):
            self.assertEqual(hold_seconds(owned_socket=True), 15.0)
            self.assertEqual(hold_seconds(owned_socket=False), 0.0)

    def test_env_zero_skips_hold(self):
        with patch.dict(os.environ, {"XH_CAB_HOLD_S": "0"}, clear=False):
            self.assertEqual(hold_seconds(owned_socket=True), 0.0)
            self.assertEqual(hold_seconds(owned_socket=False), 0.0)

    def test_env_is_clamped_to_120(self):
        with patch.dict(os.environ, {"XH_CAB_HOLD_S": "200"}, clear=False):
            self.assertEqual(hold_seconds(owned_socket=True), 120.0)

    def test_owned_join_sleeps_then_closes(self):
        raw = MagicMock()
        ss = MagicMock()
        ss.recv.side_effect = _exchange_chunks()
        ctx = MagicMock()
        ctx.wrap_socket.return_value = ss
        slept = []
        env = {k: v for k, v in os.environ.items() if k != "XH_CAB_HOLD_S"}
        with patch("mesh.backends.xiaomi_cab.lanplane.open_gate", return_value=True):
            with patch(
                "mesh.backends.xiaomi_cab.CabHandshakeProfile.load",
                return_value=PROFILE,
            ):
                with patch(
                    "mesh.backends.xiaomi_cab.socket.create_connection",
                    return_value=raw,
                ):
                    with patch("mesh.backends.xiaomi_cab.tls_context", return_value=ctx):
                        with patch(
                            "mesh.backends.xiaomi_cab.time.sleep",
                            side_effect=slept.append,
                        ):
                            with patch.dict(os.environ, env, clear=True):
                                outcome = XiaomiCabBackend(host="203.0.113.9").join()
        self.assertEqual(slept, [15.0])
        ss.close.assert_called()
        raw.close.assert_called()
        self.assertEqual(
            outcome,
            JoinOutcome(stage="sync_reply_sent", topology_verified=False),
        )

    def test_owned_join_hold_zero_does_not_sleep(self):
        raw = MagicMock()
        ss = MagicMock()
        ss.recv.side_effect = _exchange_chunks()
        ctx = MagicMock()
        ctx.wrap_socket.return_value = ss
        with patch("mesh.backends.xiaomi_cab.lanplane.open_gate", return_value=True):
            with patch(
                "mesh.backends.xiaomi_cab.CabHandshakeProfile.load",
                return_value=PROFILE,
            ):
                with patch(
                    "mesh.backends.xiaomi_cab.socket.create_connection",
                    return_value=raw,
                ):
                    with patch("mesh.backends.xiaomi_cab.tls_context", return_value=ctx):
                        with patch("mesh.backends.xiaomi_cab.time.sleep") as slept:
                            with patch.dict(
                                os.environ, {"XH_CAB_HOLD_S": "0"}, clear=False
                            ):
                                XiaomiCabBackend(host="203.0.113.9").join()
        slept.assert_not_called()
        ss.close.assert_called()


class ProfileLoadTests(unittest.TestCase):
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

    def test_hmac_seed_is_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = self._base()
            del doc["hmac_seed"]
            path = self._write(tmp, doc)
            with self.assertRaisesRegex(RuntimeError, "hmac_seed"):
                CabHandshakeProfile.load(path)

    def test_auth_request_is_optional_and_validated_when_present(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, self._base())
            loaded = CabHandshakeProfile.load(path)
            self.assertEqual(loaded.hmac_seed, FAKE_SEED)
            self.assertEqual(loaded.auth_request, b"")
        with tempfile.TemporaryDirectory() as tmp:
            doc = self._base()
            doc["auth_request_b64"] = base64.b64encode(AUTH_REQUEST).decode("ascii")
            path = self._write(tmp, doc)
            loaded = CabHandshakeProfile.load(path)
            self.assertEqual(loaded.auth_request, AUTH_REQUEST)
        with tempfile.TemporaryDirectory() as tmp:
            doc = self._base()
            doc["auth_request_b64"] = base64.b64encode(b"short").decode("ascii")
            path = self._write(tmp, doc)
            with self.assertRaisesRegex(RuntimeError, "auth_request_b64"):
                CabHandshakeProfile.load(path)

    def test_re_mac_is_canonicalized(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = self._base()
            doc["re_mac"] = "AA-BB-CC-DD-EE-FF"
            path = self._write(tmp, doc)
            loaded = CabHandshakeProfile.load(path)
            self.assertEqual(loaded.re_mac, "aa:bb:cc:dd:ee:ff")

    def test_group_readable_is_still_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, self._base(), mode=0o644)
            with self.assertRaisesRegex(RuntimeError, "owner-only"):
                CabHandshakeProfile.load(path)

    def test_a_symlink_profile_is_not_followed(self):
        # path.stat()/read_text() followed handshake.json onto any 0600
        # target. identity/current/secrets.json is that mode; the seed
        # must not come from a file we did not open.
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "secrets.json"
            target.write_text(json.dumps(self._base()), encoding="utf-8")
            os.chmod(target, 0o600)
            path = Path(tmp) / "handshake.json"
            path.symlink_to(target)
            with self.assertRaisesRegex(RuntimeError, "not a regular file"):
                CabHandshakeProfile.load(path)
            self.assertTrue(target.is_file())
            loaded = CabHandshakeProfile.load(target)
            self.assertEqual(loaded.hmac_seed, FAKE_SEED)

    def test_a_fifo_profile_is_not_opened_blocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "handshake.json"
            os.mkfifo(path)
            os.chmod(path, 0o600)
            with self.assertRaisesRegex(RuntimeError, "not a regular file"):
                CabHandshakeProfile.load(path)


if __name__ == "__main__":
    unittest.main()
