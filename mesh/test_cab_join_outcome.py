"""Join writes SYNC_REPLY; that is not CAP registration."""
from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from mesh.backends.xiaomi_cab import (
    AUTH_REPLY_OK,
    MSG_AUTH_REPLY,
    MSG_AUTH_REQ,
    MSG_SYNC_REPLY,
    MSG_SYNC_REQ,
    SYNC_REPLY_BODY,
    JoinOutcome,
    XiaomiCabBackend,
    decode_frame,
    encode_frame,
    topo_contains_ip,
)
from mesh.test_cab_frame import (
    AUTH_REPLY,
    AUTH_REQUEST,
    PROFILE,
    SYNC_REPLY,
    _assert_generated_re_auth,
    _exchange_chunks,
)

FAKE_DID = "1990000423"
FAKE_IP = "192.0.2.10"
_MOD = "mesh.backends.xiaomi_cab"


def _join(chunks, *, profile=PROFILE, extra_env=None):
    sent = []
    iterator = iter(chunks)
    env = extra_env or {}
    with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
        with patch(f"{_MOD}.CabHandshakeProfile.load", return_value=profile):
            with patch.dict(os.environ, env, clear=False):
                outcome = XiaomiCabBackend().join(
                    reader=lambda _n: next(iterator, b""), writer=sent.append
                )
    return sent, outcome


class JoinOutcomeTests(unittest.TestCase):
    def test_join_returns_unverified_sync_reply_sent(self):
        sent, outcome = _join(_exchange_chunks())
        self.assertEqual(
            outcome,
            JoinOutcome(stage="sync_reply_sent", topology_verified=False),
        )
        self.assertFalse(outcome.topology_verified)
        self.assertEqual(len(sent), 3)
        self.assertEqual(decode_frame(sent[2]), (MSG_SYNC_REPLY, SYNC_REPLY_BODY))

    def test_third_frame_is_constructed_sync_reply(self):
        sent, _outcome = _join(_exchange_chunks())
        msg_type, body = decode_frame(sent[2])
        self.assertEqual(msg_type, MSG_SYNC_REPLY)
        self.assertEqual(body, SYNC_REPLY_BODY)
        self.assertEqual(body, SYNC_REPLY)
        self.assertEqual(sent[2], encode_frame(MSG_SYNC_REPLY, SYNC_REPLY_BODY))

    def test_different_sync_req_bodies_write_identical_third_frame(self):
        a = _exchange_chunks()
        b = _exchange_chunks()
        a[2] = encode_frame(MSG_SYNC_REQ, b"X" * 800)
        b[2] = encode_frame(MSG_SYNC_REQ, b"Y" * 1600)
        sent_a, _ = _join(a)
        sent_b, _ = _join(b)
        self.assertEqual(decode_frame(sent_a[2]), (MSG_SYNC_REPLY, SYNC_REPLY_BODY))
        self.assertEqual(sent_a[2], sent_b[2])
        msg0, body0 = decode_frame(sent_a[0])
        self.assertEqual(msg0, MSG_AUTH_REQ)
        _assert_generated_re_auth(self, body0)
        self.assertNotEqual(body0, AUTH_REQUEST)
        self.assertEqual(decode_frame(sent_a[1]), (MSG_AUTH_REPLY, AUTH_REPLY_OK))
        self.assertEqual(decode_frame(sent_a[1]), (MSG_AUTH_REPLY, AUTH_REPLY))
        self.assertEqual(decode_frame(sent_a[2]), (MSG_SYNC_REPLY, SYNC_REPLY))

    def test_temp_identity_did_does_not_change_written_frames(self):
        with tempfile.TemporaryDirectory() as tmp:
            ident = Path(tmp) / "identity" / "current"
            ident.mkdir(parents=True)
            (ident / "dinfo.json").write_text(
                json.dumps({"did": FAKE_DID}), encoding="utf-8"
            )
            sent, outcome = _join(
                _exchange_chunks(),
                extra_env={
                    "XIAOMIHUB_ROOT": tmp,
                    "IDENTITY_DIR": str(ident),
                },
            )
        self.assertEqual(len(sent), 3)
        msg0, body0 = decode_frame(sent[0])
        self.assertEqual(msg0, MSG_AUTH_REQ)
        _assert_generated_re_auth(self, body0)
        self.assertNotIn(FAKE_DID.encode(), b"".join(sent))
        self.assertEqual(decode_frame(sent[1]), (MSG_AUTH_REPLY, AUTH_REPLY_OK))
        self.assertEqual(decode_frame(sent[2]), (MSG_SYNC_REPLY, SYNC_REPLY_BODY))
        self.assertEqual(
            outcome,
            JoinOutcome(stage="sync_reply_sent", topology_verified=False),
        )

    def test_join_does_not_call_fetch_topo(self):
        with patch("device_list.fetch_topo") as fetch:
            with patch(f"{_MOD}.fetch_topo", create=True) as local:
                _join(_exchange_chunks())
        fetch.assert_not_called()
        local.assert_not_called()


class TopoContainsIpTests(unittest.TestCase):
    CAP = {
        "code": 0,
        "graph": {
            "ip": "192.0.2.1",
            "name": "cap",
            "hardware": "RD08",
            "leafs": [
                {
                    "ip": "192.0.2.30",
                    "name": "leaf",
                    "hardware": "RP03",
                    "leafs": [],
                }
            ],
        },
    }

    def test_missing_ip_is_false(self):
        self.assertFalse(topo_contains_ip(self.CAP, FAKE_IP))

    def test_present_as_leaf_is_true(self):
        body = json.loads(json.dumps(self.CAP))
        body["graph"]["leafs"].append(
            {"ip": FAKE_IP, "name": "re", "hardware": "RP02", "leafs": []}
        )
        self.assertTrue(topo_contains_ip(body, FAKE_IP))
        self.assertFalse(topo_contains_ip(self.CAP, FAKE_IP))

    def test_non_dict_body_is_false(self):
        self.assertFalse(topo_contains_ip(None, FAKE_IP))
        self.assertFalse(topo_contains_ip([], FAKE_IP))
        self.assertFalse(topo_contains_ip("192.0.2.10", FAKE_IP))


class MeshctlJoinStdoutTests(unittest.TestCase):
    def test_cmd_join_prints_unverified_json(self):
        from mesh.meshctl import main as meshctl_main

        fake = MagicMock()
        fake.join.return_value = JoinOutcome(
            stage="sync_reply_sent", topology_verified=False
        )
        out, err = io.StringIO(), io.StringIO()
        with patch("mesh.meshctl.lanplane.open_gate", return_value=True):
            with patch("mesh.meshctl._backend", return_value=fake):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = meshctl_main(
                        ["--host", "192.0.2.1", "join", "--backend", "xiaomi_cab"]
                    )
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["stage"], "sync_reply_sent")
        self.assertIs(payload["topology_verified"], False)
        self.assertNotEqual(payload.get("topology_verified"), True)
        self.assertNotIn("join_ok", out.getvalue())
        self.assertNotIn('"role"', out.getvalue())
        self.assertIn("unverified", err.getvalue())


if __name__ == "__main__":
    unittest.main()
