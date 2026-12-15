"""The XH_OFFLINE floor on the cab_meshd backend and on meshctl.

Every other network entry point in this repo (device_list, miio_discover,
mesh_view, peers.py, the miio responder, the mDNS advertiser) refuses to
open a socket while XH_OFFLINE=1 is set. The cab_meshd detect probe and
`xh detect` / `xh mesh sync` on top of it were the last ones that still
dialled production.host regardless, so these tests lock the floor down:

  * no socket is opened, asserted with a tripwire under create_connection
    rather than inferred from a return value;
  * the switch is a floor — detect(offline=False) cannot re-enable it;
  * an injected transport does not launder a join past it;
  * the payloads say offline instead of quietly looking like an empty LAN.
"""
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock
from unittest.mock import MagicMock, patch

from mesh import meshctl
from mesh.backends.xiaomi_cab import (
    MSG_CAP_ACK,
    OFFLINE_ENV_VARS,
    XiaomiCabBackend,
    encode_frame,
    offline_mode,
    offline_reason,
)

_MOD = "mesh.backends.xiaomi_cab"


def _no_network(*_a, **_k):
    raise AssertionError("offline: socket.create_connection was called")


class OfflineModeTests(unittest.TestCase):
    def test_env_vars_are_the_repo_spelling(self):
        self.assertIn("XH_OFFLINE", OFFLINE_ENV_VARS)
        self.assertIn("XH_MESH_OFFLINE", OFFLINE_ENV_VARS)

    def test_the_truth_set_is_the_one_the_whole_repo_reads(self):
        """One variable has to mean one thing everywhere.

        scripts/lib.sh xh_offline() records what a disagreement costs: it read
        the value untrimmed while every python reader read
        `.strip().lower()`, so `XH_OFFLINE=" 1"` was offline to `xh devices`
        and `xh peers` and online to the curl in `xh status` — the operator
        set the switch the README calls a floor and the live gateway was
        still probed. This backend is another reader of the same variable, so
        its set is asserted against the others rather than assumed equal.
        """
        import device_list
        import lanplane
        import mesh_view
        from mesh.backends import xiaomi_cab

        wanted = frozenset({"1", "true", "yes", "on"})
        self.assertEqual(xiaomi_cab._TRUE_FLAGS, wanted)
        for other in (device_list._TRUE_FLAGS, mesh_view._TRUE_FLAGS,
                      frozenset(lanplane.TRUE)):
            self.assertEqual(frozenset(other), xiaomi_cab._TRUE_FLAGS)

    def test_a_value_that_needs_trimming_or_folding_is_still_the_switch(self):
        # The spellings an env file, a CI variable or a `read` produces. Each
        # of these is offline to every other reader in the repo.
        for value in (" 1", "1 ", "\t1\n", "TRUE", "True", " On ", "YES"):
            for name in OFFLINE_ENV_VARS:
                with self.subTest(name=name, value=value):
                    with mock.patch.dict("os.environ", {name: value}, clear=True):
                        self.assertTrue(offline_mode())
                        self.assertIn(name, offline_reason())

    def test_a_non_bool_explicit_is_read_in_the_safe_direction(self):
        # `offline=` is a request not to probe, so anything truthy is honoured
        # and only None/False leave the decision to the environment. A caller
        # passing a string is not a reason to open a socket.
        with mock.patch.dict("os.environ", {}, clear=True):
            for truthy in ("no", "0", 1, [0], object()):
                with self.subTest(explicit=truthy):
                    self.assertTrue(offline_mode(truthy))
            for falsey in (None, False, 0, "", []):
                with self.subTest(explicit=falsey):
                    self.assertFalse(offline_mode(falsey))

    def test_unset_leaves_the_caller_in_charge(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertFalse(offline_mode())
            self.assertFalse(offline_mode(False))
            self.assertTrue(offline_mode(True))
            self.assertEqual(offline_reason(), "")

    def test_each_switch_pins_it(self):
        for name in OFFLINE_ENV_VARS:
            for value in ("1", "true", "YES", "on"):
                with mock.patch.dict("os.environ", {name: value}, clear=True):
                    self.assertTrue(offline_mode(), f"{name}={value}")
                    self.assertIn(name, offline_reason())

    def test_switch_is_a_floor_not_a_default(self):
        with mock.patch.dict("os.environ", {"XH_OFFLINE": "1"}, clear=True):
            self.assertTrue(offline_mode(False))

    def test_junk_value_is_not_a_switch(self):
        for value in ("", "0", "off", "no", "maybe", " "):
            with mock.patch.dict("os.environ", {"XH_OFFLINE": value}, clear=True):
                self.assertFalse(offline_mode(), f"XH_OFFLINE={value!r}")


class DetectOfflineTests(unittest.TestCase):
    def test_detect_opens_no_socket_while_pinned(self):
        for name in OFFLINE_ENV_VARS:
            with mock.patch.dict("os.environ", {name: "1"}, clear=True):
                with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network) as conn:
                    self.assertEqual(XiaomiCabBackend(host="203.0.113.9").detect(), [])
                conn.assert_not_called()

    def test_detect_offline_kwarg_needs_no_env(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network):
                self.assertEqual(XiaomiCabBackend().detect(offline=True), [])

    def test_detect_offline_false_cannot_beat_the_env(self):
        with mock.patch.dict("os.environ", {"XH_OFFLINE": "1"}, clear=True):
            with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network):
                self.assertEqual(XiaomiCabBackend().detect(offline=False), [])

    def test_detect_still_probes_when_nothing_is_pinned(self):
        raw = MagicMock()
        ss = MagicMock()
        ss.cipher.return_value = ("TLS_MOCK", "TLSv1.2", 128)
        ss.version.return_value = "TLSv1.2"
        ctx = MagicMock()
        ctx.wrap_socket.return_value = ss
        with mock.patch.dict("os.environ", {}, clear=True):
            with patch(f"{_MOD}.socket.create_connection", return_value=raw) as conn:
                with patch(f"{_MOD}.tls_context", return_value=ctx):
                    nodes = XiaomiCabBackend(host="203.0.113.9").detect()
        conn.assert_called_once()
        self.assertEqual(len(nodes), 1)


class JoinOfflineTests(unittest.TestCase):
    def test_join_refused_while_pinned_even_with_the_gate_open(self):
        with mock.patch.dict("os.environ", {"XH_OFFLINE": "1"}, clear=True):
            with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
                with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network) as conn:
                    with self.assertRaises(RuntimeError) as err:
                        XiaomiCabBackend(host="203.0.113.9").join()
        conn.assert_not_called()
        self.assertIn("join refused", str(err.exception))
        self.assertIn("XH_OFFLINE", str(err.exception))

    def test_injected_transport_does_not_launder_the_switch(self):
        # An injected reader/writer opens no socket of ours, but it is still
        # somebody's live connection: offline means this process does not
        # join, not merely that it does not dial.
        sock = MagicMock()
        sock.recv.side_effect = [encode_frame(MSG_CAP_ACK, b"")]
        with mock.patch.dict("os.environ", {"XH_MESH_OFFLINE": "1"}, clear=True):
            with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
                with self.assertRaises(RuntimeError):
                    XiaomiCabBackend().join(sock=sock)
        sock.sendall.assert_not_called()

    def test_closed_gate_still_wins_over_the_offline_message(self):
        # Both refuse; the gate is the load-bearing one and is named first,
        # so a reader is not sent to unset an env var when hub.yaml is what
        # is actually holding the join shut.
        with mock.patch.dict("os.environ", {"XH_OFFLINE": "1"}, clear=True):
            with patch(f"{_MOD}.lanplane.open_gate", return_value=False):
                with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network):
                    with self.assertRaises(RuntimeError) as err:
                        XiaomiCabBackend().join()
        self.assertIn("cab_meshd_join", str(err.exception))


def _run_meshctl(argv):
    out, errs = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(errs):
        code = meshctl.main(argv)
    return code, out.getvalue(), errs.getvalue()


class MeshctlOfflineTests(unittest.TestCase):
    def test_detect_reports_offline_and_opens_no_socket(self):
        with mock.patch.dict("os.environ", {"XH_OFFLINE": "1"}, clear=True):
            with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network) as conn:
                code, out, errs = _run_meshctl(["--host", "127.0.0.1", "detect"])
        conn.assert_not_called()
        # Exit 1, not 0: we did not look, so we cannot claim a controller.
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["nodes"], [])
        self.assertTrue(payload["offline"])
        self.assertIn("XH_OFFLINE", payload["reason"])
        self.assertIn("not detecting", errs)

    def test_detect_payload_keeps_its_shape_when_online(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            with patch(f"{_MOD}.socket.create_connection", side_effect=OSError("refused")):
                code, out, _ = _run_meshctl(
                    ["--host", "127.0.0.1", "detect", "--backend", "xiaomi_cab"]
                )
        payload = json.loads(out)
        self.assertEqual(code, 1)
        self.assertNotIn("offline", payload)
        self.assertEqual(len(payload["errors"]), 1)

    def test_join_refused_offline_before_the_gate(self):
        with mock.patch.dict("os.environ", {"XH_MESH_OFFLINE": "1"}, clear=True):
            with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network) as conn:
                code, out, errs = _run_meshctl(
                    ["--host", "127.0.0.1", "join", "--backend", "xiaomi_cab"]
                )
        conn.assert_not_called()
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("join refused", errs)
        self.assertIn("XH_MESH_OFFLINE", errs)

    def test_backends_listing_is_unaffected(self):
        with mock.patch.dict("os.environ", {"XH_OFFLINE": "1"}, clear=True):
            code, out, _ = _run_meshctl(["--host", "127.0.0.1", "backends"])
        self.assertEqual(code, 0)
        self.assertIn("xiaomi_cab", json.loads(out))


if __name__ == "__main__":
    unittest.main()
