"""Offline CLI tests for mesh.meshctl and the openwrt_11s stub.

Every test forbids live TCP connects; nothing here talks to 192.168.1.202.
The checked-in hub.yaml keeps lan_plane.cab_meshd_join false, which these
tests rely on to prove the join gate refuses before any backend is built.

"Offline" is asserted, not assumed: OfflineCase installs a tripwire under
socket.create_connection *and* socket.socket.connect that records the address
and refuses it, and every test fails in cleanup if anything was recorded.
Tests that want to see a connect attempt (the control that proves the tripwire
is live) opt in with allow_connect_attempts.

The offline switches are cleared for the whole file; see
mesh/test_cab_socket.py setUpModule for why. The tripwire is what keeps this
suite off the wire — the switch is a separate and earlier answer, and it made
`xh detect` report "offline" to cases asserting what it says about a CAP.
"""
from __future__ import annotations

import contextlib
import inspect
import io
import json
import os
import shlex
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Optional
from unittest.mock import MagicMock, patch

from mesh.backends.base import MeshNode
from mesh.backends.openwrt_11s import OpenWrt11sBackend
from mesh.meshctl import (
    BACKENDS,
    OFFLINE_ENV_VARS,
    config_port,
    _port_arg,
    main,
    safe_host,
)

_ROOT = Path(__file__).resolve().parents[1]

_CLEAN_ENV = {name: "" for name in OFFLINE_ENV_VARS}
_ENV_PIN = None


def setUpModule():
    global _ENV_PIN
    _ENV_PIN = patch.dict(os.environ, _CLEAN_ENV, clear=False)
    _ENV_PIN.start()


def tearDownModule():
    _ENV_PIN.stop()


def _no_network(*_a, **_k):
    raise AssertionError("tests must stay offline: socket.create_connection was called")


class OfflineCase(unittest.TestCase):
    """Base: connect attempts are recorded, refused, and fail the test."""

    #: set True in a test that means to see a connect attempt.
    allow_connect_attempts = False

    def setUp(self):
        self.attempts = []
        # create_connection first: it is the call meshctl's backend makes, and
        # keeping the loud AssertionError here preserves the original guard.
        guard = patch("socket.create_connection", side_effect=self._create_connection)
        guard.start()
        self.addCleanup(guard.stop)
        # socket.socket.connect sits under create_connection, ssl, and urllib
        # alike, so nothing can reach a host by taking another route.
        lower = patch.object(socket.socket, "connect", self._connect)
        lower.start()
        self.addCleanup(lower.stop)
        self.addCleanup(self._assert_offline)

    def _create_connection(self, address, *_a, **_k):
        self.attempts.append(tuple(address))
        _no_network()

    def _connect(self, address, *_a, **_k):
        # Bound method installed on socket.socket, so `sock.connect(addr)`
        # arrives here without the socket.
        self.attempts.append(address)
        raise OSError(111, "blocked by the offline tripwire")

    def _assert_offline(self):
        if not self.allow_connect_attempts:
            self.assertEqual(
                self.attempts, [], "test must not attempt any connect"
            )

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(argv)
        return rc, out.getvalue(), err.getvalue()

    def run_cli_exit(self, argv):
        """run_cli for argv that exits during parsing. Returns (code, out, err)."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                main(argv)
        return ctx.exception.code, out.getvalue(), err.getvalue()


class HelpAndArgsTests(OfflineCase):
    def test_help_documents_exit_codes_and_gate(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        text = out.getvalue()
        self.assertIn("exit codes", text)
        self.assertIn("cab_meshd_join", text)
        self.assertIn("hub.yaml", text)

    def test_port_arg_accepts_valid_and_rejects_invalid(self):
        import argparse

        self.assertEqual(_port_arg("19553"), 19553)
        self.assertEqual(_port_arg(" 443 "), 443)
        for bad in ("0", "65536", "-1", "abc", ""):
            with self.assertRaises(argparse.ArgumentTypeError):
                _port_arg(bad)

    def test_port_arg_refuses_the_spellings_int_folds(self):
        """--port reached int(), which is not the port grammar.

        int() takes a leading "+", PEP 515 underscores and non-ascii decimal
        digits, so `--host 192.168.1.202 --port ８０` dialed port 80 on the
        production gateway: a port nobody typed, from a value argparse had
        already reported as accepted. luci/luci_shim.py _port(),
        scripts/peers.py _port(), scripts/status.sh and ot/mock_ot.py
        _parse_ports() all refuse the fold by name; this reader did not.

        The five-thousand-nine case is the length half: isdigit() bounds the
        alphabet and python refuses to convert a digit run longer than
        sys.int_info.str_digits_check_threshold.
        """
        import argparse

        for bad in ("+19553", "1_9553", "\uff11\uff19\uff15\uff15\uff13",
                    "\uff18\uff10", "1_9_5_5_3", "9" * 5000):
            with self.subTest(bad=bad):
                with self.assertRaises(argparse.ArgumentTypeError):
                    _port_arg(bad)

    def test_port_flag_that_int_would_fold_probes_nothing(self):
        """End to end: exit 2, and the fold never becomes a connect()."""
        with patch("socket.create_connection") as conn:
            with contextlib.redirect_stderr(io.StringIO()) as err:
                with self.assertRaises(SystemExit) as ctx:
                    main(["--host", "127.0.0.1", "--port", "\uff18\uff10", "detect"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("invalid port", err.getvalue())
        conn.assert_not_called()

    def test_port_flag_out_of_range_is_usage_error(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as ctx:
                main(["--port", "0", "detect"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("out of range", err.getvalue())

    def test_empty_host_is_usage_error(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as ctx:
                main(["--host", "  ", "detect"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("--host", err.getvalue())

    def test_config_port_refuses_a_hand_edited_hub_yaml_by_name(self):
        """The default port had the grammar and not the refusal.

        A value `--port` exits 2 for came back from hub.yaml as 19553, so
        `production.cab_meshd_port: 99999` had detect open a socket on a port
        nobody wrote and report exit 1 — "detect found no controller", which
        this CLI's epilog reads as a fact about the LAN.
        """
        for bad in ("not-a-number", "99999", "0", "19553 evil", "-1"):
            with self.subTest(bad=bad):
                with patch("mesh.meshctl._hub_get", return_value=bad):
                    port, why = config_port()
                self.assertEqual(port, 0)
                self.assertIn("production.cab_meshd_port", why)
                self.assertIn("--port", why)

    def test_an_absent_config_port_is_the_documented_default(self):
        # hub.yaml carries 19553; a key written with no value at all is that
        # number too, the way scripts/peers.py _port() reads the same key —
        # `get(key, default) or default`, character for character, so the two
        # commands cannot disagree about what a blank line means.
        with patch("mesh.meshctl._hub_get", return_value=""):
            self.assertEqual(config_port(), (19553, ""))
        with patch("mesh.meshctl._hub_get", return_value=" 20000 "):
            self.assertEqual(config_port(), (20000, ""))

    def test_config_port_refuses_the_spellings_int_folds(self):
        """hub.yaml's copy of the same hole.

        `production.cab_meshd_port: ９５５３` read as 9553 and was dialed on
        production.host without ever appearing in the file that way.
        lib/mesh_role.py _cab_port() reads the same key for the same probe and
        applies the same grammar.
        """
        for bad in ("+19553", "1_9553", "\uff19\uff15\uff15\uff13", "9" * 5000):
            with self.subTest(bad=bad):
                with patch("mesh.meshctl._hub_get", return_value=bad):
                    port, why = config_port()
                self.assertEqual(port, 0)
                self.assertIn("production.cab_meshd_port", why)
                # hub.yaml is hand-edited; it must not decide how long the
                # refusal is either.
                self.assertLess(len(why), 200)

    def test_a_refused_config_port_is_a_usage_error_that_dials_nothing(self):
        for sub in (["detect"], ["detect", "--backend", "xiaomi_cab"],
                    ["join", "--backend", "xiaomi_cab"], ["up"]):
            with self.subTest(sub=sub):
                with patch("mesh.meshctl._hub_get", side_effect=self._hub_get("70000")):
                    code, out, err = self.run_cli_exit(["--host", "127.0.0.1"] + sub)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("production.cab_meshd_port", err)
                self.assertNotIn("Traceback", err)

    def test_the_port_flag_is_the_way_past_a_refused_config_port(self):
        self.allow_connect_attempts = True
        with patch("mesh.meshctl._hub_get", side_effect=self._hub_get("70000")):
            rc, out, _err = self.run_cli(
                ["--host", "127.0.0.1", "--port", "19553", "detect",
                 "--backend", "xiaomi_cab"]
            )
        self.assertEqual(rc, 1)  # a probe ran; nothing answered
        self.assertIn("\"nodes\"", out)
        self.assertEqual(self.attempts, [("127.0.0.1", 19553)])

    def test_help_answers_ahead_of_a_hub_yaml_it_would_refuse(self):
        # The port used to be resolved while the parser was being built, so
        # hub.yaml was read before -h could be looked at.
        with patch("mesh.meshctl._hub_get", side_effect=self._hub_get("70000")):
            code, out, err = self.run_cli_exit(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("usage: meshctl", out)
        self.assertEqual(err, "")

    @staticmethod
    def _hub_get(port: str):
        """hub.yaml stand-in that answers the port key only."""
        def fake(dotted, default=""):
            if dotted == "production.cab_meshd_port":
                return port
            return default

        return fake

    def test_backends_prints_json_rc0(self):
        rc, out, _err = self.run_cli(["backends"])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertIn("xiaomi_cab", data)
        self.assertIn("openwrt_11s", data)


class TripwireControlTests(OfflineCase):
    """Proves the tripwire is live, so "no attempts" elsewhere means something."""

    def test_a_real_detect_is_recorded_and_refused(self):
        self.allow_connect_attempts = True
        rc, out, _err = self.run_cli(
            ["--host", "127.0.0.1", "--port", "19553", "detect", "--backend", "xiaomi_cab"]
        )
        self.assertEqual(rc, 1)
        self.assertEqual(self.attempts, [("127.0.0.1", 19553)])
        # The refusal is reported as a detect error, not raised.
        self.assertEqual(json.loads(out)["nodes"], [])

    def test_plain_socket_connect_is_recorded_and_refused(self):
        self.allow_connect_attempts = True
        sock = socket.socket()
        self.addCleanup(sock.close)
        with self.assertRaises(OSError):
            sock.connect(("127.0.0.1", 19553))
        self.assertEqual(self.attempts, [("127.0.0.1", 19553)])


class SafeHostTests(OfflineCase):
    def test_accepts_bare_hosts_and_ipv4(self):
        for good in (
            "192.168.1.202",
            "127.0.0.1",
            "cap.lan",
            "router-1",
            "help",
            "host_1.lan",
            "a",
        ):
            with self.subTest(host=good):
                self.assertEqual(safe_host(good), good)
        self.assertEqual(safe_host("  192.168.1.202  "), "192.168.1.202")

    def test_ipv6_is_accepted_bracketed_or_bare_and_returned_bare(self):
        # create_connection wants fd00::1; [fd00::1] is what a URL (and the
        # host regex in peers.py / device_list.py) spells.
        for spelling in ("fd00::1", "[fd00::1]", "  [FD00::1]  ", "FD00::0:1"):
            with self.subTest(host=spelling):
                self.assertEqual(safe_host(spelling), "fd00::1")
        self.assertEqual(safe_host("::1"), "::1")

    def test_rejects_empty_userinfo_ports_and_url_shapes(self):
        for bad in (
            "",
            "   ",
            None,
            "[]",
            "[ ]",
            "1@evil.com",
            "user:pass@evil.com",
            "127.0.0.1:8086",
            "[fd00::1]:19553",
            "http://127.0.0.1",
            "127.0.0.1/../x",
            "evil.com/?a=b",
            "host with space",
            "fd00::1%en0",
            "fd00::gg",
            "x" * 254,
            # Degenerate names that are not hosts but would still be looked up.
            ".",
            "..",
            "...",
            "-",
            "_",
            "-cap.lan",
            "cap-.lan",
            "a..b",
        ):
            with self.subTest(host=bad):
                self.assertEqual(safe_host(bad), "")


class HostValidationTests(OfflineCase):
    def test_url_shaped_host_is_usage_error_and_never_resolves(self):
        # Each of these used to reach getaddrinfo, so a "read-only probe" sent
        # a DNS query for whatever was typed.
        for bad in ("1@evil.com", "127.0.0.1:8086", "evil.com/?a=b", "http://127.0.0.1"):
            with self.subTest(host=bad):
                code, out, err = self.run_cli_exit(["--host", bad, "detect"])
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("bare hostname or IP", err)
                self.assertIn(repr(bad), err)
                self.assertNotIn("Traceback", err)
                self.assertEqual(self.attempts, [])

    def test_empty_host_is_usage_error_for_every_subcommand(self):
        for cmd in (["detect"], ["backends"], ["join", "--backend", "xiaomi_cab"]):
            for blank in ("", "   ", "\t"):
                with self.subTest(cmd=cmd, host=blank):
                    code, out, err = self.run_cli_exit(["--host", blank] + cmd)
                    self.assertEqual(code, 2)
                    self.assertEqual(out, "")
                    self.assertIn("--host must not be empty", err)

    def test_bad_host_is_refused_before_the_join_gate_and_backend(self):
        # A usage error must not read as a gate refusal, and must not build a
        # backend even with the gate forced open.
        with patch("mesh.meshctl.lanplane.open_gate", return_value=True) as gate:
            with patch("mesh.meshctl._backend") as backend:
                code, _out, err = self.run_cli_exit(
                    ["--host", "1@evil.com", "join", "--backend", "xiaomi_cab"]
                )
        self.assertEqual(code, 2)
        gate.assert_not_called()
        backend.assert_not_called()
        self.assertIn("bare hostname or IP", err)
        self.assertNotIn("join refused", err)

    def test_ipv6_host_reaches_the_backend_in_bare_form(self):
        fake = MagicMock()
        fake.detect.return_value = []
        with patch("mesh.meshctl._backend", return_value=fake) as backend:
            rc, _out, _err = self.run_cli(
                ["--host", "[fd00::1]", "--port", "19553", "detect", "--backend", "xiaomi_cab"]
            )
        self.assertEqual(rc, 1)
        backend.assert_called_once_with("xiaomi_cab", "fd00::1", 19553)

    def test_unusable_production_host_in_hub_yaml_is_named_not_probed(self):
        for bad in ("", "  ", "1@evil.com", "192.168.1.202:19553"):
            with self.subTest(config=bad):
                with patch("mesh.meshctl._hub_get", return_value=bad):
                    code, out, err = self.run_cli_exit(["detect"])
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("production.host in hub.yaml", err)
                self.assertIn("pass --host explicitly", err)
                self.assertEqual(self.attempts, [])

    def test_a_refused_host_does_not_decide_how_long_the_refusal_is(self):
        """hub.yaml is hand-edited and capped at 1 MiB, not at a hostname.

        `safe_host` refuses anything over 253 characters, so the values this
        branch exists for include the very long ones — and the whole of one was
        pasted into the usage error. A `production.host` of two hundred
        thousand characters was two hundred thousand characters of stderr
        ahead of the usage an operator was meant to read. `config_port` bounds
        the port half of the same target, lib/mesh_role.py `_cab_host` bounds
        the same key for the same probe, and mesh/backends/xiaomi_cab.py hands
        both back through `shown_host` / `shown_port`.
        """
        long_host = "z" * 200_000
        for argv, marker in ((["detect"], "production.host in hub.yaml"),
                             (["--host", long_host, "detect"], "--host must be")):
            with self.subTest(argv=argv[:1]):
                with patch("mesh.meshctl._hub_get", return_value=long_host):
                    code, out, err = self.run_cli_exit(argv)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn(marker, err)
                # The usage text is most of what is left; the value itself is
                # 64 characters plus an ellipsis, wherever it came from.
                self.assertLess(len(err), 4000)
                self.assertIn("zzzz...", err)
                self.assertEqual(self.attempts, [])

    def test_a_short_refused_host_is_still_quoted_whole(self):
        # The bound must not turn the common case into a riddle: a value an
        # operator can see in the file is the one the message shows.
        with patch("mesh.meshctl._hub_get", return_value="1@evil.com"):
            _code, _out, err = self.run_cli_exit(["detect"])
        self.assertIn(repr("1@evil.com"), err)


class BackendsListingTests(OfflineCase):
    """`backends` dials nothing, so hub.yaml has no say in whether it answers.

    main() resolved production.host and production.cab_meshd_port before
    dispatching any of the three subcommands. `backends` prints a static table
    of backend names and opens no socket — it reads neither key — so on a box
    whose hub.yaml this CLI would refuse, the one command that could tell an
    operator what to pass `--backend` exited 2 and told them to pass `--host`
    instead, for a probe they had not asked for. Same reason `_resolve_port`
    already keeps -h/--help answerable ahead of hub.yaml.
    """

    def _hub_boom(self, dotted, default=""):
        raise AssertionError(f"backends must not read hub.yaml (asked {dotted!r})")

    def test_backends_answers_with_a_production_host_this_cli_would_refuse(self):
        for bad in ("", "  ", "1@evil.com", "http://10.0.0.7/", "z" * 300):
            with self.subTest(config=bad):
                with patch("mesh.meshctl._hub_get", return_value=bad):
                    rc, out, err = self.run_cli(["backends"])
                self.assertEqual(rc, 0)
                self.assertIn("xiaomi_cab", json.loads(out))
                self.assertEqual(err, "")
                self.assertEqual(self.attempts, [])

    def test_backends_answers_with_a_cab_meshd_port_this_cli_would_refuse(self):
        def fake(dotted, default=""):
            if dotted == "production.cab_meshd_port":
                return "70000"
            return default

        with patch("mesh.meshctl._hub_get", side_effect=fake):
            rc, out, _err = self.run_cli(["backends"])
        self.assertEqual(rc, 0)
        self.assertIn("openwrt_11s", json.loads(out))

    def test_backends_does_not_read_hub_yaml_at_all(self):
        with patch("mesh.meshctl._hub_get", side_effect=self._hub_boom):
            rc, out, _err = self.run_cli(["backends"])
        self.assertEqual(rc, 0)
        self.assertIn("xiaomi_cab", json.loads(out))

    def test_a_host_that_was_typed_is_still_checked_for_backends(self):
        # argv is the caller's own, and a typo in it is worth reporting even
        # for a subcommand that would not have dialled it.
        for bad in ("1@evil.com", "127.0.0.1:8086", "  "):
            with self.subTest(host=bad):
                code, out, err = self.run_cli_exit(["--host", bad, "backends"])
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("--host", err)

    def test_a_port_that_was_typed_is_still_checked_for_backends(self):
        code, out, err = self.run_cli_exit(["--port", "70000", "backends"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("out of range", err)

    def test_a_usable_typed_host_is_accepted_and_unused(self):
        with patch("mesh.meshctl._hub_get", side_effect=self._hub_boom):
            rc, out, _err = self.run_cli(["--host", "10.0.0.7", "backends"])
        self.assertEqual(rc, 0)
        self.assertIn("xiaomi_cab", json.loads(out))
        self.assertEqual(self.attempts, [])

    def test_detect_and_join_still_refuse_the_same_hub_yaml(self):
        # The control: skipping the read is for the subcommand that dials
        # nothing, and the two that do dial are unchanged.
        for sub in (["detect"], ["join", "--backend", "xiaomi_cab"], ["up"]):
            with self.subTest(sub=sub):
                with patch("mesh.meshctl._hub_get", return_value="1@evil.com"):
                    code, out, err = self.run_cli_exit(sub)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("production.host in hub.yaml", err)
                self.assertEqual(self.attempts, [])


class BackendsRegistryTests(OfflineCase):
    """`backends` must list the registry, not a second copy of it.

    cmd_backends() held the two names and their two descriptions as a literal,
    beside the BACKENDS dict that `--backend` validates against on both
    subcommands and that `detect` iterates when no backend is named. Nothing
    tied the two together: the case above asserts only that "xiaomi_cab" is
    *in* the output, which a frozen literal satisfies forever. So a third
    backend would have been dialled by `detect`, accepted by `--backend`, and
    absent from the one command whose job is to say what `--backend` takes —
    drifting in the one direction that matters, towards telling an operator a
    backend they had just probed does not exist.
    """

    def _listing(self) -> dict:
        rc, out, err = self.run_cli(["backends"])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        return json.loads(out)

    def test_the_listing_is_exactly_the_registry(self):
        self.assertEqual(set(self._listing()), set(BACKENDS))

    def test_each_line_is_the_backend_s_own_description(self):
        listing = self._listing()
        for name, cls in BACKENDS.items():
            with self.subTest(backend=name):
                self.assertEqual(listing[name], cls.description)

    def test_a_backend_added_to_the_registry_is_listed(self):
        # The regression case: with the descriptions written out in
        # cmd_backends() this passed only for the two names that were typed
        # there, so a registry the CLI already dispatches on could grow behind
        # the listing's back.
        class ThirdBackend:
            name = "third_stub"
            description = "Third stub. Dials nothing."

            def detect(self, *, offline: Optional[bool] = None):
                return []

            def join(self) -> None:
                raise NotImplementedError("stub")

        grown = dict(BACKENDS)
        grown[ThirdBackend.name] = ThirdBackend
        with patch.dict("mesh.meshctl.BACKENDS", grown, clear=True):
            rc, out, _err = self.run_cli(["backends"])
        self.assertEqual(rc, 0)
        listing = json.loads(out)
        self.assertEqual(set(listing), set(grown))
        self.assertEqual(listing["third_stub"], ThirdBackend.description)

    def test_the_backend_flag_takes_exactly_what_the_listing_names(self):
        # The other half of the same agreement: `--backend` gets its choices
        # from BACKENDS, so a name the listing prints has to be one argparse
        # accepts. Checked through argparse rather than by reading the dict,
        # because that is the pairing an operator actually performs.
        #
        # xiaomi_cab reaches create_connection, which the tripwire records and
        # refuses; that is the point of running it here rather than stubbing
        # the backend out. 127.0.0.1 so the refused address is a loopback even
        # in the counterfactual where the tripwire is not installed.
        self.allow_connect_attempts = True
        for name in self._listing():
            with self.subTest(backend=name):
                rc, out, _err = self.run_cli(
                    ["--host", "127.0.0.1", "detect", "--backend", name]
                )
                # 1 is "no controller found", which is the honest answer from a
                # stub and from a probe the tripwire refused. 2 would mean
                # argparse rejected the name the listing had just printed.
                self.assertEqual(rc, 1)
                self.assertEqual(json.loads(out)["nodes"], [])

    def test_every_registered_backend_carries_a_usable_description(self):
        for name, cls in BACKENDS.items():
            with self.subTest(backend=name):
                text = getattr(cls, "description", None)
                self.assertIsInstance(text, str)
                self.assertTrue(text.strip(), "description must not be blank")
                # One line: this is a JSON value an operator reads in a
                # terminal, and the table is the shape `| head -1` is piped at.
                self.assertNotIn("\n", text)
                self.assertLessEqual(len(text), 200)

    def test_the_listing_still_dials_nothing(self):
        self._listing()
        self.assertEqual(self.attempts, [])


class GlobalOptionPlacementTests(OfflineCase):
    """--host/--port are global; after the subcommand they must not probe."""

    AFTER_SUBCOMMAND = (
        ["detect", "--host", "10.0.0.7"],
        ["detect", "--host=10.0.0.7"],
        ["detect", "--port", "19553"],
        ["detect", "--backend", "xiaomi_cab", "--host", "10.0.0.7"],
        ["detect", "--host"],
        ["backends", "--host", "10.0.0.7"],
        ["join", "--backend", "xiaomi_cab", "--host", "10.0.0.7"],
        ["up", "--host", "10.0.0.7"],
        ["mqtt", "--host", "10.0.0.7"],
        ["cap", "--host", "10.0.0.7"],
    )

    def test_host_or_port_after_the_subcommand_is_usage_error_2(self):
        for argv in self.AFTER_SUBCOMMAND:
            with self.subTest(argv=argv):
                code, out, err = self.run_cli_exit(argv)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertNotIn('"nodes"', out)
                self.assertNotIn("Traceback", err)
                self.assertEqual(self.attempts, [])

    def test_the_error_says_where_the_option_belongs(self):
        _code, _out, err = self.run_cli_exit(["detect", "--host", "10.0.0.7"])
        self.assertIn("global options", err)
        self.assertIn("before the subcommand", err)

    def test_the_hint_is_not_glued_onto_unrelated_errors(self):
        _code, _out, err = self.run_cli_exit(["--host", "  ", "detect"])
        self.assertNotIn("global options", err)
        _code, _out, err = self.run_cli_exit(["detect", "--bogus"])
        self.assertNotIn("global options", err)

    def test_the_documented_spelling_works(self):
        fake = MagicMock()
        fake.detect.return_value = []
        with patch("mesh.meshctl._backend", return_value=fake) as backend:
            rc, _out, _err = self.run_cli(
                ["--host", "10.0.0.7", "--port", "19553", "detect", "--backend", "xiaomi_cab"]
            )
        self.assertEqual(rc, 1)
        backend.assert_called_once_with("xiaomi_cab", "10.0.0.7", 19553)


class HelpNeverProbesTests(OfflineCase):
    """Help and usage errors answer without opening a socket."""

    def test_every_help_form_exits_0_without_probing(self):
        for argv in (
            ["-h"],
            ["--help"],
            ["backends", "--help"],
            ["detect", "-h"],
            ["detect", "--help"],
            ["join", "--help"],
            ["serve", "-h"],
            ["serve", "--help"],
            ["up", "-h"],
            ["up", "--help"],
            ["mqtt", "-h"],
            ["mqtt", "--help"],
            ["cap", "-h"],
            ["cap", "--help"],
        ):
            with self.subTest(argv=argv):
                code, out, err = self.run_cli_exit(argv)
                self.assertEqual(code, 0)
                self.assertIn("usage: meshctl", out)
                self.assertEqual(err, "")
                # The tell that help fell through to a real run.
                self.assertNotIn('"nodes"', out)
                self.assertEqual(self.attempts, [])

    def test_subcommand_help_documents_the_global_option_order(self):
        for argv in (["detect", "--help"], ["join", "--help"]):
            with self.subTest(argv=argv):
                _code, out, _err = self.run_cli_exit(argv)
                self.assertIn("--host/--port", out)
                self.assertIn("come first", out)

    def test_top_level_help_shows_the_full_spelling(self):
        _code, out, _err = self.run_cli_exit(["--help"])
        self.assertIn("python3 -m mesh.meshctl --host", out)
        self.assertIn("IPv6", out)

    def test_help_describes_mesh_re_vs_standalone_hub(self):
        _code, out, _err = self.run_cli_exit(["--help"])
        self.assertIn("Mesh RE of 202", out)
        self.assertIn("Standalone hub", out)
        self.assertIn("miio_udp_54321", out)
        self.assertIn("mdns_miot_central", out)
        self.assertIn("mosquitto_18883", out)
        self.assertIn("mqtt_username", out)

    def test_up_help_mentions_netapi_and_mqtt(self):
        code, out, err = self.run_cli_exit(["up", "--help"])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        text = out.lower()
        self.assertIn("netapi", text)
        self.assertIn("mqtt", text)
        self.assertIn("8883", out)
        self.assertIn("--no-join", out)
        self.assertIn("--join", out)

    def test_mqtt_help_mentions_mqtt(self):
        code, out, err = self.run_cli_exit(["mqtt", "--help"])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertIn("MQTT", out)
        self.assertIn("8883", out)

    def test_help_answers_even_with_an_unusable_production_host(self):
        # --help must not depend on hub.yaml being sane.
        with patch("mesh.meshctl._hub_get", return_value="1@evil.com"):
            code, out, _err = self.run_cli_exit(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("usage: meshctl", out)

    def test_no_subcommand_is_usage_error_2_without_probing(self):
        code, out, err = self.run_cli_exit([])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("usage: meshctl", err)
        self.assertEqual(self.attempts, [])

    def test_unknown_arguments_never_probe(self):
        for argv in (
            ["--bogus", "detect"],
            ["detect", "--bogus"],
            ["detect", "--backend=nope"],
            ["totally-bogus"],
            ["detect", "extra-word"],
            ["--port", "0", "detect"],
            ["--port", "abc", "detect"],
        ):
            with self.subTest(argv=argv):
                code, out, err = self.run_cli_exit(argv)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("usage: meshctl", err)
                self.assertNotIn("Traceback", err)
                self.assertEqual(self.attempts, [])


class JoinGateTests(OfflineCase):
    def test_join_refused_gate_closed_backend_never_built(self):
        with patch("mesh.meshctl.lanplane.open_gate", return_value=False):
            with patch("mesh.meshctl._backend") as backend:
                rc, _out, err = self.run_cli(["join", "--backend", "xiaomi_cab"])
        self.assertEqual(rc, 2)
        backend.assert_not_called()
        self.assertIn("join refused", err)
        self.assertIn("hub.yaml", err)

    def test_join_refused_even_with_i_know_flag(self):
        with patch("mesh.meshctl.lanplane.open_gate", return_value=False):
            with patch("mesh.meshctl._backend") as backend:
                rc, _out, err = self.run_cli(
                    ["join", "--backend", "xiaomi_cab", "--i-know"]
                )
        self.assertEqual(rc, 2)
        backend.assert_not_called()
        self.assertIn("join refused", err)

    def test_join_gate_open_not_implemented_rc3(self):
        fake = MagicMock()
        fake.join.side_effect = NotImplementedError("openwrt_11s join is not implemented")
        with patch("mesh.meshctl.lanplane.open_gate", return_value=True):
            with patch("mesh.meshctl._backend", return_value=fake):
                rc, _out, err = self.run_cli(["join", "--backend", "openwrt_11s"])
        self.assertEqual(rc, 3)
        self.assertIn("join failed", err)
        self.assertIn("not implemented", err)

    def test_join_gate_open_backend_error_rc3(self):
        fake = MagicMock()
        fake.join.side_effect = RuntimeError("xiaomi_cab join: protocol incomplete")
        with patch("mesh.meshctl.lanplane.open_gate", return_value=True):
            with patch("mesh.meshctl._backend", return_value=fake):
                rc, _out, err = self.run_cli(["join", "--backend", "xiaomi_cab"])
        self.assertEqual(rc, 3)
        self.assertIn("join failed", err)
        self.assertIn("RuntimeError", err)

    def test_join_gate_open_oserror_rc3_no_traceback(self):
        fake = MagicMock()
        fake.join.side_effect = ConnectionRefusedError(111, "Connection refused")
        with patch("mesh.meshctl.lanplane.open_gate", return_value=True):
            with patch("mesh.meshctl._backend", return_value=fake):
                rc, _out, err = self.run_cli(["join", "--backend", "xiaomi_cab"])
        self.assertEqual(rc, 3)
        self.assertIn("join failed", err)

    def test_join_gate_open_success_rc0(self):
        fake = MagicMock()
        fake.join.return_value = None
        with patch("mesh.meshctl.lanplane.open_gate", return_value=True):
            with patch("mesh.meshctl._backend", return_value=fake):
                rc, out, err = self.run_cli(["join", "--backend", "xiaomi_cab"])
        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertEqual(payload["stage"], "sync_reply_sent")
        self.assertIs(payload["topology_verified"], False)
        self.assertIn("unverified", err)


class UpGateTests(OfflineCase):
    def test_up_gate_closed_exits_2_no_join_no_bind(self):
        with patch("mesh.meshctl.lanplane.open_gate", return_value=False):
            with patch("mesh.meshctl._backend") as backend:
                with patch("mesh.tbus_netapi.NetapiServer") as srv:
                    with patch.object(socket.socket, "bind") as bound:
                        rc, out, err = self.run_cli(["up"])
        self.assertEqual(rc, 2)
        backend.assert_not_called()
        srv.assert_not_called()
        bound.assert_not_called()
        self.assertIn("up refused", err)
        self.assertIn("hub.yaml", err)
        self.assertEqual(out, "")

    def test_up_offline_exits_2_no_join_no_bind(self):
        with patch.dict("os.environ", {"XH_OFFLINE": "1"}, clear=False):
            with patch("mesh.meshctl.lanplane.open_gate", return_value=True):
                with patch("mesh.meshctl._backend") as backend:
                    with patch("mesh.tbus_netapi.NetapiServer") as srv:
                        rc, out, err = self.run_cli(["up"])
        self.assertEqual(rc, 2)
        backend.assert_not_called()
        srv.assert_not_called()
        self.assertIn("up refused", err)
        self.assertIn("XH_OFFLINE", err)
        self.assertEqual(out, "")

    def test_up_join_gate_open_starts_tbus_then_join_then_serve_after(self):
        fake = MagicMock()
        fake.join.return_value = None
        fake_server = MagicMock()
        fake_server.bind_host = "127.0.0.1"
        fake_server.port = 0
        with patch("mesh.meshctl.lanplane.open_gate", return_value=True):
            with patch("mesh.meshctl._backend", return_value=fake) as backend:
                with patch("mesh.tbus_netapi.NetapiServer", return_value=fake_server):
                    with patch("mesh.mqtt_whc.install_signal_handlers"):
                        with patch("mesh.mqtt_whc.load_creds", return_value=None):
                            with patch(
                                "mesh.tbus_apinfo.start_apinfo_thread"
                            ) as apinfo:
                                with patch(
                                    "mesh.meshctl._serve_after_up", return_value=0
                                ) as after:
                                    rc, out, err = self.run_cli(
                                        ["--host", "192.0.2.1", "up", "--join"]
                                    )
        self.assertEqual(rc, 0)
        backend.assert_called_once()
        fake.join.assert_called_once()
        after.assert_called_once()
        apinfo.assert_called_once()
        self.assertIn("tbus-only", err)
        payload = json.loads(out)
        self.assertEqual(payload["stage"], "sync_reply_sent")

    def test_up_no_join_gate_closed_exits_2_no_bind(self):
        with patch("mesh.meshctl.lanplane.open_gate", return_value=False):
            with patch("mesh.meshctl._backend") as backend:
                with patch("mesh.tbus_netapi.NetapiServer") as srv:
                    with patch.object(socket.socket, "bind") as bound:
                        rc, out, err = self.run_cli(["up", "--no-join"])
        self.assertEqual(rc, 2)
        backend.assert_not_called()
        srv.assert_not_called()
        bound.assert_not_called()
        self.assertIn("up refused", err)
        self.assertIn("hub.yaml", err)
        self.assertEqual(out, "")

    def test_up_no_join_offline_exits_2_no_bind(self):
        with patch.dict("os.environ", {"XH_OFFLINE": "1"}, clear=False):
            with patch("mesh.meshctl.lanplane.open_gate", return_value=True):
                with patch("mesh.meshctl._backend") as backend:
                    with patch("mesh.tbus_netapi.NetapiServer") as srv:
                        rc, out, err = self.run_cli(["up", "--no-join"])
        self.assertEqual(rc, 2)
        backend.assert_not_called()
        srv.assert_not_called()
        self.assertIn("up refused", err)
        self.assertIn("XH_OFFLINE", err)
        self.assertEqual(out, "")

    def test_up_no_join_starts_tbus_mqtt_apinfo_skips_join_then_serve_after(self):
        fake = MagicMock()
        fake_server = MagicMock()
        fake_server.bind_host = "127.0.0.1"
        fake_server.port = 0
        with patch("mesh.meshctl.lanplane.open_gate", return_value=True):
            with patch("mesh.meshctl._backend", return_value=fake) as backend:
                with patch("mesh.tbus_netapi.NetapiServer", return_value=fake_server):
                    with patch("mesh.mqtt_whc.install_signal_handlers"):
                        with patch("mesh.mqtt_whc.start_mqtt_thread") as mqtt:
                            with patch(
                                "mesh.tbus_apinfo.start_apinfo_thread"
                            ) as apinfo:
                                with patch(
                                    "mesh.meshctl._serve_after_up", return_value=0
                                ) as after:
                                    rc, out, err = self.run_cli(
                                        ["--host", "192.0.2.1", "up", "--no-join"]
                                    )
        self.assertEqual(rc, 0)
        backend.assert_not_called()
        fake.join.assert_not_called()
        mqtt.assert_called_once()
        apinfo.assert_called_once()
        after.assert_called_once()
        self.assertIn("--no-join", err)
        self.assertEqual(out, "")

    def test_up_default_skips_join_then_serve_after(self):
        # Bare `up` used to handshake. 206 is already a wired RE; join is
        # `up --join` or `meshctl join`.
        fake = MagicMock()
        fake_server = MagicMock()
        fake_server.bind_host = "127.0.0.1"
        fake_server.port = 0
        with patch("mesh.meshctl.lanplane.open_gate", return_value=True):
            with patch("mesh.meshctl._backend", return_value=fake) as backend:
                with patch("mesh.tbus_netapi.NetapiServer", return_value=fake_server):
                    with patch("mesh.mqtt_whc.install_signal_handlers"):
                        with patch("mesh.mqtt_whc.start_mqtt_thread") as mqtt:
                            with patch(
                                "mesh.tbus_apinfo.start_apinfo_thread"
                            ) as apinfo:
                                with patch(
                                    "mesh.meshctl._serve_after_up", return_value=0
                                ) as after:
                                    rc, out, err = self.run_cli(
                                        ["--host", "192.0.2.1", "up"]
                                    )
        self.assertEqual(rc, 0)
        backend.assert_not_called()
        fake.join.assert_not_called()
        mqtt.assert_called_once()
        apinfo.assert_called_once()
        after.assert_called_once()
        self.assertIn("cab_meshd handshake skipped", err)
        self.assertIn("--join", err)
        self.assertEqual(out, "")

    def test_mqtt_missing_creds_does_not_connect(self):
        with patch("mesh.mqtt_whc.load_creds", return_value=None):
            with patch("mesh.tbus_apinfo.start_apinfo_thread") as apinfo:
                rc, out, err = self.run_cli(["mqtt"])
        self.assertEqual(rc, 2)
        apinfo.assert_not_called()
        self.assertIn("mqtt_username", err)
        self.assertIn("XH_MQTT_USER", err)
        self.assertEqual(out, "")

    def test_mqtt_starts_apinfo_once_via_mqtt_whc_main(self):
        fake_sock = MagicMock()
        secret = "not-a-real-mqtt-secret"
        with patch("mesh.mqtt_whc.load_creds", return_value=("XQTEST_a_b", secret)):
            with patch(
                "mesh.mqtt_whc.open_connection",
                return_value=(fake_sock, False),
            ):
                with patch("mesh.mqtt_whc.load_identity"):
                    with patch("mesh.mqtt_whc.install_signal_handlers"):
                        with patch("mesh.mqtt_whc.run_session", return_value=0):
                            with patch(
                                "mesh.tbus_apinfo.start_apinfo_thread"
                            ) as apinfo:
                                rc, out, err = self.run_cli(["mqtt"])
        self.assertEqual(rc, 0)
        apinfo.assert_called_once()
        self.assertEqual(out, "")
        self.assertNotIn(secret, err)


class DetectTests(OfflineCase):
    def test_detect_found_rc0(self):
        node = MeshNode(role="whc_cap", address="10.0.0.1:19553", backend="xiaomi_cab")
        fake = MagicMock()
        fake.detect.return_value = [node]
        with patch("mesh.meshctl._backend", return_value=fake):
            rc, out, _err = self.run_cli(["detect", "--backend", "xiaomi_cab"])
        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertEqual(len(payload["nodes"]), 1)
        self.assertEqual(payload["nodes"][0]["role"], "whc_cap")
        self.assertEqual(payload["errors"], [])

    def test_detect_nothing_found_rc1(self):
        fake = MagicMock()
        fake.detect.return_value = []
        with patch("mesh.meshctl._backend", return_value=fake):
            rc, out, _err = self.run_cli(["detect"])
        self.assertEqual(rc, 1)
        payload = json.loads(out)
        self.assertEqual(payload["nodes"], [])

    def test_detect_backend_error_is_reported_not_raised(self):
        fake = MagicMock()
        fake.detect.side_effect = ConnectionRefusedError(111, "Connection refused")
        with patch("mesh.meshctl._backend", return_value=fake):
            rc, out, _err = self.run_cli(["detect", "--backend", "xiaomi_cab"])
        self.assertEqual(rc, 1)
        payload = json.loads(out)
        self.assertEqual(payload["nodes"], [])
        self.assertEqual(len(payload["errors"]), 1)
        self.assertEqual(payload["errors"][0]["backend"], "xiaomi_cab")
        self.assertIn("ConnectionRefusedError", payload["errors"][0]["error"])


class ClosedStdoutTests(OfflineCase):
    """`xh mesh detect | head -1` is an ordinary way to read this.

    scripts/xh execs straight into this module, so its stdout is the CLI's API
    and a reader that hangs up is a normal way to use it. `print(json.dumps())`
    left the interpreter's final flush to fail: the caller got "Exception
    ignored in: <_io.TextIOWrapper name='<stdout>'>" plus a BrokenPipeError on
    stderr and exit 120 -- CPython's status for a failed flush at exit, and not
    one of the four this module's docstring, its epilog and scripts/status.sh
    document.
    """

    #: The whole exit-code table meshctl documents. 120 is not in it.
    DOCUMENTED = (0, 1, 2, 3)

    def _run_with_no_reader(self, *argv):
        """Run the CLI with a stdout whose read end is already gone.

        os.pipe() and then closing the read end *before* the child starts, so
        the first write is guaranteed to be EPIPE. A `| head -1` pipeline is
        the shape a caller types, but for a document this small head reads all
        of it before exiting, so the writer's one write can succeed and the
        case passes whether or not the guard is there.
        """
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        env = dict(os.environ)
        env.update(XH_OFFLINE="1", PYTHONPATH=str(_ROOT / "lib"))
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "mesh.meshctl", *argv],
                cwd=str(_ROOT), env=env, stdout=write_fd,
                stderr=subprocess.PIPE, timeout=60,
            )
        finally:
            os.close(write_fd)
        return proc

    def test_neither_subcommand_ends_in_an_ignored_exception(self):
        for argv in (("backends",), ("detect",), ("detect", "--backend", "xiaomi_cab")):
            with self.subTest(argv=argv):
                proc = self._run_with_no_reader(*argv)
                self.assertNotIn(b"Exception ignored", proc.stderr)
                self.assertNotIn(b"BrokenPipeError", proc.stderr)
                self.assertNotIn(b"Traceback", proc.stderr)

    def test_the_exit_status_stays_inside_the_documented_table(self):
        for argv, expected in ((("backends",), 0), (("detect",), 1)):
            with self.subTest(argv=argv):
                proc = self._run_with_no_reader(*argv)
                self.assertIn(proc.returncode, self.DOCUMENTED)
                # And it is the answer to the question that was asked, not a
                # report about the write: scripts/peers.py reads the same way.
                self.assertEqual(proc.returncode, expected)

    def test_an_open_stdout_still_gets_the_whole_document(self):
        """The control: the guard must not cost the output it protects."""
        env = dict(os.environ)
        env.update(XH_OFFLINE="1", PYTHONPATH=str(_ROOT / "lib"))
        for argv, key in ((("backends",), "xiaomi_cab"), (("detect",), "nodes")):
            with self.subTest(argv=argv):
                proc = subprocess.run(
                    [sys.executable, "-m", "mesh.meshctl", *argv],
                    cwd=str(_ROOT), env=env, capture_output=True, timeout=60,
                )
                self.assertIn(key, json.loads(proc.stdout.decode("utf-8")))
                self.assertNotIn(b"Traceback", proc.stderr)

    def test_a_head_pipeline_gets_the_first_line_and_a_quiet_stderr(self):
        """The spelling a caller actually types, alongside the harder case."""
        env = dict(os.environ)
        env.update(XH_OFFLINE="1", PYTHONPATH=str(_ROOT / "lib"))
        # shlex.quote, because the words are a path: a checkout under
        # "/Users/me/My Hub" would otherwise have the shell split the command,
        # and a child that never started produces no "Exception ignored" either.
        proc = subprocess.run(
            f"{shlex.quote(sys.executable)} -m mesh.meshctl backends | head -1",
            shell=True, cwd=str(_ROOT), env=env, capture_output=True, timeout=60,
        )
        self.assertEqual(proc.stderr, b"")
        self.assertEqual(proc.stdout, b"{\n")

    def test_the_document_goes_out_as_utf8_whatever_the_locale_says(self):
        """jsonout's other half. Latent for the static table, not for `detail`.

        A MeshNode's `detail` is "a claim by whatever answered", so it is the
        value class lib/jsonout.py exists for; asserted on the wiring rather
        than on a live node.
        """
        node = MeshNode(role="whc_cap", address="10.0.0.1:19553",
                        backend="xiaomi_cab", detail={"name": "客厅"})
        fake = MagicMock()
        fake.detect.return_value = [node]
        with patch("mesh.meshctl._backend", return_value=fake):
            rc, out, _err = self.run_cli(["detect", "--backend", "xiaomi_cab"])
        self.assertEqual(rc, 0)
        self.assertEqual(
            json.loads(out)["nodes"][0]["detail"]["name"], "客厅"
        )


class MergedClosedSinkTests(OfflineCase):
    """ClosedStdoutTests, with `2>&1`. The guard was on one sink of two.

    _emit() answers a closed stdout, so the class above passes. Every note this
    CLI writes was still a bare print() to stderr, and `2>&1` puts both sinks on
    the same pipe -- so the fixed bug was one redirection away, and worse,
    because stderr is not block-buffered and the notes come *first*:

      * `detect` under XH_OFFLINE=1 print()s "not detecting: ..." and only then
        calls _emit(). The note raised BrokenPipeError out of cmd_detect() and
        out of main(), so the payload was never written at all -- the note took
        the document it was a note about;
      * `join`'s two refusals are this module's documented exit 2, and argparse's
        usage output is the other one. A note that raises leaves the interpreter
        to answer 120, which is not in the table.

    `2>&1 | head -1`, `2>&1 | grep -q`, and a supervisor that merges both
    streams and stops reading are all this shape. Same pre-closed pipe the class
    above uses, for the same reason it gives, and as stderr as well as stdout.
    """

    DOCUMENTED = (0, 1, 2, 3)

    def _run_merged(self, argv, env_extra=None):
        """Status with both sinks on a pipe whose read end is already gone."""
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        env = dict(os.environ)
        env.update(PYTHONPATH=str(_ROOT / "lib"))
        env.update(env_extra or {})
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "mesh.meshctl", *argv],
                cwd=str(_ROOT), env=env, stdout=write_fd, stderr=write_fd,
                timeout=60,
            )
        finally:
            os.close(write_fd)
        return proc.returncode

    def _closed_gate_root(self) -> str:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        (Path(tmp.name) / "hub.yaml").write_text(
            "lan_plane:\n  enabled: false\n  cab_meshd_join: false\n"
            "production:\n  host: 192.168.1.202\n",
            encoding="utf-8",
        )
        return tmp.name

    def test_every_documented_status_survives_a_merged_closed_pipe(self):
        closed_root = self._closed_gate_root()
        cases = (
            (0, "backends", ("backends",), {}),
            (1, "detect offline", ("detect",), {"XH_OFFLINE": "1"}),
            (2, "join refused by the offline switch",
             ("join", "--backend", "xiaomi_cab"), {"XH_OFFLINE": "1"}),
            (2, "join refused by the hub.yaml gate",
             ("join", "--backend", "xiaomi_cab"), {"XIAOMIHUB_ROOT": closed_root}),
            (2, "usage: a --host this CLI will not dial",
             ("--host", "", "detect"), {}),
            (2, "usage: --host after the subcommand",
             ("detect", "--host", "10.0.0.7"), {}),
            (2, "usage: no subcommand", (), {}),
            (0, "--help", ("--help",), {}),
        )
        for want, label, argv, env_extra in cases:
            with self.subTest(label=label):
                got = self._run_merged(argv, env_extra)
                self.assertIn(got, self.DOCUMENTED,
                              f"{label}: {got} is not a status meshctl documents")
                self.assertEqual(got, want, label)

    def test_the_detect_payload_is_not_lost_to_the_note_before_it(self):
        """In-process, because a closed pipe cannot show what was written to it.

        cmd_detect() writes the note and then the payload, so a note that raises
        is a payload that never happens. Asserted on _emit being reached, which
        is the thing the bug removed.
        """
        emitted = []

        class BrokenStderr(io.StringIO):
            def write(self, _text):
                raise BrokenPipeError(32, "Broken pipe")

        with patch("mesh.meshctl._emit", lambda payload: emitted.append(payload)), \
             patch.object(sys, "stderr", BrokenStderr()), \
             patch.dict(os.environ, {"XH_OFFLINE": "1"}):
            rc = main(["detect"])
        self.assertEqual(rc, 1)
        self.assertEqual(len(emitted), 1, "the note took the document")
        self.assertTrue(emitted[0]["offline"])
        self.assertEqual(emitted[0]["nodes"], [])

    def test_a_join_refusal_is_still_exit_two_with_stderr_gone(self):
        """The gate does not depend on anyone reading the reason for it."""

        class BrokenStderr(io.StringIO):
            def write(self, _text):
                raise BrokenPipeError(32, "Broken pipe")

        for env_extra, label in (({"XH_OFFLINE": "1"}, "offline switch"),
                                 ({}, "hub.yaml gate")):
            with self.subTest(label=label):
                import jsonout
                from mesh import meshctl as _meshctl

                with patch.object(jsonout, "_stderr_lost", False), \
                     patch.object(_meshctl.lanplane, "open_gate", return_value=False), \
                     patch.object(sys, "stderr", BrokenStderr()), \
                     patch.dict(os.environ, env_extra):
                    self.assertEqual(main(["join", "--backend", "xiaomi_cab"]), 2)

    def test_the_notes_still_reach_an_open_stderr_unchanged(self):
        """The control: the guard must not cost the diagnostics it protects."""
        env = dict(os.environ)
        env.update(XH_OFFLINE="1", PYTHONPATH=str(_ROOT / "lib"))
        proc = subprocess.run(
            [sys.executable, "-m", "mesh.meshctl", "detect"],
            cwd=str(_ROOT), env=env, capture_output=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"not detecting:", proc.stderr)
        self.assertTrue(json.loads(proc.stdout.decode("utf-8"))["offline"])

    def test_a_merged_head_pipeline_keeps_the_first_line_and_the_status(self):
        """The spelling a caller types, alongside the harder case above."""
        env = dict(os.environ)
        env.update(XH_OFFLINE="1", PYTHONPATH=str(_ROOT / "lib"))
        proc = subprocess.run(
            f"{shlex.quote(sys.executable)} -m mesh.meshctl detect 2>&1 | head -1",
            shell=True, cwd=str(_ROOT), env=env, capture_output=True, timeout=60,
        )
        self.assertNotIn(b"Traceback", proc.stdout)
        self.assertNotIn(b"BrokenPipeError", proc.stdout)
        self.assertEqual(proc.stderr, b"")


class NoSinkTests(OfflineCase):
    """A pipe with no reader is not the only broken sink; a *missing* one is.

    MergedClosedSinkTests above hands the child a pipe whose read end is gone,
    so the guards see BrokenPipeError. A stream whose fd was closed *before*
    exec is not a closed file: sys.stdout and sys.stderr are None, and every
    call on them is an AttributeError, which is in none of those clauses.
    Measured:

        python3 -m mesh.meshctl backends >&-    ->  exit 1 and two tracebacks,
            for a command that prints a fixed table out of the registry and has
            no other answer than 0. Two, because jsonout.settle() raises again
            out of the `finally` meant to keep the refusal paths quiet;
        python3 -m mesh.meshctl --nope 2>&-     ->  exit 2, correct, with the
            usage block on *stdout*: argparse's error() opens with
            print_usage(_sys.stderr), and print_usage substitutes stdout for a
            `file` of None.

    `>&-`/`2>&-` and not a redirect to /dev/null: this state cannot be reached
    from inside the interpreter (`os.close(1)` leaves a TextIOWrapper on a bad
    fd, which fails EBADF and is caught), so only a shell closing the
    descriptor across the exec produces it.
    """

    DOCUMENTED = (0, 1, 2, 3)

    def _no_sink(self, argv, close="1", env_extra=None):
        env = dict(os.environ)
        env.update(PYTHONPATH=str(_ROOT / "lib"))
        env.update(env_extra or {})
        command = " ".join(
            shlex.quote(word)
            for word in (sys.executable, "-m", "mesh.meshctl", *argv)
        )
        redirect = ">&-" if close == "1" else "2>&-"
        return subprocess.run(
            ["sh", "-c", f"exec {command} {redirect}"],
            cwd=str(_ROOT), env=env, capture_output=True, timeout=60,
        )

    def test_the_shell_really_hands_the_child_a_none_stdout(self):
        """The control for _no_sink(): without this the cases below prove nothing."""
        proc = subprocess.run(
            ["sh", "-c", 'exec "$1" -c "$2" >&-', "sh", sys.executable,
             "import sys; sys.stderr.write(repr(sys.stdout))"],
            capture_output=True, timeout=60,
        )
        self.assertEqual(proc.stderr, b"None")

    def _closed_gate_root(self) -> str:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        (Path(tmp.name) / "hub.yaml").write_text(
            "lan_plane:\n  enabled: false\n  cab_meshd_join: false\n"
            "production:\n  host: 192.168.1.202\n",
            encoding="utf-8",
        )
        return tmp.name

    def test_every_documented_status_survives_a_missing_stdout(self):
        closed_root = self._closed_gate_root()
        cases = (
            (0, "backends", ("backends",), {}),
            (1, "detect offline", ("detect",), {"XH_OFFLINE": "1"}),
            (2, "join refused by the offline switch",
             ("join", "--backend", "xiaomi_cab"), {"XH_OFFLINE": "1"}),
            (2, "join refused by the hub.yaml gate",
             ("join", "--backend", "xiaomi_cab"), {"XIAOMIHUB_ROOT": closed_root}),
            (2, "usage: a --host this CLI will not dial",
             ("--host", "", "detect"), {}),
            (2, "usage: no subcommand", (), {}),
            (0, "--help", ("--help",), {}),
        )
        for want, label, argv, env_extra in cases:
            with self.subTest(label=label):
                proc = self._no_sink(argv, env_extra=env_extra)
                self.assertNotIn(b"Traceback", proc.stderr, label)
                self.assertIn(proc.returncode, self.DOCUMENTED,
                              f"{label}: {proc.returncode} is not documented")
                self.assertEqual(proc.returncode, want, label)

    def test_every_documented_status_survives_a_missing_stderr(self):
        closed_root = self._closed_gate_root()
        cases = (
            (0, "backends", ("backends",), {}),
            (1, "detect offline", ("detect",), {"XH_OFFLINE": "1"}),
            (2, "join refused by the hub.yaml gate",
             ("join", "--backend", "xiaomi_cab"), {"XIAOMIHUB_ROOT": closed_root}),
            (2, "usage: no subcommand", (), {}),
            (0, "--help", ("--help",), {}),
        )
        for want, label, argv, env_extra in cases:
            with self.subTest(label=label):
                proc = self._no_sink(argv, close="2", env_extra=env_extra)
                self.assertIn(proc.returncode, self.DOCUMENTED,
                              f"{label}: {proc.returncode} is not documented")
                self.assertEqual(proc.returncode, want, label)

    def test_a_usage_block_never_falls_back_to_the_document_stream(self):
        """stdout is this CLI's API; a usage block there is not a payload."""
        for argv in (("--nope",), (), ("--host", "", "detect")):
            with self.subTest(argv=argv):
                proc = self._no_sink(argv, close="2")
                self.assertEqual(proc.stdout, b"")

    def test_a_payload_command_still_writes_its_document_with_no_stderr(self):
        """Only the sink that is gone is affected."""
        proc = self._no_sink(("backends",), close="2")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("xiaomi_cab", json.loads(proc.stdout.decode("utf-8")))


class ParserMessageTests(OfflineCase):
    """argparse's own writes go through jsonout too, or the status is lost.

    Every usage block, error line and --help page argparse produces goes through
    one `_print_message`, whose default is a bare `file.write(message)`. On a
    closed sink that raised out of argparse itself, so the exit-2 usage path was
    lost by the code printing the reason for it.
    """

    def test_usage_output_is_unchanged_on_a_working_stderr(self):
        env = dict(os.environ)
        env.update(PYTHONPATH=str(_ROOT / "lib"))
        proc = subprocess.run(
            [sys.executable, "-m", "mesh.meshctl", "detect", "--host", "10.0.0.7"],
            cwd=str(_ROOT), env=env, capture_output=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b"unrecognized arguments", proc.stderr)
        # The hint _Parser.error() adds has to survive the new write path.
        self.assertIn(b"global options and come before the subcommand", proc.stderr)
        self.assertEqual(proc.stdout, b"")

    def test_help_still_goes_to_stdout_and_not_to_stderr(self):
        env = dict(os.environ)
        env.update(PYTHONPATH=str(_ROOT / "lib"))
        proc = subprocess.run(
            [sys.executable, "-m", "mesh.meshctl", "--help"],
            cwd=str(_ROOT), env=env, capture_output=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stderr, b"")
        self.assertIn(b"Mesh manager CLI", proc.stdout)
        # The epilog, i.e. the tail of the page: a write path that truncated
        # would still have produced the usage line above.
        self.assertIn(b"exit codes:", proc.stdout)
        self.assertIn(b"join never edits hub.yaml", proc.stdout)

    def test_a_blank_message_writes_nothing(self):
        from mesh.meshctl import _Parser

        err = io.StringIO()
        with patch.object(sys, "stderr", err):
            _Parser(prog="meshctl")._print_message("")
        self.assertEqual(err.getvalue(), "")

    def test_a_message_keeps_its_own_line_breaks(self):
        """format_help() ends with a blank line; print() would have eaten it."""
        from mesh.meshctl import _Parser
        import jsonout

        err = io.StringIO()
        with patch.object(jsonout, "_stderr_lost", False), \
             patch.object(sys, "stderr", err):
            _Parser(prog="meshctl")._print_message("one\n\ntwo\n")
        self.assertEqual(err.getvalue(), "one\n\ntwo\n")


class OpenWrtStubTests(OfflineCase):
    def test_detect_is_empty_and_offline(self):
        self.assertEqual(OpenWrt11sBackend().detect(), [])

    def test_detect_takes_the_offline_floor_both_backends_accept(self):
        # meshctl does not pass it today, but a caller that pins one backend
        # offline must not get a TypeError from the other.
        for offline in (None, False, True):
            with self.subTest(offline=offline):
                self.assertEqual(OpenWrt11sBackend().detect(offline=offline), [])

    def test_the_two_backends_answer_the_same_detect_call(self):
        from mesh.backends.xiaomi_cab import XiaomiCabBackend

        for cls in (OpenWrt11sBackend, XiaomiCabBackend):
            with self.subTest(backend=cls.__name__):
                sig = inspect.signature(cls.detect)
                param = sig.parameters.get("offline")
                self.assertIsNotNone(param, "detect must take the offline floor")
                self.assertEqual(param.kind, inspect.Parameter.KEYWORD_ONLY)
                self.assertIsNone(param.default)

    def test_join_raises_not_implemented_with_clear_message(self):
        with self.assertRaises(NotImplementedError) as ctx:
            OpenWrt11sBackend().join()
        msg = str(ctx.exception)
        self.assertIn("not implemented", msg)
        self.assertIn("stub", msg)
        self.assertIn("does not change any gateway configuration", msg)


class ThreadJoinAndStderrTests(OfflineCase):
    def test_serve_after_up_joins_listener_threads_with_2s_timeout(self):
        import threading
        from mesh.meshctl import _serve_after_up

        stop = threading.Event()
        stop.set()
        fake_server = MagicMock()
        t1 = MagicMock()
        t2 = MagicMock()
        rc = _serve_after_up(stop, fake_server, t1, None, t2)
        self.assertEqual(rc, 0)
        fake_server.close.assert_called_once()
        t1.join.assert_called_once_with(timeout=2.0)
        t2.join.assert_called_once_with(timeout=2.0)

    def test_up_failure_joins_threads_with_2s_timeout(self):
        fake = MagicMock()
        fake.join.side_effect = RuntimeError("boom")
        fake_server = MagicMock()
        fake_server.bind_host = "127.0.0.1"
        fake_server.port = 0
        mqtt_t = MagicMock()
        apinfo_t = MagicMock()
        created_threads = []
        real_thread = __import__("threading").Thread

        def spy_thread(*args, **kwargs):
            t = real_thread(*args, **kwargs)
            t.join = MagicMock(wraps=t.join)
            created_threads.append(t)
            return t

        with patch("mesh.meshctl.lanplane.open_gate", return_value=True):
            with patch("mesh.meshctl._backend", return_value=fake):
                with patch("mesh.tbus_netapi.NetapiServer", return_value=fake_server):
                    with patch("mesh.mqtt_whc.install_signal_handlers"):
                        with patch("mesh.mqtt_whc.start_mqtt_thread", return_value=mqtt_t):
                            with patch("mesh.tbus_apinfo.start_apinfo_thread", return_value=apinfo_t):
                                with patch("mesh.meshctl.threading.Thread", side_effect=spy_thread):
                                    rc, out, err = self.run_cli(["--host", "192.0.2.1", "up", "--join"])
        self.assertEqual(rc, 3)
        self.assertEqual(out, "")
        self.assertIn("join failed", err)
        self.assertEqual(len(created_threads), 1)
        created_threads[0].join.assert_called_once_with(timeout=2.0)
        mqtt_t.join.assert_called_once_with(timeout=2.0)
        apinfo_t.join.assert_called_once_with(timeout=2.0)

    def test_join_xh_mesh_serve_joins_mqtt_thread_with_2s_timeout(self):
        fake = MagicMock()
        fake.join.return_value = None
        mqtt_t = MagicMock()
        with patch.dict(os.environ, {"XH_MESH_SERVE": "1"}, clear=False):
            with patch("mesh.meshctl.lanplane.open_gate", return_value=True):
                with patch("mesh.meshctl._backend", return_value=fake):
                    with patch("mesh.mqtt_whc.start_mqtt_thread", return_value=mqtt_t):
                        with patch("mesh.tbus_netapi.main", return_value=0):
                            rc, out, err = self.run_cli(["--host", "192.0.2.1", "join", "--backend", "xiaomi_cab"])
        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertEqual(payload["stage"], "sync_reply_sent")
        self.assertIn("XH_MESH_SERVE", err)
        mqtt_t.join.assert_called_once_with(timeout=2.0)

    def test_stderr_print_absorbs_broken_pipe_and_none_stderr(self):
        from mesh.meshctl import _stderr_print

        class _BrokenStream:
            def write(self, _s):
                raise BrokenPipeError("broken")

            def flush(self):
                pass

        with patch("mesh.meshctl.sys.stderr", _BrokenStream()):
            _stderr_print("ignored")
        with patch("mesh.meshctl.sys.stderr", None):
            _stderr_print("ignored")


class MeshAuditRegressionTests(OfflineCase):
    def test_mqtt_subcommand_forwards_resolved_host_and_port(self):
        with patch("mesh.mqtt_whc.main", return_value=0) as mqtt_main:
            rc, _out, _err = self.run_cli(["--host", "192.0.2.9", "--port", "9883", "mqtt"])
        self.assertEqual(rc, 0)
        mqtt_main.assert_called_once_with(["--host", "192.0.2.9", "--port", "9883"])

    def test_mqtt_subcommand_defaults_port_to_8883_not_19553(self):
        with patch("mesh.mqtt_whc.main", return_value=0) as mqtt_main:
            rc, _out, _err = self.run_cli(["--host", "192.0.2.9", "mqtt"])
        self.assertEqual(rc, 0)
        mqtt_main.assert_called_once_with(["--host", "192.0.2.9", "--port", "8883"])

    def test_up_join_passes_matching_host_to_mqtt_and_apinfo(self):
        fake = MagicMock()
        fake.join.return_value = None
        fake_server = MagicMock()
        fake_server.bind_host = "127.0.0.1"
        fake_server.port = 0
        with patch("mesh.meshctl.lanplane.open_gate", return_value=True):
            with patch("mesh.meshctl._backend", return_value=fake) as get_backend:
                with patch("mesh.tbus_netapi.NetapiServer", return_value=fake_server):
                    with patch("mesh.mqtt_whc.install_signal_handlers"):
                        with patch("mesh.mqtt_whc.start_mqtt_thread", return_value=None) as start_mqtt:
                            with patch("mesh.tbus_apinfo.start_apinfo_thread", return_value=None) as start_apinfo:
                                with patch("mesh.meshctl._serve_after_up", return_value=0):
                                    rc, _out, _err = self.run_cli(
                                        ["--host", "192.0.2.42", "--port", "19553", "up", "--join"]
                                    )
        self.assertEqual(rc, 0)
        get_backend.assert_called_once_with("xiaomi_cab", "192.0.2.42", 19553)
        self.assertEqual(start_mqtt.call_args.kwargs["host"], "192.0.2.42")
        self.assertEqual(start_apinfo.call_args.kwargs["host"], "192.0.2.42")

    def test_port_arg_truncates_and_escapes_control_chars(self):
        bad = "bad\x1b[31m" + ("x" * 200)
        with self.assertRaises(Exception) as ctx:
            _port_arg(bad)
        msg = str(ctx.exception)
        self.assertNotIn("\x1b", msg)
        self.assertIn("\\x1b", msg)
        self.assertIn("...", msg)
        self.assertLess(len(msg), 160)


if __name__ == "__main__":
    unittest.main()
