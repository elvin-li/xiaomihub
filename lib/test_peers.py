"""Offline tests for scripts/peers.py (`xh peers`).

`xh peers` with no --host targets production.host from hub.yaml, so the whole
point of these cases is that nothing here may open a socket: every test either
proves a code path refuses before the probe, or runs the probe against a
recorder that captures the attempt and raises instead of connecting.

Every offline switch the module reads is pinned per test, so the suite asserts
the same things under `XH_OFFLINE=1 sh scripts/test.sh` as under a bare run.
"""

from __future__ import annotations

import contextlib
import http.client
import importlib.util
import io
import json
import os
import shlex
import subprocess
import sys
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PEERS_PATH = ROOT / "scripts" / "peers.py"

_spec = importlib.util.spec_from_file_location("xh_peers", PEERS_PATH)
peers_mod = importlib.util.module_from_spec(_spec)
sys.modules["xh_peers"] = peers_mod
_spec.loader.exec_module(peers_mod)

peers = peers_mod.peers
checks_ok = peers_mod.checks_ok
offline_mode = peers_mod.offline_mode
safe_host = peers_mod.safe_host

# Both offline switches plus the default-target acknowledgement, spelled out on
# every test. Without this the suite would assert different things depending on
# the caller's environment: `XH_OFFLINE=1 sh scripts/test.sh` would silently
# turn the probe cases into no-ops.
ENV_ONLINE = {name: "" for name in peers_mod.OFFLINE_ENV_VARS}
ENV_ONLINE["XH_ALLOW_DEFAULT_PEER"] = "1"
ENV_ONLINE["XH_CENTRAL_MDNS"] = "0"
ENV_ONLINE["XH_CENTRAL_HOST"] = ""
ENV_ONLINE["XH_PRODUCTION_SEEN_FILE"] = "/no-such-xiaomihub-production-central.seen"
CENTRAL_HOST = "192.168.1.202"  # last-resort 中枢 is production.host (no central_host key)
ENV_OFFLINE = dict(ENV_ONLINE, XH_OFFLINE="1")
ENV_OFFLINE_SCOPED = dict(ENV_ONLINE, XH_PEERS_OFFLINE="1")

CONFIG_HOST = peers_mod.get("production.host", peers_mod.DEFAULT_HOST)
PRODUCTION_INSTANCE = "xiaomi-gateway-hub1-0001"  # hub.yaml production.mdns_instance
LOCAL_PRIORITY = "160.0.0"  # hub.yaml local.priority


def _advertiser_default_version() -> str:
    """lan/mdns_advertise.py DEFAULT_VERSION, loaded rather than copied.

    That module is the one that publishes local.priority, so its fallback is
    what makes this CLI's fallback the right one to report. Loaded here the
    way lib/test_mdns_advertise.py loads it — the two run in different
    containers and neither imports the other, so the constant they share is
    worth asserting instead of transcribing.
    """
    spec = importlib.util.spec_from_file_location(
        "mdns_advertise_for_peers_tests", ROOT / "lan" / "mdns_advertise.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.DEFAULT_VERSION


class _RecordingSocket:
    """socket.socket stand-in: records the peer address, never connects."""

    log: list = []

    def __init__(self, *_a, **_k):
        pass

    def settimeout(self, _timeout):
        pass

    def connect(self, address):
        type(self).log.append(address)
        raise OSError("tests must not reach the live LAN")

    def close(self):
        pass


class EnvBase(unittest.TestCase):
    """Pins the offline env; any probe is recorded rather than performed."""

    OFFLINE_ENV = ENV_ONLINE

    def setUp(self):
        env = patch.dict("os.environ", self.OFFLINE_ENV, clear=False)
        env.start()
        self.addCleanup(env.stop)
        self.sockets: list = []
        self.urls: list[str] = []
        _RecordingSocket.log = self.sockets

        def recording_urlopen(url, *_a, **_k):
            self.urls.append(getattr(url, "full_url", str(url)))
            raise urllib.error.URLError("network unreachable")

        sock = patch.object(peers_mod.socket, "socket", _RecordingSocket)
        sock.start()
        self.addCleanup(sock.stop)
        # The HTTP check goes through the module's own no-redirect, no-proxy
        # opener, not urllib.request.urlopen; patch what it actually calls.
        web = patch.object(peers_mod._LAN_OPENER, "open", recording_urlopen)
        web.start()
        self.addCleanup(web.stop)

    @property
    def attempts(self) -> list:
        return list(self.urls) + list(self.sockets)

    def run_main(self, argv: list[str]) -> tuple[int, str, str]:
        """main(argv) -> (exit code, stdout, stderr). Never opens a socket."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = peers_mod.main(argv)
        return code, out.getvalue(), err.getvalue()


class CliArgTests(EnvBase):
    """Garbage argv is a usage error that reaches no host.

    Without --host the CLI probes production.host, so an argument it does not
    understand has to fail before any TCP connect or HTTP GET.
    """

    def test_unknown_argument_is_a_usage_error_without_probing(self):
        for argv in (
            ["--bogus"],
            ["-x"],
            ["totally-bogus"],
            ["--offline", "--bogus"],
            ["--host", "127.0.0.1", "--bogus"],
            # "help" is only the help word in first position.
            ["--offline", "help"],
        ):
            with self.subTest(argv=argv):
                code, out, err = self.run_main(argv)
                self.assertEqual(code, 2)
                self.assertEqual(self.attempts, [])
                self.assertEqual(out, "")
                self.assertIn("usage: xh peers", err)
                self.assertIn("xh peers --help", err)
                self.assertNotIn("Traceback", err)

    def test_flag_without_a_value_is_a_usage_error_without_probing(self):
        for argv in (["--host"], ["--offline", "--host"]):
            with self.subTest(argv=argv):
                code, out, err = self.run_main(argv)
                self.assertEqual(code, 2)
                self.assertEqual(self.attempts, [])
                self.assertEqual(out, "")
                self.assertIn("expected one argument", err)

    def test_abbreviated_flag_is_a_usage_error_without_probing(self):
        # Only the documented spellings: a truncated flag is as likely a typo,
        # and a typo must never reach production.host.
        for argv in (["--hos", "127.0.0.1"], ["--off"], ["--offlin"], ["--ho"]):
            with self.subTest(argv=argv):
                code, out, err = self.run_main(argv)
                self.assertEqual(code, 2)
                self.assertEqual(self.attempts, [])
                self.assertEqual(out, "")
                self.assertIn("usage: xh peers", err)

    def test_host_that_is_not_a_bare_host_is_refused_without_probing(self):
        # A value carrying userinfo, a port, a path or a query would otherwise
        # be interpolated straight into http://{host}:{port}/ and send this
        # "read-only LAN probe" somewhere else entirely.
        for bad in (
            "1@evil.com",
            "127.0.0.1:8086",
            "127.0.0.1/../x",
            "evil.com/?a=b",
            "host with space",
            "",
        ):
            with self.subTest(host=bad):
                code, out, err = self.run_main(["--host", bad])
                self.assertEqual(code, 2)
                self.assertEqual(self.attempts, [])
                self.assertEqual(out, "")
                self.assertIn("bare hostname or IP", err)
                self.assertNotIn("Traceback", err)

    def test_help_prints_usage_on_stdout_without_probing(self):
        for argv in (["-h"], ["--help"], ["help"]):
            with self.subTest(argv=argv):
                code, out, err = self.run_main(argv)
                self.assertEqual(code, 0)
                self.assertEqual(self.attempts, [])
                self.assertIn("usage: xh peers", out)
                self.assertIn("--offline", out)
                self.assertIn("XH_OFFLINE", out)
                self.assertIn("exit codes", out)
                self.assertEqual(err, "")
                # The tell that help fell through to a real run: probe results.
                self.assertNotIn('"checks"', out)

    def test_help_word_only_counts_first_so_host_help_is_a_host(self):
        code, out, _err = self.run_main(["--host", "help", "--offline"])
        self.assertEqual(code, 0)
        self.assertIn('"primary": "help"', out)
        self.assertNotIn("usage: xh peers", out)

    def test_valid_run_still_probes_the_given_host(self):
        # The guard is unknown-argument-only: a documented invocation still
        # reaches the target it was pointed at.
        code, out, err = self.run_main(["--host", "127.0.0.1"])
        self.assertEqual(code, 1)  # the recorder refuses every connection
        self.assertIn('"checks"', out)
        self.assertIn('"primary": "127.0.0.1"', out)
        self.assertEqual(self.urls, ["http://127.0.0.1:8086/"])
        self.assertEqual({addr[0] for addr in self.sockets}, {"127.0.0.1"})
        self.assertNotIn("Traceback", err)

    def test_bare_run_probes_the_configured_primary(self):
        # geek/cab_meshd stay on production.host; mqtt:18883 is the 中枢.
        code, out, _err = self.run_main([])
        self.assertEqual(code, 1)
        self.assertIn('"checks"', out)
        self.assertTrue(self.attempts)
        self.assertEqual(self.urls, [f"http://{CONFIG_HOST}:8086/"])
        self.assertIn(CONFIG_HOST, {addr[0] for addr in self.sockets})
        self.assertIn(CENTRAL_HOST, {addr[0] for addr in self.sockets})
        self.assertIn('"central": "192.168.1.202"', out)
        mqtt_peers = {addr[0] for addr in self.sockets if addr[1] == 18883}
        self.assertEqual(mqtt_peers, {CENTRAL_HOST})
        cab_peers = {addr[0] for addr in self.sockets if addr[1] == 19553}
        self.assertEqual(cab_peers, {CONFIG_HOST})


class OfflineSwitchTests(EnvBase):
    """XH_OFFLINE=1 means zero sockets, whatever the caller asks for."""

    OFFLINE_ENV = ENV_OFFLINE

    def test_cli_opens_no_socket(self):
        code, out, err = self.run_main([])
        self.assertEqual(code, 0)
        self.assertEqual(self.attempts, [])
        self.assertIn("skipped (offline)", out)
        self.assertEqual(err, "")

    def test_env_beats_an_explicit_host(self):
        code, out, _err = self.run_main(["--host", "127.0.0.1"])
        self.assertEqual(code, 0)
        self.assertEqual(self.attempts, [])
        self.assertIn("skipped (offline)", out)

    def test_env_beats_peers_offline_false(self):
        payload = peers(host="127.0.0.1", offline=False)
        self.assertEqual(payload["checks"], "skipped (offline)")
        self.assertEqual(self.attempts, [])

    def test_probe_helpers_open_no_socket(self):
        self.assertFalse(peers_mod.probe_tcp("127.0.0.1", 18883))
        self.assertEqual(peers_mod.probe_http("http://127.0.0.1:8086/"), 0)
        self.assertEqual(self.attempts, [])

    def test_no_headless_warning_when_pinned_offline(self):
        with patch.dict("os.environ", {"XH_ALLOW_DEFAULT_PEER": ""}, clear=False):
            with patch.object(sys, "stdin", io.StringIO()):
                code, _out, err = self.run_main([])
        self.assertEqual(code, 0)
        self.assertNotIn("warning", err)


class ScopedOfflineSwitchTests(OfflineSwitchTests):
    """XH_PEERS_OFFLINE=1 does everything XH_OFFLINE=1 does, module-scoped."""

    OFFLINE_ENV = ENV_OFFLINE_SCOPED


class OfflineModeTests(EnvBase):
    def test_truthy_spellings(self):
        for value in ("1", "true", "TRUE", "yes", " on "):
            for name in peers_mod.OFFLINE_ENV_VARS:
                with self.subTest(name=name, value=value):
                    with patch.dict("os.environ", {name: value}, clear=False):
                        self.assertTrue(offline_mode())

    def test_falsy_spellings(self):
        for value in ("", "0", "no", "off", "maybe"):
            for name in peers_mod.OFFLINE_ENV_VARS:
                with self.subTest(name=name, value=value):
                    with patch.dict("os.environ", {name: value}, clear=False):
                        self.assertFalse(offline_mode())

    def test_env_is_a_floor_not_a_default(self):
        self.assertFalse(offline_mode(False))
        self.assertTrue(offline_mode(True))
        with patch.dict("os.environ", {"XH_OFFLINE": "1"}, clear=False):
            self.assertTrue(offline_mode(False))
        with patch.dict("os.environ", {"XH_PEERS_OFFLINE": "1"}, clear=False):
            self.assertTrue(offline_mode(False))

    def test_switch_is_spelled_like_the_rest_of_the_repo(self):
        import device_list
        import mesh_view

        self.assertIn("XH_OFFLINE", peers_mod.OFFLINE_ENV_VARS)
        self.assertIn("XH_OFFLINE", device_list.OFFLINE_ENV_VARS)
        self.assertIn("XH_OFFLINE", mesh_view.OFFLINE_ENV_VARS)


class HostValidationTests(EnvBase):
    def test_safe_host_accepts_bare_hosts(self):
        for good in ("192.168.1.202", "127.0.0.1", "hub1.local", "help", "[::1]"):
            with self.subTest(host=good):
                self.assertEqual(safe_host(good), good)
        self.assertEqual(safe_host("  127.0.0.1  "), "127.0.0.1")

    def test_safe_host_rejects_anything_url_shaped(self):
        for bad in (
            "",
            None,
            "1@evil.com",
            "127.0.0.1:8086",
            "http://127.0.0.1",
            "127.0.0.1/x",
            "a b",
            "x" * 300,
        ):
            with self.subTest(host=bad):
                self.assertEqual(safe_host(bad), "")

    def test_peers_refuses_a_url_shaped_host_without_probing(self):
        with self.assertRaises(SystemExit) as ctx:
            peers(host="1@evil.com")
        self.assertIn("bare hostname or IP", str(ctx.exception))
        self.assertEqual(self.attempts, [])


class LeadingHyphenTests(EnvBase):
    """A host may not begin with "-", the way every other reader of the key says.

    xh_host in scripts/lib.sh refuses it (`''|-*|*[!$XH_HOSTCHARS]*`), and its
    comment names this module as keeping the same grammar; safe_host in
    mesh/backends/xiaomi_cab.py and safe_target in lib/miio_discover.py refuse
    it through a per-label pattern. This reader accepted it, so
    `production.host: -evil.example` was "skipped" by `xh status`, exit 2 out of
    `xh detect` and dropped from `xh lan discover`'s target list — while
    `xh peers` reported it as `primary` and resolved it.
    """

    HYPHEN_HOSTS = ("-evil.example", "-", "--flag", "-192.168.1.202")

    def test_safe_host_refuses_a_leading_hyphen(self):
        for bad in self.HYPHEN_HOSTS:
            with self.subTest(host=bad):
                self.assertEqual(safe_host(bad), "")

    def test_the_other_readers_of_production_host_agree(self):
        """Stated against the modules themselves, not against a copy of them."""
        sys.path.insert(0, str(ROOT / "lib"))
        sys.path.insert(0, str(ROOT))
        try:
            import device_list
            import miio_discover
            from mesh.backends import xiaomi_cab
        finally:
            sys.path.pop(0)
            sys.path.pop(0)
        for bad in self.HYPHEN_HOSTS:
            with self.subTest(host=bad):
                self.assertEqual(xiaomi_cab.safe_host(bad), "")
                self.assertEqual(miio_discover.safe_target(bad), "")
                self.assertEqual(device_list._safe_host(bad), "")
                self.assertEqual(safe_host(bad), "")

    def test_a_hyphen_anywhere_else_is_still_a_host(self):
        """The pattern narrowed in one position; nothing else moved."""
        for good in ("mi-router.lan", "a-b-c", "x-", "1-2.example", "a"):
            with self.subTest(host=good):
                self.assertEqual(safe_host(good), good)

    def test_a_hyphenated_config_host_is_exit_2_and_probes_nothing(self):
        for bad in self.HYPHEN_HOSTS:
            with self.subTest(host=bad), patch.object(
                peers_mod,
                "get",
                lambda dotted, default=None, _bad=bad: (
                    _bad if dotted.endswith("production.host") else "8086"
                ),
            ):
                with self.assertRaises(SystemExit) as ctx:
                    peers()
                self.assertIn("production.host in hub.yaml", str(ctx.exception))
                self.assertEqual(self.attempts, [])

    def test_a_hyphenated_argv_host_is_refused_before_the_probe(self):
        with self.assertRaises(SystemExit) as ctx:
            peers(host="-evil.example")
        self.assertIn("bare hostname or IP", str(ctx.exception))
        self.assertEqual(self.attempts, [])


class PayloadTests(EnvBase):
    OFFLINE_ENV = ENV_OFFLINE

    def test_offline_payload_is_read_only_and_names_the_target(self):
        payload = peers(host="127.0.0.1")
        self.assertIs(payload["read_only"], True)
        self.assertEqual(payload["primary"], "127.0.0.1")
        self.assertEqual(payload["checks"], "skipped (offline)")

    def test_default_host_comes_from_hub_yaml(self):
        payload = peers()
        self.assertEqual(payload["primary"], CONFIG_HOST)
        self.assertEqual(payload["central"], CENTRAL_HOST)

    def test_explicit_host_overrides_central_too(self):
        payload = peers(host="127.0.0.1")
        self.assertEqual(payload["primary"], "127.0.0.1")
        self.assertEqual(payload["central"], "127.0.0.1")
        self.assertEqual(payload["central_source"], "flag")

    def test_checks_ok(self):
        self.assertTrue(checks_ok({"checks": "skipped (offline)"}))
        self.assertTrue(checks_ok({}))
        self.assertTrue(
            checks_ok({"checks": {"geek:8086": 200, "mqtt:18883": True,
                                  "cab_meshd:19553": False}})
        )
        self.assertFalse(
            checks_ok({"checks": {"geek:8086": 200, "mqtt:18883": False}})
        )
        self.assertFalse(
            checks_ok({"checks": {"geek:8086": 401, "mqtt:18883": True}})
        )
        self.assertFalse(checks_ok({"checks": {}}))


class PortParsingTests(EnvBase):
    """`_port` reads hub.yaml, and hub.yaml is hand-edited.

    The refusal three lines into _port is the intended answer for a bad port.
    str.isdigit() let two classes of value past it: characters int() refuses
    outright, which came back out of `xh peers` as a ValueError traceback,
    and non-ascii digits int() folds, which would have probed a port nobody
    configured and reported the result as production.host's.
    """

    OFFLINE_ENV = ENV_OFFLINE

    def _with_port(self, value: str):
        return patch.object(
            peers_mod,
            "get",
            lambda dotted, default=None: (
                value if dotted.endswith("geek_ui_port") else CONFIG_HOST
            ),
        )

    def test_a_digit_int_refuses_is_a_named_refusal_not_a_traceback(self):
        for value in ("\u00b2", "\u2460", "\u00b9\u00b2"):
            with self.subTest(value=value), self._with_port(value):
                with self.assertRaises(SystemExit) as ctx:
                    peers_mod._port("production.geek_ui_port", "8086")
                # Not a bare SystemExit(int): the message names the key.
                self.assertIn("invalid port", str(ctx.exception))
                self.assertIn("geek_ui_port", str(ctx.exception))

    def test_non_ascii_digits_are_refused_rather_than_folded(self):
        # int("\uff18\uff10") is 80. Probing :80 and calling it the geek UI
        # would be a wrong answer rather than an error.
        with self._with_port("\uff18\uff10"):
            with self.assertRaises(SystemExit) as ctx:
                peers_mod._port("production.geek_ui_port", "8086")
        self.assertIn("invalid port", str(ctx.exception))

    def test_the_refusal_message_is_printable_under_any_locale(self):
        with self._with_port("\uff18\uff10"):
            with self.assertRaises(SystemExit) as ctx:
                peers_mod._port("production.geek_ui_port", "8086")
        # ascii() and not the raw value: this goes to a terminal whose codec
        # may be ascii, and the value being unprintable is the whole problem.
        str(ctx.exception).encode("ascii")

    def test_ordinary_and_out_of_range_ports_are_unchanged(self):
        with self._with_port("8086"):
            self.assertEqual(peers_mod._port("production.geek_ui_port", "8086"), 8086)
        for value in ("0", "65536", "99999"):
            with self.subTest(value=value), self._with_port(value):
                with self.assertRaises(SystemExit) as ctx:
                    peers_mod._port("production.geek_ui_port", "8086")
                self.assertIn("out of range", str(ctx.exception))

    def test_an_empty_value_falls_back_to_the_caller_default(self):
        # hubconf returns "" for a key that is present but blank.
        with self._with_port(""):
            self.assertEqual(peers_mod._port("production.geek_ui_port", "8086"), 8086)


class MdnsInstanceReportTests(EnvBase):
    """The instance name this payload attributes to the live hub.

    `get("production.mdns_instance")` was called with no default at all, and
    hubconf.get() honours a caller default only for an *absent* key — so both
    `production:` without the line and `mdns_instance:` written with no value
    put `"mdns_instance": ""` in this JSON. That reads as "the live CAP
    advertises no instance name", which is the one thing it cannot mean: it is
    the value lan/mdns_advertise.py production_instance() refuses to publish,
    and that reader falls back to the documented default. A report that
    disagrees with the gate is the same defect xh_prod_did / xh_prod_host and
    luci_shim's identity route were fixed for.
    """

    OFFLINE_ENV = ENV_OFFLINE

    def _with_instance(self, value):
        real = peers_mod.get

        def fake(dotted, default=None):
            # Only this key moves: the ports and the host stay whatever
            # hub.yaml says, so the payload under test is the real one.
            return value if dotted.endswith("mdns_instance") else real(dotted, default)

        return patch.object(peers_mod, "get", side_effect=fake)

    def test_a_blank_key_reports_the_documented_instance_not_nothing(self):
        for blank in ("", "   ", "\t"):
            with self.subTest(blank=blank), self._with_instance(blank):
                self.assertEqual(
                    peers(offline=True)["mdns_instance"], PRODUCTION_INSTANCE
                )

    def test_a_configured_instance_is_reported_verbatim(self):
        with self._with_instance("  other-hub  "):
            self.assertEqual(peers(offline=True)["mdns_instance"], "other-hub")

    def test_the_default_is_the_one_hub_yaml_and_the_advertiser_name(self):
        # The fallback is only right while it is the value hub.yaml documents
        # and lan/mdns_advertise.py DEFAULT_PRODUCTION_INSTANCE repeats.
        self.assertEqual(peers(offline=True)["mdns_instance"], PRODUCTION_INSTANCE)
        self.assertEqual(peers_mod.DEFAULT_MDNS_INSTANCE, PRODUCTION_INSTANCE)


class LocalPriorityReportTests(EnvBase):
    """The mesh priority this payload attributes to *this* box.

    priority_local was the literal "160.0.0" and `election` the literal
    "local stays backup if it ever joins (160 < 192)". Both are claims about
    hub.yaml local.priority, which lan/mdns_advertise.py txt_rdata() publishes
    as the `version=` value in the _miot-central TXT record. So
    `local.priority: 200.0.0` had this report say the local sidecar loses an
    election its own advertisement would win — the same report-versus-the-
    thing-it-describes split MdnsInstanceReportTests above covers for the
    neighbouring field.
    """

    OFFLINE_ENV = ENV_OFFLINE

    def _with_priority(self, value):
        real = peers_mod.get

        def fake(dotted, default=None):
            # Only this key moves, so the rest of the payload is the real one.
            return value if dotted == "local.priority" else real(dotted, default)

        return patch.object(peers_mod, "get", side_effect=fake)

    def test_the_checked_in_value_is_reported_and_still_loses(self):
        out = peers(offline=True)
        self.assertEqual(out["priority_local"], LOCAL_PRIORITY)
        self.assertEqual(out["priority_primary"], peers_mod.PRIMARY_PRIORITY)
        self.assertIn("stays backup", out["election"])

    def test_a_configured_priority_moves_the_report_and_the_verdict(self):
        with self._with_priority("200.0.0"):
            out = peers(offline=True)
        self.assertEqual(out["priority_local"], "200.0.0")
        # The old text said "local stays backup ... (160 < 192)" here.
        self.assertIn("outrank", out["election"])
        self.assertNotIn("stays backup", out["election"])

    def test_an_equal_priority_is_neither_backup_nor_a_winner(self):
        with self._with_priority(peers_mod.PRIMARY_PRIORITY):
            out = peers(offline=True)
        self.assertEqual(out["priority_local"], peers_mod.PRIMARY_PRIORITY)
        self.assertIn("ties", out["election"])

    def test_absent_or_blank_is_the_default_the_advertiser_falls_back_to(self):
        for blank in ("", "   ", "\t", None, 160):
            with self.subTest(value=blank), self._with_priority(blank):
                out = peers(offline=True)
                self.assertEqual(out["priority_local"], LOCAL_PRIORITY)
                self.assertIn("stays backup", out["election"])

    def test_a_value_that_is_not_a_priority_is_said_out_loud(self):
        # Not silently compared: int() would fold the fullwidth digits onto
        # 160 and the report would name a number nobody wrote.
        for bad in ("160.0.0 evil", "\uff11\uff16\uff10.0.0", "1.2.3.4.5", "abc", "-1"):
            with self.subTest(value=bad), self._with_priority(bad):
                out = peers(offline=True)
                self.assertEqual(out["priority_local"], bad.strip())
                self.assertIn("not a numeric priority", out["election"])
                self.assertNotIn("stays backup", out["election"])

    def test_the_report_stays_printable_and_bounded(self):
        # hub.yaml is hand-edited; lan/mdns_advertise.py _txt_value() clamps
        # the same string to 128 characters and drops control characters
        # before it reaches the wire, and this reader has to agree with it.
        with self._with_priority("1" * 5000):
            out = peers(offline=True)
        self.assertEqual(len(out["priority_local"]), peers_mod.MAX_PRIORITY_CHARS)
        out["election"].encode("ascii")
        with self._with_priority("160.0.0\nversion=192.0.0"):
            out = peers(offline=True)
        self.assertNotIn("\n", out["priority_local"])

    def test_the_line_enders_outside_the_c0_block_go_too(self):
        # \x00-\x1f\x7f is not the whole set. python ends a line at \x85,
        # \u2028 and \u2029 as well — str.splitlines() splits on all three —
        # and _local_priority() promises to answer with the same string
        # _txt_value() puts in the advertiser's TXT record, which strips
        # exactly that wider set. The rest of C1 goes with them.
        for sep in ("\x85", "\u2028", "\u2029", "\x80", "\x9f"):
            with self.subTest(sep=repr(sep)):
                with self._with_priority(f"160.0.0{sep}version=192.0.0"):
                    out = peers(offline=True)
                self.assertNotIn(sep, out["priority_local"])
                self.assertEqual(len(out["priority_local"].splitlines()), 1)

    def test_the_default_is_the_one_hub_yaml_and_the_advertiser_name(self):
        # The fallback is only right while it is the value hub.yaml carries
        # and lan/mdns_advertise.py DEFAULT_VERSION repeats.
        self.assertEqual(peers_mod.DEFAULT_LOCAL_PRIORITY, LOCAL_PRIORITY)
        self.assertEqual(_advertiser_default_version(), LOCAL_PRIORITY)


class RefusalExitCodeTests(EnvBase):
    """A hub.yaml value this CLI will not dial is exit 2, not exit 1.

    1 is documented as "a check failed", which is a verdict about the live
    hub. A run that refused production.host (or a port) opened no socket and
    has no verdict to give — and it reported one anyway, including under
    --offline, which the epilog documents as exiting 0 and as touching
    nothing. mesh/meshctl.py reads the same key for the same probe and has
    always made it a usage error.
    """

    OFFLINE_ENV = ENV_OFFLINE

    def _with_host(self, value: str):
        return patch.object(
            peers_mod,
            "get",
            lambda dotted, default=None: (
                value if dotted.endswith("production.host") else "8086"
            ),
        )

    def test_a_refused_config_host_is_exit_2_and_probes_nothing(self):
        for bad in ("192.168.1.202 evil", "1@evil.com", "127.0.0.1:8086", ""):
            with self.subTest(host=bad), self._with_host(bad):
                code, out, err = self.run_main([])
                self.assertEqual(code, 2)
                self.assertEqual(self.attempts, [])
                self.assertEqual(out, "")
                self.assertIn("bare hostname or IP", err)
                self.assertNotIn("Traceback", err)

    def test_offline_does_not_turn_a_refusal_into_a_failed_check(self):
        # --offline is "print the target and the policy"; the refusal is why
        # there is no target to print, and 1 would say a check had run.
        with self._with_host("192.168.1.202 evil"):
            code, _out, err = self.run_main(["--offline"])
        self.assertEqual(code, 2)
        self.assertEqual(self.attempts, [])
        self.assertIn("bare hostname or IP", err)

    def test_a_refused_config_port_is_exit_2_and_probes_nothing(self):
        for bad in ("99999", "\uff18\uff10", "0", "1@evil.com"):
            with self.subTest(port=bad):
                with patch.object(
                    peers_mod,
                    "get",
                    lambda dotted, default=None, _bad=bad: (
                        _bad if dotted.endswith("_port") else CONFIG_HOST
                    ),
                ):
                    code, out, err = self.run_main([])
                self.assertEqual(code, 2)
                self.assertEqual(self.attempts, [])
                self.assertEqual(out, "")
                self.assertNotIn("Traceback", err)

    def test_refused_carries_the_message_and_the_code(self):
        # SystemExit so an in-process caller still stops; str() is still the
        # message, so the refusals read the same as they always did.
        exc = peers_mod.Refused("not a bare hostname or IP: 'x y'")
        self.assertIsInstance(exc, SystemExit)
        self.assertEqual(exc.code, 2)
        self.assertEqual(str(exc), "not a bare hostname or IP: 'x y'")

    def test_a_check_that_ran_and_failed_is_still_exit_1(self):
        # The guard must not swallow the verdict it exists to keep honest.
        with patch.dict("os.environ", ENV_ONLINE, clear=False):
            code, out, _err = self.run_main(["--host", "127.0.0.1"])
        self.assertEqual(code, 1)
        self.assertIn('"checks"', out)


class ClosedPipeTests(EnvBase):
    """`xh peers | head -1` is an ordinary way to read this."""

    OFFLINE_ENV = ENV_OFFLINE

    def test_a_closed_stdout_is_not_an_ignored_exception(self):
        # shlex.quote, because the words are a path: a checkout under
        # "/Users/me/My Hub" (or any parenthesis, which /bin/sh reads as a
        # subshell) had the shell split the command instead of running it,
        # and both assertions below pass for a child that never started.
        env = dict(os.environ)
        env.update(XH_OFFLINE="1", PYTHONPATH=str(ROOT / "lib"))
        proc = subprocess.run(
            f"{shlex.quote(sys.executable)} "
            f"{shlex.quote(str(ROOT / 'scripts' / 'peers.py'))} --offline | head -1",
            shell=True,
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            timeout=60,
        )
        self.assertNotIn(b"Exception ignored", proc.stderr)
        self.assertNotIn(b"BrokenPipeError", proc.stderr)
        # Nothing at all on stderr: that covers the two strings above and also
        # the shell's own complaint when the command did not parse.
        self.assertEqual(proc.stderr, b"")
        self.assertEqual(proc.stdout, b"{\n")

    def test_the_whole_payload_still_reaches_an_open_stdout(self):
        env = dict(os.environ)
        env.update(XH_OFFLINE="1", PYTHONPATH=str(ROOT / "lib"))
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "peers.py"), "--offline"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertIs(payload["read_only"], True)
        self.assertEqual(payload["checks"], "skipped (offline)")


class NoWriteTests(EnvBase):
    OFFLINE_ENV = ENV_OFFLINE

    def test_a_run_writes_no_file_under_the_repo(self):
        before = sorted(p.name for p in ROOT.iterdir())
        self.run_main([])
        self.run_main(["--host", "127.0.0.1"])
        self.assertEqual(sorted(p.name for p in ROOT.iterdir()), before)


class HeadlessWarningTests(EnvBase):
    def test_headless_default_host_warns_but_still_probes(self):
        with patch.dict("os.environ", {"XH_ALLOW_DEFAULT_PEER": ""}, clear=False):
            with patch.object(sys, "stdin", io.StringIO()):
                code, out, err = self.run_main([])
        self.assertEqual(code, 1)
        self.assertIn("warning: no --host given", err)
        self.assertIn(CONFIG_HOST, err)
        self.assertIn('"checks"', out)
        self.assertNotIn("warning", out)

    def test_explicit_host_never_warns(self):
        with patch.dict("os.environ", {"XH_ALLOW_DEFAULT_PEER": ""}, clear=False):
            with patch.object(sys, "stdin", io.StringIO()):
                _code, _out, err = self.run_main(["--host", "127.0.0.1"])
        self.assertNotIn("warning", err)

    def _warning(self, config_value):
        """The headless warning, with hub.yaml's production.host as given.

        `config_value` is what hubconf.get() would answer: a string for a key
        that is set, and the caller's default for one that is absent -- which
        is the case this pair of tests is about.
        """
        def fake_get(dotted, default=None):
            if dotted == "production.host":
                return default if config_value is None else config_value
            return default

        with patch.object(peers_mod, "get", fake_get):
            with patch.dict("os.environ", {"XH_ALLOW_DEFAULT_PEER": ""},
                            clear=False):
                with patch.object(sys, "stdin", io.StringIO()):
                    _code, _out, err = self.run_main([])
        return err

    def test_the_warning_says_hub_yaml_when_hub_yaml_is_where_it_came_from(self):
        err = self._warning(CONFIG_HOST)
        self.assertIn("warning: no --host given", err)
        self.assertIn(f"production.host {CONFIG_HOST}", err)
        self.assertIn("as hub.yaml sets it", err)

    def test_the_warning_does_not_blame_hub_yaml_for_the_built_in_default(self):
        """An absent key was reported as "production.host ... from hub.yaml".

        The message exists to tell a headless caller which address is about to
        be dialled and where that came from, and for a hub.yaml with no
        production.host at all both halves were wrong: the file names no such
        key, and the address is peers.py's own DEFAULT_HOST -- the one address
        this project is careful never to reach by accident. Grepping hub.yaml
        for it, which is what the warning invites, found nothing.
        """
        err = self._warning(None)
        self.assertIn("warning: no --host given", err)
        self.assertIn(peers_mod.DEFAULT_HOST, err)
        self.assertIn("names no production.host", err)
        self.assertIn("built-in default", err)
        self.assertNotIn("as hub.yaml sets it", err)
        # Still the same three ways out, whichever case it is.
        for escape in ("--host", "XH_OFFLINE=1", "XH_ALLOW_DEFAULT_PEER=1"):
            self.assertIn(escape, err)

    def test_a_configured_host_is_not_read_as_absent(self):
        # The helper the wording turns on, on its own: a key that is set is
        # configured, and a blank one is not (and _config_host refuses it
        # before the warning can be reached).
        for value, configured in ((CONFIG_HOST, True), ("  1.2.3.4 ", True),
                                  ("", False), ("   ", False)):
            with self.subTest(value=value):
                with patch.object(peers_mod, "get",
                                  lambda d, default=None, _v=value: (
                                      _v if d == "production.host" else default)):
                    self.assertIs(peers_mod._host_is_configured(), configured)


class NoStdinTests(EnvBase):
    """A caller with no usable stdin is the headless caller, not a traceback.

    The warning branch asked `sys.stdin.isatty()`, which stdin cannot always
    answer: `xh peers 0<&-` (and any service manager or cron entry that closes
    the descriptor instead of pointing it at /dev/null) leaves sys.stdin as
    None, and a stream closed under the process raises ValueError. Both used to
    end this command in a traceback from the one branch written for callers
    that cannot see the command line — and before any probe, so the report the
    caller asked for was simply not produced.
    """

    class _Detached:
        def isatty(self):
            raise ValueError("I/O operation on closed file")

    class _NotAStream:
        pass

    def _stdins(self):
        return {"absent": None, "detached": self._Detached(),
                "not a stream": self._NotAStream()}

    def test_headless_helper_answers_for_every_unusable_stdin(self):
        for label, stream in self._stdins().items():
            with self.subTest(stdin=label):
                with patch.object(sys, "stdin", stream):
                    self.assertIs(peers_mod._headless(), True)

    def test_a_tty_is_still_interactive(self):
        class Tty:
            def isatty(self):
                return True

        with patch.object(sys, "stdin", Tty()):
            self.assertIs(peers_mod._headless(), False)

    def test_an_unusable_stdin_warns_and_still_reports(self):
        for label, stream in self._stdins().items():
            with self.subTest(stdin=label):
                with patch.dict("os.environ",
                                {"XH_ALLOW_DEFAULT_PEER": ""}, clear=False):
                    with patch.object(sys, "stdin", stream):
                        code, out, err = self.run_main([])
                self.assertEqual(code, 1)
                self.assertNotIn("Traceback", err)
                self.assertIn("warning: no --host given", err)
                self.assertIn('"checks"', out)

    def test_an_unusable_stdin_is_still_silent_when_pinned_offline(self):
        with patch.dict("os.environ",
                        {**ENV_OFFLINE, "XH_ALLOW_DEFAULT_PEER": ""},
                        clear=False):
            with patch.object(sys, "stdin", None):
                code, out, err = self.run_main([])
        self.assertEqual(code, 0)
        self.assertEqual(self.attempts, [])
        self.assertNotIn("warning", err)
        self.assertIn("skipped (offline)", out)

    def test_no_stdin_is_not_a_traceback_in_a_real_process(self):
        # The stand-ins above assume what the interpreter does with a closed
        # descriptor; this is the interpreter doing it, on the branch itself.
        # Both probes are replaced in the child, so the run that reaches the
        # warning opens no socket and addresses nothing.
        prog = (
            "import importlib.util, sys\n"
            f"spec = importlib.util.spec_from_file_location('p', {str(PEERS_PATH)!r})\n"
            "m = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(m)\n"
            "assert sys.stdin is None, sys.stdin\n"
            "m.probe_http = lambda url: 0\n"
            "m.probe_tcp = lambda host, port, timeout=1.5: False\n"
            "sys.exit(m.main([]))\n"
        )
        env = {**os.environ, "XH_ALLOW_DEFAULT_PEER": "",
               "XH_OFFLINE": "", "XH_PEERS_OFFLINE": ""}
        with open(os.devnull, "rb") as devnull:
            proc = subprocess.run(
                [sys.executable, "-c", prog],
                stdin=devnull, capture_output=True, text=True, env=env,
                # Closing fd 0 in the child is what leaves sys.stdin None.
                preexec_fn=lambda: os.close(0),
            )
        self.assertNotIn("Traceback", proc.stderr)
        self.assertIn("warning: no --host given", proc.stderr)
        self.assertIn('"read_only": true', proc.stdout)
        self.assertEqual(proc.returncode, 1, proc.stderr)


class HttpProbeShapeTests(unittest.TestCase):
    """The geek-UI check must stay a LAN read, whatever the peer answers.

    `safe_host` already stops argv and hub.yaml from naming someone else's
    server, but the probe used to be a bare urlopen: a 302 from whatever is
    listening on production.host:8086 would have been followed to any host,
    and an inherited http_proxy would have routed the read off-box. Either
    way the status reported as production.host's would have been another
    machine's. These lock the opener that fixed it.

    Pinned online for the whole class, the way ProbeBudgetTests is. Each case
    that probes was pinning itself and one was not, which under `XH_OFFLINE=1`
    asserted 0 == 302 and failed. Failing is the good outcome and it is not
    the one to design for: `probe_http` returns 0 when a switch is set, and 0
    is what most of these cases expect, so the same omission in a neighbour
    would have gone green while the opener it names was never called.
    """

    def setUp(self):
        env = patch.dict("os.environ", ENV_ONLINE, clear=False)
        env.start()
        self.addCleanup(env.stop)

    def test_opener_refuses_redirects(self):
        self.assertTrue(
            any(
                isinstance(h, peers_mod._NoRedirect)
                for h in peers_mod._LAN_OPENER.handlers
            )
        )
        self.assertIsNone(
            peers_mod._NoRedirect().redirect_request(
                None, None, 302, "Found", {}, "http://evil.example/"
            )
        )

    def test_a_redirect_is_reported_as_the_3xx_and_never_passes_checks_ok(self):
        # Online via setUp: this is the case that was reading the caller's
        # environment instead of the opener.
        exc = urllib.error.HTTPError("http://127.0.0.1:8086/", 302, "Found", {}, None)
        with patch.object(peers_mod._LAN_OPENER, "open", side_effect=exc):
            status = peers_mod.probe_http("http://127.0.0.1:8086/")
        self.assertEqual(status, 302)
        self.assertFalse(
            checks_ok({"checks": {"geek:8086": status, "mqtt:18883": True}})
        )

    def test_no_proxy_handler_can_route_the_probe_off_box(self):
        self.assertFalse(
            any(
                isinstance(h, urllib.request.ProxyHandler)
                for h in peers_mod._LAN_OPENER.handlers
            )
        )
        dialled = []

        def record(self):
            dialled.append((self.host, self.port))
            raise OSError("blocked by the test")

        env = {"http_proxy": "http://proxy.invalid:3128",
               "HTTP_PROXY": "http://proxy.invalid:3128",
               "ALL_PROXY": "http://proxy.invalid:3128"}
        # Not offline: this case is about where the connection goes.
        with patch.dict("os.environ", {**ENV_ONLINE, **env}, clear=False):
            with patch.object(http.client.HTTPConnection, "connect", record):
                self.assertEqual(peers_mod.probe_http("http://127.0.0.1:8086/"), 0)
        self.assertEqual(dialled, [("127.0.0.1", 8086)])

    def test_unreachable_and_malformed_urls_are_status_zero(self):
        with patch.dict("os.environ", ENV_ONLINE, clear=False):
            for exc in (
                urllib.error.URLError("unreachable"),
                TimeoutError("timed out"),
                OSError("no route"),
                ValueError("unknown url type"),
                # http.client.HTTPException is neither an OSError nor a
                # ValueError, so these three used to come out of probe_http
                # and end the whole report in a traceback. `xh peers` is what
                # you run when the hub is misbehaving, so "the geek port
                # answered with something that is not HTTP" is exactly the
                # case it has to survive rather than the case it dies on.
                http.client.BadStatusLine("SSH-2.0-OpenSSH_9.2p1"),
                http.client.LineTooLong("header line"),
                http.client.IncompleteRead(b"partial", 900),
            ):
                with self.subTest(exc=type(exc).__name__):
                    with patch.object(peers_mod._LAN_OPENER, "open", side_effect=exc):
                        self.assertEqual(
                            peers_mod.probe_http("http://127.0.0.1:8086/"), 0
                        )

    def test_a_real_non_http_listener_is_status_zero(self):
        """The mocks above assume what the stdlib raises; this checks it.

        An ephemeral loopback socket that answers with a banner instead of a
        status line — an ssh daemon, a captive portal, or whatever else holds
        production.host's lease today. Nothing here addresses production.host.
        """
        import socket
        import threading

        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        srv.settimeout(0.05)
        stop = threading.Event()

        def loop():
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except (TimeoutError, OSError):
                    continue
                try:
                    conn.recv(65536)
                    conn.sendall(b"SSH-2.0-OpenSSH_9.2p1\r\n")
                except OSError:
                    pass
                finally:
                    conn.close()

        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)
        self.addCleanup(srv.close)
        url = "http://127.0.0.1:%d/" % srv.getsockname()[1]
        with patch.dict("os.environ", ENV_ONLINE, clear=False):
            self.assertEqual(peers_mod.probe_http(url), 0)

    def test_a_response_without_a_status_is_zero_not_a_crash(self):
        class _NoStatus:
            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                return False

        with patch.dict("os.environ", ENV_ONLINE, clear=False):
            with patch.object(peers_mod._LAN_OPENER, "open", return_value=_NoStatus()):
                self.assertEqual(peers_mod.probe_http("http://127.0.0.1:8086/"), 0)


class ProbeBudgetTests(unittest.TestCase):
    """A check must cost the time it advertises, lookup and recvs included.

    `probe_tcp(timeout=1.5)` and `probe_http`'s 2s were socket timeouts, which
    bound one connect attempt and one recv rather than the check. Three waits
    escaped them, and `peers()` runs three checks, so each one landed up to
    three times per report — out of `xh peers`, `xh status` and role.sh's `gw`
    report, none of which have a flag that could have said otherwise.
    """

    def setUp(self):
        env = patch.dict("os.environ", ENV_ONLINE, clear=False)
        env.start()
        self.addCleanup(env.stop)

    def test_the_name_lookup_is_charged_to_the_budget_not_free(self):
        # getaddrinfo takes no timeout, so it cannot be interrupted — it is
        # charged. A production.host written as a name (a spelling _HOST_RE
        # accepts) pointed at a resolver that drops queries used to sit for
        # glibc's half a minute and then dial anyway.
        clock = [1000.0]
        connects: list = []

        def slow_lookup(host, port, *_a, **_kw):
            clock[0] += 30.0  # the resolver's schedule, not ours
            return [(peers_mod.socket.AF_INET, peers_mod.socket.SOCK_STREAM, 6,
                     "", (host, port))]

        def record(*_a, **_kw):
            connects.append(True)
            raise AssertionError("the budget was spent; nothing may be dialled")

        with patch.object(peers_mod.socket, "getaddrinfo", slow_lookup), \
                patch.object(peers_mod.socket, "socket", record):
            with self.assertRaises(TimeoutError):
                peers_mod._connect_bounded(
                    ("gw.invalid", 19553), 1.5,
                    deadline=clock[0] + 1.5, now=lambda: clock[0],
                )
        self.assertEqual(connects, [])

    def test_a_budget_already_spent_does_not_even_look_the_name_up(self):
        looked: list = []

        def lookup(*_a, **_kw):
            looked.append(True)
            return []

        with patch.object(peers_mod.socket, "getaddrinfo", lookup):
            with self.assertRaises(TimeoutError):
                peers_mod._connect_bounded(
                    ("gw.invalid", 19553), 1.5,
                    deadline=999.0, now=lambda: 1000.0,
                )
        self.assertEqual(looked, [])

    def test_several_addresses_share_one_budget_instead_of_each_getting_it(self):
        # create_connection() tried every address getaddrinfo returned with the
        # full timeout apiece, so a name with four addresses cost 4x the number
        # probe_tcp advertises. The deadline is what stops the second attempt.
        clock = [1000.0]
        armed: list = []

        def lookup(host, port, *_a, **_kw):
            return [
                (peers_mod.socket.AF_INET, peers_mod.socket.SOCK_STREAM, 6, "",
                 (f"203.0.113.{n}", port))
                for n in (1, 2, 3, 4)
            ]

        class _Sock:
            def __init__(self, *_a, **_k):
                pass

            def settimeout(self, value):
                armed.append(value)

            def connect(self, _address):
                clock[0] += 1.0  # a full attempt, spending the budget
                raise OSError("nothing listening")

            def close(self):
                pass

        with patch.object(peers_mod.socket, "getaddrinfo", lookup), \
                patch.object(peers_mod.socket, "socket", _Sock):
            with self.assertRaises(OSError):
                peers_mod._connect_bounded(
                    ("gw.invalid", 19553), 1.5,
                    deadline=clock[0] + 1.5, now=lambda: clock[0],
                )
        # Two attempts fit in 1.5s, not four, and the second was armed with
        # what was left (0.5s) rather than the full 1.5s again.
        self.assertEqual(armed, [1.5, 0.5])
        self.assertLessEqual(clock[0] - 1000.0, 2.0)

    def test_probe_tcp_reads_a_spent_budget_as_nothing_answered(self):
        # TimeoutError is an OSError, so the existing guard already covers it —
        # this locks that probe_tcp reports False rather than ending the report
        # in a traceback the way an uncaught lookup failure would.
        def spent(*_a, **_kw):
            raise TimeoutError("the name lookup spent the probe budget")

        with patch.object(peers_mod, "_connect_bounded", spent):
            self.assertFalse(peers_mod.probe_tcp("gw.invalid", 19553))

    def test_probe_tcp_dials_through_the_bounded_connect(self):
        # The bound is only worth anything if it is on the production path.
        seen: list = []

        def record(address, timeout, *_a, deadline=None, **_kw):
            seen.append((address, timeout, deadline is not None))
            raise OSError("tests must not reach the live LAN")

        with patch.object(peers_mod, "_connect_bounded", record):
            self.assertFalse(peers_mod.probe_tcp("127.0.0.1", 18883, timeout=1.5))
        self.assertEqual(seen, [(("127.0.0.1", 18883), 1.5, True)])

    def test_a_bracketed_literal_loses_its_brackets_before_the_lookup(self):
        seen: list = []

        def record(address, *_a, **_kw):
            seen.append(address)
            raise OSError("tests must not reach the live LAN")

        with patch.object(peers_mod, "_connect_bounded", record):
            self.assertFalse(peers_mod.probe_tcp("[::1]", 18883))
        self.assertEqual(seen, [("::1", 18883)])

    def test_the_http_opener_carries_the_deadline_handler(self):
        self.assertTrue(
            any(
                isinstance(h, peers_mod._DeadlineHTTPHandler)
                for h in peers_mod._LAN_OPENER.handlers
            )
        )

    def test_a_request_without_a_deadline_is_opened_the_stock_way(self):
        # An in-process caller that builds its own Request must keep working;
        # the handler only takes over when probe_http has attached a budget.
        handler = peers_mod._DeadlineHTTPHandler()
        seen: list = []

        def do_open(factory, req, **_kw):
            seen.append(factory)
            return "opened"

        with patch.object(handler, "do_open", do_open):
            self.assertEqual(
                handler.http_open(urllib.request.Request("http://127.0.0.1:8086/")),
                "opened",
            )
        self.assertEqual(seen, [http.client.HTTPConnection])

    def test_the_deadline_reader_gives_up_once_the_budget_is_spent(self):
        class _Raw:
            reads = 0

            def readinto(self, buf):
                type(self).reads += 1
                buf[0] = 0x78
                return 1

            def close(self):
                pass

        class _Sock:
            armed: list = []

            def settimeout(self, value):
                type(self).armed.append(value)

        clock = [1000.0]
        reader = peers_mod._DeadlineReader(
            _Sock(), _Raw(), 1000.5, lambda: clock[0]
        )
        buf = bytearray(1)
        self.assertEqual(reader.readinto(buf), 1)
        self.assertEqual(_Sock.armed, [0.5])
        clock[0] = 1001.0  # the peer trickled past the deadline
        with self.assertRaises(TimeoutError):
            reader.readinto(buf)
        self.assertEqual(_Raw.reads, 1)


class RealHttpBudgetTests(unittest.TestCase):
    """The same bound on probe_http, over a real loopback socket.

    No fake clock: an ephemeral 127.0.0.1 listener, so what is asserted is what
    the stdlib client actually does with a slow or a named peer. Nothing here
    addresses production.host.
    """

    def setUp(self):
        env = patch.dict("os.environ", ENV_ONLINE, clear=False)
        env.start()
        self.addCleanup(env.stop)

    def _peer(self, reply: bytes, per_byte: float, fast: int = 0) -> int:
        """A 127.0.0.1 listener sending `reply` a byte at a time past `fast`.

        Bounded by the reply it has to send, so a client that reads to the end
        (as probe_http did before this change) finishes rather than hanging the
        suite.
        """
        import socket as _socket
        import threading
        import time as _time

        srv = _socket.socket()
        srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        srv.settimeout(0.05)
        stop = threading.Event()

        def loop():
            while not stop.is_set():
                try:
                    conn, _peer = srv.accept()
                except (TimeoutError, OSError):
                    continue
                try:
                    conn.recv(65536)
                    if fast:
                        conn.sendall(reply[:fast])
                    for i in range(fast, len(reply)):
                        if stop.is_set():
                            break
                        conn.sendall(reply[i:i + 1])
                        _time.sleep(per_byte)
                except OSError:
                    pass
                finally:
                    conn.close()

        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 10)
        self.addCleanup(stop.set)
        self.addCleanup(srv.close)
        return srv.getsockname()[1]

    BODY = b'{"ok": true}'

    def _reply(self, status: bytes = b"200 OK") -> bytes:
        return (
            b"HTTP/1.1 " + status + b"\r\nContent-Type: application/json\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(self.BODY)
            + self.BODY
        )

    def test_trickled_headers_are_given_up_on_inside_the_budget(self):
        # The status line and the headers arrive before there is any body to
        # bound, and http.client reads them with the socket's timeout per recv:
        # a peer sending one byte just inside every timeout held probe_http for
        # as long as it cared to keep sending. See _DeadlineReader.
        import time as _time

        port = self._peer(self._reply(), 0.05)
        with patch.object(peers_mod, "HTTP_BUDGET", 0.5):
            started = _time.monotonic()
            status = peers_mod.probe_http(f"http://127.0.0.1:{port}/")
            elapsed = _time.monotonic() - started
        self.assertEqual(status, 0)
        self.assertLess(elapsed, 2.0, "the check outlived its whole budget")

    def test_an_ordinary_reply_still_arrives_through_the_bounded_reader(self):
        # The reader is on the production path, so the ordinary case has to run
        # through it: one prompt 200 off a real socket.
        reply = self._reply()
        port = self._peer(reply, 0.0, fast=len(reply))
        self.assertEqual(peers_mod.probe_http(f"http://127.0.0.1:{port}/"), 200)

    def test_a_host_named_rather_than_addressed_still_resolves(self):
        # _connect_bounded() does the lookup create_connection used to do, so
        # the ordinary name path has to keep working — including falling through
        # the addresses that do not answer, which "localhost" against a server
        # bound to 127.0.0.1 exercises whenever ::1 comes back first.
        reply = self._reply()
        port = self._peer(reply, 0.0, fast=len(reply))
        self.assertEqual(peers_mod.probe_http(f"http://localhost:{port}/"), 200)

    def test_a_named_host_still_reaches_the_tcp_check_too(self):
        reply = self._reply()
        port = self._peer(reply, 0.0, fast=len(reply))
        self.assertTrue(peers_mod.probe_tcp("localhost", port))

    def test_a_3xx_is_still_refused_through_the_deadline_handler(self):
        # The no-redirect handler and the deadline handler are both on the
        # opener now; the 3xx must still surface as itself rather than be
        # followed. checks_ok() reads anything but 200 as a failure.
        reply = (
            b"HTTP/1.1 302 Found\r\nLocation: http://evil.example/\r\n"
            b"Content-Length: 0\r\nConnection: close\r\n\r\n"
        )
        port = self._peer(reply, 0.0, fast=len(reply))
        status = peers_mod.probe_http(f"http://127.0.0.1:{port}/")
        self.assertEqual(status, 302)
        self.assertFalse(
            checks_ok({"checks": {"geek:%d" % port: status, "mqtt:18883": True}})
        )


class _BrokenSink:
    """A stderr whose every write fails, counting the attempts."""

    def __init__(self, exc=None):
        self.exc = exc or BrokenPipeError(32, "Broken pipe")
        self.writes = 0

    def write(self, _text):
        self.writes += 1
        raise self.exc

    def flush(self):
        raise self.exc

    def fileno(self):
        raise OSError("no fd here")


class ClosedSinkTests(EnvBase):
    """The headless warning is written before the probe, so it took the report.

    jsonout.emit() already answers a closed stdout -- `xh peers | head -1` and
    `xh peers | grep -q geek` are the readers it was added for. The notes on
    stderr were bare print()s, and `2>&1` puts both on the same pipe:

        print("warning: no --host given; ...", file=sys.stderr)   # raised
        out = peers(host=host, offline=offline)                   # never ran

    The warning exists for a headless caller -- a script, CI, cron -- which is
    exactly the caller whose two streams are merged into one log and whose reader
    may stop early. So the case the warning was written for is the case that lost
    the report, and returned 120: neither of the two statuses this CLI documents,
    nor the exit 2 a Refused carries.
    """

    def _hungup(self, argv, merge=True, env_extra=None):
        """Status with the sink(s) on a pipe whose read end is already gone."""
        env = dict(os.environ)
        env.update(env_extra or {})
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        try:
            proc = subprocess.run(
                [sys.executable, str(PEERS_PATH), *argv],
                stdout=write_fd,
                stderr=write_fd if merge else subprocess.DEVNULL,
                env=env, timeout=120,
            )
        finally:
            os.close(write_fd)
        return proc.returncode

    def test_the_report_survives_a_stderr_that_dies_on_the_warning(self):
        """In-process, because a closed pipe cannot show what was written to it.

        Asserted on peers() being reached, which is the thing the bug removed.
        The warning needs a headless caller with no --host and no
        XH_ALLOW_DEFAULT_PEER; nothing is dialled because EnvBase records every
        socket instead of opening one.
        """
        emitted = []
        sink = _BrokenSink()
        with patch.dict("os.environ", {"XH_ALLOW_DEFAULT_PEER": ""}, clear=False), \
             patch.object(peers_mod, "_stderr_lost", False), \
             patch.object(peers_mod, "_headless", return_value=True), \
             patch.object(peers_mod, "peers", return_value={"checks": "ok"}), \
             patch.object(peers_mod, "checks_ok", return_value=True), \
             patch.object(peers_mod.jsonout, "emit",
                          side_effect=lambda out, **kw: emitted.append(out) or 0), \
             patch.object(sys, "stderr", sink):
            code = peers_mod.main([])
        self.assertEqual(code, 0)
        self.assertEqual(len(emitted), 1, "the warning took the report")
        self.assertEqual(sink.writes, 1, "dropped, not retried")

    def test_a_refusal_keeps_its_exit_two_with_stderr_gone(self):
        """Refused carries 2 on purpose; it must not need a reader to keep it."""
        sink = _BrokenSink()
        with patch.object(peers_mod, "_stderr_lost", False), \
             patch.object(peers_mod, "_run",
                          side_effect=peers_mod.Refused("refusing to dial x")), \
             patch.object(sys, "stderr", sink):
            self.assertEqual(peers_mod.main([]), peers_mod.Refused.EXIT_CODE)

    def test_a_usage_error_keeps_its_exit_two_with_both_sinks_gone(self):
        for argv in (["--nope"], ["--host", ""], ["--host", "bad host"],
                     ["totally-bogus"]):
            with self.subTest(argv=argv):
                self.assertEqual(self._hungup(argv), 2)

    def test_help_answers_zero_on_a_closed_stdout(self):
        """`xh peers --help | head -1` was a bare argparse write, so it was 120."""
        for flag in ("-h", "--help"):
            with self.subTest(flag=flag):
                self.assertEqual(self._hungup([flag], merge=False), 0)

    def test_an_offline_run_keeps_its_zero_with_both_sinks_gone(self):
        self.assertEqual(self._hungup(["--offline"]), 0)
        self.assertEqual(self._hungup([], env_extra={"XH_OFFLINE": "1"}), 0)

    def test_the_warning_still_reaches_a_working_stderr(self):
        """The control: the guard must not cost the warning it protects."""
        err = io.StringIO()
        with patch.dict("os.environ", {"XH_ALLOW_DEFAULT_PEER": ""}, clear=False), \
             patch.object(peers_mod, "_stderr_lost", False), \
             patch.object(peers_mod, "_headless", return_value=True), \
             patch.object(peers_mod, "peers", return_value={"checks": "ok"}), \
             patch.object(peers_mod, "checks_ok", return_value=True), \
             patch.object(peers_mod.jsonout, "emit", return_value=0), \
             patch.object(sys, "stderr", err):
            self.assertEqual(peers_mod.main([]), 0)
        text = err.getvalue()
        self.assertIn("warning: no --host given", text)
        self.assertIn("XH_ALLOW_DEFAULT_PEER=1", text)
        # One line, ending in exactly one newline, as print() gave it.
        self.assertEqual(len(text.splitlines()), 1)
        self.assertTrue(text.endswith("to silence this warning.\n"))

    def test_a_usage_error_still_prints_all_three_lines(self):
        err = io.StringIO()
        with patch.object(peers_mod, "_stderr_lost", False), \
             patch.object(sys, "stderr", err):
            self.assertEqual(peers_mod.main(["--nope"]), 2)
        text = err.getvalue()
        self.assertIn("usage:", text)
        self.assertIn("error: unrecognized arguments", text)
        self.assertIn("--help", text)

    def test_this_module_still_answers_without_jsonout(self):
        """The import is optional, so the guards cannot depend on it.

        --help has to answer in an incomplete checkout, which is why _note() and
        _settle() are local copies here rather than lib/jsonout.py's. Driven with
        the import forced absent, and with stdout gone as well.
        """
        runner = (
            "import builtins, sys\n"
            "real = builtins.__import__\n"
            "def no_jsonout(name, *a, **k):\n"
            "    if name == 'jsonout':\n"
            "        raise ImportError('forced absent')\n"
            "    return real(name, *a, **k)\n"
            "builtins.__import__ = no_jsonout\n"
            "import importlib.util\n"
            f"spec = importlib.util.spec_from_file_location('peers', {str(PEERS_PATH)!r})\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            "assert mod.jsonout is None, 'the import was not forced absent'\n"
            "sys.exit(mod.cli(sys.argv[1:]))\n"
        )
        env = dict(os.environ)
        env.update(XH_OFFLINE="1")
        for argv, want in ((["--help"], 0), (["--nope"], 2), ([], 0)):
            with self.subTest(argv=argv):
                read_fd, write_fd = os.pipe()
                os.close(read_fd)
                try:
                    proc = subprocess.run(
                        [sys.executable, "-c", runner, *argv],
                        stdout=write_fd, stderr=write_fd, env=env, timeout=120,
                    )
                finally:
                    os.close(write_fd)
                self.assertEqual(proc.returncode, want, argv)


class NoSinkTests(EnvBase):
    """A pipe with no reader is not the only broken sink; a *missing* one is.

    ClosedSinkTests above hands the child a pipe whose read end is gone, so the
    guards see BrokenPipeError. A stream whose fd was closed *before* exec is
    not a closed file: sys.stdout and sys.stderr are None, every call on them
    is an AttributeError, and that is in none of the clauses those guards carry.
    Measured:

        python3 scripts/peers.py --offline >&-  ->  exit 1 with a traceback out
            of _settle() in the finally. 1 is this CLI's "a check failed", so a
            run that opened no socket answered with a verdict about the live
            CAP;
        python3 scripts/peers.py --nope 2>&-    ->  exit 2, correct, with the
            usage block on *stdout*: argparse's error() opens with
            print_usage(_sys.stderr), and print_usage substitutes stdout for a
            `file` of None.

    `>&-`/`2>&-` and not a redirect to /dev/null: this state cannot be reached
    from inside the interpreter (`os.close(1)` leaves a TextIOWrapper on a bad
    fd, which fails EBADF and is caught), so only a shell closing the
    descriptor across the exec produces it.
    """

    def _no_sink(self, argv, close="1", env_extra=None):
        env = dict(os.environ)
        env.update(env_extra or {})
        command = " ".join(
            shlex.quote(word)
            for word in (sys.executable, str(PEERS_PATH), *argv)
        )
        redirect = ">&-" if close == "1" else "2>&-"
        return subprocess.run(
            ["sh", "-c", f"exec {command} {redirect}"],
            env=env, capture_output=True, text=True, timeout=120,
        )

    def test_the_shell_really_hands_the_child_a_none_stream(self):
        """The control for _no_sink(): without this the cases below prove nothing."""
        for redirect, reader, want in ((">&-", "sys.stdout", "None"),
                                       ("2>&-", "sys.stderr", "None")):
            with self.subTest(redirect=redirect):
                other = "sys.stderr" if reader == "sys.stdout" else "sys.stdout"
                proc = subprocess.run(
                    ["sh", "-c", f'exec "$1" -c "$2" {redirect}', "sh",
                     sys.executable,
                     f"import sys; {other}.write(repr({reader}))"],
                    capture_output=True, text=True, timeout=60,
                )
                self.assertEqual((proc.stdout + proc.stderr), want)

    def test_an_offline_run_keeps_its_zero_with_no_stdout(self):
        for argv, env_extra in ((["--offline"], None), ([], {"XH_OFFLINE": "1"})):
            with self.subTest(argv=argv):
                proc = self._no_sink(argv, env_extra=env_extra)
                self.assertNotIn("Traceback", proc.stderr)
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_an_offline_run_keeps_its_zero_with_no_stderr(self):
        proc = self._no_sink(["--offline"], close="2")
        self.assertEqual(proc.returncode, 0)
        self.assertIn('"checks": "skipped (offline)"', proc.stdout)

    def test_help_answers_zero_with_no_stdout(self):
        for flag in ("-h", "--help"):
            with self.subTest(flag=flag):
                proc = self._no_sink([flag])
                self.assertNotIn("Traceback", proc.stderr)
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_a_usage_error_keeps_its_exit_two_with_no_stderr(self):
        for argv in (["--nope"], ["--host", ""], ["--host", "bad host"],
                     ["totally-bogus"]):
            with self.subTest(argv=argv):
                proc = self._no_sink(argv, close="2")
                self.assertEqual(proc.returncode, 2, proc.stdout)

    def test_the_usage_block_never_falls_back_to_stdout(self):
        """stdout carries the report; a usage block there is not a report."""
        for argv in (["--nope"], ["--host", "bad host"]):
            with self.subTest(argv=argv):
                proc = self._no_sink(argv, close="2")
                self.assertEqual(proc.stdout, "")

    def test_a_usage_error_still_prints_all_three_lines_on_a_real_stderr(self):
        """The control: removing argparse's substitution must not lose the usage."""
        proc = subprocess.run(
            [sys.executable, str(PEERS_PATH), "--nope"],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertIn("usage: xh peers", proc.stderr)
        self.assertIn("error: unrecognized arguments", proc.stderr)
        self.assertIn("--help", proc.stderr)

    def test_settle_survives_either_sink_being_none(self):
        for out, err in ((None, io.StringIO()),
                         (io.StringIO(), None),
                         (None, None)):
            with self.subTest(out=out is None, err=err is None):
                with patch.object(peers_mod, "_stderr_lost", False), \
                     patch.object(sys, "stdout", out), \
                     patch.object(sys, "stderr", err):
                    peers_mod._settle()      # must not raise

    def test_a_note_on_a_none_stderr_is_dropped_and_latched(self):
        out = io.StringIO()
        with patch.object(peers_mod, "_stderr_lost", False), \
             patch.object(sys, "stdout", out), patch.object(sys, "stderr", None):
            peers_mod._note("warning: no --host given\n")
            self.assertTrue(peers_mod._stderr_lost)
        self.assertEqual(out.getvalue(), "")


class HttpDeadlineReuseTests(unittest.TestCase):
    def test_reuses_http_deadline_helpers(self):
        from net import http_deadline

        self.assertIs(peers_mod._NoRedirect, http_deadline.NoRedirectHandler)
        self.assertIs(peers_mod._DeadlineReader, http_deadline.DeadlineReader)
        self.assertIs(peers_mod._DeadlineResponse, http_deadline.DeadlineResponse)

    def test_help_and_usage_work_without_http_deadline(self):
        runner = (
            "import builtins, sys\n"
            "real = builtins.__import__\n"
            "def no_deadline(name, *a, **k):\n"
            "    if name == 'net.http_deadline' or name.endswith('http_deadline'):\n"
            "        raise ImportError('forced absent')\n"
            "    return real(name, *a, **k)\n"
            "builtins.__import__ = no_deadline\n"
            "import importlib.util\n"
            f"spec = importlib.util.spec_from_file_location('peers', {str(PEERS_PATH)!r})\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            "assert mod._NoRedirect is None and mod._LAN_OPENER is None\n"
            "sys.exit(mod.cli(sys.argv[1:]))\n"
        )
        for argv, want in ((["--help"], 0), (["--nope"], 2)):
            with self.subTest(argv=argv):
                proc = subprocess.run(
                    [sys.executable, "-c", runner, *argv],
                    capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(proc.returncode, want, proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)


if __name__ == "__main__":
    unittest.main()
