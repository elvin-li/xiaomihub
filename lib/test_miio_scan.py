import argparse
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "lib") not in sys.path:
    sys.path.insert(0, str(REPO / "lib"))

import jsonout  # noqa: E402

# The offline floor is read from the environment; a caller that already set it
# would otherwise decide these tests' outcome.
_CLEAN_ENV = {name: "" for name in ("XH_OFFLINE", "XH_MIIO_DISCOVER_OFFLINE")}


def _load_scan():
    spec = importlib.util.spec_from_file_location(
        "miio_scan_under_test", REPO / "lan" / "miio_scan.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(mod, argv):
    """main(argv) with the streams captured: (rc, parsed stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = mod.main(argv)
    return rc, json.loads(out.getvalue()), err.getvalue()


class ScanArgTypeTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_scan()

    def test_port_type_valid(self):
        self.assertEqual(self.mod._port("54321"), 54321)

    def test_port_type_out_of_range(self):
        for bad in ("0", "65536", "-5"):
            with self.assertRaises(argparse.ArgumentTypeError):
                self.mod._port(bad)

    def test_port_type_refuses_the_spellings_int_folds(self):
        """--port went straight to int(), which is not the port grammar.

        int() takes a leading "+", PEP 515 underscores and non-ascii decimal
        digits, so `--port ８０` broadcast a miio hello to port 80: not the
        port that was typed, and not one this tool has any business on.
        lan/miio_lan.py _port() refuses the same fold on the other side of the
        socket. The long run is the length half — python refuses to convert a
        digit string past sys.int_info.str_digits_check_threshold.
        """
        for bad in ("+54321", "54_321", "\uff18\uff10",
                    "\uff15\uff14\uff13\uff12\uff11", "9" * 5000):
            with self.subTest(bad=bad):
                with self.assertRaises(argparse.ArgumentTypeError):
                    self.mod._port(bad)

    def test_folded_port_argv_never_reaches_a_socket(self):
        with self.assertRaises(SystemExit) as ctx:
            self.mod.main(["--port", "\uff18\uff10"])
        self.assertEqual(ctx.exception.code, 2)

    def test_timeout_type_rejects_negative(self):
        self.assertEqual(self.mod._timeout("2.5"), 2.5)
        self.assertEqual(self.mod._timeout("0"), 0.0)
        with self.assertRaises(argparse.ArgumentTypeError):
            self.mod._timeout("-1")

    def test_timeout_type_refuses_the_spellings_float_admits(self):
        """--timeout went straight to float(), which is not the grammar.

        float() reads "inf", "nan" and any literal that overflows to one of
        them, and `val < 0` is false for all three, so all three were taken as
        timeouts. Each broke a different half of the command: the value is
        echoed back as `timeout_s`, and json.dumps spells a non-finite float
        `Infinity`/`NaN`, which is not JSON out of a command that promises a
        JSON document; and with the master gate open the same value reaches
        socket.settimeout() in miio_discover._collect, which raises
        OverflowError for inf and ValueError for NaN — neither an OSError nor
        a TimeoutError, so it left discover() as a traceback.
        """
        for bad in ("inf", "-inf", "Infinity", "nan", "NaN", "1e400", "-1e400"):
            with self.subTest(bad=bad):
                with self.assertRaises(argparse.ArgumentTypeError):
                    self.mod._timeout(bad)

    def test_timeout_type_is_bounded_above(self):
        # The scan holds one UDP socket for the whole timeout, so the ceiling
        # is part of the grammar rather than a clamp: the value was typed.
        self.assertEqual(self.mod._timeout(str(self.mod.MAX_TIMEOUT_S)),
                         self.mod.MAX_TIMEOUT_S)
        for bad in (self.mod.MAX_TIMEOUT_S + 0.5, 86400):
            with self.subTest(bad=bad):
                with self.assertRaises(argparse.ArgumentTypeError):
                    self.mod._timeout(str(bad))

    def test_non_finite_timeout_argv_is_a_usage_error(self):
        # argparse turns the ArgumentTypeError into SystemExit(2), before
        # wire_status() is consulted and before any socket could open.
        for bad in ("inf", "nan", "1e400"):
            with self.subTest(bad=bad):
                with self.assertRaises(SystemExit) as ctx:
                    self.mod.main(["--timeout", bad])
                self.assertEqual(ctx.exception.code, 2)

    def test_bad_port_argv_exits_with_argparse_error(self):
        # argparse converts an ArgumentTypeError into SystemExit(2).
        with self.assertRaises(SystemExit) as ctx:
            self.mod.main(["--port", "99999"])
        self.assertEqual(ctx.exception.code, 2)


class ScanTargetTypeTests(unittest.TestCase):
    """--target ends up in sendto(); a non-ASCII label raises UnicodeError
    there, which discover() does not catch."""

    def setUp(self):
        self.mod = _load_scan()

    def test_accepts_literals_and_names(self):
        self.assertEqual(self.mod._target("192.168.1.202"), "192.168.1.202")
        self.assertEqual(self.mod._target(" 127.0.0.1 "), "127.0.0.1")
        self.assertEqual(self.mod._target("gw.local"), "gw.local")
        self.assertEqual(self.mod._target("[fd00::1]"), "fd00::1")

    def test_rejects_anything_that_is_not_a_host(self):
        for bad in ("", "  ", "192.168.1.202:54321", "192.168.001.202/24",
                    "a b", "gw\u00ff", "gw\nname", "x" * 254):
            with self.subTest(bad=bad):
                with self.assertRaises(argparse.ArgumentTypeError):
                    self.mod._target(bad)

    def test_bad_target_argv_is_a_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            self.mod.main(["--target", "gw name"])
        self.assertEqual(ctx.exception.code, 2)

    def test_too_many_targets_is_a_usage_error_before_any_socket(self):
        # --timeout bounds the phase that collects replies; nothing bounded
        # the one before it, and every target is another hello sent from the
        # same thread.
        self.mod.discover = lambda **_kw: (_ for _ in ()).throw(
            AssertionError("no hello may go on the wire")
        )
        argv = []
        for i in range(self.mod.MAX_TARGETS + 1):
            argv += ["--target", f"192.168.1.{i + 1}"]
        with self.assertRaises(SystemExit) as ctx:
            self.mod.main(argv)
        self.assertEqual(ctx.exception.code, 2)

    def test_repeated_targets_are_sent_to_once(self):
        seen = {}

        def fake_discover(*, targets, **_kw):
            seen["targets"] = list(targets)
            return []

        self.mod.discover = fake_discover
        with patch.object(self.mod, "wire_status", return_value=("scan", "")):
            with patch("sys.stdout"), patch("sys.stderr"):
                self.mod.main(["--target", "192.168.1.7", "--target", "192.168.1.7",
                               "--target", "192.168.1.8"])
        self.assertEqual(seen["targets"].count("192.168.1.7"), 1)
        self.assertEqual(len(seen["targets"]), len(set(seen["targets"])))


class ScanWireStatusTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_scan()
        self.mod.discover = self._never_scan
        env = patch.dict("os.environ", _CLEAN_ENV)
        env.start()
        self.addCleanup(env.stop)
        # Closed-gate fixture so the refused/timeout path stays off the
        # wire. Checked-in hub.yaml now has lan_plane.enabled true.
        gate = patch.object(self.mod.lanplane, "enabled", return_value=False)
        gate.start()
        self.addCleanup(gate.stop)

    @staticmethod
    def _never_scan(**_kwargs):
        raise AssertionError("no hello may go on the wire")

    def test_closed_master_gate_is_a_refusal(self):
        mode, why = self.mod.wire_status()
        self.assertEqual(mode, "refused")
        self.assertIn("lan_plane.enabled is false", why)

    def test_offline_env_is_honoured_not_refused(self):
        for var in ("XH_OFFLINE", "XH_MIIO_DISCOVER_OFFLINE"):
            with self.subTest(var=var), patch.dict("os.environ", {var: "1"}):
                mode, why = self.mod.wire_status()
                self.assertEqual(mode, "offline")
                self.assertIn(var, why)

    def test_refused_scan_prints_json_and_exits_three(self):
        rc, payload, err = _run(self.mod, [])
        self.assertEqual(rc, self.mod.GATE_EXIT)
        self.assertFalse(payload["ok"])
        self.assertTrue(payload["offline"])
        self.assertEqual(payload["count"], 0)
        self.assertEqual(payload["devices"], [])
        self.assertIn("lan_plane.enabled is false", payload["reason"])
        self.assertIn("not scanning", err)

    def test_every_accepted_timeout_survives_the_json_round_trip(self):
        # timeout_s is echoed back into the payload, and _run parses stdout:
        # `Infinity` or `NaN` there would not survive json.loads. This is the
        # gate-closed path (pinned in setUp).
        for good in ("0", "2", "2.5", str(self.mod.MAX_TIMEOUT_S)):
            with self.subTest(good=good):
                rc, payload, _err = _run(self.mod, ["--timeout", good])
                self.assertEqual(rc, self.mod.GATE_EXIT)
                self.assertEqual(payload["timeout_s"], float(good))

    def test_offline_scan_is_a_success_with_an_empty_payload(self):
        with patch.dict("os.environ", {"XH_OFFLINE": "1"}):
            rc, payload, err = _run(self.mod, ["--timeout", "0.5"])
        self.assertEqual(rc, 0)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["offline"])
        self.assertEqual(payload["count"], 0)
        self.assertIn("XH_OFFLINE", payload["reason"])
        self.assertIn("not scanning", err)

    def test_open_gate_scans_and_reports_devices(self):
        found = [{"ip": "192.168.1.202", "port": 54321, "did": "100000001",
                  "stamp": 12, "token_present": False}]
        seen = {}

        def fake_discover(**kwargs):
            seen.update(kwargs)
            return list(found)

        self.mod.discover = fake_discover
        self.mod.enrich = lambda devices, _inv: devices
        self.mod.lanplane = _OpenGate()
        rc, payload, err = _run(self.mod, ["--target", "192.168.1.9"])
        self.assertEqual(rc, 0)
        self.assertTrue(payload["ok"])
        self.assertFalse(payload["offline"])
        self.assertNotIn("reason", payload)
        self.assertEqual(payload["devices"], found)
        self.assertIn("192.168.1.9", seen["targets"])
        self.assertIn("did=100000001", err)

    def test_a_refused_production_host_is_said_out_loud(self):
        # Without the note the run looks like an ordinary scan that happened
        # to find nothing at production.host. stderr, not the payload: stdout
        # is a JSON document with a fixed shape.
        seen = {}

        def fake_discover(**kwargs):
            seen.update(kwargs)
            return []

        self.mod.discover = fake_discover
        self.mod.enrich = lambda devices, _inv: devices
        self.mod.lanplane = _OpenGate()
        with patch("hubconf.get", return_value="\u3002192.168.1.202"):
            rc, payload, err = _run(self.mod, [])
        self.assertEqual(rc, 0)
        self.assertTrue(payload["ok"])
        self.assertIn("not probing production.host", err)
        self.assertEqual(seen["targets"], ["127.0.0.1"])


class ScanTimeoutBudgetTests(unittest.TestCase):
    """--timeout is the whole scan, and a --target may be a name.

    The flag bounded the phase that collects replies. The phase before it
    resolved each destination inside sendto(), on the resolver's schedule
    rather than this command's — glibc gives a nameserver 5s, twice over, per
    resolv.conf entry — so `xh lan scan --timeout 2 --target gw.local`
    against a DNS server that drops queries ran for half a minute with
    nothing bounding it. miio_discover.resolve() is where the fix lives; this
    is the CLI's half of it, that the number typed here is the number the
    whole scan gets.

    Offline throughout: discover() is not called at all, only inspected.
    """

    def setUp(self):
        self.mod = _load_scan()
        self.mod.lanplane = _OpenGate()
        env = patch.dict("os.environ", _CLEAN_ENV)
        env.start()
        self.addCleanup(env.stop)

    def test_the_timeout_typed_is_the_budget_discover_is_given(self):
        seen = {}

        def fake_discover(**kwargs):
            seen.update(kwargs)
            return []

        self.mod.discover = fake_discover
        rc, payload, _err = _run(self.mod, ["--timeout", "2.5"])
        self.assertEqual(rc, 0)
        self.assertEqual(payload["timeout_s"], 2.5)
        self.assertEqual(seen["timeout"], 2.5)

    def test_a_name_target_is_passed_on_as_a_name_for_the_budget_to_cover(self):
        # The CLI must not resolve it itself: the lookup belongs inside the
        # deadline discover() starts, next to the sendto() it feeds.
        seen = {}

        def fake_discover(**kwargs):
            seen.update(kwargs)
            return []

        self.mod.discover = fake_discover
        with patch("socket.getaddrinfo",
                   side_effect=AssertionError("the CLI resolved a target")):
            rc, _payload, _err = _run(self.mod, ["--target", "gw.local"])
        self.assertEqual(rc, 0)
        self.assertIn("gw.local", seen["targets"])

    def test_a_target_that_did_not_resolve_is_said_out_loud(self):
        # The third way a destination drops out of a scan, and the only one
        # that had no line: a refused --target is a usage error and a refused
        # production.host already prints one. Without it `--target gw.local`
        # against a name that does not resolve is a scan that looks like it
        # found nothing there.
        def fake_discover(*, on_drop, **_kw):
            on_drop("gw.local", "lookup failed: [Errno -2] Name or service "
                                "not known")
            return []

        self.mod.discover = fake_discover
        rc, payload, err = _run(self.mod, ["--target", "gw.local"])
        self.assertEqual(rc, 0)
        self.assertEqual(payload["count"], 0)
        self.assertIn("not probing gw.local", err)
        self.assertIn("lookup failed", err)

    def test_the_cli_ceiling_and_the_module_clamp_are_the_same_number(self):
        # This CLI refuses a longer --timeout than miio_discover would clamp
        # to, and the two are declared apart. A scan that was accepted here
        # and silently shortened there would hold its socket for a length
        # nobody asked for.
        self.assertEqual(self.mod.MAX_TIMEOUT_S,
                         self.mod.discover.__globals__["MAX_TIMEOUT_S"])


class ScanLuciBudgetTests(unittest.TestCase):
    """--luci is one HTTP GET per reply, and --timeout does not bound it.

    The GETs run one at a time on this thread after the UDP phase is over.
    miio_discover caps a scan at 512 devices and gives each lookup a 1s
    default, so a segment that answers in numbers stretched `--timeout 2`
    into minutes of requests against hosts the scan had just learned about.
    Offline throughout: the clock is injected and the lookup is a stand-in.
    """

    def setUp(self):
        self.mod = _load_scan()
        # The env is pinned here for the same reason the rest of this file
        # pins it: test_main_says_out_loud_what_it_did_not_look_up() drives
        # main() through the scan branch, and XH_OFFLINE=1 in the caller's
        # environment takes that branch away — so the one test in this class
        # that is about the whole command failed under
        # `XH_OFFLINE=1 sh scripts/test.sh`, which is a run this suite is
        # supposed to answer identically.
        env = patch.dict("os.environ", _CLEAN_ENV)
        env.start()
        self.addCleanup(env.stop)

    def _clock(self, step: float):
        """A monotonic stand-in that advances `step` seconds per lookup."""
        state = {"t": 0.0}

        def now():
            return state["t"]

        def tick():
            state["t"] += step

        return now, tick

    def test_a_slow_segment_cannot_outlast_the_budget(self):
        now, tick = self._clock(self.mod.LUCI_BUDGET_S / 4)
        asked = []

        def fake_lookup(ip, timeout=1.0):
            asked.append(ip)
            tick()
            return {"hardware": "RD08"}

        self.mod.luci_init_info = fake_lookup
        devices = [{"ip": f"192.168.1.{i + 1}"} for i in range(20)]
        skipped = self.mod._enrich_luci(devices, now=now)
        self.assertEqual(len(asked), 4)
        self.assertEqual(skipped, 16)

    def test_a_skipped_device_has_no_luci_key_rather_than_a_null(self):
        # null is already what a host that answered nothing gets, and "we
        # did not ask" is a different fact.
        now, tick = self._clock(self.mod.LUCI_BUDGET_S)

        def fake_lookup(ip, timeout=1.0):
            tick()
            return None

        self.mod.luci_init_info = fake_lookup
        devices = [{"ip": "192.168.1.1"}, {"ip": "192.168.1.2"}]
        self.assertEqual(self.mod._enrich_luci(devices, now=now), 1)
        self.assertIn("luci", devices[0])
        self.assertIsNone(devices[0]["luci"])
        self.assertNotIn("luci", devices[1])

    def test_the_last_lookup_cannot_overrun_the_budget(self):
        now, tick = self._clock(self.mod.LUCI_BUDGET_S - 0.25)
        budgets = []

        def fake_lookup(ip, timeout=1.0):
            budgets.append(timeout)
            tick()
            return None

        self.mod.luci_init_info = fake_lookup
        self.mod._enrich_luci([{"ip": "192.168.1.1"}, {"ip": "192.168.1.2"}], now=now)
        self.assertEqual(budgets[0], self.mod.LUCI_TIMEOUT_S)
        self.assertAlmostEqual(budgets[1], 0.25)

    def test_a_small_scan_still_gets_every_lookup(self):
        now, _tick = self._clock(0.0)
        self.mod.luci_init_info = lambda ip, timeout=1.0: {"ip": ip}
        devices = [{"ip": "192.168.1.1"}, {"ip": "192.168.1.2"}]
        self.assertEqual(self.mod._enrich_luci(devices, now=now), 0)
        self.assertEqual([d["luci"]["ip"] for d in devices],
                         ["192.168.1.1", "192.168.1.2"])

    def test_main_says_out_loud_what_it_did_not_look_up(self):
        # Without the line the rows just quietly lack a key.
        self.mod.discover = lambda **_kw: [{"ip": "192.168.1.1"}, {"ip": "192.168.1.2"}]
        self.mod.enrich = lambda devices, _inv: devices
        self.mod.lanplane = _OpenGate()
        self.mod._enrich_luci = lambda devices, **_kw: 2
        rc, payload, err = _run(self.mod, ["--luci"])
        self.assertEqual(rc, 0)
        self.assertEqual(payload["count"], 2)
        self.assertIn("budget", err)
        self.assertIn("2 of 2", err)


class ScanEmitTests(unittest.TestCase):
    """`xh lan discover | head -1` closes the pipe; that is not a traceback."""

    class BrokenStdout:
        def write(self, *_args):
            raise BrokenPipeError(32, "Broken pipe")

        def flush(self):
            raise BrokenPipeError(32, "Broken pipe")

        def fileno(self):
            raise OSError("no fd here")

    def setUp(self):
        self.mod = _load_scan()

    def test_broken_pipe_is_reported_not_raised(self):
        with patch("sys.stdout", self.BrokenStdout()):
            rc = self.mod._emit({"ok": True})
        self.assertEqual(rc, 1)


class ScanSinkStatusTests(unittest.TestCase):
    """The exit table has three codes. A sink that has gone answered with 120.

    _emit() has gone through jsonout since this module was written, and every
    line on the *other* sink was a bare `sys.stderr.write()` with a
    `sys.stderr.flush()` after the device rows. Three statuses, one for each
    documented code, measured on the tree before the fix with both sinks on a
    pipe whose reader is already gone:

        miio_scan.py --help   ->  120, documented 0
        miio_scan.py          ->  120, documented 3
        miio_scan.py --nope   ->  120, documented 2

    120 is CPython's status for a failed flush at interpreter shutdown, and it
    replaces the status rather than adding to it. The middle one is the one that
    costs something: exit 3 is how scripts/lan.sh and scripts/status.sh learn
    the master gate is closed, and `xh lan discover | head -1` is an ordinary
    way to read a JSON document.

    Run as subprocesses because that is the only place these two failures exist.
    A closed *pipe* needs a real fd whose reader is gone, and a sink of None
    needs its fd closed before exec -- `os.close(1)` from inside the interpreter
    leaves sys.stdout a TextIOWrapper over a bad fd, which is an OSError every
    guard here already caught, not the AttributeError that got through.
    """

    #: The whole table this file's docstring publishes. 120 is not in it.
    DOCUMENTED = (0, 2, 3)

    SCAN = REPO / "lan" / "miio_scan.py"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        (Path(self._tmp.name) / "hub.yaml").write_text(
            "lan_plane:\n  enabled: false\nproduction:\n  host: 192.168.1.202\n",
            encoding="utf-8",
        )

    def _env(self):
        env = dict(os.environ)
        # Closed-gate fixture so a bare run is the refusal regardless of the
        # checked-in hub.yaml operational profile, and nothing touches the LAN.
        # The offline switches are cleared for the same reason _CLEAN_ENV
        # exists: offline is exit 0 and would hide the gate's 3.
        env.update(
            XIAOMIHUB_ROOT=self._tmp.name,
            XIAOMIHUB_LIB=str(REPO / "lib"),
            XH_OFFLINE="",
            XH_MIIO_DISCOVER_OFFLINE="",
        )
        return env

    def _codes(self, argv):
        """(status behind a closed pipe, status with fd 2 closed before exec)."""
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        try:
            piped = subprocess.run(
                [sys.executable, str(self.SCAN), *argv],
                stdout=write_fd, stderr=write_fd, env=self._env(), timeout=120,
            ).returncode
        finally:
            os.close(write_fd)
        no_stderr = subprocess.run(
            ["sh", "-c", 'exec "$@" 2>&-', "sh", sys.executable, str(self.SCAN), *argv],
            stdout=subprocess.PIPE, env=self._env(), timeout=120,
        )
        return piped, no_stderr

    def test_every_documented_status_survives_a_merged_closed_pipe(self):
        for argv, want in ((["--help"], 0), ([], 3), (["--nope"], 2)):
            with self.subTest(argv=argv):
                piped, _ = self._codes(argv)
                self.assertIn(piped, self.DOCUMENTED,
                              f"{argv}: {piped} is not in the exit table")
                self.assertEqual(piped, want, argv)

    def test_the_gate_refusal_keeps_its_three_with_stderr_closed(self):
        """`not scanning: ...` was the write that lost the status behind it.

        A stderr of None is an AttributeError, which is in none of the
        BrokenPipeError/OSError/ValueError clauses this module carried, so the
        one status that says "the gate refused this, nothing was sent" was
        replaced by exit 1 -- a code this CLI does not document at all.
        """
        _, proc = self._codes([])
        self.assertEqual(proc.returncode, 3)
        # The document is still the point of the command, and it is unharmed.
        payload = json.loads(proc.stdout.decode())
        self.assertEqual(payload["count"], 0)
        self.assertFalse(payload["ok"])
        self.assertIn("lan_plane.enabled is false", payload["reason"])

    def test_a_usage_error_does_not_print_usage_on_the_json_sink(self):
        """argparse substitutes stdout for a stderr of None. Here that is the API.

        `error()` calls print_usage(sys.stderr), which is _print_message behind
        `if file is None: file = _sys.stdout` -- a substitution meant to make a
        bare print_usage() default to stdout, with nothing to say about a stderr
        that is missing. So the usage block landed on the stream this module
        promises is a JSON document.
        """
        _, proc = self._codes(["--nope"])
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"", "usage went to the JSON sink")

    def test_the_notes_still_reach_a_working_stderr(self):
        """The control: the guard must not cost the diagnostics it routes."""
        proc = subprocess.run(
            [sys.executable, str(self.SCAN)],
            capture_output=True, env=self._env(), timeout=120,
        )
        self.assertEqual(proc.returncode, 3)
        self.assertIn(b"not scanning: lan_plane.enabled is false", proc.stderr)
        self.assertEqual(json.loads(proc.stdout.decode())["count"], 0)


class ScanDeviceRowNoteTests(unittest.TestCase):
    """One stderr row per device found, so the row count is the LAN's.

    That is the shape lib/test_device_list.py ClosedSinkTests measured on a
    600-row inventory: a reader that goes away part-way through the loop used to
    raise out of the write and take the JSON document with it, because the rows
    are printed *before* the document. Here it would cost the document and the
    exit status together.
    """

    def setUp(self):
        self.mod = _load_scan()

    def test_a_stderr_that_dies_mid_loop_still_leaves_the_document(self):
        rows = [{"ip": f"192.168.1.{n}", "did": n, "token_present": False}
                for n in range(1, 40)]
        self.mod.discover = lambda **_kw: list(rows)
        self.mod.enrich = lambda devices, _inv: devices
        self.mod.lanplane = _OpenGate()

        class DiesEarly(io.StringIO):
            writes = 0

            def write(self, text):
                DiesEarly.writes += 1
                if DiesEarly.writes > 2:
                    raise BrokenPipeError(32, "Broken pipe")
                return super().write(text)

        out = io.StringIO()
        # _stderr_lost is module state and latches; reset so this test sees the
        # failure rather than a flag an earlier test left behind.
        with patch.object(jsonout, "_stderr_lost", False), \
             patch("sys.stdout", out), patch("sys.stderr", DiesEarly()):
            rc = self.mod.main([])
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["count"], len(rows),
                         "the device rows took the document with them")


class _OpenGate:
    """lanplane stand-in with the master gate open (hub.yaml is not edited)."""

    def enabled(self):
        return True

    def open_gate(self, _name):
        return True

    def why_closed(self, _name):
        return ""


if __name__ == "__main__":
    unittest.main()
