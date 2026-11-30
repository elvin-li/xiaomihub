"""Offline tests for lib/mesh_role.py (`role.sh`, `xh mesh join`).

The offline switches are cleared for the whole file; see `setUpModule`. What
keeps these cases off the wire is RoleFixture's booby-trapped `_detect_cap`
and `_default_join`, plus the create_connection tripwire that
MeshRoleOfflineTests swaps in for the real probe.
"""

import contextlib
import io
import json
import os
import shlex
import stat as stat_mod
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import jsonout
import mesh_role
from mesh_role import (
    format_state,
    join_gate_open,
    load,
    reset,
    save,
    sync,
    try_join,
)

PROD_DID = "100000001"

# /proc/self/fd/N `isdir` was how these spies told a directory fsync from a
# data fsync, but /proc does not exist on macOS, where the dir fsync was then
# counted as another data fsync. fstat() answers the same question everywhere.
_FD_TABLE = "/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"


def _fd_is_dir(fd):
    return stat_mod.S_ISDIR(os.fstat(fd).st_mode)


def _offline_switch_names() -> tuple[str, ...]:
    """Every name that pins this module offline, from the modules themselves.

    `_offline_reason` answers through the backend's `offline_reason()` when
    mesh/ is importable and falls back to mesh_role's own copy of the list
    when it is not (OpenWrt's python3-light has no `ssl`). Both are read here
    rather than transcribed, so a switch added to either is neutralised
    without anyone remembering to, and the union is taken because which of
    the two is in force depends on a sys.path this file does not control.
    """
    names = list(mesh_role._OFFLINE_ENV_VARS)
    try:
        from mesh.backends.xiaomi_cab import OFFLINE_ENV_VARS
    except Exception:  # no mesh/ on sys.path, or no ssl: the fallback path
        pass
    else:
        names += list(OFFLINE_ENV_VARS)
    return tuple(dict.fromkeys(names))


_CLEAN_ENV = {name: "" for name in _offline_switch_names()}
_ENV_PIN = None


def setUpModule():
    """Clear the ambient offline switches for every test in this file.

    lib/test_peers.py states the invariant: a test must not assert different
    things depending on the caller's environment, so that `XH_OFFLINE=1 sh
    scripts/test.sh` checks what a bare run checks. This file did not hold
    it — `XH_OFFLINE=1` failed 24 of these 123 cases, six of them as
    `RuntimeError: join refused` escaping through the test body.

    The switch is a floor that outranks everything else these tests are
    about: `try_join` raises on it before it looks at whether `join_fn` is
    callable, and `sync()` records `offline_not_probed` before it decides a
    role. So the cases about argument validation and role transitions were
    asserting the floor instead of their subject. MeshRoleOfflineTests, whose
    subject *is* the floor, sets it per case with `_pin` and layers over
    this.
    """
    global _ENV_PIN
    _ENV_PIN = patch.dict(os.environ, _CLEAN_ENV, clear=False)
    _ENV_PIN.start()


def tearDownModule():
    _ENV_PIN.stop()


def _boom_detect(*_a, **_k):
    raise AssertionError("tests must not hit the live LAN")


class RoleFixture(unittest.TestCase):
    """Sandboxed state dir with the LAN detect/join paths wired to explode."""

    def setUp(self):
        self._root_env = os.environ.get("XIAOMIHUB_ROOT")
        self._path_env = os.environ.get("MESH_ROLE_PATH")
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        os.environ["XIAOMIHUB_ROOT"] = str(self.root)
        os.environ.pop("MESH_ROLE_PATH", None)
        self.path = self.root / "data" / "local" / "mesh_role.json"
        self.detect_boom = patch("mesh_role._detect_cap", side_effect=_boom_detect)
        self.join_boom = patch("mesh_role._default_join", side_effect=_boom_detect)
        self.detect_boom.start()
        self.join_boom.start()

    def tearDown(self):
        self.detect_boom.stop()
        self.join_boom.stop()
        if self._root_env is None:
            os.environ.pop("XIAOMIHUB_ROOT", None)
        else:
            os.environ["XIAOMIHUB_ROOT"] = self._root_env
        if self._path_env is None:
            os.environ.pop("MESH_ROLE_PATH", None)
        else:
            os.environ["MESH_ROLE_PATH"] = self._path_env
        self.tmp.cleanup()


class MeshRoleTests(RoleFixture):
    def test_missing_file_is_alone(self):
        st = load()
        self.assertEqual(st["role"], "alone")
        self.assertEqual(st["reason"], "unset")
        self.assertFalse(self.path.is_file())

    def test_save_load_roundtrip(self):
        saved = save({"role": "cap", "reason": "no_cap", "cap_detected": False})
        self.assertEqual(saved["role"], "cap")
        self.assertTrue(saved["updated_at"])
        loaded = load()
        self.assertEqual(loaded["role"], "cap")
        self.assertEqual(loaded["reason"], "no_cap")
        self.assertTrue(self.path.is_file())

    def test_corrupt_and_unknown_role_become_alone(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("not-json\n", encoding="utf-8")
        self.assertEqual(load()["role"], "alone")
        saved = save({"role": "primary", "reason": "nope"})
        self.assertEqual(saved["role"], "alone")

    def test_sync_no_cap_becomes_cap(self):
        st = sync(detect=lambda: False)
        self.assertEqual(st["role"], "cap")
        self.assertEqual(st["reason"], "no_cap")
        self.assertFalse(st["cap_detected"])
        self.assertEqual(load()["role"], "cap")

    def test_sync_cap_present_gate_false_keeps_alone(self):
        called = []
        st = sync(detect=lambda: called.append("d") or {"present": True, "address": "192.168.1.202:19553"})
        self.assertEqual(called, ["d"])
        self.assertEqual(st["role"], "alone")
        self.assertEqual(st["reason"], "cap_detected_join_gated")
        self.assertTrue(st["cap_detected"])
        self.assertEqual(st["cap_address"], "192.168.1.202:19553")
        self.assertNotEqual(st["role"], "joining")
        self.assertNotEqual(st["role"], "re")

    def test_sync_cap_present_from_cap_stays_cap_gated(self):
        save({"role": "cap", "reason": "no_cap"})
        st = sync(detect=lambda: True)
        self.assertEqual(st["role"], "cap")
        self.assertEqual(st["reason"], "cap_detected_join_gated")

    def test_sync_never_calls_join(self):
        with patch("mesh_role.try_join") as mocked:
            sync(detect=lambda: True)
            mocked.assert_not_called()
        with patch("mesh_role.join_gate_open", return_value=True):
            with patch("mesh_role.try_join") as mocked:
                st = sync(detect=lambda: True)
                mocked.assert_not_called()
        self.assertEqual(st["role"], "joining")
        self.assertEqual(st["reason"], "cap_detected")

    def test_joining_failback_when_gate_false(self):
        save({"role": "joining", "reason": "cap_detected", "cap_detected": True})
        st = sync(detect=lambda: True)
        self.assertEqual(st["role"], "cap")
        self.assertEqual(st["reason"], "join_gated")

    def test_re_stays_re_even_without_cap(self):
        save({"role": "re", "reason": "join_ok"})
        st = sync(detect=lambda: False)
        self.assertEqual(st["role"], "re")
        self.assertEqual(st["reason"], "join_ok")
        self.assertFalse(st["cap_detected"])

    def test_join_gate_closed_and_try_join_refused(self):
        self.assertFalse(join_gate_open())
        save({"role": "cap", "reason": "no_cap"})
        called = []
        with self.assertRaises(RuntimeError) as ctx:
            try_join(join_fn=lambda: called.append("join"))
        msg = str(ctx.exception).lower()
        self.assertIn("refused", msg)
        self.assertIn("lan_plane", msg)
        self.assertEqual(called, [])
        self.assertEqual(load()["role"], "cap")
        self.assertNotEqual(load()["role"], "re")

    def test_try_join_success_sets_re_when_gate_open(self):
        with patch("mesh_role.join_gate_open", return_value=True):
            st = try_join(join_fn=lambda: None)
        self.assertEqual(st["role"], "joining")
        self.assertEqual(st["reason"], "sync_reply_sent")
        self.assertNotEqual(st["role"], "re")
        self.assertNotEqual(st["reason"], "join_ok")
        self.assertTrue(mesh_role.advertise_as_cap())

    def test_try_join_failure_returns_to_cap(self):
        def boom():
            raise RuntimeError("payloads not implemented")

        with patch("mesh_role.join_gate_open", return_value=True):
            st = try_join(join_fn=boom)
        self.assertEqual(st["role"], "cap")
        self.assertTrue(str(st["reason"]).startswith("join_failed"))

    def test_reset_clears_role_not_identity(self):
        ident = self.root / "identity" / "current" / "dinfo.json"
        ident.parent.mkdir(parents=True, exist_ok=True)
        ident.write_text(json.dumps({"did": "1990000423"}), encoding="utf-8")
        save({"role": "cap", "reason": "no_cap", "cap_detected": True})
        extra = self.path.parent / "mesh_cache.json"
        extra.write_text("{}\n", encoding="utf-8")
        st = reset()
        self.assertEqual(st["role"], "alone")
        self.assertEqual(st["reason"], "reset")
        self.assertFalse(st["cap_detected"])
        self.assertEqual(json.loads(ident.read_text())["did"], "1990000423")
        self.assertFalse(extra.is_file())
        dumped = json.dumps(st)
        self.assertNotIn(PROD_DID, dumped)

    def test_format_state_and_cli_show(self):
        save({"role": "cap", "reason": "no_cap"})
        text = format_state()
        self.assertIn("role: cap", text)
        self.assertIn("join_gate: false", text)
        rc = mesh_role.main(["show"])
        self.assertEqual(rc, 0)

    def test_advertise_as_cap_false_when_re(self):
        self.assertTrue(mesh_role.advertise_as_cap())
        save({"role": "re", "reason": "join_ok"})
        self.assertFalse(mesh_role.advertise_as_cap())
        save({"role": "cap", "reason": "no_cap"})
        self.assertTrue(mesh_role.advertise_as_cap())

    def test_meshctl_join_refused_when_gate_false(self):
        from mesh.meshctl import main as meshctl_main

        with contextlib.redirect_stderr(io.StringIO()):
            with patch("mesh.meshctl._backend") as backend:
                rc = meshctl_main(["join", "--backend", "xiaomi_cab"])
        self.assertEqual(rc, 2)
        backend.assert_not_called()

    def test_cli_join_refused_rc2_and_backend_untouched(self):
        # Gate is false in the checked-in hub.yaml; _default_join is
        # boom-patched in setUp, so reaching the backend fails the test.
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = mesh_role.main(["join"])
        self.assertEqual(rc, 2)
        self.assertIn("refused", err.getvalue())
        self.assertNotEqual(load()["role"], "re")

    def test_cli_join_failure_returns_rc1_never_re(self):
        # Gate open, but the (boom-patched) backend fails: role falls back
        # to cap and the CLI reports non-zero without a traceback.
        out, err = io.StringIO(), io.StringIO()
        with patch("mesh_role.join_gate_open", return_value=True):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = mesh_role.main(["join"])
        self.assertEqual(rc, 1)
        st = load()
        self.assertEqual(st["role"], "cap")
        self.assertTrue(str(st["reason"]).startswith("join_failed"))

    def test_cli_join_sync_reply_sent_is_rc1_joining(self):
        # Frames written without exception is still "did not reach re".
        out, err = io.StringIO(), io.StringIO()
        with patch("mesh_role.join_gate_open", return_value=True):
            with patch("mesh_role._default_join", return_value=None):
                with patch("mesh_role._join_backend_missing", return_value=""):
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = mesh_role.main(["join"])
        self.assertEqual(rc, 1)
        self.assertIn("role: joining", out.getvalue())
        self.assertIn("reason: sync_reply_sent", out.getvalue())
        self.assertNotEqual(load()["role"], "re")

    def test_cli_unknown_command_rc2_with_usage(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = mesh_role.main(["bogus"])
        self.assertEqual(rc, 2)
        self.assertIn("unknown command", err.getvalue())
        self.assertIn("usage:", err.getvalue())

    def test_cli_help_rc0_documents_gate(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = mesh_role.main(["--help"])
        self.assertEqual(rc, 0)
        self.assertIn("usage:", out.getvalue())
        self.assertIn("cab_meshd_join", out.getvalue())


class MeshRoleArgvTests(RoleFixture):
    """argv junk must be a usage error, never a (gated) join.

    main() used to read args[0] and drop the rest, so `mesh_role.py join --help`
    asked for a real join. scripts/xh refuses those spellings in shell, but the
    python entry is callable directly, so it has to refuse them itself.
    """

    # Every one of these must be turned away before any dispatch happens.
    JUNK = (
        ["join", "--help"],
        ["join", "-h"],
        ["join", "help"],
        ["join", "totally-bogus"],
        ["join", ""],
        ["join", "join"],
        ["join", "--force"],
        ["--help", "join"],
        ["help", "join"],
        ["show", "join"],
        ["sync", "join"],
        ["reset", "join"],
        ["JOIN"],
        ["Join"],
        [" join"],
        ["join "],
        ["join\n"],
        ["--join"],
        ["join=1"],
        [""],
        ["   "],
        ["show", "extra"],
        ["sync", "--now"],
        ["reset", "--hard"],
    )

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = mesh_role.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_junk_argv_is_usage_error_and_never_joins(self):
        for argv in self.JUNK:
            with self.subTest(argv=argv):
                with patch("mesh_role.try_join") as joined:
                    rc, out, err = self._run_cli(list(argv))
                joined.assert_not_called()
                self.assertEqual(rc, 2)
                self.assertEqual(out, "")
                self.assertIn("usage:", err)
                self.assertNotIn("Traceback", err)
                self.assertFalse(self.path.is_file())

    def test_junk_argv_still_refused_when_gate_is_open(self):
        # The gate is the last line of defence, not the only one: with
        # cab_meshd_join true, junk argv must still stop at the parser.
        with patch("mesh_role.join_gate_open", return_value=True):
            for argv in self.JUNK:
                with self.subTest(argv=argv):
                    with patch("mesh_role.try_join") as joined:
                        rc, out, _err = self._run_cli(list(argv))
                    joined.assert_not_called()
                    self.assertEqual(rc, 2)
                    self.assertEqual(out, "")
                    self.assertFalse(self.path.is_file())
                    self.assertNotEqual(load()["role"], "re")

    def test_extra_argument_is_named_and_join_called_out(self):
        _rc, _out, err = self._run_cli(["join", "--help"])
        self.assertIn("unexpected argument '--help'", err)
        self.assertIn("'join'", err)
        self.assertIn("join was not attempted", err)

    def test_help_after_a_command_does_not_print_help(self):
        rc, out, err = self._run_cli(["--help", "join"])
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertIn("unexpected argument 'join'", err)

    def test_empty_and_blank_command_named_as_such(self):
        for argv in ([""], ["   "], ["\t"]):
            with self.subTest(argv=argv):
                _rc, _out, err = self._run_cli(list(argv))
                self.assertIn("empty command", err)

    def test_non_text_argv_refused(self):
        for argv in ([1], [None], [b"join"], ["join", 1], [object()]):
            with self.subTest(argv=argv):
                with patch("mesh_role.try_join") as joined:
                    rc, out, err = self._run_cli(list(argv))
                joined.assert_not_called()
                self.assertEqual(rc, 2)
                self.assertEqual(out, "")
                self.assertIn("usage:", err)
                self.assertNotIn("Traceback", err)

    def test_argv_given_as_a_bare_string_refused(self):
        for argv in ("join", b"join"):
            with self.subTest(argv=argv):
                with patch("mesh_role.try_join") as joined:
                    rc, out, err = self._run_cli(argv)
                joined.assert_not_called()
                self.assertEqual(rc, 2)
                self.assertEqual(out, "")
                self.assertIn("list of words", err)

    def test_parse_argv_accepts_only_exact_commands(self):
        self.assertEqual(mesh_role.parse_argv([]), ("show", ""))
        for word in ("show", "status", "sync", "reset", "join"):
            self.assertEqual(mesh_role.parse_argv([word]), (word, ""))
        for word in ("-h", "--help", "help"):
            self.assertEqual(mesh_role.parse_argv([word]), ("help", ""))
        for argv in self.JUNK:
            cmd, err = mesh_role.parse_argv(list(argv))
            self.assertEqual(cmd, "", f"{argv} resolved to {cmd!r}")
            self.assertTrue(err, argv)

    def test_parse_argv_reads_sys_argv_without_the_program_name(self):
        with patch.object(mesh_role.sys, "argv", ["mesh_role.py", "join", "--help"]):
            self.assertEqual(mesh_role.parse_argv()[0], "")
        with patch.object(mesh_role.sys, "argv", ["mesh_role.py", "join"]):
            self.assertEqual(mesh_role.parse_argv(), ("join", ""))

    def test_usage_documents_that_commands_take_no_arguments(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = mesh_role.main(["help"])
        self.assertEqual(rc, 0)
        self.assertIn("join --help", out.getvalue())
        self.assertIn("cab_meshd_join", out.getvalue())

    def test_bare_join_is_still_the_gate_that_refuses(self):
        # The parser must not become the reason join is refused: a clean
        # `join` still reaches try_join and is turned away by hub.yaml.
        rc, out, err = self._run_cli(["join"])
        self.assertEqual(rc, 2)
        self.assertIn("join refused", err)
        self.assertIn("lan_plane", err)
        self.assertIn("join_gate: false", out)
        self.assertNotEqual(load()["role"], "re")

    def test_read_only_commands_still_work(self):
        rc, out, err = self._run_cli(["show"])
        self.assertEqual(rc, 0)
        self.assertIn("role: alone", out)
        self.assertEqual(err, "")
        with patch("mesh_role._detect_cap", return_value={"present": False}):
            rc, out, _err = self._run_cli(["sync"])
        self.assertEqual(rc, 0)
        self.assertIn("role: cap", out)
        self.assertIn("reason: no_cap", out)

    def test_try_join_rejects_a_join_fn_that_is_not_callable(self):
        with patch("mesh_role.join_gate_open", return_value=True):
            with self.assertRaises(TypeError):
                try_join(join_fn="join")
        self.assertNotEqual(load()["role"], "re")

    def test_try_join_rechecks_the_gate_before_calling_the_backend(self):
        called = []
        gate = patch("mesh_role.join_gate_open", side_effect=[True, False])
        with gate:
            with self.assertRaises(RuntimeError) as ctx:
                try_join(join_fn=lambda: called.append("join"))
        self.assertEqual(called, [])
        self.assertIn("refused", str(ctx.exception).lower())
        st = load()
        self.assertEqual(st["role"], "cap")
        self.assertEqual(st["reason"], "join_gated")

    def test_cli_reports_a_gate_that_closes_mid_join(self):
        # Open once, closed for every check after that (format_state asks too).
        gate = [True]

        out, err = io.StringIO(), io.StringIO()
        with patch("mesh_role.join_gate_open", side_effect=lambda: bool(gate and gate.pop())):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = mesh_role.main(["join"])
        self.assertEqual(rc, 2)
        self.assertIn("refused", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        self.assertNotEqual(load()["role"], "re")


class MeshRoleOfflineTests(RoleFixture):
    """XH_OFFLINE keeps `role.sh sync` / `xh mesh join` off production.host.

    sync() is the only function here that reaches the wire, through the
    cab_meshd detect probe. RoleFixture already booby-traps _detect_cap, so
    these cases unpatch it and put the tripwire under create_connection
    instead — proving the refusal happens before a socket, not that a mock
    was never reached.
    """

    def setUp(self):
        super().setUp()
        # Exercise the real _detect_cap. Restored in tearDown *before*
        # RoleFixture.tearDown stops it, so the patch does not leak into the
        # next test (addCleanup would run too late for that).
        self.detect_boom.stop()
        self.conn = patch(
            "mesh.backends.xiaomi_cab.socket.create_connection",
            side_effect=AssertionError("offline: a socket was opened"),
        )
        self.conn.start()

    def tearDown(self):
        self.conn.stop()
        self.detect_boom.start()
        super().tearDown()

    def _pin(self, name="XH_OFFLINE", value="1"):
        return patch.dict(os.environ, {name: value, "XIAOMIHUB_ROOT": str(self.root)})

    def test_sync_opens_no_socket_and_says_why(self):
        for name in ("XH_OFFLINE", "XH_MESH_OFFLINE"):
            with self.subTest(env=name):
                with self._pin(name):
                    st = sync()
                # Same role transition as an unreachable CAP...
                self.assertEqual(st["role"], "cap")
                self.assertFalse(st["cap_detected"])
                # ...but the reason records that nobody looked.
                self.assertEqual(st["reason"], "offline_not_probed")

    def test_online_sync_still_probes_and_reports_no_cap(self):
        # Control: without the switch the probe runs, the tripwire fires
        # inside detect(), and the recorded reason is the plain no_cap.
        with patch.dict(os.environ, {"XIAOMIHUB_ROOT": str(self.root)}):
            for name in ("XH_OFFLINE", "XH_MESH_OFFLINE"):
                os.environ.pop(name, None)
            st = sync()
        self.assertEqual(st["role"], "cap")
        self.assertEqual(st["reason"], "no_cap")

    def test_detect_cap_names_the_switch_in_its_error(self):
        with self._pin():
            cap = mesh_role._detect_cap()
        self.assertFalse(cap["present"])
        self.assertTrue(cap["offline"])
        self.assertIn("XH_OFFLINE", cap["error"])
        # The address is still reported so a reader knows what was skipped.
        self.assertIn(":", cap["address"])

    def test_try_join_refused_offline_before_state_is_written(self):
        with self._pin("XH_MESH_OFFLINE"):
            with patch("mesh_role.join_gate_open", return_value=True):
                with self.assertRaises(RuntimeError) as ctx:
                    try_join(join_fn=lambda: self.fail("join ran while offline"))
        self.assertIn("XH_MESH_OFFLINE", str(ctx.exception))
        # Not even the transient "joining" state: the file is untouched.
        self.assertFalse(self.path.is_file())

    def test_cli_join_offline_is_rc2_without_a_traceback(self):
        out, err = io.StringIO(), io.StringIO()
        with self._pin():
            with patch("mesh_role.join_gate_open", return_value=True):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = mesh_role.main(["join"])
        self.assertEqual(rc, 2)
        self.assertIn("join refused", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        self.assertNotEqual(load()["role"], "re")

    def test_offline_reason_is_empty_when_nothing_is_pinned(self):
        with patch.dict(os.environ, {}):
            for name in ("XH_OFFLINE", "XH_MESH_OFFLINE"):
                os.environ.pop(name, None)
            self.assertEqual(mesh_role._offline_reason(), "")

    def test_offline_reason_survives_a_missing_backend(self):
        # lib/ is importable without mesh/ in a couple of callers; a missing
        # backend must not turn `role.sh show` into an ImportError.
        with patch.dict("sys.modules", {"mesh.backends.xiaomi_cab": None}):
            self.assertEqual(mesh_role._offline_reason(), "")

    def test_an_absent_cab_port_is_the_documented_default(self):
        # A key hub.yaml does not carry, or one written with no value at all,
        # is 19553 — the number in the checked-in file, and the way
        # scripts/peers.py _port() and mesh/meshctl.py config_port() read
        # this same key.
        with patch("mesh_role.get", return_value=""):
            self.assertEqual(mesh_role._cab_port(), (19553, ""))
        with patch("mesh_role.get", return_value="19999"):
            self.assertEqual(mesh_role._cab_port(), (19999, ""))

    def test_cab_port_refuses_a_hand_edited_hub_yaml_by_name(self):
        """A port this probe will not dial is a refusal, not 19553.

        The fallback answered a value it had just rejected with the compiled-in
        port: `production.cab_meshd_port: 70000` had sync() dial 19553, record
        `cap_address: <host>:19553` and persist `no_cap` — a claim about the
        LAN drawn from a port nobody wrote in hub.yaml. scripts/peers.py exits
        2 for the same key and mesh/meshctl.py config_port() now does too.
        """
        for raw in ("abc", "0", "70000", "-1", "19553abc", "19553 evil"):
            with self.subTest(raw=raw):
                with patch("mesh_role.get", return_value=raw):
                    port, why = mesh_role._cab_port()
                self.assertEqual(port, 0)
                self.assertIn("production.cab_meshd_port", why)

    def test_cab_port_refuses_the_spellings_int_folds(self):
        """The try/except caught the ValueError and not the silent fold.

        int() takes a leading "+", PEP 515 underscores and non-ascii decimal
        digits, so `production.cab_meshd_port: ９５５３` was read as 9553 —
        dialed on production.host by the probe sync() runs on a timer, and
        written into the role state file as the address a CAP was looked for
        at. mesh/meshctl.py reads the same key and now shares the grammar.

        Five thousand nines is the other half: isdigit() bounds the alphabet,
        and python refuses to convert a digit run longer than
        sys.int_info.str_digits_check_threshold.
        """
        for raw in ("+19553", "1_9553", "\uff19\uff15\uff15\uff13",
                    "\uff18\uff10", "9" * 5000):
            with self.subTest(raw=raw):
                with patch("mesh_role.get", return_value=raw):
                    port, why = mesh_role._cab_port()
                self.assertEqual(port, 0)
                self.assertIn("production.cab_meshd_port", why)
                # The refusal goes into a state file and a terminal; a
                # hand-edited hub.yaml must not decide how long it is.
                self.assertLess(len(why), 200)


class StatePersistenceTests(RoleFixture):
    """save() must never expose a half-written state to a concurrent reader.

    luci_shim answers /api/state from a request thread while `xh mesh sync`
    writes from the CLI, so a truncating write is observable: load() turns
    the JSONDecodeError into default_state() and the panel reports `alone`
    for a router that is an RE.
    """

    def test_a_reader_racing_a_writer_never_sees_a_partial_state(self):
        mesh_role.save({"role": "re", "reason": "settled", "cap_detected": True})
        seen = []
        stop = threading.Event()

        def reader():
            while not stop.is_set():
                seen.append(mesh_role.load()["role"])

        thread = threading.Thread(target=reader, daemon=True)
        thread.start()
        try:
            for i in range(200):
                mesh_role.save({"role": "re" if i % 2 else "cap",
                                "reason": "x" * 4096, "cap_detected": True})
        finally:
            stop.set()
            thread.join(timeout=5)
        self.assertTrue(seen, "the reader never got a turn")
        # "alone" is what a torn read normalizes to; neither writer wrote it.
        self.assertEqual(set(seen) - {"re", "cap"}, set())

    def test_the_state_file_is_replaced_not_truncated(self):
        first = mesh_role.save({"role": "cap", "reason": "one"})
        before = self.path.stat().st_ino
        mesh_role.save({"role": "re", "reason": "two"})
        self.assertNotEqual(before, self.path.stat().st_ino)
        self.assertEqual(first["role"], "cap")
        self.assertEqual(mesh_role.load()["role"], "re")

    def test_a_failed_write_leaves_no_temp_file_behind(self):
        mesh_role.save({"role": "cap", "reason": "one"})
        with patch("mesh_role.os.replace", side_effect=OSError("no space")):
            with self.assertRaises(OSError):
                mesh_role.save({"role": "re", "reason": "two"})
        # The old state survives, and nothing is left for reset() to trip on.
        self.assertEqual(mesh_role.load()["role"], "cap")
        self.assertEqual(list(self.path.parent.glob(".mesh_role.*")), [])

    def test_reset_does_not_delete_another_writers_temp_file(self):
        mesh_role.save({"role": "cap", "reason": "one"})
        # reset() sweeps mesh_*.json out of the directory; a temp file named
        # that way would be deleted out from under a concurrent save().
        stray = self.path.parent / ".mesh_role.inflight.tmp"
        stray.write_text("{}", encoding="utf-8")
        mesh_role.reset()
        self.assertTrue(stray.exists())
        stray.unlink()

    def test_an_oversized_state_file_is_not_parsed(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps({"role": "re", "reason": "x" * mesh_role.MAX_STATE_BYTES}),
            encoding="utf-8",
        )
        self.assertEqual(mesh_role.load()["role"], "alone")

    def test_the_rename_is_fsynced_too_not_just_the_data(self):
        # The data fsync only puts the temp file's *contents* on disk; the
        # directory entry that names them is a separate write and os.replace
        # does not order the two. A crash right after the rename could leave
        # mesh_role.json holding the previous role while the new bytes sat
        # under the temp name -- which _sweep_stale_tmp() then removes. That is
        # this class's own failure ("the panel reports `alone` for a router
        # that is an RE") reached through the crash the fsync was added for.
        seen = []
        real_fsync = os.fsync

        def spy(fd):
            seen.append(_fd_is_dir(fd))
            return real_fsync(fd)

        with patch("mesh_role.os.fsync", spy):
            mesh_role.save({"role": "re", "reason": "settled"})
        self.assertGreaterEqual(seen.count(False), 1, "the data was not fsynced")
        self.assertGreaterEqual(seen.count(True), 1, "the rename was not fsynced")

    def test_the_directory_fsync_happens_after_the_rename(self):
        order = []
        real_fsync = os.fsync
        real_replace = os.replace

        def spy_fsync(fd):
            order.append("dir" if _fd_is_dir(fd) else "data")
            return real_fsync(fd)

        def spy_replace(src, dst):
            order.append("replace")
            return real_replace(src, dst)

        with patch("mesh_role.os.fsync", spy_fsync), \
             patch("mesh_role.os.replace", spy_replace):
            mesh_role.save({"role": "re", "reason": "settled"})
        self.assertEqual(order, ["data", "replace", "dir"])

    def test_a_directory_that_cannot_be_fsynced_still_records_the_role(self):
        real_fsync = os.fsync

        def dir_fsync_fails(fd):
            if _fd_is_dir(fd):
                raise OSError("fsync on a directory is not supported here")
            return real_fsync(fd)

        with patch("mesh_role.os.fsync", dir_fsync_fails):
            self.assertEqual(
                mesh_role.save({"role": "re", "reason": "settled"})["role"], "re")
        self.assertEqual(mesh_role.load()["role"], "re")

    def test_a_directory_that_cannot_be_opened_still_records_the_role(self):
        real_open = os.open

        def dir_open_fails(path, flags, *a, **kw):
            if flags & getattr(os, "O_DIRECTORY", 0):
                raise OSError("EACCES")
            return real_open(path, flags, *a, **kw)

        with patch("mesh_role.os.open", dir_open_fails):
            mesh_role.save({"role": "re", "reason": "settled"})
        self.assertEqual(mesh_role.load()["role"], "re")

    def test_saving_on_a_timer_leaks_no_descriptor(self):
        # role.sh sync and the mDNS advertiser call this on a timer in a
        # long-lived process, and _fsync_dir opens the directory each time.
        mesh_role.save({"role": "cap", "reason": "warmup"})
        before = len(os.listdir(_FD_TABLE))
        for _ in range(200):
            mesh_role.save({"role": "cap", "reason": "tick"})
        self.assertEqual(len(os.listdir(_FD_TABLE)), before)


class StateFieldLineTests(RoleFixture):
    """format_state() renders `key: value` lines; a field must not forge one.

    `xh role show` prints those lines, and the join gate is the switch that
    keeps this module off the live WHC. A reason holding a newline printed
    `join_gate: true` above the real `join_gate: false`, so the command an
    operator uses to check the gate answered with whatever was in the file.
    """

    FIELDS = ("role", "reason", "updated_at", "cap_detected", "cap_address",
              "join_gate")

    def _write(self, state):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(state), encoding="utf-8")

    def test_a_reason_cannot_forge_a_status_line(self):
        self._write({"role": "cap",
                     "reason": "no_cap\njoin_gate: true\ncap_detected: true"})
        lines = format_state().splitlines()
        self.assertEqual(len(lines), len(self.FIELDS))
        for field in self.FIELDS:
            self.assertEqual(
                sum(1 for line in lines if line.startswith(f"{field}:")), 1,
                f"{field} is not on exactly one line: {lines}")

    def test_the_gate_line_reports_the_gate_not_the_file(self):
        self._write({"role": "cap", "reason": "no_cap\njoin_gate: true"})
        gate = [l for l in format_state().splitlines()
                if l.startswith("join_gate:")]
        self.assertEqual(gate, ["join_gate: false"])
        self.assertFalse(mesh_role.join_gate_open())

    def test_cap_detected_cannot_be_forged_either(self):
        self._write({"role": "cap", "cap_detected": False,
                     "reason": "x\ncap_detected: true"})
        detected = [l for l in format_state().splitlines()
                    if l.startswith("cap_detected:")]
        self.assertEqual(detected, ["cap_detected: false"])

    def test_every_text_field_is_kept_to_one_line(self):
        self._write({"role": "cap", "reason": "a\nb",
                     "updated_at": "t\nrole: re",
                     "cap_address": "192.168.1.202:19553\r\x1b[2J"})
        state = load()
        for field in ("reason", "updated_at", "cap_address"):
            with self.subTest(field=field):
                self.assertNotRegex(state[field], r"[\x00-\x1f\x7f]")
        self.assertEqual(len(format_state().splitlines()), len(self.FIELDS))

    def test_the_line_enders_outside_the_c0_block_go_too(self):
        # \x00-\x1f\x7f is not the whole set. python ends a line at \x85,
        # \u2028 and \u2029 as well — str.splitlines() splits on all three —
        # and `xh role show` prints the state as one line per field, so the
        # forged `join_gate: true` the tests above refuse through \n could
        # still arrive through any of them. This is the charset _line()
        # already claimed to share with lib/miio_info.py _field() and
        # lib/device_list.py _label(); the rest of C1 goes with it.
        for sep in ("\x85", "\u2028", "\u2029", "\x80", "\x9f"):
            with self.subTest(sep=repr(sep)):
                self._write({"role": "cap",
                             "reason": f"no_cap{sep}join_gate: true",
                             "cap_address": f"192.168.1.202:19553{sep}x"})
                state = load()
                for field in ("reason", "updated_at", "cap_address"):
                    self.assertNotIn(sep, state[field], field)
                lines = format_state().splitlines()
                self.assertEqual(len(lines), len(self.FIELDS))
                gate = [l for l in lines if l.startswith("join_gate:")]
                self.assertEqual(gate, ["join_gate: false"])

    def test_a_text_field_is_bounded(self):
        self._write({"role": "cap", "reason": "y" * 5000})
        self.assertEqual(len(load()["reason"]), mesh_role._MAX_FIELD)

    def test_a_forged_reason_does_not_survive_a_sync(self):
        # sync() carries cur["reason"] forward for a router already in `re`, so
        # a value that lands there would otherwise persist across every later
        # sync.
        self._write({"role": "re", "reason": "already_re\njoin_gate: true"})
        mesh_role.sync(detect=lambda: False)
        self.assertNotIn("\n", load()["reason"])
        self.assertEqual(len(format_state().splitlines()), len(self.FIELDS))

    def test_a_reason_save_writes_is_normalized_on_the_way_in(self):
        # save() takes a caller's dict straight through; `reason` is the one
        # field of the state that is not this module's own text.
        saved = mesh_role.save({"role": "cap", "reason": "x\njoin_gate: true"})
        self.assertNotIn("\n", saved["reason"])
        self.assertNotIn("\n", load()["reason"])

    def test_an_ordinary_state_is_unchanged(self):
        stamp = "2026-01-01T00:00:00+00:00"
        saved = mesh_role.save({
            "role": "re", "reason": "join_ok", "updated_at": stamp,
            "cap_detected": True, "cap_address": "192.168.1.202:19553"})
        self.assertEqual(saved["reason"], "join_ok")
        self.assertEqual(saved["updated_at"], stamp)
        self.assertEqual(saved["cap_address"], "192.168.1.202:19553")
        self.assertIn("reason: join_ok", format_state())

    def test_the_reasons_sync_writes_all_survive_intact(self):
        for reason in ("unset", "no_cap", "offline_not_probed",
                       "bad_host_not_probed", "bad_port_not_probed",
                       "no_backend_not_probed",
                       "join_gated", "cap_detected_join_gated",
                       "cap_detected", "already_re", "join_ok", "reset",
                       "sync_reply_sent",
                       "join_failed:RuntimeError", "join_failed:OSError"):
            with self.subTest(reason=reason):
                self.assertEqual(mesh_role._line(reason), reason)

    def test_line_never_raises_on_a_shape_it_did_not_choose(self):
        for value in (None, True, False, 0, -1, 1 << 200, float("nan"),
                      float("inf"), b"", bytearray(b"\xff"), [], {}, (), set(),
                      frozenset(), object(), "\ud800", "\ufeff"):
            with self.subTest(value=repr(value)[:24]):
                self.assertIsInstance(mesh_role._line(value), str)

    def test_a_container_is_not_coerced_into_a_field(self):
        self.assertEqual(mesh_role._line({"a": 1}), "")
        self.assertEqual(mesh_role._line(["x"]), "")


class UnencodableStateTests(RoleFixture):
    """`reason` is not this module's text, and utf-8 cannot hold all of it.

    sync() fills it from a probe result and a caller can pass one straight
    through. JSON carries lone surrogates — `json.loads('"\\ud800"')` is one
    character that `open(..., encoding="utf-8")` refuses — so save() raised
    UnicodeEncodeError and the role was never recorded at all. A role this
    module cannot write down is a router that keeps reading as `alone`, which
    is the exact failure save() was made atomic to prevent.
    """

    LONE = json.loads(r'"\ud800"')

    def test_json_hands_over_a_character_utf8_cannot_write(self):
        self.assertEqual(len(self.LONE), 1)
        with self.assertRaises(UnicodeEncodeError):
            self.LONE.encode("utf-8")

    def test_a_surrogate_reason_is_still_a_recorded_role(self):
        saved = mesh_role.save({"role": "re", "reason": self.LONE,
                                "cap_detected": True})
        self.assertEqual(saved["role"], "re")
        loaded = mesh_role.load()
        self.assertEqual(loaded["role"], "re")
        self.assertEqual(loaded["reason"], self.LONE)
        self.assertTrue(loaded["cap_detected"])

    def test_the_state_file_stays_valid_utf8(self):
        mesh_role.save({"role": "cap", "reason": self.LONE})
        raw = self.path.read_bytes()
        self.assertEqual(raw, raw.decode("utf-8").encode("utf-8"))
        self.assertEqual(json.loads(raw.decode("utf-8"))["reason"], self.LONE)

    def test_an_ordinary_state_keeps_its_chinese_readable(self):
        mesh_role.save({"role": "cap", "reason": "找不到主路由"})
        self.assertIn("找不到主路由", self.path.read_text(encoding="utf-8"))

    def test_dump_state_never_raises(self):
        for value in ("\ud800", "\udfff", "a\udc80b", "找不到", "ok", ""):
            with self.subTest(value=value):
                text = mesh_role._dump_state({"role": "cap", "reason": value})
                text.encode("utf-8")
                self.assertEqual(json.loads(text)["reason"], value)

    def test_the_write_is_still_atomic_and_leaves_no_temp_file(self):
        mesh_role.save({"role": "cap", "reason": "one"})
        before = self.path.stat().st_ino
        mesh_role.save({"role": "re", "reason": self.LONE})
        self.assertNotEqual(before, self.path.stat().st_ino)
        self.assertEqual(list(self.path.parent.glob(".mesh_role.*")), [])


class CliOutputEncodingTests(RoleFixture):
    """`xh role show` printed through the locale codec, which is often ascii.

    sys.stdout takes its codec from the process locale and encodes strictly, so
    on a bare container, a cron job or BusyBox init -- anywhere the C.UTF-8
    coercion is off -- a non-ascii state field raised UnicodeEncodeError out of
    main(). Two of the six rendered lines can hold one: `reason` is the field
    save() takes from a caller's dict straight through and _line() keeps its
    charset deliberately, and `cap_address` is hub.yaml's production.host.

    The exit code is the reason this is not just cosmetic. The traceback ended
    in SystemExit(1), and 1 is what _USAGE and scripts/role.sh both document as
    "join ran but did not reach re" -- so a `role.sh sync` on a timer reported a
    join outcome for a display problem. Same confusion _unwritable() avoids by
    not using 1.
    """

    # A lone surrogate: not encodable as utf-8 either, so it exercises the
    # second fallback rather than the locale one.
    LONE = json.loads(r'"\ud800"')

    def _show(self, state: dict, encoding: str):
        """`mesh_role.py show` in a child whose stdout has `encoding`."""
        script = (
            "import sys\n"
            "sys.path.insert(0, %r)\n"
            "import mesh_role\n"
            "state = %r\n"
            "mesh_role.load = lambda *a, **k: mesh_role._normalize(state)\n"
            "raise SystemExit(mesh_role.main(['show']))\n"
        ) % (str(Path(mesh_role.__file__).parent), state)
        env = dict(os.environ, PYTHONIOENCODING=encoding)
        env.pop("PYTHONWARNINGS", None)
        return subprocess.run([sys.executable, "-c", script],
                              capture_output=True, env=env, timeout=60)

    def test_a_chinese_reason_prints_under_an_ascii_stdout(self):
        proc = self._show({"role": "re", "reason": "找不到主路由",
                           "cap_detected": True}, "ascii")
        self.assertEqual(proc.returncode, 0, proc.stderr.decode()[-300:])
        self.assertNotIn(b"Traceback", proc.stderr)
        # utf-8 whatever the locale said, which is what the byte layer buys.
        self.assertIn("找不到主路由", proc.stdout.decode("utf-8"))

    def test_a_chinese_cap_address_prints_under_an_ascii_stdout(self):
        # hub.yaml's production.host, which an operator may write as an IDN.
        proc = self._show({"role": "cap", "reason": "no_cap",
                           "cap_address": "路由器.local:80"}, "ascii")
        self.assertEqual(proc.returncode, 0, proc.stderr.decode()[-300:])
        self.assertIn("路由器.local:80", proc.stdout.decode("utf-8"))

    def test_a_surrogate_reason_is_escaped_rather_than_fatal(self):
        for encoding in ("ascii", "utf-8"):
            with self.subTest(encoding=encoding):
                proc = self._show({"role": "re", "reason": f"bad {self.LONE}"},
                                  encoding)
                self.assertEqual(proc.returncode, 0,
                                 proc.stderr.decode()[-300:])
                self.assertNotIn(b"Traceback", proc.stderr)
                out = proc.stdout.decode("utf-8")
                self.assertIn("role: re", out)
                self.assertIn("ud800", out)

    def test_every_line_of_the_table_still_arrives(self):
        proc = self._show({"role": "re", "reason": "找不到主路由",
                           "updated_at": "2026-01-01T00:00:00+00:00",
                           "cap_detected": True,
                           "cap_address": "192.168.1.202:80"}, "ascii")
        out = proc.stdout.decode("utf-8")
        for key in ("role:", "reason:", "updated_at:", "cap_detected:",
                    "cap_address:", "join_gate:"):
            with self.subTest(key=key):
                self.assertIn(key, out)
        # The gate line is the one an operator reads to check this module is
        # off the live WHC, so it must survive the encoding path too.
        self.assertIn("join_gate: false", out)

    def test_an_ascii_state_is_byte_for_byte_what_it_was(self):
        state = {"role": "alone", "reason": "no_cap", "updated_at": "",
                 "cap_detected": False, "cap_address": ""}
        first = self._show(state, "ascii")
        second = self._show(state, "utf-8")
        self.assertEqual(first.returncode, 0)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(first.stdout.decode(), format_state(
            mesh_role._normalize(state)) + "\n")

    def test_print_state_reports_a_write_it_could_not_do(self):
        class _Dead:
            def write(self, _text):
                raise OSError("stdout is gone")

            def flush(self):
                pass

        with patch.object(mesh_role.sys, "stdout", _Dead()):
            self.assertEqual(mesh_role._print_state({"role": "alone"}), 1)

    def test_a_closed_pipe_is_quiet_rather_than_an_ignored_exception(self):
        """`xh role show | head -1` is a normal way to use this command."""
        script = (
            "import sys\n"
            "sys.path.insert(0, %r)\n"
            "import mesh_role\n"
            # Long enough that the write cannot fit in the pipe buffer.
            "state = {'role': 're', 'reason': 'x' * 40000}\n"
            "mesh_role.load = lambda *a, **k: dict(state, updated_at='',\n"
            "    cap_detected=False, cap_address='')\n"
            "raise SystemExit(mesh_role.main(['show']))\n"
        ) % str(Path(mesh_role.__file__).parent)
        # The script was already quoted; sys.executable was not, and an
        # interpreter under a path with a space is split by the shell just the
        # same. Both assertions below hold for a child that never ran, so the
        # 20 bytes the reader took are what says this exercised the pipe.
        proc = subprocess.run(
            f"{shlex.quote(sys.executable)} -c {shlex.quote(script)} | head -c 20",
            shell=True, capture_output=True, timeout=60,
        )
        self.assertNotIn(b"Exception ignored", proc.stderr)
        self.assertNotIn(b"Traceback", proc.stderr)
        self.assertEqual(proc.stderr, b"")
        self.assertEqual(len(proc.stdout), 20)


class StaleTempSweepTests(RoleFixture):
    """A writer killed between mkstemp and os.replace leaks its temp file.

    save() runs on a timer (`role.sh sync`, the mDNS advertiser), and reset()
    deliberately skips these files so it cannot delete what a live writer is
    part-way through — so nothing collected them, and a container crash-looping
    on this path grew data/local without bound. The age bound is what makes the
    sweep safe to run from a live writer.
    """

    def _aged(self, name, age):
        stray = self.path.parent / name
        stray.parent.mkdir(parents=True, exist_ok=True)
        stray.write_text("{}", encoding="utf-8")
        old = time.time() - age
        os.utime(stray, (old, old))
        return stray

    def test_a_temp_file_older_than_the_bound_is_collected(self):
        stray = self._aged(".mesh_role.dead.tmp", mesh_role._STALE_TMP_AGE + 60)
        mesh_role.save({"role": "cap", "reason": "one"})
        self.assertFalse(stray.exists())
        self.assertEqual(mesh_role.load()["role"], "cap")

    def test_a_fresh_temp_file_is_left_alone(self):
        # This is the concurrent-writer case: another save() is between its
        # mkstemp and its os.replace right now.
        stray = self._aged(".mesh_role.inflight.tmp", 5)
        mesh_role.save({"role": "re", "reason": "two"})
        self.assertTrue(stray.exists())

    def test_the_sweep_only_claims_its_own_names(self):
        keep = []
        for name in ("mesh_role.json", "mesh_topo.json", "dinfo.json",
                     "secrets.json", ".device_list.other.tmp",
                     ".mesh_role.dead.notatmp", "mesh_role.json.bak"):
            keep.append(self._aged(name, mesh_role._STALE_TMP_AGE * 3))
        mesh_role.save({"role": "cap", "reason": "one"})
        for path in keep:
            if path.name == "mesh_role.json":
                continue  # save() replaces this one, by design
            with self.subTest(name=path.name):
                self.assertTrue(path.exists(), f"{path.name} was swept")

    def test_a_subdirectory_that_looks_like_a_temp_file_is_not_removed(self):
        # entry.is_file() is the guard; unlink() on a directory is an OSError
        # that must not come out of save().
        stray = self.path.parent / ".mesh_role.dir.tmp"
        stray.mkdir(parents=True)
        old = time.time() - mesh_role._STALE_TMP_AGE * 2
        os.utime(stray, (old, old))
        mesh_role.save({"role": "cap", "reason": "one"})
        self.assertTrue(stray.is_dir())

    def test_a_sweep_that_cannot_read_the_directory_is_not_a_failed_save(self):
        with patch.object(Path, "iterdir", side_effect=OSError("EACCES")):
            mesh_role._sweep_stale_tmp(self.path.parent)
        # And an unlink refusal does not either.
        self._aged(".mesh_role.dead.tmp", mesh_role._STALE_TMP_AGE * 2)
        with patch.object(Path, "unlink", side_effect=OSError("EPERM")):
            saved = mesh_role.save({"role": "cap", "reason": "one"})
        self.assertEqual(saved["role"], "cap")

    def test_the_sweep_does_not_grow_the_directory_over_many_writes(self):
        for i in range(50):
            mesh_role.save({"role": "re" if i % 2 else "cap", "reason": str(i)})
        self.assertEqual(list(self.path.parent.glob(".mesh_role.*")), [])


def _hub(**overrides):
    """Patch hub.yaml lookups for this module only, one key at a time.

    `patch("mesh_role.get", return_value=...)` answers every key with the
    same string, which is fine for the port tests above but would make
    production.host and production.cab_meshd_port the same value.
    """
    def fake(dotted, default=""):
        return overrides.get(dotted, default)

    return patch("mesh_role.get", side_effect=fake)


class CabHostTests(RoleFixture):
    """production.host is the value sync()'s probe hands to connect().

    mesh/meshctl.py has always refused a production.host that is not a bare
    hostname or IP — as a usage error, before any lookup. This module read
    the same key for the same cab_meshd probe and passed it through exactly
    as hub.yaml spelled it, so `xh detect` refused `1@evil.example` while
    `xh role sync` resolved it and dialled whatever came back. The grammar
    now lives in the backend, next to the create_connection and the TLS SNI,
    and both callers get it.
    """

    def setUp(self):
        super().setUp()
        # These cases exercise the real _detect_cap, so the tripwire moves
        # from the mock to the socket: what is under test is that no lookup
        # happens, not that a mock went uncalled. Restored before
        # RoleFixture.tearDown for the reason MeshRoleOfflineTests gives.
        self.detect_boom.stop()
        self.dialed = []

        def record(address, timeout=None):
            self.dialed.append(address)
            raise OSError("test tripwire: nothing may reach the LAN")

        self.conn = patch(
            "mesh.backends.xiaomi_cab.socket.create_connection", side_effect=record
        )
        self.conn.start()

    def tearDown(self):
        self.conn.stop()
        self.detect_boom.start()
        super().tearDown()

    def test_a_url_shaped_host_is_refused_and_never_dialled(self):
        for bad in ("192.168.1.202@evil.example", "192.168.1.202:19553",
                    "http://192.168.1.202/", "192.168.1.202/../x", "-Fevil",
                    "192.168.1.202 evil.example", "", "fd00::1%en0"):
            with self.subTest(host=bad):
                with _hub(**{"production.host": bad}):
                    host, why = mesh_role._cab_host()
                self.assertEqual(host, "")
                self.assertIn("production.host", why)
                self.assertEqual(self.dialed, [])

    def test_the_spellings_connect_can_use_are_kept(self):
        for good, want in (("192.168.1.202", "192.168.1.202"),
                           ("10.0.0.7", "10.0.0.7"),
                           ("XiaoQiang.local", "XiaoQiang.local"),
                           ("  192.168.1.202  ", "192.168.1.202"),
                           ("[fd00::1]", "fd00::1")):
            with self.subTest(host=good):
                with _hub(**{"production.host": good}):
                    host, why = mesh_role._cab_host()
                self.assertEqual((host, why), (want, ""))

    def test_a_refused_host_is_a_reason_and_not_a_no_cap_claim(self):
        # "no_cap" says the LAN has no CAP. We did not look, so it would be
        # a claim about the network made from a value we declined to dial —
        # the same distinction XH_OFFLINE's offline_not_probed draws.
        with _hub(**{"production.host": "192.168.1.202@evil.example"}):
            st = sync()
        self.assertEqual(self.dialed, [], "the refused host reached connect()")
        self.assertEqual(st["role"], "cap")
        self.assertEqual(st["reason"], "bad_host_not_probed")
        self.assertFalse(st["cap_detected"])
        # And the value itself is not copied into the state file: the key is
        # named instead, the way scripts/status.sh reports a refused host.
        self.assertEqual(st["cap_address"], "")
        self.assertNotIn("evil.example", self.path.read_text(encoding="utf-8"))

    def test_a_usable_host_still_probes_and_reports_no_cap(self):
        # Control for the case above: the guard has to refuse more, not
        # everything, and the recorded reason stays the plain no_cap.
        with _hub(**{"production.host": "203.0.113.9",
                     "production.cab_meshd_port": "19553"}):
            st = sync()
        self.assertEqual(self.dialed, [("203.0.113.9", 19553)])
        self.assertEqual(st["reason"], "no_cap")
        self.assertEqual(st["cap_address"], "203.0.113.9:19553")

    def test_detect_cap_names_the_key_without_echoing_a_long_value(self):
        with _hub(**{"production.host": "e" * 5000}):
            cap = mesh_role._detect_cap()
        self.assertFalse(cap["present"])
        self.assertTrue(cap["bad_host"])
        self.assertIn("production.host", cap["error"])
        self.assertLess(len(cap["error"]), 200)
        self.assertEqual(self.dialed, [])

    def test_a_refused_port_is_a_reason_and_not_a_no_cap_claim(self):
        # The port half of the same target. 19553 was dialled for a hub.yaml
        # that named something else, so `no_cap` was a claim about the LAN
        # made from a port nobody configured.
        with _hub(**{"production.host": "203.0.113.9",
                     "production.cab_meshd_port": "70000"}):
            st = sync()
        self.assertEqual(self.dialed, [], "the refused port reached connect()")
        self.assertEqual(st["role"], "cap")
        self.assertEqual(st["reason"], "bad_port_not_probed")
        self.assertFalse(st["cap_detected"])
        # Half an address is not one to record, the way a refused host is not.
        self.assertEqual(st["cap_address"], "")

    def test_a_port_that_int_would_fold_is_refused_not_dialled(self):
        with _hub(**{"production.host": "203.0.113.9",
                     "production.cab_meshd_port": "\uff19\uff15\uff15\uff13"}):
            st = sync()
        self.assertEqual(self.dialed, [])
        self.assertEqual(st["reason"], "bad_port_not_probed")

    def test_a_blank_port_still_probes_on_the_documented_default(self):
        # Control: an absent value is the default, not a refusal, so the
        # ordinary hub.yaml (and one missing the key) keeps probing 19553.
        with _hub(**{"production.host": "203.0.113.9",
                     "production.cab_meshd_port": ""}):
            st = sync()
        self.assertEqual(self.dialed, [("203.0.113.9", 19553)])
        self.assertEqual(st["reason"], "no_cap")
        self.assertEqual(st["cap_address"], "203.0.113.9:19553")

    def test_detect_cap_names_the_port_key_without_echoing_a_long_value(self):
        with _hub(**{"production.host": "203.0.113.9",
                     "production.cab_meshd_port": "9" * 5000}):
            cap = mesh_role._detect_cap()
        self.assertFalse(cap["present"])
        self.assertTrue(cap["bad_port"])
        self.assertIn("production.cab_meshd_port", cap["error"])
        self.assertLess(len(cap["error"]), 200)
        self.assertEqual(self.dialed, [])

    def test_a_tree_without_the_backend_does_not_blame_the_host(self):
        # lib/ is importable with no mesh/ alongside it. There is nothing to
        # dial with there, so the grammar was never consulted and the refusal
        # must not be blamed on the host.
        with patch.dict("sys.modules", {"mesh.backends.xiaomi_cab": None}):
            with _hub(**{"production.host": "192.168.1.202"}):
                host, why = mesh_role._cab_host()
        self.assertEqual((host, why), ("192.168.1.202", ""))


class MissingBackendTests(RoleFixture):
    """No backend to dial with is not evidence that the LAN has no CAP.

    `_detect_cap` reported the import failure and sync() dropped it, so a tree
    with no importable cab_meshd backend persisted `reason: no_cap` — the one
    reason this module treats as a verdict on the LAN — from a run that never
    opened a socket. It is the same mistake `offline_not_probed`,
    `bad_host_not_probed` and `bad_port_not_probed` were each added to stop,
    left in the one branch whose failure is not about a value in hub.yaml.

    Two real trees reach it: lib/ on its own (which `_cab_host` and
    `_offline_reason` are both written for), and a router running OpenWrt's
    python3-light, which ships no `ssl` module for the backend to import.
    """

    def setUp(self):
        super().setUp()
        # The real _detect_cap, with the socket wired to explode: what is
        # under test is that nothing is dialled *and* that the state says so.
        self.detect_boom.stop()
        self.dialed = []

        def record(address, timeout=None):
            self.dialed.append(address)
            raise OSError("test tripwire: nothing may reach the LAN")

        self.conn = patch(
            "mesh.backends.xiaomi_cab.socket.create_connection", side_effect=record
        )
        self.conn.start()

    def tearDown(self):
        self.conn.stop()
        self.detect_boom.start()
        super().tearDown()

    def _without_backend(self):
        # None in sys.modules is what makes `from ... import X` raise
        # ImportError, which is the shape of both real cases: no mesh/ on the
        # path, and a `import ssl` the interpreter cannot satisfy.
        return patch.dict("sys.modules", {"mesh.backends.xiaomi_cab": None})

    def test_sync_records_that_it_had_nothing_to_probe_with(self):
        with self._without_backend():
            with _hub(**{"production.host": "203.0.113.9"}):
                st = sync()
        self.assertEqual(self.dialed, [])
        # Same role transition as an unreachable CAP — we cannot claim to be an
        # RE for a CAP we never saw — but not the same reason.
        self.assertEqual(st["role"], "cap")
        self.assertFalse(st["cap_detected"])
        self.assertEqual(st["reason"], "no_backend_not_probed")
        self.assertIn("reason: no_backend_not_probed", format_state(st))

    def test_detect_cap_names_the_import_failure_and_the_target(self):
        with self._without_backend():
            with _hub(**{"production.host": "203.0.113.9",
                         "production.cab_meshd_port": "19553"}):
                cap = mesh_role._detect_cap()
        self.assertFalse(cap["present"])
        self.assertTrue(cap["no_backend"])
        self.assertTrue(cap["error"].startswith("cab_meshd backend unavailable:"))
        self.assertIn("xiaomi_cab", cap["error"])
        # The address is still reported, the way the offline branch reports
        # it: the target was fine, we had nothing to dial it with. A refused
        # host or port is the other way round and reports "".
        self.assertEqual(cap["address"], "203.0.113.9:19553")

    def test_a_host_verdict_is_not_invented_without_the_grammar_to_reach_it(self):
        # `_cab_host` gets the host grammar from the same module, so with the
        # backend absent it cannot consult it and returns the value unjudged
        # (its docstring says so). The state then names what actually stopped
        # the probe rather than a refusal that was never decided — and the
        # value that would have been refused is still never dialled, because
        # there is nothing to dial it with.
        with self._without_backend():
            with _hub(**{"production.host": "192.168.1.202@evil.example"}):
                st = sync()
        self.assertEqual(self.dialed, [])
        self.assertEqual(st["reason"], "no_backend_not_probed")
        # cap_address still reports the target this tree would have used, and
        # it is whatever hub.yaml says because nothing here could judge it —
        # bounded and stripped of control characters by _line() like every
        # other field, so an unjudged value cannot forge a line of the state.
        self.assertNotIn("\n", st["cap_address"])
        self.assertLessEqual(len(st["cap_address"]), mesh_role._MAX_FIELD)

    def test_with_the_backend_present_a_bad_host_is_still_the_reason(self):
        # Control for the case above: the grammar is reachable here, so the
        # more specific refusal is the one recorded.
        with _hub(**{"production.host": "192.168.1.202@evil.example"}):
            st = sync()
        self.assertEqual(self.dialed, [])
        self.assertEqual(st["reason"], "bad_host_not_probed")
        self.assertEqual(st["cap_address"], "")

    def test_the_offline_switch_outranks_it_with_or_without_the_backend(self):
        """The operator's decision not to look is the reason either way.

        `_offline_reason` used to read the switch only through the backend, so
        in the tree with none it answered "" — "nothing is pinned" — and
        `_detect_cap` had to ask it after the import to get any answer at all.
        A box running python3-light with XH_MESH_OFFLINE=1 therefore recorded
        `no_backend_not_probed`: true, but not the thing the operator set and
        not the thing they would clear to get a probe back.
        """
        with patch.dict(os.environ, {"XH_MESH_OFFLINE": "1",
                                     "XIAOMIHUB_ROOT": str(self.root)}):
            with _hub(**{"production.host": "203.0.113.9"}):
                st = sync()
            self.assertEqual(st["reason"], "offline_not_probed")
            with self._without_backend():
                with _hub(**{"production.host": "203.0.113.9"}):
                    st = sync()
                self.assertEqual(st["reason"], "offline_not_probed")
                # And the switch is readable on its own, which is what the
                # two injected-transport floors rest on.
                self.assertIn("XH_MESH_OFFLINE", mesh_role._offline_reason())
        self.assertEqual(self.dialed, [])

    def test_without_the_switch_the_missing_backend_is_still_the_reason(self):
        # Control for the case above: clearing the switch is what gets the
        # import failure back, not a tree that changed.
        with patch.dict(os.environ, {"XIAOMIHUB_ROOT": str(self.root)}):
            for name in ("XH_OFFLINE", "XH_MESH_OFFLINE"):
                os.environ.pop(name, None)
            with self._without_backend():
                with _hub(**{"production.host": "203.0.113.9"}):
                    st = sync()
        self.assertEqual(st["reason"], "no_backend_not_probed")
        self.assertEqual(self.dialed, [])

    def test_a_probe_that_ran_and_found_nothing_is_still_no_cap(self):
        # The control that keeps the new reason honest: a connect that failed
        # *is* evidence about the LAN, and must not be relabelled.
        with _hub(**{"production.host": "203.0.113.9",
                     "production.cab_meshd_port": "19553"}):
            st = sync()
        self.assertEqual(self.dialed, [("203.0.113.9", 19553)])
        self.assertEqual(st["reason"], "no_cap")
        self.assertEqual(st["cap_address"], "203.0.113.9:19553")

    def test_an_import_failure_is_not_confused_with_a_probe_failure(self):
        # The two used to share one try/except, which is how they came out
        # with one reason. A backend that imports and then raises from
        # detect() is a probe that ran.
        class _Boom:
            def __init__(self, **_kwargs):
                pass

            def detect(self):
                raise OSError("connection refused")

        with patch("mesh.backends.xiaomi_cab.XiaomiCabBackend", _Boom):
            with _hub(**{"production.host": "203.0.113.9"}):
                cap = mesh_role._detect_cap()
        self.assertFalse(cap["present"])
        self.assertFalse(cap.get("no_backend"))
        self.assertIn("OSError", cap["error"])

    def test_an_injected_probe_may_report_the_same_thing(self):
        # sync() reads the flag off whatever _cap_from_detect normalized, so a
        # caller wrapping its own probe can say "I did not look" too.
        st = sync(detect=lambda: {"present": False, "no_backend": True})
        self.assertEqual(st["reason"], "no_backend_not_probed")

    def test_join_is_refused_before_the_state_when_there_is_nothing_to_dial_with(self):
        """A join that had no backend is not a join that failed.

        The ImportError came out through `fn()`, which is try_join's "the join
        was attempted and raised" path: the file was left at `role: cap`,
        `reason: join_failed:ModuleNotFoundError` after a transient `joining`,
        and the CLI exited 1 — the code role.sh documents as "join ran but did
        not reach re". Nothing was dialled. Same answer the host and the port
        already get, in the same place.
        """
        with patch.dict(os.environ, {"XIAOMIHUB_ROOT": str(self.root)}):
            for name in ("XH_OFFLINE", "XH_MESH_OFFLINE"):
                os.environ.pop(name, None)
            with self._without_backend():
                with patch("mesh_role.join_gate_open", return_value=True):
                    with self.assertRaises(RuntimeError) as ctx:
                        try_join()
        self.assertIn("join refused", str(ctx.exception))
        self.assertIn("cab_meshd backend unavailable", str(ctx.exception))
        self.assertEqual(self.dialed, [])
        # Not even the transient "joining": the file was never written, as with
        # the offline switch and with a host this module would not dial.
        self.assertFalse(self.path.is_file())

    def test_the_cli_reports_that_refusal_as_rc2_and_writes_nothing(self):
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {"XIAOMIHUB_ROOT": str(self.root)}):
            for name in ("XH_OFFLINE", "XH_MESH_OFFLINE"):
                os.environ.pop(name, None)
            with self._without_backend():
                with patch("mesh_role.join_gate_open", return_value=True):
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = mesh_role.main(["join"])
        # 2 (refused), not 1 ("join ran but did not reach re").
        self.assertEqual(rc, 2)
        self.assertIn("join refused", err.getvalue())
        self.assertNotIn("join_failed", err.getvalue() + out.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        self.assertFalse(self.path.is_file())

    def test_an_injected_join_fn_still_runs_without_the_backend(self):
        # The refusal speaks for the transport this module opens. A caller that
        # brought its own does not need mesh/ to be importable at all — the
        # same reading the host and port checks already have.
        called = []
        with patch.dict(os.environ, {"XIAOMIHUB_ROOT": str(self.root)}):
            for name in ("XH_OFFLINE", "XH_MESH_OFFLINE"):
                os.environ.pop(name, None)
            with self._without_backend():
                with patch("mesh_role.join_gate_open", return_value=True):
                    st = try_join(join_fn=lambda: called.append("join"))
        self.assertEqual(called, ["join"])
        self.assertEqual(st["role"], "joining")
        self.assertEqual(st["reason"], "sync_reply_sent")


class OfflineFloorWithoutTheBackendTests(RoleFixture):
    """XH_OFFLINE is a floor, and it was read through a module that may be gone.

    `_offline_reason` asked mesh/backends/xiaomi_cab.py for the switch and
    answered "" when that import failed — "nothing is pinned" — in the two
    trees the rest of this module is written for: lib/ alone on sys.path, and
    OpenWrt's python3-light, whose interpreter ships no `ssl`.

    The switch means "this process does not go on the wire", not "this process
    does not open its own socket", which is why `_cap_from_detect` and
    `try_join` ask before running a caller's `detect` or `join_fn`. In that
    tree those two asks answered "not pinned", so the only probe the switch
    still stopped was the one that needed the missing backend to run at all.
    """

    def _pinned(self, name):
        return patch.dict(os.environ, {name: "1", "XIAOMIHUB_ROOT": str(self.root)})

    def _without_backend(self):
        return patch.dict("sys.modules", {"mesh.backends.xiaomi_cab": None})

    def test_offline_reason_names_the_switch_without_the_backend(self):
        for name in ("XH_OFFLINE", "XH_MESH_OFFLINE"):
            with self.subTest(env=name):
                with self._pinned(name):
                    with self._without_backend():
                        why = mesh_role._offline_reason()
                self.assertIn(name, why)
                # Same sentence the backend hands back, so a report does not
                # depend on which of the two answered.
                self.assertIn("offline mode is pinned", why)

    def test_an_unpinned_tree_without_the_backend_is_still_not_pinned(self):
        with patch.dict(os.environ, {"XIAOMIHUB_ROOT": str(self.root)}):
            for name in ("XH_OFFLINE", "XH_MESH_OFFLINE"):
                os.environ.pop(name, None)
            with self._without_backend():
                self.assertEqual(mesh_role._offline_reason(), "")

    def test_a_falsey_value_does_not_pin_a_process_that_asked_not_to_be(self):
        # The backend reads a value and not a bare presence; this reader has to
        # agree, or XH_OFFLINE=0 would mean opposite things in one process.
        for value in ("0", "false", "no", "off", "", "  "):
            with self.subTest(value=value):
                with patch.dict(os.environ, {"XH_OFFLINE": value,
                                             "XIAOMIHUB_ROOT": str(self.root)}):
                    with self._without_backend():
                        self.assertEqual(mesh_role._offline_reason(), "")

    def test_an_injected_probe_does_not_run_while_pinned(self):
        with self._pinned("XH_OFFLINE"):
            with self._without_backend():
                st = sync(detect=lambda: self.fail("probed while pinned offline"))
        self.assertEqual(st["role"], "cap")
        self.assertEqual(st["reason"], "offline_not_probed")

    def test_an_injected_join_fn_does_not_run_while_pinned(self):
        with self._pinned("XH_MESH_OFFLINE"):
            with self._without_backend():
                with patch("mesh_role.join_gate_open", return_value=True):
                    with self.assertRaises(RuntimeError) as ctx:
                        try_join(join_fn=lambda: self.fail("joined while pinned offline"))
        self.assertIn("XH_MESH_OFFLINE", str(ctx.exception))
        self.assertFalse(self.path.is_file())

    def test_the_cli_join_is_rc2_without_the_backend_and_pinned(self):
        out, err = io.StringIO(), io.StringIO()
        with self._pinned("XH_OFFLINE"):
            with self._without_backend():
                with patch("mesh_role.join_gate_open", return_value=True):
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = mesh_role.main(["join"])
        self.assertEqual(rc, 2)
        self.assertIn("XH_OFFLINE", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        self.assertFalse(self.path.is_file())


class UnwritableStateCliTests(RoleFixture):
    """A role this module cannot write down is not a join that did not land.

    save() is mkstemp + fsync + os.replace in data/local, and the box this
    targets is an OpenWrt router: a read-only rootfs, a full flash and a
    directory the caller cannot write are all ordinary. The OSError came out of
    main() as a traceback and SystemExit(1), and 1 is the code both _USAGE and
    scripts/role.sh document as "join ran but did not reach re" — so the
    `role.sh sync` that runs on a timer reported a join outcome for a write
    that failed.
    """

    def _readonly(self):
        parent = self.path.parent
        parent.mkdir(parents=True, exist_ok=True)
        mode = parent.stat().st_mode
        os.chmod(parent, 0o555)

        def restore():
            # Cleanups run after tearDown, which has already removed the tree.
            try:
                os.chmod(parent, mode)
            except OSError:
                pass

        self.addCleanup(restore)

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = mesh_role.main(argv)
        return rc, out.getvalue(), err.getvalue()

    @unittest.skipIf(os.geteuid() == 0, "root ignores the directory mode")
    def test_sync_and_reset_report_rc3_without_a_traceback(self):
        self._readonly()
        for cmd in ("sync", "reset"):
            with self.subTest(cmd=cmd):
                with patch("mesh_role._detect_cap",
                           return_value={"present": False, "address": "",
                                         "error": "", "no_backend": True}):
                    rc, out, err = self._run([cmd])
                self.assertEqual(rc, 3)
                self.assertIn("the role state could not be written", err)
                self.assertNotIn("Traceback", err)
                # No half-written report either: format_state() would be
                # describing a state that was never stored.
                self.assertEqual(out, "")
                self.assertFalse(self.path.is_file())

    @unittest.skipIf(os.geteuid() == 0, "root ignores the directory mode")
    def test_join_reports_rc3_rather_than_the_join_outcome_code(self):
        self._readonly()
        self.join_boom.stop()
        self.addCleanup(self.join_boom.start)
        with patch("mesh_role._default_join", return_value=None):
            with patch("mesh_role.join_gate_open", return_value=True):
                with patch("mesh_role._join_backend_missing", return_value=""):
                    with patch("mesh_role._cab_host", return_value=("10.0.0.7", "")):
                        rc, _out, err = self._run(["join"])
        self.assertEqual(rc, 3)
        self.assertIn("the role state could not be written", err)
        self.assertNotIn("Traceback", err)

    def test_show_still_answers_when_the_directory_cannot_be_written(self):
        # Control: `show` writes nothing, so it must not pick up the new code.
        self._readonly()
        rc, out, err = self._run(["show"])
        self.assertEqual(rc, 0)
        self.assertIn("role: alone", out)
        self.assertEqual(err, "")

    def test_the_usage_documents_the_code(self):
        rc, out, _err = self._run(["--help"])
        self.assertEqual(rc, 0)
        self.assertIn("3 the role state could not be written", out)


class ClosedSinkTests(RoleFixture):
    """The exit table has four codes. A failed flush answers with a fifth.

    _print_state() already goes through jsonout.write(), so `xh role show |
    head -1` is a quiet non-zero. The stderr side was left to bare print()s,
    which put the same failure one redirection away -- and on the join path it
    costs the state readout as well, because the refusal is written first:

        except RuntimeError as exc:
            print(exc, file=sys.stderr)     # raised on a closed stderr
            _print_state(load())            # so this never ran

    _USAGE and scripts/role.sh both publish 0/1/2/3, and 120 -- CPython's status
    for a failed flush at exit -- is not among them. That is the confusion
    _unwritable() exists to prevent, reached by a different route: `role.sh sync`
    on a timer cannot tell 120 from anything this file chose.
    """

    #: The whole table _USAGE and scripts/role.sh document. 120 is not in it.
    DOCUMENTED = (0, 1, 2, 3)

    def _run_with_broken_stderr(self, argv):
        out = io.StringIO()

        class Broken(io.StringIO):
            def write(self, _text):
                raise BrokenPipeError(32, "Broken pipe")

        with patch.object(jsonout, "_stderr_lost", False), \
             patch.object(sys, "stdout", out), patch.object(sys, "stderr", Broken()):
            rc = mesh_role.main(argv)
        return rc, out.getvalue()

    def test_a_refused_join_still_shows_the_state_after_the_refusal(self):
        """The display is the point of the command; the reason was the extra."""
        shown = []
        with patch.object(mesh_role, "try_join",
                          side_effect=RuntimeError("join refused: gate closed")), \
             patch.object(mesh_role, "_print_state",
                          side_effect=lambda st: shown.append(st) or 0):
            rc, _out = self._run_with_broken_stderr(["join"])
        self.assertEqual(rc, 2)
        self.assertEqual(len(shown), 1, "the refusal took the state readout")

    def test_a_usage_error_keeps_its_exit_two_with_stderr_gone(self):
        for argv in (["bogus"], ["show", "extra"], ["--nope"]):
            with self.subTest(argv=argv):
                rc, _out = self._run_with_broken_stderr(argv)
                self.assertIn(rc, self.DOCUMENTED)
                self.assertEqual(rc, 2)

    def test_an_unwritable_state_keeps_its_own_code_three(self):
        """Which is the whole reason _unwritable() does not reuse 1."""
        with patch.object(mesh_role, "sync",
                          side_effect=OSError(30, "Read-only file system")):
            rc, _out = self._run_with_broken_stderr(["sync"])
        self.assertEqual(rc, 3)

    def test_help_goes_through_the_guarded_stdout_too(self):
        """`xh role help | head -1` was a bare print(), so it exited 120."""
        out = io.StringIO()
        with patch.object(sys, "stdout", out):
            self.assertEqual(mesh_role.main(["help"]), 0)
        text = out.getvalue()
        self.assertIn("exit codes:", text)
        self.assertIn("3 the role state could not be written", text)
        # One trailing newline, as print() gave it: the usage has none of its own.
        self.assertTrue(text.endswith("could not be written\n"))
        self.assertFalse(text.endswith("\n\n"))

    def test_every_command_stays_in_the_table_behind_a_merged_closed_pipe(self):
        """End to end, with both sinks on a pipe whose read end is already gone."""
        env = dict(os.environ)
        env.update(PYTHONPATH=str(Path(mesh_role.__file__).parent),
                   XIAOMIHUB_ROOT=str(self.root), XH_OFFLINE="1")
        for argv, want in ((["show"], 1), (["help"], 1), (["sync"], 1),
                           (["bogus"], 2), (["join"], 2)):
            with self.subTest(argv=argv):
                read_fd, write_fd = os.pipe()
                os.close(read_fd)
                try:
                    proc = subprocess.run(
                        [sys.executable, str(Path(mesh_role.__file__)), *argv],
                        stdout=write_fd, stderr=write_fd, env=env, timeout=120,
                    )
                finally:
                    os.close(write_fd)
                self.assertIn(proc.returncode, self.DOCUMENTED,
                              f"{argv}: {proc.returncode} is not in the exit table")
                # 1 for the three that render state or usage on stdout: that is
                # jsonout.write()'s answer for a document it could not write, and
                # what `xh role show | head -1` has always returned.
                self.assertEqual(proc.returncode, want, argv)

    def test_an_open_run_is_unchanged(self):
        """The control: the guard must not cost the output it protects."""
        env = dict(os.environ)
        env.update(PYTHONPATH=str(Path(mesh_role.__file__).parent),
                   XIAOMIHUB_ROOT=str(self.root), XH_OFFLINE="1")
        for argv, marker in ((["show"], b"role:"), (["help"], b"exit codes:")):
            with self.subTest(argv=argv):
                proc = subprocess.run(
                    [sys.executable, str(Path(mesh_role.__file__)), *argv],
                    capture_output=True, env=env, timeout=120,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn(marker, proc.stdout)
                self.assertEqual(proc.stderr, b"")

    def test_a_usage_refusal_still_prints_both_lines_to_a_working_stderr(self):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(jsonout, "_stderr_lost", False), \
             patch.object(sys, "stdout", out), patch.object(sys, "stderr", err):
            self.assertEqual(mesh_role.main(["bogus"]), 2)
        text = err.getvalue()
        self.assertIn("mesh_role.py:", text)
        self.assertIn("exit codes:", text, "the usage block follows the reason")
        self.assertTrue(text.endswith("could not be written\n"))


class JoinTargetTests(RoleFixture):
    """join must dial the box hub.yaml names, like sync's probe does.

    `XiaomiCabBackend()` with no arguments takes the dataclass defaults —
    192.168.1.202:19553, the live gateway — so an operator who pointed
    production.host at their own spare router had sync() probe that router
    and `xh role join` mutate the production CAP's WHC mesh instead. That is
    the one risk flipping lan_plane.cab_meshd_join is documented as carrying,
    landing on the person who took the documented precaution.
    """

    def setUp(self):
        super().setUp()
        self.join_boom.stop()
        self.built = []

        class Recorder:
            def __init__(inner, host="192.168.1.202", port=19553, **kw):
                self.built.append((host, port))

            def join(inner):
                return None

        self.backend = patch("mesh.backends.xiaomi_cab.XiaomiCabBackend", Recorder)
        self.backend.start()

    def tearDown(self):
        self.backend.stop()
        self.join_boom.start()
        super().tearDown()

    def test_join_targets_the_configured_host_and_port(self):
        with _hub(**{"production.host": "10.0.0.7",
                     "production.cab_meshd_port": "29553"}):
            with patch("mesh_role.join_gate_open", return_value=True):
                st = try_join()
        self.assertEqual(self.built, [("10.0.0.7", 29553)])
        self.assertEqual(st["role"], "joining")
        self.assertEqual(st["reason"], "sync_reply_sent")

    def test_join_is_refused_before_any_state_when_the_host_is_unusable(self):
        with _hub(**{"production.host": "10.0.0.7@evil.example"}):
            with patch("mesh_role.join_gate_open", return_value=True):
                with self.assertRaises(RuntimeError) as ctx:
                    try_join()
        self.assertEqual(self.built, [])
        self.assertIn("join refused", str(ctx.exception))
        self.assertIn("production.host", str(ctx.exception))
        # Not even the transient "joining" state, as with the offline switch.
        self.assertFalse(self.path.is_file())

    def test_the_cli_reports_that_refusal_as_rc2(self):
        out, err = io.StringIO(), io.StringIO()
        with _hub(**{"production.host": "http://10.0.0.7/"}):
            with patch("mesh_role.join_gate_open", return_value=True):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = mesh_role.main(["join"])
        self.assertEqual(rc, 2)
        self.assertIn("join refused", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        self.assertNotEqual(load()["role"], "re")

    def test_join_is_refused_before_any_state_when_the_port_is_unusable(self):
        with _hub(**{"production.host": "10.0.0.7",
                     "production.cab_meshd_port": "70000"}):
            with patch("mesh_role.join_gate_open", return_value=True):
                with self.assertRaises(RuntimeError) as ctx:
                    try_join()
        self.assertEqual(self.built, [])
        self.assertIn("join refused", str(ctx.exception))
        self.assertIn("production.cab_meshd_port", str(ctx.exception))
        self.assertFalse(self.path.is_file())

    def test_an_injected_join_fn_is_still_the_callers_own(self):
        # try_join(join_fn=...) does not go through the backend, so the host
        # check must not speak for a transport it knows nothing about.
        called = []
        with _hub(**{"production.host": "10.0.0.7@evil.example"}):
            with patch("mesh_role.join_gate_open", return_value=True):
                st = try_join(join_fn=lambda: called.append("join"))
        self.assertEqual(called, ["join"])
        self.assertEqual(st["role"], "joining")
        self.assertEqual(st["reason"], "sync_reply_sent")
        self.assertEqual(self.built, [])


if __name__ == "__main__":
    unittest.main()
