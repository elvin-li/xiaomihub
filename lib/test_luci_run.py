"""Offline tests for luci/run.py, the sidecar supervisor.

LAN is a child of lan/run.py, armed only while the start flag exists *and*
lan_plane.enabled is true. Removing the flag stops that child and must not
call luci_shim.close() — close() is the process-death path. The
production-central observer is a third child and stays up across LAN
arm/disarm.

Same PID-1 rules as ot/run.py: SIGTERM-aware, import failure is exit 1 with
no traceback. Process tests bind loopback only, on ephemeral ports — never
54321, 5353, :80 or 18088.
"""
from __future__ import annotations

import importlib.util
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _load_run():
    spec = importlib.util.spec_from_file_location(
        "luci_run_under_test", REPO / "luci" / "run.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_shim():
    spec = importlib.util.spec_from_file_location(
        "luci_shim_luci_run_under_test", REPO / "luci" / "luci_shim.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class FakeProc:
    """Minimal Popen stand-in: poll() is None until SIGTERM."""

    def __init__(self):
        self._code = None
        self.signals = []

    def poll(self):
        return self._code

    def send_signal(self, sig):
        self.signals.append(sig)
        self._code = 0

    def wait(self, timeout=None):  # noqa: ARG002
        return self._code

    def kill(self):
        self._code = 9


class ArmedFlagTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_run()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.flag = Path(self.tmp.name) / "lan-armed"

    def test_xh_lan_armed_override_is_the_flag(self):
        os.environ["XH_LAN_ARMED"] = str(self.flag)
        self.addCleanup(os.environ.pop, "XH_LAN_ARMED", None)
        self.assertEqual(self.mod.armed_flag(), self.flag)

    def test_flag_armed_is_false_when_missing(self):
        os.environ["XH_LAN_ARMED"] = str(self.flag)
        self.addCleanup(os.environ.pop, "XH_LAN_ARMED", None)
        self.assertFalse(self.mod._flag_armed())

    def test_flag_armed_is_true_when_present(self):
        os.environ["XH_LAN_ARMED"] = str(self.flag)
        self.addCleanup(os.environ.pop, "XH_LAN_ARMED", None)
        self.flag.write_text("", encoding="utf-8")
        self.assertTrue(self.mod._flag_armed())

    def test_lan_wanted_needs_flag_and_gate(self):
        os.environ["XH_LAN_ARMED"] = str(self.flag)
        self.addCleanup(os.environ.pop, "XH_LAN_ARMED", None)
        self.mod._master_gate_open = lambda: True
        self.assertFalse(self.mod.lan_wanted())
        self.flag.write_text("", encoding="utf-8")
        self.assertTrue(self.mod.lan_wanted())
        self.mod._master_gate_open = lambda: False
        self.assertFalse(self.mod.lan_wanted())


class LanWantedHubconfTests(unittest.TestCase):
    """lan_wanted through real hubconf/lanplane. Do not mock _master_gate_open.

    Isolated from advertise_ip(): a missing hub.yaml or a 192.168.139.2 env
    must not keep the LAN child up.
    """

    def setUp(self):
        import hubconf

        self.mod = _load_run()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.flag = Path(self.tmp.name) / "lan-armed"
        os.environ["XH_LAN_ARMED"] = str(self.flag)
        self.addCleanup(os.environ.pop, "XH_LAN_ARMED", None)
        self._orig_hub = hubconf.HUB
        self.hub = Path(self.tmp.name) / "hub.yaml"
        hubconf.HUB = self.hub
        hubconf.invalidate_cache()

        def _restore():
            hubconf.HUB = self._orig_hub
            hubconf.invalidate_cache()

        self.addCleanup(_restore)

    def test_lan_wanted_false_if_hub_yaml_missing_even_when_armed(self):
        self.flag.write_text("", encoding="utf-8")
        self.assertFalse(self.mod.lan_wanted())
        import lanplane
        self.assertFalse(lanplane.lan_wanted(armed=True))

    def test_lan_wanted_false_if_hub_yaml_unreadable_even_when_armed(self):
        os.mkfifo(self.hub)
        self.flag.write_text("", encoding="utf-8")
        self.assertFalse(self.mod.lan_wanted())

    def test_lan_wanted_true_with_flag_and_readable_enabled_hub(self):
        self.hub.write_text("lan_plane:\n  enabled: true\n", encoding="utf-8")
        self.assertFalse(self.mod.lan_wanted())
        self.flag.write_text("", encoding="utf-8")
        self.assertTrue(self.mod.lan_wanted())
        import lanplane
        self.assertTrue(lanplane.lan_wanted(armed=True))
        self.assertFalse(lanplane.lan_wanted(armed=False))

    def test_lan_wanted_true_via_fallback_when_primary_unreadable(self):
        fb = Path(self.tmp.name) / "data" / "local" / "hub.yaml"
        fb.parent.mkdir(parents=True)
        fb.write_text("lan_plane:\n  enabled: true\n", encoding="utf-8")
        os.mkfifo(self.hub)
        self.flag.write_text("", encoding="utf-8")
        self.assertTrue(self.mod.lan_wanted())

    def test_lan_wanted_ignores_orbstack_advertise_env(self):
        os.environ["MIIO_ADVERTISE_IP"] = "192.168.139.2"
        self.addCleanup(os.environ.pop, "MIIO_ADVERTISE_IP", None)
        self.flag.write_text("", encoding="utf-8")
        self.assertFalse(self.mod.lan_wanted())


class ReconcileTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_run()

    def test_want_false_does_not_spawn(self):
        spawned = []

        def spawn():
            spawned.append(True)
            raise AssertionError("LAN child must not start without the flag")

        child = self.mod.reconcile_lan(
            None, want=False, spawn=spawn, stop_child=lambda p: None
        )
        self.assertIsNone(child)
        self.assertEqual(spawned, [])

    def test_want_true_spawns(self):
        proc = FakeProc()
        child = self.mod.reconcile_lan(
            None, want=True, spawn=lambda: proc, stop_child=lambda p: None
        )
        self.assertIs(child, proc)

    def test_disarm_stops_child_and_does_not_need_luci_close(self):
        proc = FakeProc()
        stopped = []
        child = self.mod.reconcile_lan(
            proc, want=False, spawn=lambda: None, stop_child=stopped.append
        )
        self.assertIsNone(child)
        self.assertEqual(stopped, [proc])


class LoopTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_run()

    def test_no_flag_does_not_start_lan_workers(self):
        luci = threading.Thread(target=lambda: time.sleep(30), name="luci", daemon=True)
        stop = threading.Event()
        spawned = []

        def spawn():
            spawned.append(True)
            raise AssertionError("LAN spawned without the flag")

        threading.Timer(0.08, stop.set).start()
        rc = self.mod._loop(
            stop, luci, poll=0.02, wanted=lambda: False, spawn=spawn,
            stop_child=lambda p: None,
            obs_wanted=lambda: False, spawn_obs=lambda: None,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(spawned, [])
        self.assertTrue(luci.is_alive())

    def test_with_flag_starts_lan_workers(self):
        luci = threading.Thread(target=lambda: time.sleep(30), name="luci", daemon=True)
        stop = threading.Event()
        proc = FakeProc()
        spawned = []

        def spawn():
            spawned.append(True)
            return proc

        threading.Timer(0.08, stop.set).start()
        rc = self.mod._loop(
            stop, luci, poll=0.02, wanted=lambda: True, spawn=spawn,
            stop_child=lambda p: None,
            obs_wanted=lambda: False, spawn_obs=lambda: None,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(spawned, [True])

    def test_stop_flag_does_not_call_luci_close(self):
        """Disarming LAN is not process death: luci_shim.close stays uncalled."""
        luci = threading.Thread(target=lambda: time.sleep(30), name="luci", daemon=True)
        stop = threading.Event()
        want = {"on": True}
        proc = FakeProc()
        spawned = []
        stopped = []

        def spawn():
            spawned.append(True)
            return proc

        def wanted():
            return want["on"]

        def after_start():
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and not spawned:
                time.sleep(0.01)
            want["on"] = False
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and not stopped:
                time.sleep(0.01)
            stop.set()

        threading.Thread(target=after_start, daemon=True).start()
        rc = self.mod._loop(
            stop, luci, poll=0.02, wanted=wanted, spawn=spawn,
            stop_child=stopped.append,
            obs_wanted=lambda: False, spawn_obs=lambda: None,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(spawned, [True])
        self.assertEqual(stopped, [proc])
        self.assertTrue(luci.is_alive())

    def test_luci_death_exits_nonzero(self):
        dead = threading.Thread(target=lambda: None, name="luci", daemon=True)
        rc = self.mod._loop(
            threading.Event(), dead, poll=0.02, wanted=lambda: False,
            spawn=lambda: None, stop_child=lambda p: None,
            obs_wanted=lambda: False, spawn_obs=lambda: None,
        )
        self.assertEqual(rc, 1)

    def test_a_stop_before_startup_starts_nothing(self):
        class Tripwire:
            name = "tripwire"

            def start(self):
                raise AssertionError("luci was started after the stop")

            def is_alive(self):
                return False

        stop = threading.Event()
        stop.set()
        spawned = []
        self.assertEqual(
            self.mod._loop(
                stop, Tripwire(), poll=5.0, wanted=lambda: True,
                spawn=lambda: spawned.append(True), stop_child=lambda p: None,
                obs_wanted=lambda: False, spawn_obs=lambda: None,
            ),
            0,
        )
        self.assertEqual(spawned, [])

    def test_worker_that_cannot_start_exits_nonzero(self):
        class Unstartable:
            name = "unstartable"

            def start(self):
                raise RuntimeError("can't start new thread")

            def is_alive(self):
                return False

        rc = self.mod._loop(
            threading.Event(), Unstartable(), poll=0.02, wanted=lambda: False,
            spawn=lambda: None, stop_child=lambda p: None,
            obs_wanted=lambda: False, spawn_obs=lambda: None,
        )
        self.assertEqual(rc, 1)

    def test_observer_starts_without_lan_flag(self):
        luci = threading.Thread(target=lambda: time.sleep(30), name="luci", daemon=True)
        stop = threading.Event()
        proc = FakeProc()
        spawned = []

        def spawn_obs():
            spawned.append(True)
            return proc

        threading.Timer(0.08, stop.set).start()
        rc = self.mod._loop(
            stop, luci, poll=0.02, wanted=lambda: False,
            spawn=lambda: (_ for _ in ()).throw(AssertionError("LAN spawned")),
            stop_child=lambda p: None,
            obs_wanted=lambda: True, spawn_obs=spawn_obs,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(spawned, [True])

    def test_observer_env_does_not_set_observer_only_on_parent(self):
        os.environ.pop("XH_MDNS_OBSERVER_ONLY", None)
        os.environ.pop("XH_MDNS_OBSERVER_PIDFILE", None)
        env = self.mod.observer_env()
        self.assertEqual(env["XH_MDNS_OBSERVER_ONLY"], "1")
        self.assertNotEqual(os.environ.get("XH_MDNS_OBSERVER_ONLY"), "1")
        self.assertTrue(env["XH_MDNS_OBSERVER_PIDFILE"].endswith("mdns-observer.sidecar.pid"))
        self.assertNotIn("XH_MDNS_OBSERVER_PIDFILE", os.environ)


class StopLanTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_run()

    def test_stop_lan_sends_sigterm(self):
        proc = FakeProc()
        self.mod.stop_lan(proc, timeout=1.0)
        self.assertEqual(proc.signals, [signal.SIGTERM])
        self.assertEqual(proc.poll(), 0)

    def test_stop_lan_none_is_noop(self):
        self.mod.stop_lan(None)


class LuciShimCloseTests(unittest.TestCase):
    def setUp(self):
        saved = {
            key: os.environ.get(key)
            for key in (
                "IDENTITY_DIR",
                "XIAOMIHUB_ROOT",
                "LUCI_PORT",
                "LUCI_BIND",
                "LUCI_PASSWORD",
            )
        }

        def _restore():
            for key, val in saved.items():
                if val is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = val

        self.addCleanup(_restore)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        os.environ["IDENTITY_DIR"] = tmp.name
        os.environ["XIAOMIHUB_ROOT"] = str(REPO)
        os.environ["LUCI_PORT"] = "0"
        os.environ["LUCI_PASSWORD"] = "test"
        os.environ.pop("LUCI_BIND", None)
        self.mod = _load_shim()

    def test_close_without_server_is_noop(self):
        self.mod.close()

    def test_close_unblocks_main(self):
        t = threading.Thread(target=self.mod.main, name="luci_shim", daemon=True)
        t.start()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            with self.mod._ACTIVE_LOCK:
                httpd = self.mod._ACTIVE_HTTP
            if httpd is not None:
                host, port = httpd.server_address[:2]
                self.assertEqual(host, "127.0.0.1")
                self.assertNotEqual(port, 18088)
                break
            time.sleep(0.02)
        else:
            self.fail("luci_shim.main() never registered a server")
        self.mod.close()
        t.join(5.0)
        self.assertFalse(t.is_alive())


class RunProcessTests(unittest.TestCase):
    """luci/run.py as PID 1 of the luci_shim unit. No LAN child without a flag."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ident = Path(self.tmp.name) / "identity"
        self.ident.mkdir()
        self.flag = Path(self.tmp.name) / "lan-armed"

    def _spawn(self, extra_env: dict, *, drop=()):
        env = dict(os.environ)
        for name in drop:
            env.pop(name, None)
        env.update(
            {
                "LUCI_BIND": "127.0.0.1",
                "LUCI_PORT": "0",
                "IDENTITY_DIR": str(self.ident),
                "XIAOMIHUB_ROOT": str(REPO),
                "XIAOMIHUB_LIB": str(REPO / "lib"),
                "XH_LAN_ARMED": str(self.flag),
                "XH_OFFLINE": "1",
                "XH_MDNS_OBSERVER_PIDFILE": str(Path(self.tmp.name) / "mdns-observer.pid"),
                "XH_PRODUCTION_SEEN_FILE": str(Path(self.tmp.name) / "production-central.seen"),
                "LUCI_PASSWORD": "test",
                "MESH_ICON_HOST": "127.0.0.1",
                "MESH_ICON_PORT": "0",
            }
        )
        env.update(extra_env)
        proc = subprocess.Popen(
            [sys.executable, "-u", str(REPO / "luci" / "run.py")],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        err_lines: list[str] = []
        out_lines: list[str] = []
        pump_err = threading.Thread(
            target=lambda: err_lines.extend(proc.stderr), daemon=True
        )
        pump_out = threading.Thread(
            target=lambda: out_lines.extend(proc.stdout), daemon=True
        )
        pump_err.start()
        pump_out.start()
        self.addCleanup(self._reap, proc, pump_err, pump_out)
        return proc, err_lines, out_lines

    @staticmethod
    def _reap(proc, pump_err, pump_out):
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        proc.wait(timeout=10)
        pump_err.join(5.0)
        pump_out.join(5.0)
        proc.stdout.close()
        proc.stderr.close()

    @staticmethod
    def _wait_for(lines, needle, timeout=20.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if any(needle in line for line in list(lines)):
                return True
            time.sleep(0.02)
        return False

    def test_no_flag_does_not_start_lan_and_sigterm_exits_zero(self):
        proc, err, out = self._spawn({})
        self.assertTrue(
            self._wait_for(err, "luci shim http://127.0.0.1:"),
            f"luci never came up: stderr={err} stdout={out}",
        )
        self.assertTrue(
            self._wait_for(err, "starting observer"),
            f"observer never started: stderr={err} stdout={out}",
        )
        log = "".join(err) + "".join(out)
        self.assertNotIn("starting lan/run.py", log)
        self.assertIn("starting observer", log)
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(timeout=20), 0, f"stderr={err} stdout={out}")
        log = "".join(err) + "".join(out)
        self.assertIn("received shutdown signal", log)
        self.assertIn("exit 0", log)
        self.assertNotIn("Traceback", log)
        self.assertNotIn("starting lan/run.py", log)

    def test_unimportable_worker_is_a_logged_exit_one(self):
        empty = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, empty, True)
        shutil.copy(REPO / "luci" / "run.py", Path(empty) / "run.py")
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env["XIAOMIHUB_ROOT"] = empty
        env["XIAOMIHUB_LIB"] = str(Path(empty) / "no-such-lib")
        proc = subprocess.Popen(
            [sys.executable, "-u", str(Path(empty) / "run.py")],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            cwd=empty,
        )
        err_lines: list[str] = []
        out_lines: list[str] = []
        pump_err = threading.Thread(
            target=lambda: err_lines.extend(proc.stderr), daemon=True
        )
        pump_out = threading.Thread(
            target=lambda: out_lines.extend(proc.stdout), daemon=True
        )
        pump_err.start()
        pump_out.start()
        self.addCleanup(self._reap, proc, pump_err, pump_out)
        self.assertEqual(proc.wait(timeout=20), 1, f"stderr: {err_lines}")
        log = "".join(err_lines)
        self.assertIn("worker import failed", log)
        self.assertNotIn("Traceback", log)


if __name__ == "__main__":
    unittest.main()
