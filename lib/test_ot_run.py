"""Offline tests for ot/run.py, the ot_host supervisor.

Same shape as lib/test_run.py (lan/run.py): SIGTERM-aware, import failure is
exit 1 with no traceback from PID 1. Process tests bind loopback only, on
ephemeral ports — never 54322/54323, 18765, 8086 or 18883.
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
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]


def _load_run():
    spec = importlib.util.spec_from_file_location(
        "ot_run_under_test", REPO / "ot" / "run.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_file(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _free_tcp_ports(n: int) -> list[int]:
    """Distinct ephemeral loopback ports, released again."""
    socks = []
    ports = []
    try:
        for _ in range(n):
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe.bind(("127.0.0.1", 0))
            socks.append(probe)
            ports.append(probe.getsockname()[1])
    finally:
        for probe in socks:
            probe.close()
    return ports


class SuperviseTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_run()

    def test_vendor_ot_wanted_requires_flag(self):
        with patch.dict(os.environ, {"XH_VENDOR_OT": "", "XH_OFFLINE": ""}, clear=False):
            os.environ.pop("XH_VENDOR_OT", None)
            self.assertFalse(self.mod.vendor_ot_wanted())
        with patch.dict(os.environ, {"XH_VENDOR_OT": "1", "XH_OFFLINE": "1"}):
            self.assertFalse(self.mod.vendor_ot_wanted())

    def test_start_miio_client_preloads_bindlocal54321(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.mod._MIIO_DIR = Path(tmp.name) / "miio_ot"
        with patch.object(self.mod.subprocess, "Popen") as popen:
            popen.return_value = unittest.mock.Mock()
            self.mod._start_miio_client()
        cmd = popen.call_args[0][0]
        self.assertEqual(cmd[0], str(self.mod._MIIO_LOADER))
        self.assertIn("--library-path", cmd)
        self.assertIn("--preload", cmd)
        preload_at = cmd.index("--preload")
        self.assertEqual(cmd[preload_at + 1], str(self.mod._MIIO_BINDLOCAL))
        self.assertTrue(str(self.mod._MIIO_BINDLOCAL).endswith(
            "libbindlocal54321.so"
        ))
        self.assertLess(preload_at, cmd.index(str(self.mod._MIIO_CLIENT)))
        self.assertNotIn("libifhide.so", "".join(cmd))
        joined = " ".join(cmd)
        self.assertNotIn("54322", joined)
        self.assertNotIn("54323", joined)

    def test_worker_death_exits_nonzero(self):
        dead = threading.Thread(target=lambda: None, name="dead", daemon=True)
        stop = threading.Event()
        rc = self.mod._supervise((dead,), stop, poll=0.02)
        self.assertEqual(rc, 1)

    def test_stop_signal_exits_zero(self):
        alive = threading.Thread(
            target=lambda: time.sleep(30), name="alive", daemon=True
        )
        stop = threading.Event()
        stop.set()
        rc = self.mod._supervise((alive,), stop, poll=5.0)
        self.assertEqual(rc, 0)

    def test_a_stop_before_startup_starts_nothing(self):
        class Tripwire:
            name = "tripwire"

            def start(self):
                raise AssertionError("a worker was started after the stop")

            def is_alive(self):
                return False

        stop = threading.Event()
        stop.set()
        self.assertEqual(self.mod._supervise((Tripwire(),), stop, poll=5.0), 0)

    def test_stop_wins_over_slow_worker(self):
        alive = threading.Thread(
            target=lambda: time.sleep(30), name="alive", daemon=True
        )
        stop = threading.Event()
        threading.Timer(0.05, stop.set).start()
        rc = self.mod._supervise((alive,), stop, poll=0.02)
        self.assertEqual(rc, 0)

    def test_worker_that_cannot_start_exits_nonzero(self):
        class Unstartable:
            name = "unstartable"

            def start(self):
                raise RuntimeError("can't start new thread")

            def is_alive(self):
                return False

        rc = self.mod._supervise((Unstartable(),), threading.Event(), poll=0.02)
        self.assertEqual(rc, 1)

    def test_miio_client_does_not_pass_ot_cloud_port_as_lan_hello(self):
        text = (REPO / "ot" / "run.py").read_text(encoding="utf-8")
        self.assertIn("libbindlocal54321.so", text)
        self.assertIn("--preload", text)
        self.assertNotIn('"-p", "54322"', text)

    def test_vendor_path_closes_helper_client(self):
        # mock_ot.close is on the mock path. The vendor path used to start
        # helper_client.main with no closer, so SIGTERM left it dialling.
        text = (REPO / "ot" / "run.py").read_text(encoding="utf-8")
        self.assertIn("helper_client.close", text)
        self.assertIn("closers.insert(0, helper_client.close)", text)
        self.assertIn("mock_ot.close", text)


class ShutdownTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_run()

    def test_closers_run_and_workers_join(self):
        release = threading.Event()
        t = threading.Thread(target=release.wait, name="w", daemon=True)
        t.start()
        self.mod._shutdown((t,), (release.set,), timeout=5.0)
        self.assertTrue(release.is_set())
        self.assertFalse(t.is_alive())

    def test_join_is_bounded_for_stuck_worker(self):
        hang = threading.Event()
        t = threading.Thread(target=hang.wait, name="stuck", daemon=True)
        t.start()
        start = time.monotonic()
        self.mod._shutdown((t,), (), timeout=0.2)
        self.assertLess(time.monotonic() - start, 2.0)
        self.assertTrue(t.is_alive())
        hang.set()
        t.join(2.0)

    def test_closer_error_does_not_abort_shutdown(self):
        release = threading.Event()
        t = threading.Thread(target=release.wait, name="w", daemon=True)
        t.start()

        def boom():
            raise RuntimeError("close blew up")

        self.mod._shutdown((t,), (boom, release.set), timeout=5.0)
        self.assertFalse(t.is_alive())

    def test_unstarted_worker_is_skipped(self):
        never = threading.Thread(target=lambda: None, name="never", daemon=True)
        closed = []
        self.mod._shutdown((never,), (lambda: closed.append(True),), timeout=0.2)
        self.assertEqual(closed, [True])


class SignalHandlerTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_run()

    def test_off_main_thread_is_noop(self):
        stop = threading.Event()
        errors = []

        def worker():
            try:
                self.mod._install_signal_handlers(stop)
            except Exception as exc:  # pragma: no cover - failure path
                errors.append(exc)

        t = threading.Thread(target=worker)
        t.start()
        t.join(2.0)
        self.assertEqual(errors, [])
        self.assertFalse(stop.is_set())

    def test_sigterm_sets_stop(self):
        saved = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGINT)}
        stop = threading.Event()
        try:
            self.mod._install_signal_handlers(stop)
            os.kill(os.getpid(), signal.SIGTERM)
            for _ in range(50):
                if stop.is_set():
                    break
                time.sleep(0.01)
            self.assertTrue(stop.is_set())
        finally:
            for s, handler in saved.items():
                signal.signal(s, handler)

    def test_repeat_signal_escalates(self):
        saved = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGINT)}
        stop = threading.Event()
        taken = []
        self.mod._escalate = lambda signum: taken.append(signum)
        try:
            self.mod._install_signal_handlers(stop)
            os.kill(os.getpid(), signal.SIGTERM)
            for _ in range(50):
                if stop.is_set():
                    break
                time.sleep(0.01)
            self.assertTrue(stop.is_set())
            self.assertEqual(taken, [])
            os.kill(os.getpid(), signal.SIGTERM)
            for _ in range(50):
                if taken:
                    break
                time.sleep(0.01)
            self.assertEqual(taken, [signal.SIGTERM])
        finally:
            for s, handler in saved.items():
                signal.signal(s, handler)


class MockOtCloseTests(unittest.TestCase):
    """close() must unblock mock_ot.main() stuck in _SHUTDOWN.wait()."""

    def setUp(self):
        saved = {
            key: os.environ.get(key)
            for key in (
                "IDENTITY_DIR",
                "EXTERNAL_DIR",
                "XIAOMIHUB_LIB",
                "MOCK_OT_HOST",
                "MOCK_OT_PORTS",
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
        ident = Path(tmp.name) / "identity"
        ident.mkdir()
        os.environ["IDENTITY_DIR"] = str(ident)
        os.environ["EXTERNAL_DIR"] = str(Path(tmp.name) / "external")
        os.environ["XIAOMIHUB_LIB"] = str(REPO / "lib")
        os.environ["MOCK_OT_HOST"] = "127.0.0.1"
        os.environ["MOCK_OT_PORTS"] = "54322,54323"
        self.mod = _load_file("mock_ot_ot_run_under_test", REPO / "ot" / "mock_ot.py")
        self.mod.PORTS = [0]

    def test_close_without_listeners_is_noop(self):
        self.mod.close()

    def test_close_unblocks_main(self):
        t = threading.Thread(target=self.mod.main, name="mock_ot", daemon=True)
        t.start()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not t.is_alive():
            time.sleep(0.02)
        # Give bind a moment; close() must still work if we beat it.
        time.sleep(0.05)
        self.mod.close()
        t.join(5.0)
        self.assertFalse(t.is_alive())


class CentralLinkCloseTests(unittest.TestCase):
    def setUp(self):
        self._saved = os.environ.get("XH_CENTRAL_LINK_PORT")
        os.environ["XH_CENTRAL_LINK_PORT"] = "0"
        self.mod = _load_file(
            "central_link_ot_run_under_test", REPO / "lan" / "central_link.py"
        )

    def tearDown(self):
        if self._saved is None:
            os.environ.pop("XH_CENTRAL_LINK_PORT", None)
        else:
            os.environ["XH_CENTRAL_LINK_PORT"] = self._saved

    def test_close_without_server_is_noop(self):
        self.mod.close()

    def test_close_unblocks_main(self):
        t = threading.Thread(target=self.mod.main, name="central_link", daemon=True)
        t.start()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            with self.mod._ACTIVE_LOCK:
                httpd = self.mod._ACTIVE_HTTP
            if httpd is not None:
                host, port = httpd.server_address[:2]
                self.assertEqual(host, "127.0.0.1")
                self.assertNotEqual(port, 18765)
                self.assertNotEqual(port, 8086)
                self.assertNotEqual(port, 18883)
                break
            time.sleep(0.02)
        else:
            self.fail("central_link.main() never registered a server")
        self.mod.close()
        t.join(5.0)
        self.assertFalse(t.is_alive())


class RunProcessTests(unittest.TestCase):
    """ot/run.py as the process it actually is: PID 1 of the ot_host unit."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.ident = root / "identity"
        self.external = root / "external"
        self.ident.mkdir()
        self.external.mkdir()

    def _spawn(self, extra_env: dict, *, drop=()):
        env = dict(os.environ)
        for name in drop:
            env.pop(name, None)
        ports = _free_tcp_ports(2)
        env.update(
            {
                "MOCK_OT_HOST": "127.0.0.1",
                "MOCK_OT_PORTS": f"{ports[0]},{ports[1]}",
                "XH_CENTRAL_LINK_PORT": "0",
                "IDENTITY_DIR": str(self.ident),
                "EXTERNAL_DIR": str(self.external),
                "XIAOMIHUB_LIB": str(REPO / "lib"),
            }
        )
        env.update(extra_env)
        proc = subprocess.Popen(
            [sys.executable, "-u", str(REPO / "ot" / "run.py")],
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
        return proc, err_lines, out_lines, ports

    @staticmethod
    def _reap(proc, pump_err, pump_out):
        if proc.poll() is None:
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

    def test_sigterm_stops_the_unit_with_exit_zero(self):
        proc, err, out, ports = self._spawn({})
        self.assertTrue(
            self._wait_for(err, "starting mock_ot + central_link"),
            f"supervisor never came up: stderr={err} stdout={out}",
        )
        self.assertTrue(
            self._wait_for(out, f"listen 127.0.0.1:{ports[0]}"),
            f"mock_ot never listened: stderr={err} stdout={out}",
        )
        self.assertTrue(
            self._wait_for(err, "listen 127.0.0.1:"),
            f"central_link never listened: stderr={err} stdout={out}",
        )
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(timeout=20), 0, f"stderr={err} stdout={out}")
        log = "".join(err) + "".join(out)
        self.assertIn("received shutdown signal", log)
        self.assertIn("exit 0", log)
        self.assertNotIn("Traceback", log)
        for port in ports:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as check:
                check.bind(("127.0.0.1", port))

    def test_unimportable_worker_is_a_logged_exit_one(self):
        empty = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, empty, True)
        shutil.copy(REPO / "ot" / "run.py", Path(empty) / "run.py")
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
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

    def test_a_stale_xiaomihub_lib_does_not_stop_the_unit(self):
        proc, err, out, ports = self._spawn(
            {"XIAOMIHUB_LIB": str(REPO / "no-such-lib")},
            drop=("PYTHONPATH",),
        )
        self.assertTrue(
            self._wait_for(err, "starting mock_ot + central_link"),
            f"the unit did not come up: stderr={err} stdout={out}",
        )
        self.assertTrue(
            self._wait_for(out, f"listen 127.0.0.1:{ports[0]}"),
            f"mock_ot never listened: stderr={err} stdout={out}",
        )
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(timeout=20), 0, f"stderr={err} stdout={out}")
        log = "".join(err) + "".join(out)
        self.assertNotIn("worker import failed", log)
        self.assertNotIn("Traceback", log)


class MiioWatchdogTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_run()

    def test_cloud_offline_watchdog_grace_reset_and_cooldown(self):
        wd = self.mod._CloudOfflineWatchdog(
            startup_grace_s=90.0, offline_grace_s=180.0, cooldown_s=300.0
        )
        wd.note_started(100.0)
        # During startup grace window, cloud_retry does not trigger restart
        self.assertFalse(wd.should_restart(150.0, "cloud_retry"))
        self.assertIsNone(wd.offline_since)
        # After startup grace, first offline observation starts the offline timer
        self.assertFalse(wd.should_restart(200.0, "cloud_retry"))
        self.assertEqual(wd.offline_since, 200.0)
        # Recovery to cloud_connected clears offline timer
        self.assertFalse(wd.should_restart(350.0, "cloud_connected"))
        self.assertIsNone(wd.offline_since)
        # Sustained cloud_retry >= offline_grace_s triggers restart
        self.assertFalse(wd.should_restart(400.0, "cloud_retry"))
        self.assertFalse(wd.should_restart(579.0, "cloud_retry"))
        self.assertTrue(wd.should_restart(580.0, "cloud_retry"))
        # Cooldown prevents rapid restart loops even if still offline
        self.assertFalse(wd.should_restart(600.0, "cloud_retry"))
        self.assertFalse(wd.should_restart(800.0, "cloud_retry"))
        self.assertTrue(wd.should_restart(880.0, "cloud_retry"))

    def test_query_miio_status_reads_local_status_reply(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]
        self.addCleanup(srv.close)

        def responder():
            conn, _ = srv.accept()
            try:
                conn.recv(1024)
                conn.sendall(b'{"id":1,"method":"local.status","params":"cloud_retry"}\n')
            finally:
                conn.close()

        th = threading.Thread(target=responder, daemon=True)
        th.start()
        self.assertEqual(self.mod.query_miio_status("127.0.0.1", port, timeout=2.0), "cloud_retry")
        th.join(timeout=2.0)

    def test_supervise_miio_client_restarts_wedged_process(self):
        class FakeProc:
            def __init__(self, pid):
                self.pid = pid
                self.returncode = None
                self.terminated = False

            def poll(self):
                return self.returncode

            def terminate(self):
                self.terminated = True
                self.returncode = -15

            def wait(self, timeout=None):
                return self.returncode

        p1 = FakeProc(1)
        p2 = FakeProc(2)
        box = [p1]
        stop = threading.Event()
        restarted = threading.Event()

        def start_fn():
            restarted.set()
            return p2

        wd = self.mod._CloudOfflineWatchdog(
            startup_grace_s=0.0, offline_grace_s=0.0, cooldown_s=60.0
        )
        t = threading.Thread(
            target=self.mod.supervise_miio_client,
            args=(box, stop),
            kwargs={
                "start_fn": start_fn,
                "status_fn": lambda: "cloud_retry",
                "poll_s": 0.05,
                "watchdog": wd,
            },
            daemon=True,
        )
        t.start()
        try:
            self.assertTrue(restarted.wait(5.0), "watchdog never restarted wedged miio_client")
            self.assertTrue(p1.terminated)
            self.assertIs(box[0], p2)
        finally:
            stop.set()
            t.join(timeout=3.0)


if __name__ == "__main__":
    unittest.main()
