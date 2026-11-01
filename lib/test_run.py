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

# Declared for scripts/test-parallel.py, which never runs two modules that name
# the same resource at once. ArglessEntryPointTests binds 127.0.0.1:54321
# itself to prove `--help` left it free.
XH_TEST_EXCLUSIVE = ("udp:54321",)


def _load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, REPO / "lan" / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_from(folder: str, name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, REPO / folder / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_run():
    return _load("lan_run_under_test", "run.py")


class SuperviseTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_run()
        # Every case here hands _supervise() threads to start, so a case that
        # does not also arrange for them to stop leaves them running. Checked
        # rather than left to convention: two did, and the only sign was the
        # suite's own thread count.
        self.addCleanup(self._assert_no_threads_left, set(threading.enumerate()))

    def _assert_no_threads_left(self, before):
        deadline = time.monotonic() + 5.0
        leaked = set(threading.enumerate()) - before
        while leaked and time.monotonic() < deadline:
            time.sleep(0.02)
            leaked = set(threading.enumerate()) - before
        if leaked:
            raise AssertionError(
                f"this test left {sorted(t.name for t in leaked)} running -- a "
                f"worker handed to _supervise() needs a way to be stopped again"
            )

    def _live_worker(self, name="alive"):
        """A worker that stays alive until this test ends, then returns.

        `time.sleep(30)` was the previous spelling and it outlives the case:
        _supervise() starts the thread and the two cases that need a live
        worker returned with it still parked, so the rest of the suite ran
        alongside a pair of sleepers. Daemonised, so nothing hung -- the
        process exit collected them -- but `test_worker_that_cannot_start`
        below is about running out of threads, which is the condition these
        were quietly contributing to.

        Waiting on an Event instead makes the lifetime the test's to end, and
        joining it in a cleanup means a worker that ignores the release is a
        failure here rather than a leak somewhere later.
        """
        release = threading.Event()
        worker = threading.Thread(
            target=release.wait, name=name, daemon=True
        )
        self.addCleanup(self._release, worker, release)
        return worker

    def _release(self, worker, release):
        release.set()
        if worker.is_alive():
            worker.join(5.0)
            self.assertFalse(worker.is_alive(), f"{worker.name} outlived its release")

    def test_worker_death_exits_nonzero(self):
        # A worker that returns immediately must be reported as exited.
        dead = threading.Thread(target=lambda: None, name="dead", daemon=True)
        stop = threading.Event()
        rc = self.mod._supervise((dead,), stop, poll=0.02)
        self.assertEqual(rc, 1)

    def test_stop_signal_exits_zero(self):
        alive = self._live_worker()
        stop = threading.Event()
        stop.set()  # simulate a signal that already arrived
        rc = self.mod._supervise((alive,), stop, poll=5.0)
        self.assertEqual(rc, 0)

    def test_a_stop_before_startup_starts_nothing(self):
        # The signal can land between the handler being installed and the
        # first start(). Binding the LAN ports now only to release them in
        # the shutdown below makes both workers race their own close().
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
        alive = self._live_worker()
        stop = threading.Event()
        timer = threading.Timer(0.05, stop.set)
        # Cancel is not enough on its own -- a Timer that already fired is a
        # thread that has to be joined for the case to have finished with it.
        self.addCleanup(timer.join, 5.0)
        self.addCleanup(timer.cancel)
        timer.start()
        rc = self.mod._supervise((alive,), stop, poll=0.02)
        self.assertEqual(rc, 0)

    def test_worker_that_cannot_start_exits_nonzero(self):
        # threading.Thread.start() raises when the process is out of threads.
        class Unstartable:
            name = "unstartable"

            def start(self):
                raise RuntimeError("can't start new thread")

            def is_alive(self):
                return False

        rc = self.mod._supervise((Unstartable(),), threading.Event(), poll=0.02)
        self.assertEqual(rc, 1)


class ShutdownTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_run()

    def test_closers_run_and_workers_join(self):
        # The closer unblocks the worker; _shutdown must then join it.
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
        self.assertTrue(t.is_alive())  # left behind, logged, not blocking exit
        hang.set()
        t.join(2.0)

    def test_closer_error_does_not_abort_shutdown(self):
        # A broken closer must not prevent the remaining closers from running.
        release = threading.Event()
        t = threading.Thread(target=release.wait, name="w", daemon=True)
        t.start()

        def boom():
            raise RuntimeError("close blew up")

        self.mod._shutdown((t,), (boom, release.set), timeout=5.0)
        self.assertFalse(t.is_alive())

    def test_unstarted_worker_is_skipped(self):
        # _shutdown also runs on the failure paths, where a worker may never
        # have been started; join() on one of those raises RuntimeError.
        never = threading.Thread(target=lambda: None, name="never", daemon=True)
        closed = []
        self.mod._shutdown((never,), (lambda: closed.append(True),), timeout=0.2)
        self.assertEqual(closed, [True])


class MiioLanCloseTests(unittest.TestCase):
    """close() must unblock a serve() thread stuck in recvfrom (the SIGTERM
    stop path in run.py), not just mark the socket for process teardown."""

    def setUp(self):
        self.mod = _load("miio_lan_under_test", "miio_lan.py")

    def test_close_without_socket_is_noop(self):
        self.mod.close()  # nothing registered; must not raise

    def test_close_unblocks_serve(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        self.mod._register(sock)
        t = threading.Thread(target=self.mod.serve, args=(sock,), daemon=True)
        t.start()
        time.sleep(0.05)  # let serve() block in recvfrom
        self.mod.close()
        t.join(5.0)
        self.assertFalse(t.is_alive())
        self.assertLess(sock.fileno(), 0)


class MdnsCloseTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load("mdns_advertise_under_test", "mdns_advertise.py")

    def test_close_wakes_idle_loop(self):
        # Gates closed => main() parks in idle_closed(); close() must end it.
        t = threading.Thread(target=self.mod.idle_closed, daemon=True)
        t.start()
        time.sleep(0.05)
        self.mod.close()
        t.join(5.0)
        self.assertFalse(t.is_alive())

    def test_close_closes_registered_socket(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        self.mod._register(sock)
        self.mod.close()
        self.assertLess(sock.fileno(), 0)


class MeshIconsCloseTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load("mesh_icons_under_test", "mesh_icons.py")

    def test_close_wakes_idle_loop(self):
        t = threading.Thread(target=self.mod.idle_closed, daemon=True)
        t.start()
        time.sleep(0.05)
        self.mod.close()
        t.join(5.0)
        self.assertFalse(t.is_alive())

    def test_close_closes_registered_server(self):
        # Loopback + ephemeral: this suite must never take host :80.
        httpd = self.mod.IconServer(("127.0.0.1", 0), self.mod.Handler)
        self.assertEqual(httpd.server_address[0], "127.0.0.1")
        self.assertNotEqual(httpd.server_address[1], 80)
        self.mod._register(httpd)
        self.mod.close()
        try:
            fd = httpd.socket.fileno()
        except OSError:
            fd = -1
        self.assertLess(fd, 0)


class SignalHandlerTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_run()

    def test_off_main_thread_is_noop(self):
        # signal.signal() only works on the main thread; the installer must
        # swallow the resulting error instead of crashing the worker.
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
        # The stop path closes each worker synchronously, so a closer that
        # blocks could outlast the container grace period. A second SIGTERM
        # means the sender is still waiting: take the default disposition.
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


def _free_udp_port() -> int:
    """An ephemeral loopback port, released again. Keeps the child off 54321."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class LanUnitProcess(unittest.TestCase):
    """Spawn lan/run.py as the process it actually is. No cases of its own.

    Offline throughout: XH_OFFLINE keeps the advertiser idle and the responder
    on loopback, and the responder binds an ephemeral port rather than 54321.
    """

    def _spawn(self, extra_env: dict, *, drop=(), cmd=None):
        env = dict(os.environ)
        for name in drop:
            env.pop(name, None)
        # mesh_icons binds 0.0.0.0:80 when armed. Pin loopback + ephemeral
        # even under XH_OFFLINE so a regression in the idle check cannot
        # take host :80 from this suite.
        env.setdefault("MESH_ICON_HOST", "127.0.0.1")
        env.setdefault("MESH_ICON_PORT", "0")
        # The unit's workers keep a pidfile and a bind-state file under
        # <root>/data/local, and with no XIAOMIHUB_ROOT the root is this
        # checkout: a run left mdns-advertise.pid and miio-lan.bind in the
        # store the live services use. Each has an environment override;
        # assigned, not defaulted, so an exported value cannot send them back.
        state = tempfile.mkdtemp(prefix="xh-lan-state-")
        self.addCleanup(shutil.rmtree, state, True)
        env["XH_MDNS_ADVERTISE_PIDFILE"] = os.path.join(state, "mdns-advertise.pid")
        env["XH_MDNS_OBSERVER_PIDFILE"] = os.path.join(state, "mdns-observer.pid")
        env["XH_MIIO_LAN_BIND_STATE"] = os.path.join(state, "miio-lan.bind")
        env.update(extra_env)
        proc = subprocess.Popen(
            cmd or [sys.executable, "-u", str(REPO / "lan" / "run.py")],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        lines: list[str] = []
        pump = threading.Thread(target=lambda: lines.extend(proc.stderr), daemon=True)
        pump.start()
        self.addCleanup(self._reap, proc, pump)
        return proc, lines

    @staticmethod
    def _reap(proc, pump):
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=10)
        pump.join(5.0)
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


class RunProcessTests(LanUnitProcess):
    """lan/run.py as PID 1 of the LAN unit: signals, and imports that fail."""

    def test_sigterm_stops_the_unit_with_exit_zero(self):
        port = _free_udp_port()
        proc, lines = self._spawn({"XH_OFFLINE": "1", "MIIO_LAN_PORT": str(port)})
        self.assertTrue(self._wait_for(lines, f"udp 127.0.0.1:{port} ready"),
                        f"responder never came up: {lines}")
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(timeout=20), 0, f"stderr: {lines}")
        log = "".join(lines)
        self.assertIn("received shutdown signal", log)
        self.assertIn("exit 0", log)
        self.assertNotIn("Traceback", log)
        # The port is free again as soon as the process is gone.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
            check.bind(("127.0.0.1", port))

    def test_junk_miio_lan_port_does_not_stop_the_unit(self):
        # A typo in one env var used to be a ValueError at import: no logging,
        # no responder, and a restart loop behind `restart: unless-stopped`.
        proc, lines = self._spawn({"XH_OFFLINE": "1", "MIIO_LAN_PORT": "not-a-port"})
        self.assertTrue(self._wait_for(lines, "MIIO_LAN_PORT 'not-a-port'"),
                        f"no validation message: {lines}")
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(timeout=20), 0, f"stderr: {lines}")
        self.assertNotIn("Traceback", "".join(lines))

    def test_a_stale_xiaomihub_lib_does_not_stop_the_unit(self):
        """The LAN plane comes up on a wrong XIAOMIHUB_LIB, it does not exit 1.

        Both workers are imported in one try block, so the one without the
        fallback decided for both: miio_lan has kept ROOT/lib behind the
        environment value all along, mdns_advertise did not, and a value like
        /work instead of /work/lib took the whole unit down rather than
        degrading one half of it. PYTHONPATH is dropped so the suite's own
        path cannot be what rescues the import.
        """
        port = _free_udp_port()
        proc, lines = self._spawn(
            {
                "XIAOMIHUB_LIB": str(REPO / "no-such-lib"),
                "XH_OFFLINE": "1",
                "MIIO_LAN_PORT": str(port),
            },
            drop=("PYTHONPATH",),
        )
        self.assertTrue(self._wait_for(lines, f"udp 127.0.0.1:{port} ready"),
                        f"the unit did not come up: {lines}")
        proc.send_signal(signal.SIGTERM)
        self.assertEqual(proc.wait(timeout=20), 0, f"stderr: {lines}")
        log = "".join(lines)
        self.assertNotIn("worker import failed", log)
        self.assertNotIn("Traceback", log)

    def test_unimportable_worker_is_a_logged_exit_one(self):
        # Both halves of the workers' import chain have to be missing, not just
        # XIAOMIHUB_LIB: each worker keeps its own ROOT/lib on sys.path behind
        # the environment value, precisely so that a stale XIAOMIHUB_LIB is not
        # a bare ImportError (see lan/miio_lan.py, and lib/test_entrypoint_lib_-
        # path.py for the invariant across all six sidecars). miio_lan already
        # survived that value on its own, so this test used to be asserting the
        # gap in mdns_advertise rather than run.py's handler. Pointing
        # XIAOMIHUB_ROOT at a directory with no lib/ in it makes the workers
        # genuinely unimportable, which is what this is about: PID 1 answers
        # with a line and exit 1, never a traceback.
        #
        # PYTHONPATH is dropped so the suite's own path cannot rescue it.
        empty = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, empty, True)
        proc, lines = self._spawn(
            {
                "XIAOMIHUB_ROOT": empty,
                "XIAOMIHUB_LIB": str(REPO / "no-such-lib"),
                "XH_OFFLINE": "1",
            },
            drop=("PYTHONPATH",),
        )
        self.assertEqual(proc.wait(timeout=20), 1, f"stderr: {lines}")
        log = "".join(lines)
        self.assertIn("worker import failed", log)
        self.assertNotIn("Traceback", log)


# Runner that holds lan/run.py's worker import open, so a signal can be aimed
# at the window between "our code is running" and "the handlers are in".
# find_spec returns None, so the real finders still do the loading: the only
# thing this changes is when they get to.
_HELD_IMPORT_RUNNER = '''\
import runpy
import signal
import sys
import time

HELD = float(sys.argv[2])


class HoldWorkerImport:
    def find_spec(self, name, path=None, target=None):
        if name == "mdns_advertise":
            sys.stderr.write(
                "[test] worker import starting; "
                "SIGTERM=%r SIGINT=%r\\n"
                % (signal.getsignal(signal.SIGTERM),
                   signal.getsignal(signal.SIGINT))
            )
            sys.stderr.flush()
            time.sleep(HELD)
        return None


sys.meta_path.insert(0, HoldWorkerImport())
sys.argv = [sys.argv[1]]
runpy.run_path(sys.argv[0], run_name="__main__")
'''


class SignalDuringWorkerImportTests(LanUnitProcess):
    """A stop signal that lands while the workers are still being imported.

    The handlers used to go in *after* `import mdns_advertise` / `import
    miio_lan`, and those two module bodies read the environment, hub.yaml and
    the identity store -- ~130ms of file I/O here, and nothing bounds it in
    principle. Until a handler exists the signal gets its default disposition,
    and for this process both defaults are wrong:

      * SIGTERM killed it outright (exit -15), so `_shutdown()` never ran and
        the documented "exits 0 on a normal stop" did not hold. As PID 1 --
        which is what this unit is in its container, and where the kernel
        installs no default disposition at all -- the same signal is instead
        silently discarded, so `docker stop` blocks for the entire grace
        period before SIGKILL. That is the exact failure the handlers in this
        module were added to prevent, and it was open for the whole import.
      * SIGINT raised KeyboardInterrupt, which is not an Exception and so went
        straight through main()'s guards and out of PID 1 as a traceback --
        against a module docstring that opens "Nothing here is allowed to end
        in a traceback".

    The window is a fixture rather than a race: a meta_path finder holds the
    first worker import open and says so on stderr, so the signal is sent from
    inside it every time.
    """

    HOLD = 3.0

    def _spawn_held(self, port):
        runner = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, runner, True)
        script = runner / "hold_worker_import.py"
        script.write_text(_HELD_IMPORT_RUNNER)
        proc, lines = self._spawn(
            {"XH_OFFLINE": "1", "MIIO_LAN_PORT": str(port)},
            cmd=[sys.executable, "-u", str(script),
                 str(REPO / "lan" / "run.py"), str(self.HOLD)],
        )
        self.assertTrue(self._wait_for(lines, "worker import starting"),
                        f"the import was never held: {lines}")
        return proc, lines

    def _assert_clean_stop(self, sig):
        port = _free_udp_port()
        proc, lines = self._spawn_held(port)
        proc.send_signal(sig)

        # Not a timing assertion. A python signal handler that returns without
        # raising lets the interrupted time.sleep resume (PEP 475), so the
        # import still finishes on its own clock; what changed is that the
        # process is alive to finish it. Exit 0 rather than -15, that log line
        # rather than a KeyboardInterrupt, and a port that was never bound are
        # the evidence, and none of them was reachable before.
        self.assertEqual(proc.wait(timeout=self.HOLD + 20), 0, f"stderr: {lines}")
        log = "".join(lines)
        self.assertIn("stop signal arrived before startup", log)
        self.assertIn("exit 0", log)
        self.assertNotIn("Traceback", log)
        # And it declined to bind, rather than binding only to hand the port
        # straight back.
        self.assertNotIn("ready", log)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
            check.bind(("127.0.0.1", port))

    def test_sigterm_inside_the_worker_import_is_still_exit_zero(self):
        self._assert_clean_stop(signal.SIGTERM)

    def test_sigint_inside_the_worker_import_is_not_a_traceback(self):
        self._assert_clean_stop(signal.SIGINT)

    def test_both_dispositions_are_ours_by_the_time_the_workers_import(self):
        # The behavioural tests above prove the window is closed; this names
        # what closes it, so a later refactor that moves the install back down
        # fails here with the reason rather than only on a timing assertion.
        proc, lines = self._spawn_held(_free_udp_port())
        self.addCleanup(proc.wait, 20)
        self.addCleanup(proc.send_signal, signal.SIGTERM)
        marker = next(l for l in list(lines) if "worker import starting" in l)
        for name in ("SIGTERM", "SIGINT"):
            with self.subTest(signal=name):
                self.assertNotIn(f"{name}=<Handlers.SIG_DFL", marker)
                self.assertNotIn(f"{name}=<built-in function default_int_handler",
                                 marker)
                self.assertIn(f"{name}=<function _install_signal_handlers", marker)


class ArglessEntryPointTests(unittest.TestCase):
    """The three LAN entry points read no argv, so every word was dropped.

    They take no arguments and never did, but nothing said so: `--help` and a
    typo alike fell through to main(), which for these three means opening a
    socket (udp/54321, 224.0.0.251) or parking in _park() forever. So a help
    request started the LAN plane and answered nothing — the case
    scripts/xh's help comment refuses outright.

    Run as subprocesses with a hard timeout: "answers promptly" is half of
    what is being asserted, and an in-process call to a main() that parks
    would hang the suite rather than fail it.
    """

    ENTRY_POINTS = ("run.py", "miio_lan.py", "mdns_advertise.py")

    def setUp(self):
        # A store of its own, so the shim's password generation cannot write
        # into the repo, and mock_ot has somewhere it may create directories.
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _path(self, filename: str) -> Path:
        for folder in ("lan", "luci", "ot"):
            candidate = REPO / folder / filename
            if candidate.exists():
                return candidate
        raise AssertionError(f"no entry point named {filename}")

    def _run(self, filename: str, *args, timeout: float = 25.0, env_extra=None):
        env = dict(os.environ)
        env.update({
            "XH_OFFLINE": "1",
            "PYTHONPATH": f"{REPO / 'lib'}:{REPO}",
            "XIAOMIHUB_ROOT": str(REPO),
            "IDENTITY_DIR": str(Path(self.tmp) / "identity"),
            "EXTERNAL_DIR": str(Path(self.tmp) / "external"),
            **(env_extra or {}),
        })
        return subprocess.run(
            [sys.executable, str(self._path(filename)), *args],
            capture_output=True, text=True, timeout=timeout, env=env, cwd=str(REPO),
        )

    def test_help_exits_zero_with_usage_on_stdout(self):
        for filename in self.ENTRY_POINTS:
            for word in ("-h", "--help", "help"):
                with self.subTest(entry=filename, word=word):
                    res = self._run(filename, word)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    self.assertIn("takes no arguments", res.stdout)
                    self.assertIn("usage:", res.stdout)
                    self.assertNotIn("Traceback", res.stderr)

    def test_help_never_starts_the_plane(self):
        # The whole point: the reply must arrive without a socket, a multicast
        # membership or a gate decision. Those all announce themselves in the
        # worker's own log lines, so their absence is the assertion.
        for filename in self.ENTRY_POINTS:
            with self.subTest(entry=filename):
                res = self._run(filename, "--help")
                for noise in ("udp 127.0.0.1:54321", "ready (aes=",
                              "not advertising", "would publish",
                              "starting miio_lan"):
                    self.assertNotIn(noise, res.stderr, noise)
                    self.assertNotIn(noise, res.stdout, noise)

    def test_help_does_not_leave_the_responder_port_bound(self):
        # Directly, rather than only by the log line above: the responder's
        # port has to be free the moment the help request has been answered.
        # The responder binds whatever MIIO_LAN_PORT names, so the guard is
        # the same on a port of this test's own as on 54321 -- and it holds
        # whoever else on the machine (another lane, a verify chain) has 54321.
        for filename in self.ENTRY_POINTS:
            with self.subTest(entry=filename):
                port = _free_udp_port()
                self._run(filename, "--help", env_extra={"MIIO_LAN_PORT": str(port)})
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    probe.bind(("127.0.0.1", port))

    def test_an_unexpected_word_is_exit_2_and_names_itself(self):
        for filename in self.ENTRY_POINTS:
            for bad in ("--typo", "start", "", "--offline", "-x"):
                with self.subTest(entry=filename, arg=bad):
                    res = self._run(filename, bad)
                    self.assertEqual(res.returncode, 2, res.stderr)
                    self.assertIn(repr(bad), res.stderr)
                    self.assertIn("usage:", res.stderr)
                    self.assertNotIn("Traceback", res.stderr)

    def test_a_word_after_help_is_still_a_usage_error(self):
        # `help extra` is not a help request: mesh_role.py refuses the same
        # spelling, because the two readers of one command line must agree.
        for filename in self.ENTRY_POINTS:
            with self.subTest(entry=filename):
                res = self._run(filename, "help", "extra")
                self.assertEqual(res.returncode, 2, res.stderr)

    def test_the_workers_still_take_no_arguments_as_a_thread_target(self):
        """argv=None must not mean sys.argv, or the suite would refuse itself.

        run.py starts each worker with `Thread(target=worker.main)`, which
        calls it with no arguments at all, and the tests do the same. If the
        default read sys.argv, `python3 -m unittest -v` would hand the worker
        its own `-v` and every one of those calls would become exit 2.
        """
        for filename in ("miio_lan.py", "mdns_advertise.py"):
            mod = _load(f"argless_{filename}", filename)
            with self.subTest(entry=filename):
                self.assertIsNone(mod.argless(None, "x", "u"))
                self.assertIsNone(mod.argless([], "x", "u"))
                self.assertEqual(mod.argless(["--help"], "x", "u"), 0)
                self.assertEqual(mod.argless(["junk"], "x", "u"), 2)
        run = _load_run()
        self.assertIsNone(run.argless(None))
        self.assertIsNone(run.argless([]))
        self.assertEqual(run.argless(["--help"]), 0)
        self.assertEqual(run.argless(["junk"]), 2)

    def test_an_argv_word_that_is_not_encodable_is_still_answered(self):
        # A raw invalid byte on the command line arrives as a lone surrogate
        # (python decodes argv with surrogateescape), and writing one to
        # stderr as itself would raise UnicodeEncodeError out of the very
        # guard that exists to answer instead of running. repr() escapes it.
        for filename in self.ENTRY_POINTS:
            with self.subTest(entry=filename):
                res = self._run(filename, "\udcff")
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("\\udcff", res.stderr)
                self.assertNotIn("Traceback", res.stderr)


class ArglessSocketEntryPointTests(ArglessEntryPointTests):
    """The same guard on the two units outside lan/ that open a listener.

    luci/luci_shim.py bound tcp/18088 and served until killed on `--help`,
    after generating an admin password into identity/current on the way;
    ot/mock_ot.py created its directories and bound the OT ports and the unix
    stubs. Both are configured entirely by environment variable, which is what
    makes a typo the sharper half: `--port 9999` was accepted in silence and
    the configured port bound anyway.
    """

    ENTRY_POINTS = ("luci_shim.py", "mock_ot.py")

    def test_help_never_starts_the_plane(self):
        for filename in self.ENTRY_POINTS:
            with self.subTest(entry=filename):
                res = self._run(filename, "--help")
                for noise in ("luci shim http://", "generated admin password",
                              "identity bound=", "cannot create"):
                    self.assertNotIn(noise, res.stderr, noise)
                    self.assertNotIn(noise, res.stdout, noise)

    def test_help_does_not_leave_the_responder_port_bound(self):
        # Not these two: they are TCP units. The shim's port is covered by
        # test_help_never_starts_the_plane above (it logs the URL it bound).
        self.skipTest("udp/54321 belongs to the lan/ workers")

    def test_the_workers_still_take_no_arguments_as_a_thread_target(self):
        # mock_ot's tests call main() directly, including as a thread target,
        # so argv=None must go on running here too.
        for folder, filename in (("luci", "luci_shim.py"), ("ot", "mock_ot.py")):
            mod = _load_from(folder, f"argless_{filename}", filename)
            with self.subTest(entry=filename):
                self.assertIsNone(mod.argless(None, "x", "u"))
                self.assertIsNone(mod.argless([], "x", "u"))
                self.assertEqual(mod.argless(["--help"], "x", "u"), 0)
                self.assertEqual(mod.argless(["junk"], "x", "u"), 2)

    def test_the_usage_names_the_environment_that_configures_it(self):
        # These two take no flags at all, so the usage has to say what does
        # configure them or it answers nothing useful.
        expected = {
            "luci_shim.py": ("LUCI_PORT", "LUCI_BIND", "IDENTITY_DIR"),
            "mock_ot.py": ("MOCK_OT_PORTS", "IDENTITY_DIR", "EXTERNAL_DIR"),
        }
        for filename, names in expected.items():
            res = self._run(filename, "--help")
            for name in names:
                with self.subTest(entry=filename, var=name):
                    self.assertIn(name, res.stdout)


if __name__ == "__main__":
    unittest.main()
