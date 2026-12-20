"""close() of the supervisor's relay and splice stops their threads at once (C19, C20)."""
from __future__ import annotations

import socket
import sys
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "scripts", ROOT / "lib", ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import supervisor as core_sup  # noqa: E402

JOIN_S = 0.5  # was 3 s+ and still alive on the old code


def _wait(event: threading.Event, what: str) -> None:
    if not event.wait(5.0):
        raise AssertionError(f"timed out waiting for {what}")


class RelayCloseTests(unittest.TestCase):
    def _start_relay(self) -> tuple[core_sup.UdpLanRelay, threading.Event, threading.Thread, int]:
        backend = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        backend.bind(("127.0.0.1", 0))
        self.addCleanup(backend.close)
        relay = core_sup.UdpLanRelay(
            "127.0.0.1", listen_port=0, target_port=backend.getsockname()[1], listen_host="127.0.0.1"
        )
        stop = threading.Event()
        th = threading.Thread(target=relay.serve, args=(stop,), daemon=True)
        th.start()
        deadline = time.monotonic() + 3.0
        while relay._sock is None and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertIsNotNone(relay._sock)
        return relay, stop, th, relay._sock.getsockname()[1]

    def test_close_stops_a_relay_that_holds_a_peer(self) -> None:
        relay, stop, th, port = self._start_relay()
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(client.close)
        client.sendto(b"x", ("127.0.0.1", port))
        deadline = time.monotonic() + 3.0
        while not relay._peers and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(relay._peers, "relay never saw the peer")  # select() now waits 15 s
        stop.set()
        relay.close()
        th.join(JOIN_S)
        self.assertFalse(th.is_alive(), "relay thread still running after close()")

    def test_close_stops_an_idle_relay_and_releases_its_fds(self) -> None:
        relay, stop, th, _port = self._start_relay()
        stop.set()
        relay.close()
        th.join(JOIN_S)
        self.assertFalse(th.is_alive())
        self.assertEqual(relay._wake_r.fileno(), -1)
        self.assertEqual(relay._wake_w.fileno(), -1)

    def test_close_before_serve_releases_fds_and_serve_returns(self) -> None:
        relay = core_sup.UdpLanRelay("127.0.0.1", 0, 9, listen_host="127.0.0.1")
        relay.close()
        self.assertEqual(relay._wake_r.fileno(), -1)
        relay.serve(threading.Event())  # must not touch the closed pipe or block


class SpliceCloseTests(unittest.TestCase):
    def _splice(self) -> core_sup.CentralTcpSplice:
        return core_sup.CentralTcpSplice(
            lambda: ("127.0.0.1", 9), listen_port=0, listen_host="127.0.0.1", max_clients=2
        )

    def test_close_stops_the_serving_thread(self) -> None:
        splice = self._splice()
        stop = threading.Event()
        th = threading.Thread(target=splice.serve, args=(stop,), daemon=True)
        th.start()
        _wait(splice.listening, "listening")
        self.assertNotEqual(splice.listen_port, 0)
        stop.set()
        splice.close()
        th.join(JOIN_S)  # old code: select(timeout=None) never sees the wake byte
        self.assertFalse(th.is_alive(), "splice thread still running after close()")
        self.assertEqual(splice._wake_r.fileno(), -1)

    def test_listen_port_is_known_before_the_socket_is_published(self) -> None:
        seen: list[int] = []

        class Spy(core_sup.CentralTcpSplice):
            @property
            def _sock(self):  # type: ignore[override]
                return self.__dict__.get("_sock_val")

            @_sock.setter
            def _sock(self, value):  # type: ignore[override]
                if value is not None:
                    seen.append(self.listen_port)
                self.__dict__["_sock_val"] = value

        splice = Spy(lambda: ("127.0.0.1", 9), listen_port=0, listen_host="127.0.0.1")
        stop = threading.Event()
        th = threading.Thread(target=splice.serve, args=(stop,), daemon=True)
        th.start()
        _wait(splice.listening, "listening")
        stop.set()
        splice.close()
        th.join(2.0)
        self.assertEqual(len(seen), 1)
        self.assertNotEqual(seen[0], 0, "a reader that waits for _sock sees listen_port == 0")

    def test_close_before_serve_is_clean(self) -> None:
        splice = self._splice()
        splice.close()
        self.assertEqual(splice._wake_r.fileno(), -1)
        splice.serve(threading.Event())  # returns at once


class SupervisorWorkerExitAndCloseTests(unittest.TestCase):
    def test_run_worker_handles_system_exit_zero_and_nonzero(self) -> None:
        stop0 = threading.Event()
        failed0 = threading.Event()
        core_sup._run_worker(lambda: (_ for _ in ()).throw(SystemExit(0)), "w0", stop0, fatal=True, failed=failed0)
        self.assertFalse(stop0.is_set())
        self.assertFalse(failed0.is_set())

        stop1 = threading.Event()
        failed1 = threading.Event()
        core_sup._run_worker(lambda: (_ for _ in ()).throw(SystemExit(1)), "w1", stop1, fatal=True, failed=failed1)
        self.assertTrue(stop1.is_set())
        self.assertTrue(failed1.is_set())

    def test_supervisor_closes_mesh_server_with_close(self) -> None:
        src = (ROOT / "scripts" / "supervisor.py").read_text(encoding="utf-8")
        self.assertIn("mesh_server.close()", src)
        self.assertNotIn("mesh_server.server_close()", src)

    def test_supervisor_defaults_luci_bind_to_loopback(self) -> None:
        src = (ROOT / "scripts" / "supervisor.py").read_text(encoding="utf-8")
        self.assertIn('os.environ.setdefault("LUCI_BIND", "127.0.0.1")', src)
        self.assertNotIn('os.environ.setdefault("LUCI_BIND", "0.0.0.0")', src)

    def test_worker_registry_marks_fatal_and_degraded_workers(self) -> None:
        stop_f = threading.Event()
        failed_f = threading.Event()
        reg_f = core_sup.WorkerRegistry(stop_f, failed_f)
        t_f = reg_f.register("fatal-w", lambda: (_ for _ in ()).throw(RuntimeError("boom")), fatal=True)
        t_f.start()
        t_f.join(2.0)
        self.assertTrue(stop_f.is_set())
        self.assertTrue(failed_f.is_set())
        self.assertEqual(reg_f.status_snapshot()["fatal-w"]["state"], "failed")

        stop_o = threading.Event()
        failed_o = threading.Event()
        reg_o = core_sup.WorkerRegistry(stop_o, failed_o)
        calls = {"n": 0}

        def _flaky():
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("transient")
            return 0

        t_o = reg_o.register("opt-w", _flaky, optional=True, restart_max=1)
        t_o.start()
        t_o.join(3.0)
        self.assertFalse(failed_o.is_set())
        self.assertEqual(calls["n"], 2)
        self.assertEqual(reg_o.status_snapshot()["opt-w"]["restarts"], 1)
        self.assertEqual(reg_o.status_snapshot()["opt-w"]["state"], "degraded")


if __name__ == "__main__":
    unittest.main()
