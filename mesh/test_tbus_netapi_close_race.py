"""serve_forever() when close() wins the race before the loop is set up."""

import os
import socket
import threading
import unittest
from unittest import mock

import mesh.tbus_netapi as tbus_netapi
from mesh.tbus_netapi import NetapiServer, load_identity  # noqa: F401
from net import wake_loop


def _fd_count() -> int:
    return len(os.listdir("/dev/fd"))


class CloseRaceTests(unittest.TestCase):
    def _server(self):
        os.environ.setdefault("XH_TBUS_LOCALE", "test")
        return NetapiServer(bind="127.0.0.1", port=0, identity=load_identity())

    def test_listener_closed_before_setup_is_a_stop(self):
        # Same state close() leaves when it runs between serve_forever()
        # reading self._sock and calling settimeout(): fd closed, no poke.
        for stop in (None, threading.Event()):
            srv = self._server()
            srv._sock.close()
            before = _fd_count()
            srv.serve_forever(stop)  # must return, not raise EBADF
            self.assertEqual(_fd_count(), before)
            self.assertIsNone(srv._wake)
            self.assertFalse(hasattr(srv, "_wake_w"))
            srv.close()

    def test_accepted_conn_is_tracked_before_handler_thread_starts(self):
        srv = self._server()
        self.addCleanup(srv.close)
        started_gate = threading.Event()
        before_start_seen = threading.Event()
        conns_at_start: list[int] = []
        real_thread = threading.Thread

        class _PausedWorkerThread(real_thread):
            def start(self):
                if self._target == srv._handle_safe:
                    with srv._wake_lock:
                        conns_at_start.append(len(srv._conns))
                    before_start_seen.set()
                    started_gate.wait(2.0)
                return super().start()

        with mock.patch.object(tbus_netapi.threading, "Thread", _PausedWorkerThread):
            t_srv = real_thread(target=srv.serve_forever, daemon=True)
            t_srv.start()
            self.addCleanup(t_srv.join, 2.0)
            cli = socket.create_connection(("127.0.0.1", srv.port), timeout=2.0)
            self.addCleanup(cli.close)
            self.assertTrue(before_start_seen.wait(2.0))
            self.assertEqual(conns_at_start, [1])
            # close() while worker thread has not started yet must close the accepted socket.
            srv.close()
            cli.settimeout(2.0)
            self.assertEqual(cli.recv(16), b"")
            started_gate.set()
            t_srv.join(2.0)
            self.assertFalse(t_srv.is_alive())

    def test_handle_checks_stop_before_sending_hello(self):
        for use_external in (False, True):
            with self.subTest(use_external=use_external):
                srv = self._server()
                self.addCleanup(srv.close)
                a, b = socket.socketpair()
                self.addCleanup(a.close)
                self.addCleanup(b.close)
                b.settimeout(0.5)
                ext = threading.Event()
                if use_external:
                    ext.set()
                else:
                    srv._stop.set()
                srv.handle(a, ext if use_external else None)
                a.close()
                self.assertEqual(b.recv(64), b"")

    def test_main_uses_wakeable_event_without_stop_watcher_thread(self):
        srv = self._server()
        seen_stops: list[object] = []

        def fake_serve(stop):
            seen_stops.append(stop)
            stop.set()

        srv.serve_forever = fake_serve  # type: ignore[method-assign]
        with (
            mock.patch.object(tbus_netapi, "load_identity", return_value=srv.identity),
            mock.patch.object(tbus_netapi, "NetapiServer", return_value=srv),
            mock.patch.object(tbus_netapi, "_install_signal_handlers"),
        ):
            rc = tbus_netapi.main([])
        self.assertEqual(rc, 0)
        self.assertEqual(len(seen_stops), 1)
        self.assertIsInstance(seen_stops[0], wake_loop.WakeableEvent)


if __name__ == "__main__":
    unittest.main()
