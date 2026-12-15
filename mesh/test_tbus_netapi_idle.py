"""Offline idle-wake-up and latency tests for the tbus netapi accept loop.

The loop used to call accept() with a 0.5 s timeout only to re-check its stop
event. It now sleeps in select() on the listener and a wake socketpair.
Loopback, ephemeral port, no identity files.
"""
from __future__ import annotations

import errno
import socket
import threading
import time
import unittest

from mesh.backends.tbus_ubus import MSG_HELLO, read_message
from mesh.tbus_netapi import (
    FALLBACK_MAC,
    TEST_DEVID,
    TEST_IP,
    NetapiIdentity,
    NetapiServer,
)

IDENT = NetapiIdentity(
    wanmac=FALLBACK_MAC, ip=TEST_IP, devid=TEST_DEVID, locale="test"
)


class CountingEvent(threading.Event):
    def __init__(self):
        super().__init__()
        self.waits = 0

    def wait(self, timeout=None):
        self.waits += 1
        return super().wait(timeout)


class CountingSocket(socket.socket):
    """Listener that counts accept() calls (the old loop made 2 per second)."""

    accepts = 0

    def accept(self):
        type(self).accepts += 1
        return super().accept()


def _listener(cls=socket.socket):
    s = cls(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(8)
    return s


class AcceptIdleTests(unittest.TestCase):
    def _server(self, cls=socket.socket):
        srv = NetapiServer(sock=_listener(cls), identity=IDENT, timeout=1.0)
        self.addCleanup(srv.close)
        return srv

    def _run(self, srv, stop=None):
        t = threading.Thread(
            target=srv.serve_forever, args=(() if stop is None else (stop,)),
            daemon=True,
        )
        t.start()
        self.addCleanup(t.join, 5)
        return t

    def _hello_latency(self, srv):
        t0 = time.monotonic()
        c = socket.create_connection(("127.0.0.1", srv.port), 2.0)
        self.addCleanup(c.close)
        c.settimeout(2.0)
        self.assertEqual(read_message(c).type, MSG_HELLO)
        return time.monotonic() - t0

    def test_idle_listener_makes_no_accept_calls(self):
        CountingSocket.accepts = 0
        stop = CountingEvent()
        srv = self._server(CountingSocket)
        t = self._run(srv, stop)
        time.sleep(1.3)  # the old loop woke 2-3 times in this window
        self.assertTrue(t.is_alive())
        self.assertEqual(CountingSocket.accepts, 0)
        self.assertLessEqual(stop.waits, 1)  # parked watcher, one wait()
        stop.set()
        t.join(2)
        self.assertFalse(t.is_alive())

    def test_accept_after_idle_is_prompt(self):
        srv = self._server()
        self._run(srv)
        time.sleep(0.3)
        self.assertLess(self._hello_latency(srv), 0.2)

    def test_close_stops_the_loop_at_once(self):
        srv = self._server()
        t = self._run(srv)
        time.sleep(0.05)  # the old loop noticed at its next 0.5 s tick
        t0 = time.monotonic()
        srv.close()
        t.join(5)
        self.assertFalse(t.is_alive())
        self.assertLess(time.monotonic() - t0, 0.2)

    def test_external_stop_event_stops_the_loop_at_once(self):
        stop = threading.Event()
        srv = self._server()
        t = self._run(srv, stop)
        time.sleep(0.05)
        t0 = time.monotonic()
        stop.set()
        t.join(5)
        self.assertFalse(t.is_alive())
        self.assertLess(time.monotonic() - t0, 0.2)

    def test_close_with_external_stop_event_ends_the_loop(self):
        stop = threading.Event()  # never set: close() alone must end it
        srv = self._server()
        t = self._run(srv, stop)
        time.sleep(0.05)
        t0 = time.monotonic()
        srv.close()
        t.join(5)
        self.assertFalse(t.is_alive())
        self.assertLess(time.monotonic() - t0, 0.2)

    def test_stop_set_before_start_returns(self):
        stop = threading.Event()
        stop.set()
        srv = self._server()
        t = self._run(srv, stop)
        t.join(2)
        self.assertFalse(t.is_alive())

    def test_workers_that_ended_during_a_long_select_do_not_count_against_the_cap(self):
        import mesh.tbus_netapi as mod

        self.addCleanup(setattr, mod, "MAX_WORKERS", mod.MAX_WORKERS)
        mod.MAX_WORKERS = 1
        srv = self._server()
        seen = []
        orig = srv._handle_safe

        def handle(conn):
            seen.append(threading.current_thread())
            orig(conn)

        srv._handle_safe = handle
        self._run(srv)
        a = socket.create_connection(("127.0.0.1", srv.port), 2.0)
        a.settimeout(2.0)
        self.assertEqual(read_message(a).type, MSG_HELLO)
        a.close()
        seen[0].join(5)  # the only worker ends while the loop sleeps in select()
        self.assertFalse(seen[0].is_alive())
        b = socket.create_connection(("127.0.0.1", srv.port), 2.0)
        self.addCleanup(b.close)
        b.settimeout(2.0)
        # A count taken before select() still held the ended worker: 1 >= 1,
        # so this client was closed without a HELLO.
        self.assertEqual(read_message(b).type, MSG_HELLO)
        srv.close()

    def test_serves_many_clients_between_idle_periods(self):
        srv = self._server()
        self._run(srv)
        for _ in range(3):
            self.assertLess(self._hello_latency(srv), 0.5)
            time.sleep(0.1)

    def test_emfile_and_enfile_back_off_without_tight_spin_and_wake_on_close(self):
        for err_no in (errno.EMFILE, errno.ENFILE):
            with self.subTest(errno=err_no):
                srv = self._server()
                calls = 0
                real_accept = srv._sock.accept

                class EmfileWrapper:
                    def __init__(self, sock):
                        self._s = sock

                    def __getattr__(self, name):
                        return getattr(self._s, name)

                    def fileno(self):
                        return self._s.fileno()

                    def accept(self):
                        nonlocal calls
                        calls += 1
                        if calls == 1:
                            raise OSError(err_no, "too many open files")
                        return real_accept()

                srv._sock = EmfileWrapper(srv._sock)
                c = socket.create_connection(("127.0.0.1", srv.port), 2.0)
                self.addCleanup(c.close)
                t = self._run(srv)
                time.sleep(0.15)
                # Backoff is 0.25s, so accept() is not retried in a tight loop.
                self.assertEqual(calls, 1)
                t0 = time.monotonic()
                srv.close()
                t.join(2.0)
                self.assertFalse(t.is_alive())
                self.assertLess(time.monotonic() - t0, 0.2)

    def test_close_calls_shutdown_on_active_listener(self):
        srv = self._server()
        real_sock = srv._sock
        shut_calls = []
        orig_shutdown = real_sock.shutdown

        class ShutdownSpy:
            def __init__(self, s):
                self._s = s

            def __getattr__(self, name):
                return getattr(self._s, name)

            def fileno(self):
                return self._s.fileno()

            def shutdown(self, how):
                shut_calls.append(how)
                return orig_shutdown(how)

        srv._sock = ShutdownSpy(real_sock)
        t = self._run(srv)
        time.sleep(0.05)
        srv.close()
        t.join(2.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(shut_calls, [socket.SHUT_RDWR])


if __name__ == "__main__":
    unittest.main()
