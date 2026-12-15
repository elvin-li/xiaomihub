"""Shared bounded HTTP server base and silent handler helpers."""
from __future__ import annotations

from http.server import ThreadingHTTPServer
import socket
import threading

from net import tcp_splice, wake_loop


class BoundedThreadingHTTPServer(wake_loop.WakeableHTTPServerMixin, ThreadingHTTPServer):
    """Wakeable ThreadingHTTPServer with bounded concurrent worker count and socket tracking."""

    address_family = socket.AF_INET
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64
    max_connections = 32
    track_connections = True

    def __init__(self, *args, **kwargs) -> None:
        self._live_lock = threading.Lock()
        self._live = 0
        self._conns: set[socket.socket] = set()
        self._init_wake()
        try:
            super().__init__(*args, **kwargs)
        except BaseException:
            self._close_wake()
            raise

    def process_request(self, request, client_address) -> None:
        with self._live_lock:
            over = self._live >= self.max_connections
            if not over:
                self._live += 1
                if self.track_connections:
                    self._conns.add(request)
        if over:
            tcp_splice.close_sock(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            with self._live_lock:
                self._conns.discard(request)
                self._live = max(0, self._live - 1)
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._live_lock:
                self._conns.discard(request)
                self._live = max(0, self._live - 1)

    def shutdown(self) -> None:
        super().shutdown()
        if not self.track_connections:
            return
        with self._live_lock:
            conns = list(self._conns)
        for sock in conns:
            tcp_splice.close_sock(sock)


class QuietHttpHandlerMixin:
    """Suppress stdlib HTTP request/error logging so daemon stderr stays quiet."""

    def log_message(self, _fmt: str, *_args) -> None:
        return

    def log_error(self, _fmt: str, *_args) -> None:
        return
