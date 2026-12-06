#!/usr/bin/env python3
"""Loopback stand-in for vendor central_link on 127.0.0.1:18765.

Geek UI `/centrallinkws/` is proxied by autowebconfig nginx to
`http://unix:/tmp/central_link_server.sock`. Vendor `central_service` never
creates that socket in this pack, so every GET is 502. This process binds
127.0.0.1:18765 only (not 0.0.0.0, not 8086, not 18883). S99 rewrites both
nginx `proxy_pass` lines to `http://127.0.0.1:18765`. Compose runs this
sidecar with `network_mode: service:miot_central`, so that address is
nginx's loopback.

GET without `Upgrade: websocket` → HTTP 200, small body, Connection: close.
`Upgrade: websocket` → HTTP 101 then the socket stays open until the peer
closes or a long read times out.

stdlib only. Never logs tokens or certs; request headers are not logged.
"""
from __future__ import annotations

import base64
import hashlib
import os
import signal
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from pathlib import Path

_ROOT = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or Path(__file__).resolve().parents[1])
for _lib in (_ROOT / "lib", (os.environ.get("XIAOMIHUB_LIB") or "").strip()):
    if _lib and str(_lib) not in sys.path:
        sys.path.insert(0, str(_lib))
from loglimit import write_line  # noqa: E402
from net import wake_loop  # noqa: E402

LISTEN_HOST = "127.0.0.1"
DEFAULT_PORT = 18765
MAX_PORT_DIGITS = 5
# nginx proxy_read_timeout on /centrallinkws/ is 86400s.
HOLD_TIMEOUT = 86400.0
MAX_CONNECTIONS = 32
OK_BODY = b"ok\n"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_PORT_ENV = "XH_CENTRAL_LINK_PORT"
_HELP_WORDS = ("-h", "--help", "help")
USAGE = """usage: central_link.py   (takes no arguments)
Loopback stand-in for vendor central_link on 127.0.0.1:18765 (Geek UI /centrallinkws/)."""


def log(msg: str) -> None:
    write_line(sys.stderr, f"[central_link] {msg}\n")


def listen_port() -> int:
    """XH_CENTRAL_LINK_PORT, or DEFAULT_PORT.

    ASCII digits, at most five of them, in 0..65535. 0 is ephemeral (tests).
    A blank or junk value falls back rather than crash-looping the sidecar.
    """
    raw = os.environ.get(_PORT_ENV)
    text = raw.strip() if isinstance(raw, str) else ""
    if not text:
        return DEFAULT_PORT
    if not (text.isascii() and text.isdigit()) or len(text) > MAX_PORT_DIGITS:
        shown = ascii(text[:64]) + ("..." if len(text) > 64 else "")
        log(f"{_PORT_ENV} is not a port number: {shown}; using {DEFAULT_PORT}")
        return DEFAULT_PORT
    value = int(text)
    if not 0 <= value <= 65535:
        log(f"{_PORT_ENV} is out of range 0-65535: {value}; using {DEFAULT_PORT}")
        return DEFAULT_PORT
    return value


def _is_websocket_upgrade(headers) -> bool:
    raw = headers.get("Upgrade")
    if not isinstance(raw, str) or not raw.strip():
        return False
    return any(part.strip().lower() == "websocket" for part in raw.split(","))


def _ws_accept(key: str) -> str | None:
    """Sec-WebSocket-Accept for a handshake key, or None when unusable.

    The key is a nonce, not a token, and it still never reaches the log.
    """
    if not (key.isascii() and 1 <= len(key) <= 64):
        return None
    digest = hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30
    server_version = "central_link"
    sys_version = ""

    def log_message(self, _fmt: str, *_args) -> None:
        return

    def log_error(self, _fmt: str, *_args) -> None:
        return

    def __getattr__(self, name: str):
        if name.startswith("do_"):
            return self._method_not_allowed
        raise AttributeError(name)

    def _method_not_allowed(self) -> None:
        self._send_plain(405, b"method not allowed\n", extra=(("Allow", "GET"),))

    def _send_plain(
        self, code: int, body: bytes, extra: tuple[tuple[str, str], ...] = ()
    ) -> None:
        try:
            self.send_response(code)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            for key, value in extra:
                self.send_header(key, value)
            self.end_headers()
            if body and self.command != "HEAD":
                self.wfile.write(body)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            pass
        self.close_connection = True

    def do_GET(self) -> None:
        if _is_websocket_upgrade(self.headers):
            self._upgrade_websocket()
            return
        self._send_plain(200, OK_BODY)

    def _upgrade_websocket(self) -> None:
        key = (self.headers.get("Sec-WebSocket-Key") or "").strip()
        accept = _ws_accept(key) if key else None
        try:
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            if accept is not None:
                self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            self.close_connection = True
            return
        self.close_connection = True
        self._hold_socket()

    def _hold_socket(self) -> None:
        """Keep the upgraded socket until the peer closes or HOLD_TIMEOUT."""
        sock = self.connection
        try:
            sock.settimeout(HOLD_TIMEOUT)
        except OSError:
            return
        try:
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
        except (TimeoutError, OSError):
            pass


class Server(wake_loop.WakeableHTTPServerMixin, ThreadingHTTPServer):
    """ThreadingHTTPServer bound to IPv4 loopback, with a live-connection cap."""

    address_family = socket.AF_INET
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128
    max_connections = MAX_CONNECTIONS

    def __init__(self, *args, **kwargs):
        self._live_lock = threading.Lock()
        self._live = 0
        self._conns: set[socket.socket] = set()
        self._init_wake()
        try:
            super().__init__(*args, **kwargs)
        except BaseException:
            self._close_wake()
            raise

    def process_request(self, request, client_address):
        with self._live_lock:
            over = self._live >= self.max_connections
            if not over:
                self._live += 1
        if over:
            try:
                request.close()
            except OSError:
                pass
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            with self._live_lock:
                self._live = max(0, self._live - 1)
            raise

    def process_request_thread(self, request, client_address):
        with self._live_lock:
            self._conns.add(request)
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._live_lock:
                self._conns.discard(request)
                self._live = max(0, self._live - 1)

    def shutdown(self) -> None:
        super().shutdown()
        with self._live_lock:
            conns = list(self._conns)
        for sock in conns:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass


# Shutdown plumbing for ot/run.py: close() flips _CLOSED and shuts down the
# live server registered by main(). _CLOSED also covers the window before
# the bind, so a stop that arrives while this worker is still starting is
# not lost. HTTPServer.shutdown() waits for serve_forever() to leave, so it
# deadlocks if that loop has not started; the helper thread is a daemon and
# serve_forever still honours a shutdown_request set beforehand.
_CLOSED = threading.Event()
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_HTTP: Server | None = None


def _register(httpd: Server | None) -> bool:
    """Register `httpd` unless `_CLOSED` is already set.

    Checking `_CLOSED` under `_ACTIVE_LOCK` prevents close() from spawning
    `httpd.shutdown()` on a server whose main() never enters `serve_forever()`
    (which would deadlock the shutdown thread on `__is_shut_down`).
    """
    global _ACTIVE_HTTP
    with _ACTIVE_LOCK:
        if httpd is not None and _CLOSED.is_set():
            return False
        _ACTIVE_HTTP = httpd
        return True


def _take() -> Server | None:
    """Hand out the registered server exactly once (close() is idempotent)."""
    global _ACTIVE_HTTP
    with _ACTIVE_LOCK:
        httpd, _ACTIVE_HTTP = _ACTIVE_HTTP, None
    return httpd


def close() -> None:
    """Shut down the loopback listener from another thread (ot/run.py stop path)."""
    global _ACTIVE_HTTP
    with _ACTIVE_LOCK:
        _CLOSED.set()
        httpd, _ACTIVE_HTTP = _ACTIVE_HTTP, None
    if httpd is None:
        return
    httpd.shutdown()


def make_server(port: int | None = None) -> Server:
    """Bind LISTEN_HOST:port (env default). port 0 is ephemeral."""
    if port is None:
        port = listen_port()
    return Server((LISTEN_HOST, port), Handler)


def main(argv: list[str] | None = None) -> int:
    if argv:
        if len(argv) == 1 and argv[0] in _HELP_WORDS:
            write_line(sys.stdout, USAGE + "\n")
            return 0
        write_line(
            sys.stderr,
            f"central_link.py: unexpected argument {str(argv[0])!r} (this takes none)\n{USAGE}\n",
        )
        return 2
    if _CLOSED.is_set():
        return 0
    port = listen_port()
    try:
        httpd = make_server(port)
    except OSError as exc:
        log(f"bind {LISTEN_HOST}:{port} failed: {exc}")
        return 1
    bound = httpd.server_address[1]
    log(f"listen {LISTEN_HOST}:{bound}")

    def _stop(signum, _frame) -> None:
        if _CLOSED.is_set():
            return
        log(f"signal {signum}; shutting down")
        close()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _stop)
        except (ValueError, OSError):
            pass
    try:
        if not _register(httpd):
            return 0
        httpd.serve_forever()
    finally:
        try:
            httpd.server_close()
        except OSError:
            pass
        _take()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
