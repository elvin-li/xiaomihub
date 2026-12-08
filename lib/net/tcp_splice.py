"""Shared TCP socket tuning and bidirectional splice helpers.

Stdlib-only; safe for supervisor, hostd bridges, and LAN splicers.
"""
from __future__ import annotations

import select
import selectors
import socket
import threading
import time

DEFAULT_BUF_SIZE = 65536


def usable_fileno(sock: object) -> bool:
    """Return True when ``sock.fileno()`` returns a non-negative file descriptor."""
    try:
        fd = sock.fileno()  # type: ignore[attr-defined]
        return isinstance(fd, int) and fd >= 0
    except (AttributeError, TypeError, ValueError, OSError):
        return False


def wait_writable(sock: object, timeout_s: float) -> bool:
    """Wait up to ``timeout_s`` seconds for ``sock`` to become writable."""
    if timeout_s <= 0.0:
        return False
    try:
        fd = sock.fileno()  # type: ignore[attr-defined]
    except (AttributeError, TypeError, ValueError, OSError):
        fd = -1
    if isinstance(fd, int) and fd >= 1024:
        sel = selectors.DefaultSelector()
        try:
            sel.register(sock, selectors.EVENT_WRITE)
            return bool(sel.select(timeout=timeout_s))
        finally:
            sel.close()
    _, wready, _ = select.select([], [sock], [], timeout_s)
    return bool(wready)


def send_all_nb(sock: object, data: bytes | bytearray, stall_s: float = 2.0) -> None:
    """Write ``data`` to a socket safely on both blocking and non-blocking sockets."""
    try:
        nonblocking = sock.gettimeout() == 0.0  # type: ignore[attr-defined]
    except AttributeError:
        nonblocking = False
    if not nonblocking:
        sock.sendall(data)  # type: ignore[attr-defined]
        return
    total = len(data)
    if not total:
        return
    send_fn = sock.send  # type: ignore[attr-defined]
    try:
        n = send_fn(data)
    except (BlockingIOError, InterruptedError):
        n = 0
    else:
        if n <= 0:
            raise OSError("short write")
        if n >= total:
            return
    view = memoryview(data)[n:] if n else memoryview(data)
    deadline = time.monotonic() + stall_s
    while view:
        try:
            sent = send_fn(view)
        except (BlockingIOError, InterruptedError):
            sent = 0
        else:
            if sent <= 0:
                raise OSError("short write")
            if sent >= len(view):
                return
            view = view[sent:]
            continue
        rem = deadline - time.monotonic()
        if rem <= 0.0 or not wait_writable(sock, rem):
            raise TimeoutError("peer is not reading")


def close_sock(sock: socket.socket | None) -> None:
    """Shut down and close a socket quietly."""
    if sock is None:
        return
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except (OSError, AttributeError):
        pass
    try:
        sock.close()
    except (OSError, AttributeError):
        pass


def tune_socket(
    sock: socket.socket,
    *,
    keepalive: bool = True,
    nodelay: bool = True,
) -> None:
    """Apply TCP_NODELAY and SO_KEEPALIVE (+ keepalive timers when available)."""
    if nodelay:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
    if keepalive:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass
        for opt, val in (("TCP_KEEPIDLE", 60), ("TCP_KEEPALIVE", 60), ("TCP_KEEPINTVL", 10), ("TCP_KEEPCNT", 3)):
            code = getattr(socket, opt, None)
            if code is not None:
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, code, val)
                except OSError:
                    pass


def copy_half(
    src: socket.socket,
    dst: socket.socket,
    stop: threading.Event | None = None,
    *,
    buf_size: int = DEFAULT_BUF_SIZE,
    shutdown_rd_on_done: bool = False,
    send_timeout: float | None = 60.0,
    stop_on_timeout: threading.Event | None = None,
) -> None:
    """Copy one half-duplex TCP direction until EOF, error, or ``stop``."""
    if send_timeout is not None:
        set_to = getattr(dst, "settimeout", None)
        if callable(set_to):
            try:
                set_to(send_timeout)
            except OSError:
                pass
    recv_into = getattr(src, "recv_into", None)
    buf = bytearray(buf_size) if recv_into is not None else None
    buf_mv = memoryview(buf) if buf is not None else None
    send_fn = dst.send
    stop_is_set = stop.is_set if stop is not None else None
    try:
        while stop_is_set is None or not stop_is_set():
            try:
                if buf_mv is not None and recv_into is not None:
                    n = recv_into(buf)
                    if n <= 0:
                        break
                    view = buf_mv[:n]
                else:
                    data = src.recv(buf_size)
                    if not data:
                        break
                    view = memoryview(data)
            except (socket.timeout, TimeoutError):
                if stop_on_timeout is not None and stop_on_timeout.is_set():
                    break
                continue
            except OSError:
                break
            while view and (stop_is_set is None or not stop_is_set()):
                try:
                    sent = send_fn(view)
                except OSError:
                    return
                if sent <= 0:
                    return
                if sent >= len(view):
                    break
                view = view[sent:]
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        if shutdown_rd_on_done:
            try:
                dst.shutdown(socket.SHUT_RD)
            except OSError:
                pass


def splice(
    left: socket.socket,
    right: socket.socket,
    stop: threading.Event | None = None,
    *,
    thread_name: str = "tcp-splice-up",
    keepalive: bool = True,
    nodelay: bool = True,
    abort_on_eof: bool = True,
    join_timeout: float = 2.0,
    buf_size: int = DEFAULT_BUF_SIZE,
    close_sockets: bool = True,
    half_close_timeout: float | None = None,
    send_timeout: float | None = 60.0,
) -> None:
    """Bidirectional byte relay between ``left`` and ``right``."""
    if stop is None:
        stop = threading.Event()
    if keepalive or nodelay:
        tune_socket(left, keepalive=keepalive, nodelay=nodelay)
        tune_socket(right, keepalive=keepalive, nodelay=nodelay)
    right_eof = threading.Event()

    def _up() -> None:
        try:
            copy_half(
                right,
                left,
                stop,
                buf_size=buf_size,
                shutdown_rd_on_done=abort_on_eof,
                send_timeout=send_timeout,
            )
        finally:
            right_eof.set()
            if abort_on_eof:
                stop.set()
                try:
                    left.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            elif half_close_timeout is not None:
                set_to = getattr(left, "settimeout", None)
                if callable(set_to):
                    try:
                        set_to(half_close_timeout)
                    except OSError:
                        pass

    peer = threading.Thread(target=_up, name=thread_name, daemon=True)
    peer.start()
    try:
        copy_half(
            left,
            right,
            stop,
            buf_size=buf_size,
            send_timeout=send_timeout,
            stop_on_timeout=right_eof if (not abort_on_eof and half_close_timeout is not None) else None,
        )
    finally:
        if abort_on_eof:
            stop.set()
            try:
                right.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            if close_sockets:
                close_sock(right)
        peer.join(timeout=join_timeout)
        if close_sockets:
            close_sock(right)
            close_sock(left)
