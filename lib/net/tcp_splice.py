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


def _try_drain_write(
    dst: socket.socket,
    buf: bytearray,
    want_write_exc: tuple[type[BaseException], ...],
    want_read_exc: tuple[type[BaseException], ...],
) -> tuple[int, bool, bool]:
    """Send as much of ``buf`` as possible without blocking.

    Returns ``(bytes_sent, closed_or_error, need_read_for_tls)``.
    """
    sent_total = 0
    while buf:
        try:
            n = dst.send(buf)
        except want_write_exc:
            return sent_total, False, False
        except want_read_exc:
            return sent_total, False, True
        except OSError:
            return sent_total, True, False
        if n <= 0:
            return sent_total, True, False
        sent_total += n
        if n >= len(buf):
            buf.clear()
            return sent_total, False, False
        del buf[:n]
    return sent_total, False, False


def _try_fill_read(
    src: socket.socket,
    buf: bytearray,
    buf_cap: int,
    recv_chunk: int,
    want_read_exc: tuple[type[BaseException], ...],
    want_write_exc: tuple[type[BaseException], ...],
) -> tuple[bool, bool, bool]:
    """Read available non-blocking bytes into ``buf`` up to ``buf_cap``.

    Returns ``(read_any, eof_or_error, need_write_for_tls)``.
    """
    read_any = False
    pending_fn = getattr(src, "pending", None)
    while len(buf) < buf_cap:
        step = min(recv_chunk, buf_cap - len(buf))
        try:
            chunk = src.recv(step)
        except want_read_exc:
            return read_any, False, False
        except want_write_exc:
            return read_any, False, True
        except OSError:
            return read_any, True, False
        if not chunk:
            return read_any, True, False
        read_any = True
        buf.extend(chunk)
        if pending_fn is not None:
            try:
                if pending_fn() > 0:
                    continue
            except OSError:
                pass
        break
    return read_any, False, False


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
    idle_timeout: float | None = None,
) -> None:
    """Single-thread symmetric bidirectional byte relay using ``selectors``."""
    del thread_name, join_timeout
    if keepalive or nodelay:
        tune_socket(left, keepalive=keepalive, nodelay=nodelay)
        tune_socket(right, keepalive=keepalive, nodelay=nodelay)

    if stop is not None and stop.is_set():
        if close_sockets:
            close_sock(right)
            close_sock(left)
        return

    has_ssl = callable(getattr(left, "pending", None)) or callable(getattr(right, "pending", None))
    if has_ssl:
        import ssl

        want_read_exc: tuple[type[BaseException], ...] = (BlockingIOError, ssl.SSLWantReadError)
        want_write_exc: tuple[type[BaseException], ...] = (BlockingIOError, ssl.SSLWantWriteError)
    else:
        want_read_exc = (BlockingIOError,)
        want_write_exc = (BlockingIOError,)

    left.setblocking(False)
    right.setblocking(False)

    buf_cap = max(DEFAULT_BUF_SIZE, int(buf_size) * 2 if buf_size > 0 else DEFAULT_BUF_SIZE)
    recv_chunk = max(4096, min(buf_cap, int(buf_size) if buf_size > 0 else DEFAULT_BUF_SIZE))
    socks = (left, right)
    bufs = [bytearray(), bytearray()]
    eof_in = [False, False]
    shut_wr = [False, False]
    write_stall_since: list[float | None] = [None, None]
    ssl_extra_ev = [0, 0]
    reg_ev = [0, 0]
    half_close_deadline: float | None = None
    last_activity = time.monotonic()

    sel = selectors.DefaultSelector()
    wake = None
    unbind_wake = None
    if stop is not None:
        add_wake = getattr(stop, "add_wake", None)
        rem_wake = getattr(stop, "remove_wake", None)
        if callable(add_wake) and callable(rem_wake):
            from net import wake_loop

            wake = wake_loop.WakePipe()
            if wake.r is not None:
                sel.register(wake.r, selectors.EVENT_READ, data=-1)
            add_wake(wake.poke)
            def _unbind() -> None:
                rem_wake(wake.poke)

            unbind_wake = _unbind

    def _sync_registration() -> None:
        for idx in (0, 1):
            want = ssl_extra_ev[idx]
            if not eof_in[idx] and len(bufs[idx]) < buf_cap:
                want |= selectors.EVENT_READ
            if bufs[1 - idx] and not shut_wr[1 - idx]:
                want |= selectors.EVENT_WRITE
            if want == reg_ev[idx]:
                continue
            sock = socks[idx]
            if want == 0:
                if reg_ev[idx]:
                    try:
                        sel.unregister(sock)
                    except Exception:
                        pass
            elif reg_ev[idx] == 0:
                try:
                    sel.register(sock, want, data=idx)
                except Exception:
                    want = 0
            else:
                try:
                    sel.modify(sock, want, data=idx)
                except Exception:
                    want = 0
            reg_ev[idx] = want

    def _propagate_eof(now: float) -> None:
        nonlocal half_close_deadline
        for idx in (0, 1):
            if eof_in[idx] and not bufs[idx] and not shut_wr[idx]:
                shut_wr[idx] = True
                try:
                    socks[1 - idx].shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                if half_close_timeout is not None and not abort_on_eof and half_close_deadline is None:
                    half_close_deadline = now + max(0.0, float(half_close_timeout))

    try:
        while True:
            now = time.monotonic()
            _propagate_eof(now)
            if stop is not None and stop.is_set():
                break
            if shut_wr[0] and shut_wr[1]:
                break
            if abort_on_eof and ((shut_wr[0] and not bufs[1]) or (shut_wr[1] and not bufs[0])):
                break

            deadlines: list[float] = []
            if send_timeout is not None:
                st_lim = max(0.0, float(send_timeout))
                for idx in (0, 1):
                    if bufs[idx] and write_stall_since[idx] is not None:
                        dl = write_stall_since[idx] + st_lim
                        if now >= dl:
                            bufs[idx].clear()
                            eof_in[idx] = True
                            shut_wr[idx] = True
                            try:
                                socks[1 - idx].shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                        else:
                            deadlines.append(dl)
            if half_close_deadline is not None:
                if now >= half_close_deadline:
                    break
                deadlines.append(half_close_deadline)
            if idle_timeout is not None:
                idle_dl = last_activity + max(0.0, float(idle_timeout))
                if now >= idle_dl:
                    break
                deadlines.append(idle_dl)

            if shut_wr[0] and shut_wr[1]:
                break
            if abort_on_eof and ((shut_wr[0] and not bufs[1]) or (shut_wr[1] and not bufs[0])):
                break

            _sync_registration()
            if reg_ev[0] == 0 and reg_ev[1] == 0 and not bufs[0] and not bufs[1]:
                break

            wait_s = max(0.0, min(deadlines) - now) if deadlines else None
            if stop is not None and wake is None:
                wait_s = 0.5 if wait_s is None else min(0.5, wait_s)
            events = sel.select(timeout=wait_s)
            ssl_extra_ev[0] = 0
            ssl_extra_ev[1] = 0
            now = time.monotonic()

            for key, mask in events:
                idx = key.data
                if idx == -1:
                    if wake is not None:
                        wake.drain()
                    continue
                if mask & selectors.EVENT_READ and not eof_in[idx]:
                    read_any, closed, need_wr = _try_fill_read(
                        socks[idx], bufs[idx], buf_cap, recv_chunk, want_read_exc, want_write_exc
                    )
                    if closed:
                        eof_in[idx] = True
                    if need_wr:
                        ssl_extra_ev[idx] |= selectors.EVENT_WRITE
                    if read_any and not shut_wr[idx]:
                        last_activity = now
                        sent_n, wr_err, need_rd = _try_drain_write(
                            socks[1 - idx], bufs[idx], want_write_exc, want_read_exc
                        )
                        if wr_err:
                            bufs[idx].clear()
                            eof_in[idx] = True
                            shut_wr[idx] = True
                        elif need_rd:
                            ssl_extra_ev[1 - idx] |= selectors.EVENT_READ
                        if bufs[idx]:
                            if sent_n > 0 or write_stall_since[idx] is None:
                                write_stall_since[idx] = now
                        else:
                            write_stall_since[idx] = None
                if mask & selectors.EVENT_WRITE:
                    d_idx = 1 - idx
                    if bufs[d_idx] and not shut_wr[d_idx]:
                        sent_n, wr_err, need_rd = _try_drain_write(
                            socks[idx], bufs[d_idx], want_write_exc, want_read_exc
                        )
                        if sent_n > 0:
                            last_activity = now
                        if wr_err:
                            bufs[d_idx].clear()
                            eof_in[d_idx] = True
                            shut_wr[d_idx] = True
                        elif need_rd:
                            ssl_extra_ev[idx] |= selectors.EVENT_READ
                        if bufs[d_idx]:
                            if sent_n > 0 or write_stall_since[d_idx] is None:
                                write_stall_since[d_idx] = now
                        else:
                            write_stall_since[d_idx] = None
    except OSError:
        pass
    finally:
        if unbind_wake is not None:
            try:
                unbind_wake()
            except Exception:
                pass
        try:
            sel.close()
        except Exception:
            pass
        if wake is not None:
            wake.close()
        if abort_on_eof:
            try:
                left.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                right.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        if close_sockets:
            close_sock(right)
            close_sock(left)
