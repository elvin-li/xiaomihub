"""Event-driven wakeup primitives using non-blocking socketpairs and selectors.

Stdlib-only; always accesses selectors.DefaultSelector by module attribute.
"""
from __future__ import annotations

import selectors
import socket
import threading


class WakeableEvent(threading.Event):
    """``threading.Event`` that runs non-blocking wake callbacks on ``set()``."""

    def __init__(self) -> None:
        super().__init__()
        self._cb_lock = threading.Lock()
        self._cbs: set = set()

    def add_wake(self, cb) -> None:
        fire = False
        with self._cb_lock:
            if self.is_set():
                fire = True
            else:
                self._cbs.add(cb)
        if fire:
            try:
                cb()
            except Exception:
                pass

    def remove_wake(self, cb) -> None:
        with self._cb_lock:
            self._cbs.discard(cb)

    def set(self) -> None:
        super().set()
        with self._cb_lock:
            cbs = tuple(self._cbs)
        for cb in cbs:
            try:
                cb()
            except Exception:
                pass


def bind_stop_wake(
    stop: threading.Event | None,
    wake_cb,
    *,
    name: str = "stop-wake",
    recheck_s: float = 30.0,
):
    """Wake ``wake_cb`` when ``stop`` is set without leaking threads.

    Uses zero threads when ``stop`` supports ``add_wake``/``remove_wake``
    (``WakeableEvent``); falls back to a bounded daemon thread for plain
    ``threading.Event`` callers in unit tests and stops it when the returned
    unbind callable runs.
    """
    if stop is None:
        return lambda: None
    add_fn = getattr(stop, "add_wake", None)
    rem_fn = getattr(stop, "remove_wake", None)
    if callable(add_fn) and callable(rem_fn):
        add_fn(wake_cb)
        return lambda: rem_fn(wake_cb)
    done = threading.Event()

    def _watch() -> None:
        while not done.is_set():
            if stop.wait(recheck_s):
                if not done.is_set():
                    try:
                        wake_cb()
                    except Exception:
                        pass
                return

    threading.Thread(target=_watch, name=name, daemon=True).start()
    return done.set


class WakePipe:
    """Thread-safe non-blocking socketpair for waking a ``select()`` loop."""

    __slots__ = ("_lock", "r", "w")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.r, self.w = socket.socketpair()
        try:
            self.r.setblocking(False)
            self.w.setblocking(False)
        except OSError:
            self.close()
            raise

    def poke(self) -> None:
        """Signal the reader side without raising on closed or full pipes."""
        with self._lock:
            w = self.w
        if w is None:
            return
        try:
            w.send(b"\x01")
        except OSError:
            pass

    def drain(self, max_bytes: int = 256) -> None:
        """Consume pending wakeup bytes."""
        with self._lock:
            r = self.r
        if r is None:
            return
        try:
            r.recv(max_bytes)
        except OSError:
            pass

    def close(self) -> None:
        """Close both ends idempotently."""
        with self._lock:
            r, w = self.r, self.w
            self.r = None
            self.w = None
        for s in (r, w):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


class WakeableHTTPServerMixin:
    """Zero-polling ``selectors`` loop for ``ThreadingHTTPServer`` subclasses."""

    def _init_wake(self) -> None:
        self._wake_lock = threading.Lock()
        self._stop_ev = threading.Event()
        self._serve_started = threading.Event()
        self._serve_done = threading.Event()
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)

    def _close_wake(self) -> None:
        with self._wake_lock:
            wr, ww = self._wake_r, self._wake_w
            self._wake_r = None
            self._wake_w = None
        for s in (wr, ww):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass

    def _poke_wake(self) -> None:
        with self._wake_lock:
            ww = self._wake_w
        if ww is not None:
            try:
                ww.send(b"x")
            except OSError:
                pass

    def serve_forever(self, poll_interval: float = 0.5) -> None:
        del poll_interval
        with self._wake_lock:
            if self._stop_ev.is_set():
                self._serve_started.set()
                self._serve_done.set()
                return
            self._serve_done.clear()
            self._serve_started.set()
            wr = self._wake_r
        sel = selectors.DefaultSelector()
        try:
            sel.register(self, selectors.EVENT_READ, data="accept")
            if wr is not None:
                sel.register(wr, selectors.EVENT_READ, data="wake")
            while not self._stop_ev.is_set():
                try:
                    events = sel.select(timeout=None)
                except (OSError, ValueError):
                    break
                if self._stop_ev.is_set():
                    break
                for key, _ in events:
                    if key.data == "wake":
                        try:
                            key.fileobj.recv(256)
                        except OSError:
                            pass
                    else:
                        self._handle_request_noblock()
                self.service_actions()
        finally:
            try:
                sel.close()
            except Exception:
                pass
            self._serve_done.set()

    def request_stop(self) -> None:
        """Signal ``serve_forever`` to stop without blocking the caller."""
        with self._wake_lock:
            self._stop_ev.set()
        self._poke_wake()

    def shutdown(self) -> None:
        with self._wake_lock:
            self._stop_ev.set()
            started = self._serve_started.is_set()
        self._poke_wake()
        if started:
            self._serve_done.wait(timeout=5.0)

    def server_close(self) -> None:
        with self._wake_lock:
            self._stop_ev.set()
        self._poke_wake()
        super().server_close()
        self._close_wake()
