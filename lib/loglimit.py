"""Rate limiter and shutdown-safe sink guards for process logging.

`RateLimitedLog` keeps the first `burst` lines of each window and summarizes
suppressed lines on the next window transition or on `flush()` / `flush_all()`.
`emit()`, `write_line()`, and `close_logging()` serialize writes against a
process-wide latch so daemon threads never hold a stream buffer lock during
interpreter finalization, and redirect broken log sinks to `/dev/null`.
"""
from __future__ import annotations

import atexit
import errno
import math
import os
import sys
import threading
import time
import weakref

# Live limiters in construction order, weakly held so discarded limiters are GC'd.
_LIVE: list[weakref.ref] = []
_LIVE_LOCK = threading.Lock()
_LIVE_HIGH_WATER = 64


def _caller_module(depth: int) -> str:
    """Return `__name__` `depth` frames up, or `""` if unavailable."""
    try:
        frame = sys._getframe(depth + 1)
    except (ValueError, AttributeError):
        return ""
    return frame.f_globals.get("__name__") or ""


def flush_all(owner: str | None = None) -> None:
    """Flush all live limiters owned by `owner` (defaults to the caller's module).

    Scoping to `owner` prevents one worker thread's shutdown from prematurely
    flushing limiters belonging to sibling modules in the same interpreter.
    """
    if owner is None:
        owner = _caller_module(1)
    with _LIVE_LOCK:
        limiters = [ref() for ref in _LIVE]
        _LIVE[:] = [ref for ref in _LIVE if ref() is not None]
    for limiter in limiters:
        if limiter is not None and limiter.owner == owner:
            limiter.flush()


_EMIT_LOCK = threading.Lock()
_EMIT_CLOSED = False

# Sentinel distinguishing an omitted stream from an explicit `None` stream
# (e.g. sys.stdout/sys.stderr when fd 1 or 2 is closed before exec).
_NO_STREAM = object()


def silence(stream) -> None:
    """Redirect `stream`'s fd to `/dev/null` after a failed write.

    Prevents later writes and the interpreter's shutdown flush from failing
    with EPIPE and altering the process exit code (e.g. exit 120).
    """
    if stream is None or stream is _NO_STREAM:
        return
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        os.dup2(fd, stream.fileno())
    except (OSError, ValueError, AttributeError):
        pass
    finally:
        try:
            os.close(fd)
        except OSError:  # pragma: no cover - just opened
            pass


def settle(*streams) -> None:
    """Flush `streams` and silence any sink whose flush fails."""
    for stream in streams:
        if stream is None:
            continue
        try:
            stream.flush()
        except (OSError, ValueError):
            silence(stream)


def emit(write, stream=_NO_STREAM) -> bool:
    """Execute `write()` under the logging latch unless logging is closed.

    Returns True if `write()` ran and succeeded. Unusable sinks (`stream`
    without `.write`, such as `None` when fd 1/2 is closed at exec) return
    False before invoking `write()`, while `OSError`/`ValueError` from the sink
    are absorbed and silenced via `silence(stream)`. Caller formatting bugs
    (e.g. `TypeError`, `AttributeError` inside `write`) continue to propagate.
    """
    if _EMIT_CLOSED:
        return False
    if stream is not _NO_STREAM and not hasattr(stream, "write"):
        return False
    with _EMIT_LOCK:
        if _EMIT_CLOSED:
            return False
        try:
            write()
        except (OSError, ValueError):
            silence(stream)
            return False
        return True


def write_line(stream, text: str) -> bool:
    """Write and flush `text` to `stream` through `emit()`."""
    def _write() -> None:
        stream.write(text)
        stream.flush()

    return emit(_write, stream)


def close_logging(timeout: float = 2.0) -> bool:
    """Latch logging closed, wait up to `timeout` s for any in-flight write, and settle stdio.

    Returns True if the emit lock was acquired within `timeout`. Only process
    entrypoints should call this (not threaded workers).
    """
    global _EMIT_CLOSED
    got = _EMIT_LOCK.acquire(timeout=max(0.0, float(timeout)))
    _EMIT_CLOSED = True
    if got:
        _EMIT_LOCK.release()
        settle(sys.stdout, sys.stderr)
    return got


def _reopen_for_tests() -> None:
    """Reset the logging latch (for unit tests only)."""
    global _EMIT_CLOSED
    _EMIT_CLOSED = False


atexit.register(close_logging)


def _window(value) -> float:
    """Validate a positive finite window length, or fall back to `RateLimitedLog.WINDOW`."""
    try:
        seconds = float(value)
    except (TypeError, ValueError, OverflowError):
        return RateLimitedLog.WINDOW
    if not math.isfinite(seconds) or seconds <= 0:
        return RateLimitedLog.WINDOW
    return seconds


def _burst(value) -> int:
    """Validate a non-negative integer burst count, or fall back to `RateLimitedLog.BURST`."""
    try:
        count = int(value)
    except (TypeError, ValueError, OverflowError):
        return RateLimitedLog.BURST
    return count if count >= 0 else RateLimitedLog.BURST


class RateLimitedLog:
    """Thread-safe burst/window rate limiter wrapping a log `emit` callable."""

    WINDOW = 60.0
    BURST = 20

    def __init__(self, emit, *, window: float | None = None,
                 burst: int | None = None, time_fn=time.monotonic,
                 owner: str | None = None):
        self._emit = emit
        self._time = time_fn
        self.owner = _caller_module(1) if owner is None else owner
        self.window = self.WINDOW if window is None else _window(window)
        self.burst = self.BURST if burst is None else _burst(burst)
        self._lock = threading.Lock()
        # None distinguishes "no window opened" from a monotonic reading of 0.0.
        self._window_start: float | None = None
        self._shown = 0
        self._dropped = 0
        with _LIVE_LOCK:
            if len(_LIVE) >= _LIVE_HIGH_WATER:
                _LIVE[:] = [ref for ref in _LIVE if ref() is not None]
            _LIVE.append(weakref.ref(self))

    def __call__(self, msg: str) -> None:
        now = self._time()
        with self._lock:
            if self._window_start is None or now - self._window_start >= self.window:
                summary = self._dropped
                spent = (0.0 if self._window_start is None
                         else now - self._window_start)
                self._window_start = now
                self._shown = 0
                self._dropped = 0
            else:
                summary = 0
                spent = 0.0
            show = self._shown < self.burst
            if show:
                self._shown += 1
            else:
                self._dropped += 1
        # Emit outside the lock so slow I/O does not block callers.
        if summary:
            self._emit(f"{summary} further log lines suppressed in the "
                       f"{spent:.0f}s before this one")
        if show:
            self._emit(msg)

    def flush(self) -> None:
        """Emit any pending suppression count for the current window and reset."""
        with self._lock:
            summary = self._dropped
            spent = (0.0 if self._window_start is None
                     else self._time() - self._window_start)
            self._window_start = None
            self._shown = 0
            self._dropped = 0
        if summary:
            self._emit(f"{summary} further log lines suppressed in the final "
                       f"{spent:.0f}s")

    def reset(self) -> None:
        """Clear the current window and dropped count without emitting a summary."""
        with self._lock:
            self._window_start = None
            self._shown = 0
            self._dropped = 0


class LogFileCap:
    """Keep a redirected log file (`>>file 2>&1`) bounded at ~`cap` bytes plus one `.1` copy."""

    def __init__(
        self,
        path: str,
        cap: int = 1024 * 1024,
        fd: int = 2,
        also_fds: tuple[int, ...] | None = None,
    ) -> None:
        self.path = path
        self.cap = cap
        self.fd = fd
        self.also_fds: tuple[int, ...] = (1,) if (also_fds is None and fd == 2) else tuple(also_fds or ())
        self.alias_fds: tuple[int, ...] = ()  # descriptors that must always follow `fd` to the new file

    def _is_path(self) -> bool:
        try:
            a, b = os.fstat(self.fd), os.stat(self.path)
        except OSError:
            return False
        return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)

    def _matching_also_fds(self, target_id: tuple[int, int]) -> list[int]:
        out: list[int] = []
        for afd in self.also_fds:
            if afd == self.fd:
                continue
            try:
                st = os.fstat(afd)
            except OSError:
                continue
            if (st.st_dev, st.st_ino) == target_id:
                out.append(afd)
        return out

    def trim_at_start(self) -> bool:
        """An existing oversized file keeps only its newest `cap` bytes, in `path.1`."""
        try:
            size = os.stat(self.path).st_size
        except OSError:
            return False
        if size <= self.cap or not self._is_path():
            return False
        parent = os.path.dirname(os.path.abspath(self.path)) or "."
        base = os.path.basename(self.path)
        tfd = -1
        tmp = ""
        try:
            with open(self.path, "rb") as src:
                src.seek(size - self.cap)
                tail = src.read(self.cap)
            nl = tail.find(b"\n")
            if 0 <= nl < len(tail) - 1:
                tail = tail[nl + 1 :]  # drop the line the cut went through
            oflags = (
                os.O_WRONLY
                | os.O_CREAT
                | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            for _ in range(32):
                cand = os.path.join(parent, f".{base}.1.{os.urandom(8).hex()}")
                try:
                    tfd = os.open(cand, oflags, 0o600)
                    tmp = cand
                    break
                except OSError as exc:
                    if exc.errno != errno.EEXIST:
                        raise
            else:
                raise FileExistsError(parent)
            view = memoryview(tail)
            while view:
                written = os.write(tfd, view)
                if written <= 0:
                    raise OSError("short write")
                view = view[written:]
            os.close(tfd)
            tfd = -1
            os.replace(tmp, f"{self.path}.1")
            tmp = ""
            os.truncate(self.path, 0)  # fd is O_APPEND: the next write lands at the new end
            return True
        except OSError:
            return False
        finally:
            if tfd >= 0:
                try:
                    os.close(tfd)
                except OSError:
                    pass
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def rotate_if_needed(self) -> bool:
        try:
            cur = os.fstat(self.fd)
            path_st = os.stat(self.path)
            if cur.st_size <= self.cap or (cur.st_dev, cur.st_ino) != (path_st.st_dev, path_st.st_ino):
                return False
            follow = self._matching_also_fds((cur.st_dev, cur.st_ino))
        except OSError:
            return False

        parent = os.path.dirname(self.path) or "."
        pid = os.getpid()
        tmp_new = ""
        tmp_bak = ""
        new_fd = -1
        try:
            for seq in range(64):
                cand = os.path.join(parent, f".{os.path.basename(self.path)}.rot.{pid}.{seq}")
                try:
                    new_fd = os.open(cand, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND, 0o644)
                    tmp_new = cand
                    break
                except FileExistsError:
                    continue
            if new_fd < 0:
                return False

            linked_bak = False
            for seq in range(64):
                cand_bak = os.path.join(parent, f".{os.path.basename(self.path)}.bak.{pid}.{seq}")
                try:
                    os.link(self.path, cand_bak)
                    tmp_bak = cand_bak
                    linked_bak = True
                    break
                except FileExistsError:
                    continue
                except OSError:
                    break

            if linked_bak:
                os.replace(tmp_bak, f"{self.path}.1")
                tmp_bak = ""
                os.replace(tmp_new, self.path)
                tmp_new = ""
            else:
                os.replace(self.path, f"{self.path}.1")
                os.replace(tmp_new, self.path)
                tmp_new = ""

            os.dup2(new_fd, self.fd)
            for afd in dict.fromkeys((*follow, *self.alias_fds)):
                if afd == self.fd:
                    continue
                try:
                    os.dup2(new_fd, afd)
                except OSError:
                    pass
            return True
        except OSError:
            return False
        finally:
            if new_fd >= 0:
                try:
                    os.close(new_fd)
                except OSError:
                    pass
            for leftover in (tmp_new, tmp_bak):
                if leftover:
                    try:
                        os.unlink(leftover)
                    except OSError:
                        pass

    def serve(self, stop: threading.Event, interval: float = 60.0, on_tick=None) -> None:
        while not stop.wait(interval):
            self.rotate_if_needed()
            if on_tick is not None:
                try:
                    on_tick()
                except Exception:
                    pass


class KeyedRateLimiter:
    """Bounded per-key rate limiter for diagnostic log messages."""

    __slots__ = ("_emit", "_max_keys", "_last")

    def __init__(self, emit, *, max_keys: int = 64) -> None:
        self._emit = emit
        self._max_keys = max(1, int(max_keys))
        self._last: dict[str, float] = {}

    def __call__(self, key: str, msg: str, interval: float = 30.0) -> None:
        now = time.monotonic()
        last = self._last.get(key)
        if last is not None and now - last < interval:
            return
        if key not in self._last and len(self._last) >= self._max_keys:
            expired = [k for k, ts in self._last.items() if now - ts >= interval]
            for k in expired:
                del self._last[k]
            if len(self._last) >= self._max_keys:
                del self._last[min(self._last, key=self._last.__getitem__)]
        self._last[key] = now
        self._emit(msg)

    def reset(self) -> None:
        self._last.clear()
