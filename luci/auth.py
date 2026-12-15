"""Stateless Xiaoqiang LuCI authentication helpers and rate-limiting throttle."""
from __future__ import annotations

from collections import deque
import hashlib
import threading
import time

XQ_KEY = "a2ffa5c9be07488bbb04a3a47d3c5f6a"


def _utf8(text: str) -> bytes:
    """Encode ``text`` as UTF-8 with ``replace`` so lone surrogates fail safely."""
    return text.encode("utf-8", "replace")


def hash_password(nonce: str, pwd: str, mode: int = 1) -> str:
    algo = hashlib.sha256 if mode == 1 else hashlib.sha1
    inner = algo(_utf8(pwd + XQ_KEY)).hexdigest()
    return algo(_utf8(nonce + inner)).hexdigest()


class LoginThrottle:
    """Global and per-source exponential backoff on failed logins for non-loopback binds.

    Loopback peers receive a fixed BASE_DELAY; non-loopback peers throttle after
    GLOBAL_FREE / SOURCE_FREE failures in WINDOW up to MAX_DELAY. State is bounded
    by MAX_TRACKED, time/sleep are injectable, and sleeps occur outside the lock.
    """

    __slots__ = ("_lock", "_per_source", "_sleep", "_time", "_window")

    WINDOW = 60.0
    GLOBAL_FREE = 5
    SOURCE_FREE = 3
    BASE_DELAY = 0.5
    MAX_DELAY = 8.0
    MAX_TRACKED = 256
    _MAX_SHIFT = 16

    def __init__(self, time_fn=time.monotonic, sleep_fn=time.sleep):
        self._time = time_fn
        self._sleep = sleep_fn
        self._lock = threading.Lock()
        self._window: deque[float] = deque(maxlen=self.MAX_TRACKED)
        # source -> (failure count, last failure timestamp)
        self._per_source: dict[str, tuple[float, float]] = {}

    def _prune(self, now: float) -> None:
        while self._window and now - self._window[0] > self.WINDOW:
            self._window.popleft()

    def fail(self, source: str, loopback_peer: bool = False) -> float:
        """Record a failed login, sleep, and return the delay applied."""
        now = self._time()
        with self._lock:
            self._prune(now)
            self._window.append(now)
            if source not in self._per_source and len(self._per_source) >= self.MAX_TRACKED:
                self._per_source.pop(next(iter(self._per_source)))
            count, last = self._per_source.get(source, (0, now))
            if now - last > self.WINDOW:
                count = 0
            count += 1
            self._per_source[source] = (count, now)
            if loopback_peer:
                delay = self.BASE_DELAY
            else:
                over = max(len(self._window) - self.GLOBAL_FREE,
                           count - self.SOURCE_FREE, 0)
                delay = min(self.MAX_DELAY,
                            self.BASE_DELAY * (2.0 ** min(over, self._MAX_SHIFT)))
        self._sleep(delay)
        return delay

    def ok(self, source: str) -> None:
        """Successful login clears that source's failure count."""
        with self._lock:
            self._per_source.pop(source, None)
