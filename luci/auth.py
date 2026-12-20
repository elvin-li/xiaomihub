"""Xiaoqiang LuCI authentication helpers, challenge store, and login throttle."""
from __future__ import annotations

from collections import deque
import hashlib
import secrets
import threading
import time

XQ_KEY = "a2ffa5c9be07488bbb04a3a47d3c5f6a"


def _utf8(text: str) -> bytes:
    """Encode ``text`` as UTF-8 with ``replace`` so lone surrogates fail safely."""
    return text.encode("utf-8", "replace")


def hash_password(nonce: str, pwd: str, mode: int = 1) -> str:
    """Hash ``pwd`` with ``nonce`` using SHA-256 only (SHA-1 fallback removed)."""
    if mode != 1:
        raise ValueError("unsupported password hash mode; only SHA-256 (mode=1) is allowed")
    inner = hashlib.sha256(_utf8(pwd + XQ_KEY)).hexdigest()
    return hashlib.sha256(_utf8(nonce + inner)).hexdigest()


class ChallengeStore:
    """Bounded, short-lived, single-use server-issued login challenges.

    Each issued nonce is bound to the requesting client address and expires
    after ``TTL`` seconds. Consuming a nonce removes it atomically under a lock
    so replayed ``(nonce, password_hash)`` proofs are always rejected.
    """

    __slots__ = ("_entries", "_lock", "_time", "_ttl", "_max_entries")

    TTL = 60.0
    MAX_ENTRIES = 256

    def __init__(
        self,
        *,
        ttl: float = TTL,
        max_entries: int = MAX_ENTRIES,
        time_fn=time.monotonic,
    ):
        self._ttl = max(1.0, float(ttl))
        self._max_entries = max(1, int(max_entries))
        self._time = time_fn
        self._lock = threading.Lock()
        # nonce -> (client, expires_at)
        self._entries: dict[str, tuple[str, float]] = {}

    def _prune(self, now: float) -> None:
        expired = [k for k, (_, exp) in self._entries.items() if now >= exp]
        for k in expired:
            self._entries.pop(k, None)

    def issue(self, client: str = "", ttl: float | None = None) -> tuple[str, float]:
        """Issue a fresh single-use nonce bound to ``client`` and return ``(nonce, expires_in)``."""
        life = self._ttl if ttl is None else max(1.0, min(self._ttl, float(ttl)))
        now = self._time()
        nonce = f"0_{int(now)}_{secrets.token_hex(16)}"
        with self._lock:
            self._prune(now)
            while len(self._entries) >= self._max_entries:
                self._entries.pop(next(iter(self._entries)), None)
            self._entries[nonce] = (client, now + life)
        return nonce, life

    def consume(self, nonce: str, client: str = "") -> bool:
        """Atomically validate and consume ``nonce`` for ``client``; False on reuse/expiry/mismatch."""
        if not isinstance(nonce, str) or not nonce:
            return False
        now = self._time()
        with self._lock:
            self._prune(now)
            entry = self._entries.pop(nonce, None)
        if entry is None:
            return False
        owner, exp = entry
        if now >= exp:
            return False
        if owner != client:
            return False
        return True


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
