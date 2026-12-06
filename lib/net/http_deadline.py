"""Shared deadline- and byte-bounded HTTP response readers.

Stdlib-only; arms every underlying ``recv`` with the remaining request
deadline and refuses all HTTP redirects.
"""
from __future__ import annotations

import http.client
import io
import time
import urllib.request
from typing import Any


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all 3xx redirects by returning ``None`` (surfacing ``HTTPError``)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


class DeadlineReader(io.RawIOBase):
    """Wrap a socket's unbuffered raw reader so each ``readinto`` respects ``deadline``."""

    __slots__ = ("_sock", "_raw", "_deadline", "_now")

    def __init__(self, sock, raw, deadline: float, now=time.monotonic) -> None:
        super().__init__()
        self._sock = sock
        self._raw = raw
        self._deadline = deadline
        self._now = now

    def readable(self) -> bool:
        return True

    def readinto(self, buf):
        left = self._deadline - self._now()
        if left <= 0:
            raise TimeoutError("request budget spent")
        self._sock.settimeout(left)
        return self._raw.readinto(buf)

    def close(self) -> None:
        try:
            self._raw.close()
        finally:
            super().close()


class DeadlineResponse(http.client.HTTPResponse):
    """``HTTPResponse`` whose status line, headers, and body share one deadline."""

    def __init__(
        self,
        sock,
        debuglevel: int = 0,
        method: str | None = None,
        url: str | None = None,
        *,
        deadline: float,
        now=time.monotonic,
    ) -> None:
        super().__init__(sock, debuglevel, method=method, url=url)
        try:
            raw = sock.makefile("rb", buffering=0)
            bounded = io.BufferedReader(DeadlineReader(sock, raw, deadline, now))
        except Exception:  # pragma: no cover - stdlib shape changed
            return
        stock, self.fp = self.fp, bounded
        stock.close()


def read_bounded(handle: Any, cap: int, deadline: float, now=time.monotonic) -> bytes | None:
    """Read up to ``cap + 1`` bytes from ``handle``, or ``None`` if ``deadline`` expires."""
    read = getattr(handle, "read1", None)
    incremental = callable(read)
    if not incremental:
        read = handle.read
    buf = bytearray()
    while len(buf) <= cap:
        if now() >= deadline:
            return None
        want = cap + 1 - len(buf)
        chunk = read(want)
        if not chunk:
            break
        buf += chunk
        if not incremental and len(chunk) < want:
            break
    return bytes(buf)
