"""Emit one UTF-8 JSON document on stdout for JSON-API CLIs.

Writes directly to ``sys.stdout.buffer`` when available so output stays UTF-8
under ASCII locales, safely falls back on lone surrogates or non-standard JSON
values, and absorbs broken-pipe / closed-fd stream errors as exit statuses.
"""
from __future__ import annotations

import contextlib
import json
import math
import os
import sys


def _usable(stream, method: str = "write") -> bool:
    """Return True when ``stream`` exposes ``method`` (guards ``None`` pre-closed fds)."""
    return hasattr(stream, method)


def _silence_stream(stream) -> int:
    """Redirect ``stream``'s fd to ``/dev/null`` so interpreter shutdown flush stays quiet."""
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return 1
    try:
        os.dup2(fd, stream.fileno())
    except (OSError, ValueError, AttributeError):
        pass
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
    return 1


def _encode(text: str) -> bytes:
    """Encode ``text`` as valid UTF-8 bytes without raising."""
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        try:
            return text.encode("utf-8", "surrogateescape")
        except UnicodeEncodeError:
            return text.encode("utf-8", "backslashreplace")


def write(text: str) -> int:
    """Write ``text`` to stdout as UTF-8. Return ``0`` on success, ``1`` on failure."""
    stream = sys.stdout
    if not _usable(stream):
        return 1
    buffer = getattr(stream, "buffer", None)
    try:
        if buffer is None:
            stream.write(text)
            stream.flush()
        else:
            data = _encode(text)
            stream.flush()
            buffer.write(data)
            buffer.flush()
    except BrokenPipeError:
        return _silence_stream(sys.stdout)
    except (OSError, ValueError):
        return 1
    return 0


_stderr_lost = False


def note(*parts) -> None:
    """Write one diagnostic line to stderr; latch and silence on closed stderr."""
    note_text(" ".join(str(part) for part in parts) + "\n")


def note_text(text: str) -> None:
    """Write pre-formatted diagnostic ``text`` to stderr without breaking stdout."""
    global _stderr_lost
    if _stderr_lost or not text:
        return
    if not _usable(sys.stderr):
        _stderr_lost = True
        return
    try:
        sys.stderr.write(text)
        sys.stderr.flush()
    except (BrokenPipeError, OSError, ValueError):
        _stderr_lost = True
        _silence_stream(sys.stderr)


def settle() -> None:
    """Flush stdout and stderr inside a ``finally`` block, absorbing closed-sink errors."""
    global _stderr_lost
    if _usable(sys.stdout, "flush"):
        try:
            sys.stdout.flush()
        except (BrokenPipeError, OSError, ValueError):
            _silence_stream(sys.stdout)
    if not _usable(sys.stderr, "flush"):
        _stderr_lost = True
        return
    try:
        sys.stderr.flush()
    except (BrokenPipeError, OSError, ValueError):
        _stderr_lost = True
        _silence_stream(sys.stderr)


def exit_status(exc: SystemExit) -> int:
    """Return ``exc`` exit code, routing string messages through ``note()``."""
    code = exc.code
    if code is None:
        return 0
    if isinstance(code, int):
        return code
    note(code)
    return 1


_MAX_DEPTH = 200


def _renderable_int(value: int) -> bool:
    """Return True when ``value`` fits within Python's int-to-str digit limit."""
    try:
        str(value)
    except ValueError:
        return False
    return True


def _scalar(value):
    """Return JSON-valid scalar for ``bool``/``int``/``float``, or ``None``."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if _renderable_int(value) else None
    return value if math.isfinite(value) else None


def _plain(value, depth: int = 0):
    """Sanitize non-standard JSON values (NaN, Infinity, oversized ints, cycles, odd types)."""
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, (bool, int, float)):
        return _scalar(value)
    if depth >= _MAX_DEPTH:
        return None
    try:
        if isinstance(value, dict):
            return {
                (
                    _scalar(key)
                    if isinstance(key, (bool, int, float))
                    else key
                    if isinstance(key, str) or key is None
                    else str(key)
                ): _plain(item, depth + 1)
                for key, item in value.items()
            }
        if isinstance(value, (list, tuple, set, frozenset)):
            return [_plain(item, depth + 1) for item in value]
        return str(value)
    except Exception:
        return None


def emit(payload, *, indent: int | None = None) -> int:
    """Serialize ``payload`` as strict UTF-8 JSON and write one newline-terminated document."""
    try:
        text = (
            json.dumps(
                payload,
                ensure_ascii=False,
                indent=indent,
                allow_nan=False,
                default=str,
            )
            + "\n"
        )
    except (TypeError, ValueError, RecursionError):
        try:
            text = (
                json.dumps(
                    _plain(payload),
                    ensure_ascii=False,
                    indent=indent,
                    allow_nan=False,
                    default=str,
                )
                + "\n"
            )
        except (TypeError, ValueError, RecursionError):
            return 1
    return write(text)
