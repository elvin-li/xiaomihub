"""Shared runtime helpers (stdlib-only, Python 3.9+ compatible).

Provides repo-root/identity-dir resolution, dataclass slots compatibility,
loopback/IPv4 checks, argless CLI guards, escalating signal installation, and
thread-safe active-server slot management across daemons.
"""
from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import re
import signal
import sys
import threading
from typing import Callable, TypeVar

from loglimit import write_line

_T = TypeVar("_T")

DC_SLOTS: dict[str, bool] = {"slots": True} if sys.version_info >= (3, 10) else {}
CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
HELP_WORDS: tuple[str, ...] = ("-h", "--help", "help")


def repo_root(anchor: str | Path, levels_up: int = 1) -> Path:
    """Resolve repository root from ``XIAOMIHUB_ROOT`` or ``anchor.parents[levels_up]``."""
    raw = (os.environ.get("XIAOMIHUB_ROOT") or "").strip()
    if raw:
        return Path(raw)
    return Path(anchor).resolve().parents[levels_up]


def ensure_sys_path(root: Path, *subdirs: str) -> None:
    """Prepend missing ``root / sub`` entries to ``sys.path`` in reverse-priority order."""
    targets = [(root / s if s else root) for s in subdirs]
    for p in reversed(targets):
        sp = str(p)
        if sp not in sys.path:
            sys.path.insert(0, sp)


def env_dir(name: str, default: Path) -> Path:
    """Return stripped path from ``os.environ[name]`` or ``default``."""
    raw = (os.environ.get(name) or "").strip()
    return Path(raw) if raw else default


def identity_root(root: Path) -> Path:
    """Resolve identity directory from ``IDENTITY_DIR`` or ``hubconf`` ``local.identity_dir``."""
    raw = (os.environ.get("IDENTITY_DIR") or "").strip()
    if raw:
        return Path(raw)
    import hubconf

    rel = str(hubconf.get("local.identity_dir", "identity/current") or "identity/current").strip()
    p = Path(rel)
    return p if p.is_absolute() else root / p


def is_loopback_ip(host: str) -> bool:
    """Return True for localhost names and IPv4/IPv6 loopback addresses."""
    text = (host or "").strip().lower()
    if text in ("localhost", "127.0.0.1", "::1", "::ffff:127.0.0.1"):
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def dotted_quad(text: str) -> bool:
    """Return True when ``text`` parses strictly as an IPv4 dotted-quad address."""
    try:
        ipaddress.IPv4Address((text or "").strip())
        return True
    except ValueError:
        return False


def argless(
    argv: list[str] | None,
    prog: str,
    usage: str,
    *,
    help_words: tuple[str, ...] = HELP_WORDS,
) -> int | None:
    """Handle standard zero-argument daemon CLI flags; return exit code or None."""
    args = sys.argv[1:] if argv is None else list(argv)
    if not args:
        return None
    if len(args) == 1 and args[0] in help_words:
        write_line(sys.stdout, usage + "\n")
        return 0
    write_line(sys.stderr, f"{prog}: unexpected argument '{args[0]}'\n")
    write_line(sys.stderr, usage + "\n")
    return 2


def install_escalate_signals(
    close_fn: Callable[[], None],
    *,
    log_fn: Callable[[str], None] | None = None,
    sigs: tuple[int, ...] = (signal.SIGTERM, signal.SIGINT),
) -> None:
    """Close gracefully on first signal; re-raise default signal action on second."""
    seen: set[int] = set()

    def _handler(signum: int, _frame: object) -> None:
        if signum in seen:
            signal.signal(signum, signal.SIG_DFL)
            os.kill(os.getpid(), signum)
            return
        seen.add(signum)
        if log_fn is not None:
            try:
                sig_name = signal.Signals(signum).name
            except ValueError:
                sig_name = str(signum)
            log_fn(f"{sig_name}, stopping")
        close_fn()

    for sig in sigs:
        signal.signal(sig, _handler)


class ServerSlot:
    """Thread-safe holder tracking an active closeable server plus closed gate."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._closed = threading.Event()
        self._item: object | None = None

    @property
    def closed(self) -> threading.Event:
        return self._closed

    def reset(self) -> None:
        with self._lock:
            self._closed.clear()
            self._item = None

    def register(self, item: object | None) -> bool:
        with self._lock:
            if item is not None and self._closed.is_set():
                return False
            self._item = item
            return True

    def take(self) -> object | None:
        with self._lock:
            item, self._item = self._item, None
        return item

    def close(self, *, shutdown_method: str = "shutdown") -> object | None:
        with self._lock:
            self._closed.set()
            item, self._item = self._item, None
        if item is not None:
            fn = getattr(item, shutdown_method, None)
            if callable(fn):
                fn()
        return item
