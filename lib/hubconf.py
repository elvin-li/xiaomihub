"""Read ``hub.yaml`` without PyYAML (two-level ``section:`` / ``key: value`` scalars).

Parses are cached by content digest so repeated gate and config lookups avoid
re-parsing. Missing, non-regular, or oversized files yield empty sections so
gates default to safe closed/loopback values. When the primary path is
unreadable, ``data/local/hub.yaml`` next to it serves as fallback.
"""
from __future__ import annotations

import contextlib
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
import threading

try:
    import safeio
except ImportError:
    try:
        from lib import safeio  # type: ignore[no-redef]
    except ImportError:
        safeio = None  # type: ignore[assignment]

ROOT = Path(__file__).resolve().parents[1]
HUB = ROOT / "hub.yaml"
_DEFAULT_HUB = HUB
_FALLBACK_REL = Path("data") / "local" / "hub.yaml"

MAX_HUB_BYTES = 1 << 20

_cache_lock = threading.Lock()
_cache_key: bytes | None = None
_cache_val: dict[str, dict[str, str]] = {}

_BOM = "\ufeff"
# Split only on real YAML 1.2 line breaks so control separators in values stay contained.
_LINE_RE = re.compile(r"\r\n|\r|\n")
_QUOTES = ("'", '"')


def _unwrap(val: str) -> str:
    """Strip one matched pair of surrounding single or double quotes."""
    if len(val) >= 2 and val[0] in _QUOTES and val[-1] == val[0]:
        return val[1:-1]
    return val


def _parse(text: str) -> dict[str, dict[str, str]]:
    """Parse two-level ``section:`` / ``key: value`` scalars. Never raises."""
    sections: dict[str, dict[str, str]] = {}
    current_sec: dict[str, str] | None = None
    if text.startswith(_BOM):
        text = text[len(_BOM):]
    for raw in _LINE_RE.split(text):
        idx = raw.find("#")
        line = (raw[:idx] if idx >= 0 else raw).rstrip()
        if not line:
            continue
        if not line[0].isspace():
            # Unindented header opens/merges a section; any other unindented line closes it.
            if line.endswith(":"):
                name = line[:-1].strip()
                if name:
                    current_sec = sections.get(name)
                    if current_sec is None:
                        current_sec = {}
                        sections[name] = current_sec
                else:
                    sections.setdefault("", {})
                    current_sec = None
            else:
                current_sec = None
            continue
        if current_sec is not None and ":" in line:
            key, _, val = line.strip().partition(":")
            current_sec[key.strip()] = _unwrap(val.strip())
    return sections


def _read_hub(hub: Path) -> bytes | None:
    """Read at most ``MAX_HUB_BYTES`` from a regular file at ``hub`` (following symlinks)."""
    if safeio is not None:
        return safeio.read_bytes_capped(hub, MAX_HUB_BYTES, follow_symlinks=True, nonblock=True)
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(hub, flags)
    except (OSError, ValueError):
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_HUB_BYTES:
            return None
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_HUB_BYTES:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_HUB_BYTES:
                return None
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def _regular_size(hub: Path) -> int | None:
    """Return ``st_size`` for a regular file at ``hub``, or ``None``."""
    try:
        st = hub.stat()
    except (OSError, ValueError):
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    return st.st_size


def _hub_path() -> Path:
    """Resolve ``hub.yaml`` per call, respecting patched ``HUB``, ``XIAOMIHUB_CONFIG``, and ``XIAOMIHUB_ROOT``."""
    if HUB != _DEFAULT_HUB:
        return HUB
    cfg = (os.environ.get("XIAOMIHUB_CONFIG") or "").strip()
    if cfg:
        return Path(cfg)
    env = (os.environ.get("XIAOMIHUB_ROOT") or "").strip()
    if env:
        return Path(env) / "hub.yaml"
    return HUB


def fallback_hub(hub: Path | None = None) -> Path:
    """Return ``data/local/hub.yaml`` beside ``hub``."""
    primary = hub if hub is not None else _hub_path()
    return primary.parent / _FALLBACK_REL


def _hub_bytes(hub: Path) -> bytes | None:
    """Return bounded bytes of regular file ``hub``, or ``None``."""
    size = _regular_size(hub)
    if size is None or size > MAX_HUB_BYTES:
        return None
    return _read_hub(hub)


def _sections() -> dict[str, dict[str, str]]:
    """Return cached parsed sections without copying (module-private read-only view)."""
    global _cache_key, _cache_val
    hub = _hub_path()
    raw = _hub_bytes(hub)
    if raw is None:
        fb = fallback_hub(hub)
        if fb != hub:
            raw = _hub_bytes(fb)
    if raw is None:
        return {}
    digest = hashlib.blake2b(raw, digest_size=16).digest()
    with _cache_lock:
        if digest == _cache_key:
            return _cache_val
    sections = _parse(raw.decode("utf-8", "replace"))
    with _cache_lock:
        _cache_key, _cache_val = digest, sections
    return sections


def load() -> dict[str, dict[str, str]]:
    """Return shallow copies of cached ``hub.yaml`` sections."""
    return {sec: vals.copy() for sec, vals in _sections().items()}


def invalidate_cache() -> None:
    """Reset the cached parse so the next lookup re-parses."""
    global _cache_key
    with _cache_lock:
        _cache_key = None


def get(dotted: str, default: str = "") -> str:
    sec, _, key = dotted.partition(".")
    return _sections().get(sec, {}).get(key, default)


def production_host() -> str:
    return get("production.host", "192.168.1.202")


def _usable(stream, method: str = "write") -> bool:
    """Return True when ``stream`` exposes ``method`` (guards ``None`` pre-closed fds)."""
    return hasattr(stream, method)


def _silence_stream(stream) -> None:
    """Redirect ``stream``'s fd to ``/dev/null`` so shutdown flush stays quiet."""
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        os.dup2(fd, stream.fileno())
    except (OSError, ValueError, AttributeError):
        pass
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def _emit(text: str) -> int:
    """Write one UTF-8 line to stdout regardless of locale. Never raises."""
    try:
        data = (text + "\n").encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        data = (text + "\n").encode("utf-8", "backslashreplace")
    stream = sys.stdout
    if not _usable(stream):
        return 1
    buffer = getattr(stream, "buffer", None)
    try:
        if buffer is None:
            stream.write(text + "\n")
            stream.flush()
        else:
            stream.flush()
            buffer.write(data)
            buffer.flush()
    except BrokenPipeError:
        _silence_stream(sys.stdout)
        return 1
    except (OSError, ValueError):
        return 1
    return 0


_stderr_lost = False


def _note(text: str) -> None:
    """Write ``text`` to stderr, latching and silencing on broken/missing stderr."""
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


def _settle() -> None:
    """Flush stdout and stderr in ``finally``, absorbing broken-sink errors."""
    for stream in (sys.stdout, sys.stderr):
        if not _usable(stream, "flush"):
            continue
        try:
            stream.flush()
        except (BrokenPipeError, OSError, ValueError):
            _silence_stream(stream)


USAGE = """usage: hubconf.py section.key [default]
  Prints one scalar from hub.yaml on stdout, as utf-8 whatever the locale is.
  Exits 0 whether the key was found or not: an absent key prints the default,
  which is the empty string when none is given. This is what scripts/lib.sh
  xh_py wraps, so a caller that needs to tell "absent" from "blank" has to
  pass a default it can recognize -- see xh_hub_named there.
  Never writes hub.yaml.

exit codes:
  0  the value (or the default) was printed
  1  stdout could not be written
  2  usage error"""


def _cli() -> int:
    """Run ``hubconf.py`` CLI and flush streams before exit."""
    try:
        if len(sys.argv) < 2:
            _note(USAGE + "\n")
            return 2
        if sys.argv[1] in ("-h", "--help", "help"):
            return _emit(USAGE)
        default = sys.argv[2] if len(sys.argv) > 2 else ""
        return _emit(get(sys.argv[1], default))
    finally:
        _settle()


if __name__ == "__main__":
    raise SystemExit(_cli())
