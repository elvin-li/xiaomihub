#!/usr/bin/env python3
"""JSON-RPC client for vendor centralCtl_service (host miotcentralctld).

Connects to `/work/external/centralCtl.sock` inside `ot_host`, writes
`external/ota-apply.request` as `{package, ts}` on `update` notifications, and
logs/ignores destructive or UI-only commands (`restore`, `reconfig`, `set_ui`).
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import secrets
import selectors
import signal
import socket
import stat
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from loglimit import RateLimitedLog, flush_all, write_line
import safeio
from net import tcp_splice, wake_loop

_DEFAULT_SOCK = "/work/external/centralCtl.sock"
_REQUEST_NAME = "ota-apply.request"
_HMAC_KEY_NAME = ".ota-hmac.key"
_HMAC_KEY_ENV = "XH_OTA_HMAC_KEY"
_RECEIPT_CANONICAL_FIELDS = ("package", "canonical_path", "size", "sha256", "nonce", "ts", "signer")
_MIN_HMAC_KEY_BYTES = 16
_HASH_CHUNK = 64 * 1024
_MAX_BUF = 64 * 1024
_RECONNECT_SLEEP = 1.0
_IO_TIMEOUT = 1.0
_CTRL = dict.fromkeys(range(32))

_SHUTDOWN = threading.Event()
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_SOCK: socket.socket | None = None
_ACTIVE_WAKE: wake_loop.WakePipe | None = None


_env_dir = safeio.env_str


_HELP_WORDS = ("-h", "--help", "help")
USAGE = """usage: centralctl_peer.py   (takes no arguments)
JSON-RPC client for vendor centralCtl_service (/work/external/centralCtl.sock).
Writes external/ota-apply.request on update notifications; ignores destructive commands."""


def log(msg: str) -> None:
    write_line(sys.stderr, f"[centralctl] {msg}\n")


_ignore_log = RateLimitedLog(log, burst=5, window=60.0)


def sock_path() -> str:
    return _env_dir("CENTRALCTL_SOCK") or _DEFAULT_SOCK


def default_external_dir(data_root: Path | None = None) -> Path:
    """Resolve shared OTA request directory consistently across writer and applier."""
    override = _env_dir("EXTERNAL_DIR")
    if override:
        return Path(override)
    if data_root is not None:
        return Path(data_root) / "external"
    data_env = _env_dir("XH_DATA_DIR")
    if data_env:
        return Path(data_env) / "external"
    return Path("/work/external")


def request_path(data_root: Path | None = None) -> Path:
    return default_external_dir(data_root) / _REQUEST_NAME


def _safe(value, limit: int = 96) -> str:
    if isinstance(value, str):
        text = value
    elif isinstance(value, int) and not isinstance(value, bool):
        text = str(value)
    else:
        text = type(value).__name__
    text = text.translate(_CTRL)
    if len(text) > limit:
        text = text[:limit] + "..."
    return text or "?"


def _ensure_private_dir(ext_dir: Path) -> Path:
    if ext_dir.is_symlink():
        raise OSError(f"refusing symlink request dir: {ext_dir}")
    ext_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        st = ext_dir.lstat()
        if stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and (stat.S_IMODE(st.st_mode) & 0o077):
            os.chmod(ext_dir, 0o700)
    except OSError:
        pass
    return ext_dir


def _resolve_hmac_key(ext_dir: Path, *, create: bool = True) -> bytes:
    env_raw = _env_dir(_HMAC_KEY_ENV)
    if env_raw:
        kb = env_raw.encode("utf-8")
        if len(kb) < _MIN_HMAC_KEY_BYTES:
            raise ValueError(f"{_HMAC_KEY_ENV} must be at least {_MIN_HMAC_KEY_BYTES} bytes")
        return kb
    key_path = ext_dir / _HMAC_KEY_NAME
    try:
        st = key_path.lstat()
    except FileNotFoundError:
        st = None
    if st is not None:
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"HMAC key is not a regular file: {key_path}")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise OSError(f"HMAC key permissions too open: {key_path}")
        raw = safeio.read_bytes_capped(key_path, 1024, follow_symlinks=False, nonblock=True)
        if not raw:
            raise OSError(f"cannot read HMAC key: {key_path}")
        text = raw.decode("utf-8", "strict").strip()
        try:
            decoded = bytes.fromhex(text)
        except ValueError:
            decoded = text.encode("utf-8")
        if len(decoded) < _MIN_HMAC_KEY_BYTES:
            raise ValueError("HMAC key too short")
        return decoded
    if not create:
        raise OSError(f"HMAC key missing: {key_path}")
    _ensure_private_dir(ext_dir)
    new_key = secrets.token_bytes(32)
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(key_path, flags, 0o600)
    except FileExistsError:
        return _resolve_hmac_key(ext_dir, create=False)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, new_key.hex().encode("ascii") + b"\n")
        os.fsync(fd)
    finally:
        os.close(fd)
    return new_key


def _resolve_data_root(dest: Path, data_root: Path | None) -> Path:
    if data_root is not None:
        return Path(data_root)
    env_data = _env_dir("XH_DATA_DIR")
    if env_data:
        return Path(env_data)
    if dest.parent.name == "external" and (dest.parent.parent / "ota_package.tar.xz").exists():
        return dest.parent.parent
    sibling_data = dest.parent.parent / "data"
    if sibling_data.is_dir():
        return sibling_data
    return Path("/data")


def _resolve_data_package_strict(package: str, data_root: Path) -> Path:
    text = (package or "").strip()
    if not text or "\x00" in text or not text.startswith("/data/"):
        raise ValueError(f"package must be under /data/: {package!r}")
    rel = text[len("/data/") :]
    if not rel:
        raise ValueError("package is /data itself")
    rel_path = Path(rel)
    parts = rel_path.parts
    if rel_path.is_absolute() or any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"unsafe package path: {package!r}")
    base = data_root.resolve()
    cand = data_root.joinpath(*parts)
    st = cand.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"package is not a regular file: {package!r}")
    real = cand.resolve()
    real.relative_to(base)
    return real


def write_request(
    package: str,
    dest: Path | None = None,
    *,
    data_root: Path | None = None,
    key: bytes | None = None,
    signer: str = "centralctl_peer",
) -> Path:
    """Open package with ``O_NOFOLLOW``, hash the fd, and atomically write a signed HMAC receipt."""
    dest = dest if dest is not None else request_path(data_root)
    ext_dir = _ensure_private_dir(dest.parent)
    resolved_data = _resolve_data_root(dest, data_root)
    pkg_path = _resolve_data_package_strict(package, resolved_data)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(pkg_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"package is not a regular file: {package!r}")
        h = hashlib.sha256()
        size = 0
        while True:
            chunk = os.read(fd, _HASH_CHUNK)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
        digest = h.hexdigest()
    finally:
        os.close(fd)
    mac_key = key if key is not None else _resolve_hmac_key(ext_dir, create=True)
    if len(mac_key) < _MIN_HMAC_KEY_BYTES:
        raise ValueError("HMAC key too short")
    receipt: dict = {
        "package": package.strip(),
        "canonical_path": os.path.realpath(pkg_path),
        "size": size,
        "sha256": digest,
        "nonce": secrets.token_hex(16),
        "ts": int(time.time()),
        "signer": str(signer or "centralctl_peer").strip()[:64],
    }
    canonical = json.dumps(
        {k: receipt[k] for k in _RECEIPT_CANONICAL_FIELDS},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    receipt["hmac"] = hmac.new(mac_key, canonical, hashlib.sha256).hexdigest()
    body = json.dumps(
        receipt,
        separators=(",", ":"),
        allow_nan=False,
        ensure_ascii=True,
    )
    safeio.atomic_write_bytes(
        dest,
        body.encode("utf-8"),
        mode=0o600,
        fsync_parent=True,
        tmp_prefix=".ota-apply.",
        tmp_suffix=".tmp",
    )
    return dest


def handle_message(msg: dict) -> str:
    """Apply one notification. Returns the action taken (for tests)."""
    if not isinstance(msg, dict):
        return "ignore"
    method = msg.get("method")
    if not isinstance(method, str) or not method:
        return "ignore"
    if method == "update":
        params = msg.get("params")
        package = params.get("package") if isinstance(params, dict) else None
        if not isinstance(package, str) or not package.strip():
            log("update missing string params.package")
            return "ignore"
        package = package.strip()
        if "\x00" in package:
            log("update package contains NUL; ignoring")
            return "ignore"
        try:
            dest = write_request(package)
        except (OSError, ValueError) as exc:
            log(f"cannot write signed request: {exc}")
            return "ignore"
        log(f"update request {dest.name} package={_safe(package)}")
        return "update"
    if method in ("restore", "reconfig"):
        _ignore_log(f"ignoring {method}; will not wipe /data")
        return "ignore"
    if method in ("set_ui", "setUIState"):
        _ignore_log(f"ignoring {method} (no xqled)")
        return "ignore"
    _ignore_log(f"ignoring method {_safe(method)}")
    return "ignore"


def _register(sock: socket.socket | None) -> None:
    global _ACTIVE_SOCK
    with _ACTIVE_LOCK:
        _ACTIVE_SOCK = sock


def _take() -> socket.socket | None:
    global _ACTIVE_SOCK
    with _ACTIVE_LOCK:
        sock, _ACTIVE_SOCK = _ACTIVE_SOCK, None
        return sock


def _wake_active() -> None:
    with _ACTIVE_LOCK:
        wake = _ACTIVE_WAKE
    if wake is not None:
        wake.poke()


def close() -> None:
    """Unblock serve_forever from another thread (ot/run.py stop path)."""
    _SHUTDOWN.set()
    _wake_active()
    tcp_splice.close_sock(_take())


def _connect(path: str, timeout: float = _IO_TIMEOUT) -> socket.socket:
    st = os.lstat(path)
    if not stat.S_ISSOCK(st.st_mode):
        raise OSError(f"refusing non-socket path: {path}")
    euid = os.geteuid()
    if st.st_uid not in (0, euid):
        raise OSError(f"refusing socket owned by unexpected uid {st.st_uid}: {path}")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(path)
    except OSError:
        with contextlib.suppress(OSError):
            sock.close()
        raise
    return sock


def _decode_frame(raw: bytes) -> dict | None:
    text = raw.strip()
    if not text:
        return None
    try:
        msg = json.loads(text.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        log(f"bad json {_safe(text[:80].decode('utf-8', 'replace'))!r}")
        return None
    return msg if isinstance(msg, dict) else None


def _session(
    sock: socket.socket,
    stop: threading.Event,
    *,
    wake: wake_loop.WakePipe | None = None,
) -> None:
    """Read NUL-terminated JSON until the peer drops or stop is set."""
    wr = wake.r if wake is not None else None
    sel = None
    if wr is not None and tcp_splice.usable_fileno(sock):
        sock.settimeout(None)
        sel = selectors.DefaultSelector()
        sel.register(sock, selectors.EVENT_READ)
        sel.register(wr, selectors.EVENT_READ)
    else:
        sock.settimeout(_IO_TIMEOUT)
    buf = b""
    discarding = False
    try:
        while not stop.is_set():
            if sel is not None:
                sock_ready = False
                for key, _mask in sel.select(timeout=None):
                    if key.fileobj is wr:
                        wake.drain()
                    else:
                        sock_ready = True
                if stop.is_set():
                    return
                if not sock_ready:
                    continue
            try:
                chunk = sock.recv(4096)
            except TimeoutError:
                continue
            except OSError:
                return
            if not chunk:
                return
            if discarding:
                idx = chunk.find(b"\x00")
                if idx < 0:
                    continue
                discarding = False
                buf = chunk[idx + 1 :]
            else:
                buf += chunk
            while True:
                idx = buf.find(b"\x00")
                if idx < 0:
                    break
                raw, buf = buf[:idx], buf[idx + 1 :]
                if len(raw) > _MAX_BUF:
                    log(f"frame over {_MAX_BUF} bytes; dropping")
                    continue
                msg = _decode_frame(raw)
                if msg is not None:
                    try:
                        handle_message(msg)
                    except Exception as exc:
                        log(f"handle failed: {type(exc).__name__}: {exc}")
            if len(buf) > _MAX_BUF:
                log(f"frame over {_MAX_BUF} bytes; dropping buffer")
                buf = b""
                discarding = True
    finally:
        if sel is not None:
            with contextlib.suppress(Exception):
                sel.close()


def serve_forever(
    path: str | None = None,
    shutdown: threading.Event | None = None,
    *,
    reconnect: float = _RECONNECT_SLEEP,
) -> None:
    global _ACTIVE_WAKE
    path = path or sock_path()
    stop = shutdown if shutdown is not None else _SHUTDOWN
    waiting = False
    max_backoff = max(reconnect, 30.0)
    delay = reconnect
    wake = wake_loop.WakePipe()
    with _ACTIVE_LOCK:
        _ACTIVE_WAKE = wake

    unbind_stop = None
    if stop is not _SHUTDOWN or threading.current_thread() is threading.main_thread():
        unbind_stop = wake_loop.bind_stop_wake(stop, wake.poke, name="centralctl-stop-wake")
    try:
        while not stop.is_set():
            try:
                sock = _connect(path)
            except OSError:
                if not waiting:
                    log(f"waiting for {path}")
                    waiting = True
                stop.wait(delay)
                delay = min(max_backoff, max(delay * 2.0, reconnect))
                continue
            waiting = False
            delay = reconnect
            log(f"connected {path}")
            _register(sock)
            try:
                _session(sock, stop, wake=wake)
            finally:
                held = _take()
                with contextlib.suppress(OSError):
                    (held if held is not None else sock).close()
            if not stop.is_set():
                log("peer dropped; reconnecting")
                stop.wait(reconnect)
    finally:
        if unbind_stop is not None:
            unbind_stop()
        with _ACTIVE_LOCK:
            if _ACTIVE_WAKE is wake:
                _ACTIVE_WAKE = None
        wake.close()
        flush_all()


def main(argv: list[str] | None = None) -> int:
    if argv:
        if len(argv) == 1 and argv[0] in _HELP_WORDS:
            write_line(sys.stdout, USAGE + "\n")
            return 0
        write_line(
            sys.stderr,
            f"centralctl_peer.py: unexpected argument {str(argv[0])!r} (this takes none)\n{USAGE}\n",
        )
        return 2
    if _SHUTDOWN.is_set():
        return 0
    if threading.current_thread() is threading.main_thread():
        try:
            signal.signal(signal.SIGTERM, lambda *_: close())
            signal.signal(signal.SIGINT, lambda *_: close())
        except (ValueError, OSError):
            pass
    try:
        serve_forever()
    except KeyboardInterrupt:
        close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
