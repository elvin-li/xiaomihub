#!/usr/bin/env python3
"""JSON-RPC client for vendor centralCtl_service (host miotcentralctld).

Connects to the unix socket the container exposes at
/work/external/centralCtl.sock (compose: ./external:/work/external). Mac
processes cannot: OrbStack virtiofs AF_UNIX from Darwin is Connection
refused. This process runs inside ot_host.

Live 202 payload is a NUL-terminated notification, no `id`:

    {"method":"update","params":{"package":"/data/ota_package.tar.xz"}}\\x00

On `update` with a string `params.package`, atomically write
external/ota-apply.request as `{package, ts}` for the Mac-side watcher.
Unknown methods (including UI `set_ui` / `setUIState`) are logged and
ignored. `restore` / `reconfig` must not wipe /data.

Reconnects on drop. Notifications do not get a reply.
"""
from __future__ import annotations

import json
import os
import selectors
import signal
import socket
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from loglimit import RateLimitedLog, flush_all, write_line  # noqa: E402
import safeio  # noqa: E402
from net import tcp_splice, wake_loop  # noqa: E402

_DEFAULT_SOCK = "/work/external/centralCtl.sock"
_REQUEST_NAME = "ota-apply.request"
_MAX_BUF = 64 * 1024
_RECONNECT_SLEEP = 1.0
_IO_TIMEOUT = 1.0
_CTRL = dict.fromkeys(range(32))

_SHUTDOWN = threading.Event()
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_SOCK: socket.socket | None = None
_ACTIVE_WAKE: wake_loop.WakePipe | None = None


def _env_dir(name: str) -> str:
    return (os.environ.get(name) or "").strip()


_HELP_WORDS = ("-h", "--help", "help")
USAGE = """usage: centralctl_peer.py   (takes no arguments)
JSON-RPC client for vendor centralCtl_service (/work/external/centralCtl.sock).
Writes external/ota-apply.request on update notifications; ignores destructive commands."""


def _write_line(stream, text: str) -> None:
    write_line(stream, text)


def log(msg: str) -> None:
    write_line(sys.stderr, f"[centralctl] {msg}\n")


_ignore_log = RateLimitedLog(log, burst=5, window=60.0)


def sock_path() -> str:
    return _env_dir("CENTRALCTL_SOCK") or _DEFAULT_SOCK


def request_path() -> Path:
    external = Path(_env_dir("EXTERNAL_DIR") or "/work/external")
    return external / _REQUEST_NAME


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


def write_request(package: str, dest: Path | None = None) -> Path:
    """Atomically write `{package, ts}`. No other keys."""
    dest = dest if dest is not None else request_path()
    body = json.dumps(
        {"package": package, "ts": int(time.time())},
        separators=(",", ":"),
        allow_nan=False,
        ensure_ascii=True,
    )
    safeio.atomic_write_bytes(
        dest,
        body.encode("utf-8"),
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
        except OSError as exc:
            log(f"cannot write request: {exc}")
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
    sock = _take()
    if sock is None:
        return
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def _connect(path: str, timeout: float = _IO_TIMEOUT) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(path)
    except OSError:
        try:
            sock.close()
        except OSError:
            pass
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


def _usable_fileno(sock: object) -> bool:
    return tcp_splice.usable_fileno(sock)


def _session(
    sock: socket.socket,
    stop: threading.Event,
    *,
    wake: wake_loop.WakePipe | None = None,
) -> None:
    """Read NUL-terminated JSON until the peer drops or stop is set."""
    wr = wake.r if wake is not None else None
    use_sel = wr is not None and _usable_fileno(sock)
    sel = None
    if use_sel:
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
                events = sel.select(timeout=None)
                sock_ready = False
                for key, _mask in events:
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
                msg = _decode_frame(raw)
                if msg is not None:
                    try:
                        handle_message(msg)
                    except Exception as exc:  # noqa: BLE001 - stay on the socket
                        log(f"handle failed: {type(exc).__name__}: {exc}")
            if len(buf) > _MAX_BUF:
                log(f"frame over {_MAX_BUF} bytes; dropping buffer")
                buf = b""
                discarding = True
    finally:
        if sel is not None:
            try:
                sel.close()
            except Exception:
                pass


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

    if stop is not _SHUTDOWN or threading.current_thread() is threading.main_thread():
        def _wake_on_stop() -> None:
            stop.wait()
            wake.poke()

        threading.Thread(target=_wake_on_stop, name="centralctl-stop-wake", daemon=True).start()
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
                if held is not None:
                    try:
                        held.close()
                    except OSError:
                        pass
                elif sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
            if not stop.is_set():
                log("peer dropped; reconnecting")
                stop.wait(reconnect)
    finally:
        with _ACTIVE_LOCK:
            if _ACTIVE_WAKE is wake:
                _ACTIVE_WAKE = None
        wake.close()
        flush_all()


def main(argv: list[str] | None = None) -> int:
    if argv:
        if len(argv) == 1 and argv[0] in _HELP_WORDS:
            _write_line(sys.stdout, USAGE + "\n")
            return 0
        _write_line(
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
