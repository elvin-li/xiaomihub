#!/usr/bin/env python3
"""Unified LAN-plane supervisor: miio UDP 54321 + mDNS + CAP mesh-topo icons (:80).

Started by luci/run.py when both the arm flag and hub.yaml lan_plane.enabled
are true. Each worker honors hub.yaml lan_plane gates and stays on loopback or
idle when closed. Installs SIGTERM/SIGINT handlers before worker imports so
PID 1 stops cleanly, and explicitly closes worker sockets on every exit path.
"""
from __future__ import annotations

import os
import signal
import sys
import threading
import time
from pathlib import Path


def _write_line(stream, text: str) -> bool:
    """Write one line to `stream`, guarding against closed/broken streams."""
    if not hasattr(stream, "write"):
        return False
    try:
        from loglimit import write_line
    except Exception:
        try:
            stream.write(text)
            stream.flush()
        except (OSError, ValueError):
            return False
        return True
    return write_line(stream, text)


def log(msg: str) -> None:
    """Log one supervisor line to stderr."""
    _write_line(sys.stderr, f"[lan-plane] {msg}\n")


def _escalate(signum: int) -> None:
    """Restore default disposition and re-raise on a repeated stop signal."""
    log(f"second signal {signum}; exiting immediately")
    try:
        signal.signal(signum, signal.SIG_DFL)
    except (ValueError, OSError):
        pass
    os.kill(os.getpid(), signum)


def _install_signal_handlers(stop: threading.Event) -> None:
    """Set `stop` on SIGTERM/SIGINT; escalate on repeat. No-op off main thread."""
    def _handler(signum, _frame):
        if stop.is_set():
            _escalate(signum)
            return
        stop.set()

    try:
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, _handler)
    except (ValueError, OSError):
        pass


def _supervise(
    workers,
    stop: threading.Event,
    *,
    poll: float = 1.0,
    on_tick=None,
) -> int:
    """Run workers until one exits (1) or `stop` is set (0)."""
    if stop.is_set():
        log("stop signal arrived before startup; not starting the workers")
        return 0
    try:
        for t in workers:
            t.start()
    except RuntimeError as exc:
        log(f"cannot start {t.name}: {exc}")
        return 1
    while not stop.wait(poll):
        for t in workers:
            if not t.is_alive():
                log(f"{t.name} exited")
                return 1
        if on_tick is not None:
            on_tick()
    log("received shutdown signal; stopping")
    return 0


def _close_worker(close) -> None:
    try:
        close()
    except Exception as exc:
        log(f"close failed: {exc}")


def _shutdown(workers, closers, *, timeout: float = 5.0) -> None:
    """Close worker sockets explicitly, then join live worker threads within `timeout`."""
    for close in closers:
        _close_worker(close)
    deadline = time.monotonic() + timeout
    for t in workers:
        if not t.is_alive():
            continue
        t.join(max(0.0, deadline - time.monotonic()))
        if t.is_alive():
            log(f"{t.name} still running after {timeout:.1f}s; exiting anyway")


_HELP_WORDS = ("-h", "--help", "help")

USAGE = """usage: run.py   (takes no arguments)
  One LAN-plane process: miio udp/54321 responder, mDNS advertiser, and
  mesh_icons :80, supervised together and stopped together on SIGTERM.
  Workers stay gated by hub.yaml lan_plane.*, and this never edits that
  file (see scripts/lan.sh)."""


def argless(argv):
    """Return None to run, 0 for help, or 2 for unexpected arguments."""
    if argv is None:
        return None
    try:
        args = [str(word) for word in argv]
    except TypeError:
        args = []
    if not args:
        return None
    if len(args) == 1 and args[0] in _HELP_WORDS:
        _write_line(sys.stdout, USAGE + "\n")
        return 0
    log(f"unexpected argument {args[0]!r} (this takes none)")
    _write_line(sys.stderr, USAGE + "\n")
    return 2


def main(argv: list[str] | None = None) -> int:
    status = argless(argv)
    if status is not None:
        return status
    # Install handlers before worker imports (which read config/identity files).
    stop = threading.Event()
    _install_signal_handlers(stop)
    lan_dir = str(Path(__file__).resolve().parent)
    if lan_dir not in sys.path:
        sys.path.insert(0, lan_dir)
    try:
        import mdns_advertise
        import mesh_icons
        import miio_lan
    except Exception as exc:
        log(f"cannot start: worker import failed: {exc.__class__.__name__}: {exc}")
        return 1

    log("starting miio_lan + mdns_advertise + mesh_icons")
    workers = (
        threading.Thread(target=miio_lan.main, name="miio_lan", daemon=True),
        threading.Thread(target=mdns_advertise.main, name="mdns", daemon=True),
        threading.Thread(target=mesh_icons.main, name="mesh_icons", daemon=True),
    )

    def _gate_rev() -> tuple[bool, bool, bool, bool, bool]:
        try:
            import lanplane

            return (
                lanplane.enabled(),
                lanplane.open_gate("miio_udp_54321"),
                lanplane.open_gate("mdns_miot_central"),
                lanplane.open_gate("miwifi_discovery"),
                lanplane.open_gate("cab_meshd_join"),
            )
        except Exception:
            return (False, False, False, False, False)

    last_rev = [_gate_rev()]

    def _check_gate_rev() -> None:
        cur = _gate_rev()
        if cur != last_rev[0]:
            log(f"lan_plane gate revision changed: {last_rev[0]} -> {cur}")
            last_rev[0] = cur

    rc = 1
    try:
        rc = _supervise(workers, stop, on_tick=_check_gate_rev)
    except Exception as exc:
        log(f"supervisor failed: {exc.__class__.__name__}: {exc}")
    finally:
        _shutdown(workers, (miio_lan.close, mdns_advertise.close, mesh_icons.close))
    log(f"exit {rc}")
    return rc


if __name__ == "__main__":
    # Latch logging only at real process exit so in-process test callers keep logging.
    _status = main(sys.argv[1:])
    try:
        from loglimit import close_logging
    except Exception:
        pass
    else:
        close_logging()
    raise SystemExit(_status)
