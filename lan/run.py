#!/usr/bin/env python3
"""One LAN-plane process: miio UDP 54321 + mDNS + CAP mesh-topo icons (:80).

luci/run.py starts this as a child after `xh lan start` (arm flag +
lan_plane.enabled). There is no compose profile `lan`. Each child still
honors hub.yaml lan_plane gates (loopback / idle when closed). mesh_icons binds
:80 only while lan_plane.cab_meshd_join is open and XH_OFFLINE is unset;
a bind failure there is idle, not a dead worker.

Lifecycle: this is typically PID 1 in its container. PID 1 gets no default
signal disposition, so without an explicit handler SIGTERM is ignored and
`docker stop` blocks for the full grace period before SIGKILL. We install
handlers that flip a stop event, so the supervisor loop returns promptly and
the process exits 0 on a normal stop. They go in before the worker imports,
which are ~130ms of file I/O during which a signal would otherwise get its
default disposition. On the way out we explicitly close each
worker's UDP socket and join the threads (bounded wait) instead of relying on
process teardown to reclaim the ports.

Nothing here is allowed to end in a traceback. A worker that cannot even be
imported (a stale XIAOMIHUB_LIB, a junk value in an env var it reads at import)
or a thread that cannot be started is logged and becomes exit 1, and the
shutdown path runs on every exit — including the failure ones, where the other
worker is already holding a port. A second stop signal escalates: the stop path
calls each worker's close() synchronously, so a closer that blocks is the one
thing that could still outlast the container's grace period.
"""
from __future__ import annotations

import os
import signal
import sys
import threading
import time
from pathlib import Path


def _write_line(stream, text: str) -> bool:
    """One line on `stream`. A sink that has gone must not end PID 1.

    Every write in this module went bare to the stream, and this is the one
    logger in the tree that is not also on a daemon thread -- so the SIGABRT
    the other four go through loglimit.emit() for cannot reach it, and it
    looked like it did not need any of this. It needed the other half. stderr
    and stdout here are somebody else's (compose's json-file driver, a
    supervisor that merges both streams, `2>&1 | head -1`, `2>&-`), and a sink
    that goes away makes the next line an exception from the main thread: out
    of _supervise(), out of main()'s finally, out of PID 1. Measured on the
    tree before this, against a module whose own docstring opens with "Nothing
    here is allowed to end in a traceback" and promises "the process exits 0
    on a normal stop":

      * a log reader that took one line and exited -> exit **120**, the whole
        LAN plane down, both workers with it;
      * fd 2 closed before exec, which leaves sys.stderr as None -> exit 1 on
        the first line;
      * `--bogus-flag` with stderr gone -> exit 1 and a traceback, for a usage
        error this module documents as 2.

    loglimit.write_line() when there is a loglimit to import, and its guard
    inline when there is not: main() puts ROOT/lib on sys.path only when it
    reaches the worker imports, and argless() and log() both run before that.
    A caller with no loglimit is one whose workers were never going to load
    either, so there is no daemon thread to keep out of the stream and nothing
    for the serialisation to serialise against.
    """
    # None when the fd was closed before exec. loglimit.emit() checks the same
    # thing, and this is the branch that does not reach it.
    if not hasattr(stream, "write"):
        return False
    try:
        from loglimit import write_line
    except Exception:  # noqa: BLE001 - see the module docstring
        try:
            stream.write(text)
            stream.flush()
        except (OSError, ValueError):
            return False
        return True
    return write_line(stream, text)


def log(msg: str) -> None:
    """One supervisor line on stderr. See _write_line()."""
    _write_line(sys.stderr, f"[lan-plane] {msg}\n")


def _escalate(signum: int) -> None:
    """Second stop signal: restore the default disposition and take it now."""
    log(f"second signal {signum}; exiting immediately")
    try:
        signal.signal(signum, signal.SIG_DFL)
    except (ValueError, OSError):  # pragma: no cover - main thread only
        pass
    os.kill(os.getpid(), signum)


def _install_signal_handlers(stop: threading.Event) -> None:
    """Flip `stop` on SIGTERM/SIGINT. No-op off the main thread (e.g. tests).

    A repeat of the same signal means the sender is still waiting on a stop we
    already started, so it escalates instead of being swallowed.
    """
    def _handler(signum, _frame):
        if stop.is_set():
            _escalate(signum)
            return
        stop.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _handler)
        except (ValueError, OSError):  # not the main thread; caller handles exit
            pass


def _supervise(workers, stop: threading.Event, *, poll: float = 1.0) -> int:
    """Run workers until one dies (exit 1) or a stop signal arrives (exit 0)."""
    if stop.is_set():
        # The signal landed between the handler being installed and here.
        # Starting the workers now means binding udp/54321 and joining
        # 224.0.0.251 only for the shutdown below to take them back, and
        # both workers have to race their own close() to do it safely.
        log("stop signal arrived before startup; not starting the workers")
        return 0
    for t in workers:
        try:
            t.start()
        except RuntimeError as exc:  # out of threads / already started
            log(f"cannot start {t.name}: {exc}")
            return 1
    # stop.wait returns True once a signal set the event; until then it blocks
    # for `poll` seconds so a dead worker is noticed within one interval.
    while not stop.wait(poll):
        for t in workers:
            if not t.is_alive():
                log(f"{t.name} exited")
                return 1
    log("received shutdown signal; stopping")
    return 0


def _shutdown(workers, closers, *, timeout: float = 5.0) -> None:
    """Release worker sockets explicitly, then join the threads (bounded).

    The workers are daemon threads, so the process would exit regardless; the
    explicit close() makes the UDP ports free deterministically and lets each
    worker run its own cleanup path instead of being killed mid-recv. A worker
    that still has not returned when the deadline passes is logged and left to
    die with the process. Threads that were never started (a failed start, or a
    failure before this unit got that far) are skipped: joining one raises.
    """
    for close in closers:
        try:
            close()
        except Exception as exc:
            log(f"close failed: {exc}")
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
    """None to go on running, or the exit status for an argv we will not run.

    This unit read no arguments at all, so `python3 lan/run.py --help` started
    both workers — which means binding udp/54321 and joining 224.0.0.251 — and
    ran until it was signalled, having answered nothing. A typo did the same.
    The two workers grew the same guard; this is the entry point compose
    actually uses, so it is the spelling an operator is most likely to try.

    argv is None for a caller that passes nothing (the tests); only the
    `__main__` block hands over sys.argv.
    """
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
    # Through the guard, so a gone stderr is still exit 2 and not exit 1 with
    # a traceback: the status is the only thing a caller can observe here.
    _write_line(sys.stderr, USAGE + "\n")
    return 2


def main(argv: list[str] | None = None) -> int:
    status = argless(argv)
    if status is not None:
        return status
    # Before the worker imports, not after them. Those imports run two module
    # bodies that read the environment, hub.yaml and the identity store —
    # ~130ms of file I/O on this tree, and unbounded in principle — and until
    # a handler exists the signal gets its default disposition. Measured with
    # the import held open, on the tree before this:
    #
    #   * SIGTERM -> exit -15. The process dies by signal, so _shutdown()
    #     never runs and the documented "exits 0 on a normal stop" does not
    #     hold. As PID 1, where there is no default disposition, the same
    #     signal is instead *discarded*: `docker stop` then blocks for the
    #     whole grace period before SIGKILL, which is the one thing the
    #     handlers in this module exist to prevent.
    #   * SIGINT -> KeyboardInterrupt, straight out of PID 1 as a traceback,
    #     against a docstring that opens "Nothing here is allowed to end in a
    #     traceback".
    #
    # Installing first costs nothing: the handler only sets an event, and a
    # signal that lands during the import is picked up by _supervise()'s
    # already-stopped check, which declines to bind udp/54321 at all.
    stop = threading.Event()
    _install_signal_handlers(stop)
    # Imported here (not at module top) so the socket-bound workers are only
    # pulled in when actually running; keeps this module cheap to import/test.
    # Their module bodies read the environment and hub.yaml, so an import can
    # fail for reasons that have nothing to do with the code being missing.
    if str(Path(__file__).resolve().parent) not in sys.path:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        import mdns_advertise
        import mesh_icons
        import miio_lan
    except Exception as exc:  # noqa: BLE001 - PID 1 must not exit with a traceback
        log(f"cannot start: worker import failed: {exc.__class__.__name__}: {exc}")
        return 1

    log("starting miio_lan + mdns_advertise + mesh_icons")
    workers = (
        threading.Thread(target=miio_lan.main, name="miio_lan", daemon=True),
        threading.Thread(target=mdns_advertise.main, name="mdns", daemon=True),
        threading.Thread(target=mesh_icons.main, name="mesh_icons", daemon=True),
    )
    rc = 1
    try:
        rc = _supervise(workers, stop)
    except Exception as exc:  # noqa: BLE001 - see the import guard above
        log(f"supervisor failed: {exc.__class__.__name__}: {exc}")
    finally:
        # Runs on the failure paths too: a worker that is still alive owns
        # udp/54321, the multicast membership, or :80 until it is closed.
        _shutdown(workers, (miio_lan.close, mdns_advertise.close, mesh_icons.close))
    log(f"exit {rc}")
    return rc


if __name__ == "__main__":
    # Here rather than in main(), which the suites call in-process: the latch
    # is process-wide and one-way, so a main() that took it would silence
    # every later case in the same interpreter.
    #
    # And here rather than in either worker, for the same reason one step
    # further: both run as daemon threads of this process, _shutdown()'s join
    # is bounded, and a worker still inside its stderr write when the
    # interpreter finalises is a SIGABRT instead of an exit status. See
    # loglimit.emit().
    _status = main(sys.argv[1:])
    try:
        # Importable by now: the workers put ROOT/lib on sys.path for
        # themselves. Not importable means they never loaded, so no worker
        # thread exists and there is nothing to keep out of the stream.
        from loglimit import close_logging
    except Exception:  # noqa: BLE001 - PID 1 must not exit with a traceback
        pass
    else:
        close_logging()
    raise SystemExit(_status)
