#!/usr/bin/env python3
"""One ot_host process: OT on 54322/54323 + central_link (18765).

Compose starts this unit with `network_mode: service:miot_central`, so
listeners are in the hub netns. Default is mock_ot (tests / no vendor
binary). `XH_VENDOR_OT=1` plus the musl miio_client replaces mock_ot so
central_service `_sync.device_get_cert` hits Xiaomi cloud (official 备).
central_link stays on 127.0.0.1:18765. Nothing here binds 8086 or 18883.

Lifecycle: this is typically PID 1 in its container. PID 1 gets no default
signal disposition, so without an explicit handler SIGTERM is ignored and
`docker stop` blocks for the full grace period before SIGKILL. We install
handlers that flip a stop event, so the supervisor loop returns promptly and
the process exits 0 on a normal stop. On the way out we explicitly close each
worker and join the threads (bounded wait) instead of relying on process
teardown to reclaim the ports.

Nothing here is allowed to end in a traceback. A worker that cannot even be
imported (a stale XIAOMIHUB_LIB, a junk value in an env var it reads at import)
or a thread that cannot be started is logged and becomes exit 1, and the
shutdown path runs on every exit — including the failure ones, where the other
worker is already holding a port. A second stop signal escalates: the stop path
calls each worker's close() synchronously, so a closer that blocks is the one
thing that could still outlast the container's grace period.

mock_ot.main raises SystemExit on bind/config failures; running it inside
a worker thread catches that and logs one line so the supervisor exits 1
cleanly without printing a traceback.
"""
from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

_VENDOR_TRUE = frozenset({"1", "true", "yes", "on"})
_MIIO_CLIENT = Path("/.tools/miio/miio_client")
_MIIO_LOADER = Path("/.tools/miio/musl/ld-musl-aarch64.so.1")
_MIIO_LIB = Path("/.tools/miio/musl")
_MIIO_BINDLOCAL = Path("/.tools/miio/musl/libbindlocal54321.so")
_MIIO_DIR = Path("/tmp/miio_ot")
_MIIO_LOG_MAX_BYTES = 200 * 1024
_WATCHDOG_POLL_S = 30.0
_WATCHDOG_STARTUP_GRACE_S = 90.0
_WATCHDOG_OFFLINE_GRACE_S = 180.0
_WATCHDOG_COOLDOWN_S = 300.0
_HELP_WORDS = ("-h", "--help", "help")
USAGE = """usage: run.py   (takes no arguments)
  One ot_host process: OT on 54322/54323 (mock_ot or vendor miio_client +
  helper_client), central_link on 127.0.0.1:18765, and centralctl_peer."""


def _write_line(stream, text: str) -> None:
    if stream is None:
        return
    try:
        from loglimit import write_line as _ll_write_line

        _ll_write_line(stream, text)
        return
    except Exception:
        pass
    try:
        stream.write(text)
        stream.flush()
    except (OSError, ValueError):
        pass


def _close_logging() -> None:
    try:
        from loglimit import close_logging as _ll_close

        _ll_close()
    except Exception:
        pass


def log(msg: str) -> None:
    _write_line(sys.stderr, f"[ot_host] {msg}\n")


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
        # Starting the workers now means binding 54322/54323 and 18765 only
        # for the shutdown below to take them back, and both workers have to
        # race their own close() to do it safely.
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
    explicit close() makes the TCP ports free deterministically and lets each
    worker run its own cleanup path instead of being killed mid-accept. A worker
    that still has not returned when the deadline passes is logged and left to
    die with the process. Threads that were never started (due to startup
    failures) are skipped because joining an unstarted thread raises.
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


def _offline() -> bool:
    for name in ("XH_OFFLINE", "XH_MIIO_LAN_OFFLINE"):
        if (os.environ.get(name) or "").strip().lower() in _VENDOR_TRUE:
            return True
    return False


def vendor_ot_wanted() -> bool:
    """Replace mock_ot with vendor miio_client. Tests leave XH_VENDOR_OT unset."""
    flag = (os.environ.get("XH_VENDOR_OT") or "").strip().lower()
    if flag not in _VENDOR_TRUE:
        return False
    if _offline():
        return False
    if not _MIIO_CLIENT.is_file():
        return False
    if _MIIO_LOADER.is_file():
        return True
    # Native musl hosts (e.g. Alpine Linux Docker/HAOS) can exec miio_client directly
    # when bindlocal preload is disabled.
    return (not _bindlocal_wanted()) and os.access(_MIIO_CLIENT, os.X_OK)


def _bindlocal_wanted() -> bool:
    """True unless XH_MIIO_BINDLOCAL explicitly disables the 127.0.0.1 preload.

    OrbStack/Docker host-network containers need libbindlocal54321.so so
    miio_client does not steal host 0.0.0.0:54321. Isolated containers (such as
    Apple container microVMs) can disable it with XH_MIIO_BINDLOCAL=0 so
    miio_client's UDP socket can both send outbound OT packets and receive
    published LAN :54321/udp traffic cleanly.
    """
    flag = (os.environ.get("XH_MIIO_BINDLOCAL") or "").strip().lower()
    return flag not in ("0", "false", "no", "off")


def _miio_loglevel() -> str:
    raw = (os.environ.get("XH_MIIO_LOGLEVEL") or "").strip()
    return raw if raw in ("0", "1", "2", "3", "4") else "2"


def _spec_responder_wanted() -> bool:
    flag = (os.environ.get("XH_MIIO_SPEC_RESPONDER") or "").strip().lower()
    return flag in _VENDOR_TRUE


def _start_miio_client():
    """musl aarch64 miio_client in this netns (same 54322 ot_service uses)."""
    _MIIO_DIR.mkdir(parents=True, exist_ok=True)
    # musl --preload (same shape as mdnsd-run.sh libifhide). Rewrite only
    # AF_INET INADDR_ANY:54321 to 127.0.0.1 so vendor does not own
    # 0.0.0.0:54321. Helper stays 54322/54323. Do not pass -p 54322: that
    # is OT cloud --port (exclusive with -C), not the LAN hello socket.
    if _bindlocal_wanted() or _MIIO_LOADER.is_file():
        cmd = [
            str(_MIIO_LOADER),
            "--library-path",
            str(_MIIO_LIB),
        ]
        if _bindlocal_wanted():
            cmd.extend(["--preload", str(_MIIO_BINDLOCAL)])
        cmd.append(str(_MIIO_CLIENT))
    else:
        cmd = [str(_MIIO_CLIENT)]
    cmd.extend([
        "-d",
        str(_MIIO_DIR) + "/",
        "-l",
        _miio_loglevel(),
    ])
    log_path = _MIIO_DIR / "miio_client.log"
    try:
        truncate = log_path.is_file() and not log_path.is_symlink() and log_path.stat().st_size >= _MIIO_LOG_MAX_BYTES
        oflags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if truncate else os.O_APPEND)
        fd = os.open(log_path, oflags, 0o644)
        logf = os.fdopen(fd, "wb", buffering=0)
    except OSError:
        return subprocess.Popen(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT
        )
    try:
        return subprocess.Popen(cmd, stdout=logf, stderr=subprocess.STDOUT)
    finally:
        logf.close()


def query_miio_status(
    host: str = "127.0.0.1",
    port: int = 54322,
    timeout: float = 2.0,
) -> str:
    """Query `local.query_status` from vendor `miio_client`; return status string or ''."""
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        sock.sendall(b'{"id":1,"method":"local.query_status","params":""}\n')
        chunks = bytearray()
        while len(chunks) < 4096:
            chunk = sock.recv(4096 - len(chunks))
            if not chunk:
                break
            chunks.extend(chunk)
            if b"\n" in chunk:
                break
        raw = bytes(chunks)
    except OSError:
        return ""
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    if not raw:
        return ""
    line = raw.split(b"\n", 1)[0].strip()
    try:
        obj = json.loads(line.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        return ""
    if not isinstance(obj, dict):
        return ""
    params = obj.get("params")
    return params.strip() if isinstance(params, str) else ""


class _CloudOfflineWatchdog:
    """Detect vendor `miio_client` wedged in `cloud_retry`/offline and request restart."""

    def __init__(
        self,
        *,
        startup_grace_s: float = _WATCHDOG_STARTUP_GRACE_S,
        offline_grace_s: float = _WATCHDOG_OFFLINE_GRACE_S,
        cooldown_s: float = _WATCHDOG_COOLDOWN_S,
    ) -> None:
        self.startup_grace_s = startup_grace_s
        self.offline_grace_s = offline_grace_s
        self.cooldown_s = cooldown_s
        self.started_at: float | None = None
        self.offline_since: float | None = None
        self.last_restart_at: float | None = None

    def note_started(self, now: float) -> None:
        self.started_at = now
        self.offline_since = None

    def should_restart(self, now: float, status: str) -> bool:
        if self.started_at is None:
            self.started_at = now
        if (now - self.started_at) < self.startup_grace_s:
            return False
        if status == "cloud_connected":
            self.offline_since = None
            return False
        if self.offline_since is None:
            self.offline_since = now
            return False
        if (now - self.offline_since) < self.offline_grace_s:
            return False
        if self.last_restart_at is not None and (now - self.last_restart_at) < self.cooldown_s:
            return False
        self.last_restart_at = now
        self.offline_since = None
        return True


def _watch_proc(proc, stop: threading.Event, name: str) -> None:
    """Log when the child exits. Blocks in waitpid: no timer wake-ups.

    A requested stop is not noticed here; both callers run _stop_proc() as
    soon as they stop, which ends the child and so releases this wait.
    """
    if stop.is_set():
        return
    try:
        proc.wait()
    except (OSError, subprocess.SubprocessError):
        return
    if not stop.is_set():
        log(f"{name} exited {proc.returncode}")


def _restart_miio_proc(
    name: str,
    starter,
    proc_box: list,
    stop: threading.Event,
    wd: _CloudOfflineWatchdog,
    delay_s: float,
) -> float | None:
    if stop.wait(delay_s):
        return None
    try:
        new_proc = starter()
        if stop.is_set():
            _stop_proc(new_proc)
            return None
        proc_box[0] = new_proc
        now = time.monotonic()
        wd.note_started(now)
        return now
    except OSError as exc:
        log(f"cannot restart {name}: {exc}")
        return None


def supervise_miio_client(
    proc_box: list,
    stop: threading.Event,
    *,
    name: str = "miio_client",
    start_fn=None,
    status_fn=None,
    poll_s: float = _WATCHDOG_POLL_S,
    watchdog: _CloudOfflineWatchdog | None = None,
) -> None:
    """Supervise vendor `miio_client`: auto-restart on crash or stuck `cloud_retry`."""
    starter = _start_miio_client if start_fn is None else start_fn
    querier = query_miio_status if status_fn is None else status_fn
    wd = _CloudOfflineWatchdog() if watchdog is None else watchdog
    now = time.monotonic()
    wd.note_started(now)
    last_check = now
    wait_s = min(15.0, max(0.05, poll_s))
    _bc = None
    if start_fn is None:
        try:
            _lib = str(Path(__file__).resolve().parents[1] / "lib")
            if _lib not in sys.path:
                sys.path.insert(0, _lib)
            import ble_config as _bc  # type: ignore[no-redef]
        except Exception:
            _bc = None
    while not stop.wait(wait_s):
        if _bc is not None:
            try:
                off_mode, _ = _bc.load_offline_flags()
                if off_mode:
                    proc = proc_box[0] if proc_box else None
                    if proc is not None and proc.poll() is None:
                        log(f"{name} stopping (offline_mode enabled)")
                        _stop_proc(proc)
                    if proc_box:
                        proc_box[0] = None
                    continue
            except Exception:
                pass
        proc = proc_box[0] if proc_box else None
        if proc is None or proc.poll() is not None:
            rc = proc.returncode if proc is not None else None
            log(f"{name} exited {rc}; restarting")
            restarted = _restart_miio_proc(name, starter, proc_box, stop, wd, 2.0)
            if stop.is_set():
                return
            if restarted is not None:
                last_check = restarted
            continue
        now = time.monotonic()
        if (now - last_check) < poll_s:
            continue
        last_check = now
        status = ""
        if status_fn is None:
            try:
                import helper_client as _hc

                cached = _hc.recent_cloud_status()
                if cached is not None:
                    status = cached
            except Exception:
                pass
        if not status:
            status = querier()
        if wd.should_restart(now, status):
            log(f"{name} stuck offline (status={status or 'timeout'}); restarting")
            _stop_proc(proc)
            restarted = _restart_miio_proc(name, starter, proc_box, stop, wd, 1.0)
            if stop.is_set():
                return
            if restarted is not None:
                last_check = restarted


def _stop_proc(proc) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
    except OSError:
        return
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=2)
        except (OSError, subprocess.SubprocessError):
            pass
    except OSError:
        pass


def _call(fn, name: str) -> None:
    """Run a worker main() without letting SystemExit become a traceback."""
    try:
        fn()
    except SystemExit as exc:
        code = exc.code
        if code not in (0, None):
            log(f"{name} exited {code}")
    except Exception as exc:  # noqa: BLE001 - PID 1 must not exit with a traceback
        log(f"{name} failed: {exc.__class__.__name__}: {exc}")


def main(argv: list[str] | None = None) -> int:
    if argv:
        if len(argv) == 1 and argv[0] in _HELP_WORDS:
            _write_line(sys.stdout, USAGE + "\n")
            return 0
        log(f"unexpected argument {str(argv[0])!r} (this takes none)")
        _write_line(sys.stderr, USAGE + "\n")
        return 2
    stop = threading.Event()
    _install_signal_handlers(stop)
    # Imported here (not at module top) so the socket-bound workers are only
    # pulled in when actually running; keeps this module cheap to import/test.
    # Their module bodies read the environment and hub.yaml, so an import can
    # fail for reasons that have nothing to do with the code being missing.
    #
    # Compose mounts run.py + mock_ot.py + central_link.py in one directory
    # (/app). Tests load this file from ot/, with central_link.py in lan/.
    here = Path(__file__).resolve().parent
    for extra in (here, here.parent / "lan", here.parent / "lib"):
        path = str(extra)
        if extra.is_dir() and path not in sys.path:
            sys.path.insert(0, path)
    try:
        threading.stack_size(256 * 1024)
    except (ValueError, RuntimeError):
        pass
    try:
        import central_link
        import centralctl_peer
    except Exception as exc:  # noqa: BLE001 - PID 1 must not exit with a traceback
        log(f"cannot start: worker import failed: {exc.__class__.__name__}: {exc}")
        return 1

    miio_proc = None
    closers = [central_link.close, centralctl_peer.close]
    peer_worker = threading.Thread(
        target=_call,
        args=(centralctl_peer.main, "centralctl_peer"),
        name="centralctl_peer",
        daemon=True,
    )
    if vendor_ot_wanted():
        try:
            import helper_client
        except Exception as exc:  # noqa: BLE001
            log(f"cannot start: helper_client import failed: {exc.__class__.__name__}: {exc}")
            return 1
        closers.insert(0, helper_client.close)
        try:
            miio_proc = _start_miio_client()
        except OSError as exc:
            log(f"cannot start miio_client: {exc}")
            return 1
        log("starting vendor miio_client + helper_client + central_link + centralctl_peer")
        worker_list = [
            threading.Thread(
                target=_watch_proc,
                args=(miio_proc, stop, "miio_client"),
                name="miio_client",
                daemon=True,
            ),
            threading.Thread(
                target=_call,
                args=(helper_client.main, "helper_client"),
                name="helper_client",
                daemon=True,
            ),
            threading.Thread(
                target=_call,
                args=(central_link.main, "central_link"),
                name="central_link",
                daemon=True,
            ),
            peer_worker,
        ]
        if _spec_responder_wanted():
            try:
                import miio_spec_responder

                closers.insert(1, miio_spec_responder.close)
                worker_list.append(
                    threading.Thread(
                        target=_call,
                        args=(miio_spec_responder.main, "miio_spec_responder"),
                        name="miio_spec_responder",
                        daemon=True,
                    )
                )
            except Exception as exc:  # noqa: BLE001
                log(f"miio_spec_responder skipped: {exc.__class__.__name__}: {exc}")
        workers = tuple(worker_list)
    else:
        try:
            import mock_ot
        except Exception as exc:  # noqa: BLE001
            log(f"cannot start: mock_ot import failed: {exc.__class__.__name__}: {exc}")
            return 1
        log("starting mock_ot + central_link + centralctl_peer")
        closers.insert(0, mock_ot.close)
        workers = (
            threading.Thread(
                target=_call, args=(mock_ot.main, "mock_ot"), name="mock_ot", daemon=True
            ),
            threading.Thread(
                target=_call,
                args=(central_link.main, "central_link"),
                name="central_link",
                daemon=True,
            ),
            peer_worker,
        )
    rc = 1
    try:
        rc = _supervise(workers, stop)
    except Exception as exc:  # noqa: BLE001 - see the import guard above
        log(f"supervisor failed: {exc.__class__.__name__}: {exc}")
    finally:
        _stop_proc(miio_proc)
        # Runs on the failure paths too: a worker that is still alive owns
        # 54322/54323 or 18765 until it is closed.
        _shutdown(workers, tuple(closers))
    log(f"exit {rc}")
    return rc


if __name__ == "__main__":
    rc = main(sys.argv[1:])
    _close_logging()
    raise SystemExit(rc)
