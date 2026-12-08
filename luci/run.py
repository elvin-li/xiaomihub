#!/usr/bin/env python3
"""Sidecar PID 1: identity HTTP + gated LAN child + production observer.

Compose starts this unit on host net. Identity HTTP (LUCI_BIND:LUCI_PORT,
default 127.0.0.1:18088) always starts. LAN workers (miio UDP 54321, mDNS,
:80 icons) run as a *child* of lan/run.py only while both are true:

  * the start flag file exists (data/local/lan-armed, or $XH_LAN_ARMED)
  * hub.yaml lan_plane.enabled is true (data/local/hub.yaml if the
    primary file-bind is unreadable)

The production-central observer is a third child (`python3 -m
lan.mdns_advertise` with XH_MDNS_OBSERVER_ONLY set only in that child's
env). It must not share the container env: lan/run.py's advertiser would
then also be observer-only. OrbStack host-net is the Linux VM, so this
child sees no Mac en7 multicast; `xh up` also starts the Mac-side
observer which is what reflects 202 into the vendor netns.

xh lan start creates the flag, ensures this container is up, and SIGUSR1s
PID 1 so the LAN child is spawned without restarting luci. xh lan stop
removes the flag and SIGUSR1s again; only the LAN child is SIGTERM'd.
luci_shim.close() runs only when this process itself is dying (SIGTERM /
luci thread death). The observer stays up across LAN arm/disarm.

Do not run lan/run.py as the luci PID 1 thread that always starts. LAN
workers still honour hub.yaml feature gates (idle if mdns/miio closed).
mesh_icons :80 still only with cab_meshd_join.

Lifecycle: this is typically PID 1 in its container. PID 1 gets no default
signal disposition, so without an explicit handler SIGTERM is ignored and
`docker stop` blocks for the full grace period before SIGKILL. We install
handlers that flip a stop event, so the supervisor loop returns promptly and
the process exits 0 on a normal stop. On the way out we explicitly close luci
and SIGTERM the children instead of relying on process teardown.

Nothing here is allowed to end in a traceback. A worker that cannot even be
imported (a stale XIAOMIHUB_LIB, a junk value in an env var it reads at import)
or a thread that cannot be started is logged and becomes exit 1, and the
shutdown path runs on every exit. A second stop signal escalates.
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path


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
    _write_line(sys.stderr, f"[sidecar] {msg}\n")


_KICK = threading.Event()
_WAKE_COND = threading.Condition()


def _env_dir(name: str) -> str:
    """One path-valued environment variable, or "" when it names nothing."""
    return (os.environ.get(name) or "").strip()


def repo_root() -> Path:
    """Checkout / container workdir. $XIAOMIHUB_ROOT wins when it names a path.

    Compose runs this file as /app/run.py, so Path(__file__).parents[1] is
    `/` there — never use that as the default when the env is set.
    """
    raw = _env_dir("XIAOMIHUB_ROOT")
    if raw:
        return Path(raw)
    here = Path(__file__).resolve().parent
    if (here.parent / "lan" / "run.py").is_file():
        return here.parent
    return Path("/work")


def armed_flag() -> Path:
    """Start-flag path. $XH_LAN_ARMED overrides (tests); else data/local/lan-armed."""
    raw = _env_dir("XH_LAN_ARMED")
    if raw:
        return Path(raw)
    return repo_root() / "data" / "local" / "lan-armed"


def lan_run_py() -> Path:
    """lan/run.py the child execs. Checkout, $XIAOMIHUB_ROOT, then /work/lan."""
    env_root = _env_dir("XIAOMIHUB_ROOT")
    if env_root:
        candidate = Path(env_root) / "lan" / "run.py"
        if candidate.is_file():
            return candidate
    checkout = Path(__file__).resolve().parent.parent / "lan" / "run.py"
    if checkout.is_file():
        return checkout
    return Path("/work/lan/run.py")


def _flag_armed() -> bool:
    try:
        return armed_flag().is_file()
    except OSError:
        return False


def _master_gate_open() -> bool:
    """hub.yaml lan_plane.enabled. Unreadable / missing → closed (fail closed).

    Reads through lanplane/hubconf, including data/local/hub.yaml when the
    primary file-bind is stale. Not advertise_ip() — a 192.168.139.2 env must
    not decide whether the LAN child stays up.
    """
    try:
        import lanplane
        return bool(lanplane.enabled())
    except Exception as exc:  # noqa: BLE001 - PID 1 must not exit with a traceback
        log(f"lan_plane.enabled unreadable: {exc.__class__.__name__}: {exc}; LAN stays off")
        return False


def lan_wanted() -> bool:
    """True only with the start flag *and* a readable lan_plane.enabled.

    Isolated from publishable LAN IP. A missing/unreadable hub.yaml (and no
    readable data/local fallback) is false even when lan-armed exists.
    """
    return _flag_armed() and _master_gate_open()


def _escalate(signum: int) -> None:
    """Second stop signal: restore the default disposition and take it now."""
    log(f"second signal {signum}; exiting immediately")
    try:
        signal.signal(signum, signal.SIG_DFL)
    except (ValueError, OSError):  # pragma: no cover - main thread only
        pass
    os.kill(os.getpid(), signum)


def _install_signal_handlers(stop: threading.Event) -> None:
    """Flip `stop` on SIGTERM/SIGINT; SIGUSR1 kicks a LAN reconcile. No-op off main."""

    def _term(signum, _frame):
        if stop.is_set():
            _escalate(signum)
            return
        stop.set()
        with _WAKE_COND:
            _WAKE_COND.notify_all()

    def _usr1(_signum, _frame):
        _KICK.set()
        with _WAKE_COND:
            _WAKE_COND.notify_all()

    for sig, handler in (
        (signal.SIGTERM, _term),
        (signal.SIGINT, _term),
        (signal.SIGUSR1, _usr1),
    ):
        try:
            signal.signal(sig, handler)
        except (ValueError, OSError):  # not the main thread; caller handles exit
            pass


def _idle(stop: threading.Event, *, poll: float) -> None:
    """Wait up to `poll` seconds, or until stop / SIGUSR1."""
    if poll <= 0:
        return
    if stop.is_set():
        return
    if _KICK.is_set():
        _KICK.clear()
        return
    deadline = time.monotonic() + poll
    with _WAKE_COND:
        while not stop.is_set() and not _KICK.is_set():
            left = deadline - time.monotonic()
            if left <= 0:
                return
            # Wait in bounded single-condition wait (caller still wakes immediately on _term/_usr1)
            _WAKE_COND.wait(timeout=left)
    _KICK.clear()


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


def spawn_lan():
    """Start lan/run.py as a child. None if the script is missing or exec fails."""
    script = lan_run_py()
    if not script.is_file():
        log(f"cannot start lan: {script} missing")
        return None
    try:
        return subprocess.Popen([sys.executable, "-u", str(script)])
    except OSError as exc:
        log(f"cannot start lan: {exc.__class__.__name__}: {exc}")
        return None


def observer_env() -> dict:
    """Copy of os.environ with observer-only set for this child, not the parent."""
    env = dict(os.environ)
    env["XH_MDNS_OBSERVER_ONLY"] = "1"
    root = str(repo_root())
    if not (env.get("XIAOMIHUB_ROOT") or "").strip():
        env["XIAOMIHUB_ROOT"] = root
    if not (env.get("XH_PRODUCTION_SEEN_FILE") or "").strip():
        env["XH_PRODUCTION_SEEN_FILE"] = str(
            repo_root() / "data" / "local" / "production-central.seen"
        )
    # Distinct from the Mac-side observer (mdns-observer.pid). Sharing that
    # pidfile/lease made `python -m lan.mdns_advertise` as __main__ exit 1
    # when the other side already held it, so `xh up`'s working Mac observer
    # lost to the VM-netns child that cannot see en7 multicast.
    if not (env.get("XH_MDNS_OBSERVER_PIDFILE") or "").strip():
        env["XH_MDNS_OBSERVER_PIDFILE"] = str(
            repo_root() / "data" / "local" / "mdns-observer.sidecar.pid"
        )
    # `-m lan.mdns_advertise` needs the package parent on PYTHONPATH.
    extra = [root]
    lib = (env.get("XIAOMIHUB_LIB") or "").strip()
    if lib:
        extra.append(lib)
    extra.append(str(repo_root() / "lib"))
    existing = (env.get("PYTHONPATH") or "").strip()
    if existing:
        extra.append(existing)
    # Preserve order, drop blanks/dupes.
    seen = set()
    parts = []
    for item in extra:
        if item and item not in seen:
            seen.add(item)
            parts.append(item)
    env["PYTHONPATH"] = os.pathsep.join(parts)
    return env


def spawn_observer():
    """Start the production-central observer. None if exec fails."""
    root = repo_root()
    try:
        return subprocess.Popen(
            [sys.executable, "-u", "-m", "lan.mdns_advertise"],
            cwd=str(root),
            env=observer_env(),
        )
    except OSError as exc:
        log(f"cannot start observer: {exc.__class__.__name__}: {exc}")
        return None


def stop_lan(proc, *, timeout: float = 5.0) -> None:
    """SIGTERM the LAN child; escalate to kill if it outlasts `timeout`."""
    if proc is None:
        return
    if proc.poll() is not None:
        return
    try:
        proc.send_signal(signal.SIGTERM)
    except OSError as exc:
        log(f"lan SIGTERM failed: {exc}")
        return
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        log("lan/run.py still running after SIGTERM; killing")
        try:
            proc.kill()
            proc.wait(timeout=2.0)
        except (OSError, subprocess.TimeoutExpired) as exc:
            log(f"lan kill failed: {exc}")


def _shutdown_luci(luci, closer, *, timeout: float = 5.0) -> None:
    """close() luci, then join the thread (bounded). Never raises."""
    try:
        closer()
    except Exception as exc:
        log(f"luci close failed: {exc}")
    if luci is None:
        return
    try:
        started = luci.ident is not None
    except RuntimeError:
        started = False
    if not started:
        return
    if not luci.is_alive():
        return
    luci.join(timeout)
    if luci.is_alive():
        log(f"{luci.name} still running after {timeout:.1f}s; exiting anyway")


def reconcile_lan(child, *, want: bool, spawn, stop_child, name="lan/run.py"):
    """Return the child after applying `want`. Does not touch luci."""
    if want:
        if child is not None and child.poll() is None:
            return child
        if child is not None:
            log(f"{name} exited; restarting")
        log(f"starting {name}")
        return spawn()
    if child is not None:
        log(f"stopping {name}")
        stop_child(child)
    return None


def _loop(
    stop: threading.Event,
    luci: threading.Thread,
    *,
    poll: float = 2.0,
    wanted=lan_wanted,
    spawn=spawn_lan,
    stop_child=stop_lan,
    obs_wanted=lambda: True,
    spawn_obs=spawn_observer,
    stop_obs=stop_lan,
) -> int:
    """Run luci until it dies (exit 1) or a stop signal arrives (exit 0).

    LAN is reconciled on each poll / SIGUSR1. Removing the flag stops the
    LAN child and does *not* call luci close — that happens only in the
    supervisor's process-death finally. The observer is always wanted and
    is restarted if it exits, independently of lan-armed.
    """
    child = None
    observer = None
    try:
        if stop.is_set():
            log("stop signal arrived before startup; not starting luci")
            return 0
        try:
            luci.start()
        except RuntimeError as exc:  # out of threads / already started
            log(f"cannot start luci_shim: {exc}")
            return 1
        while not stop.is_set():
            if not luci.is_alive():
                log("luci_shim exited")
                return 1
            want = False
            try:
                want = bool(wanted())
            except Exception as exc:  # noqa: BLE001
                log(f"lan arm check failed: {exc.__class__.__name__}: {exc}")
            child = reconcile_lan(child, want=want, spawn=spawn, stop_child=stop_child)
            want_obs = False
            try:
                want_obs = bool(obs_wanted())
            except Exception as exc:  # noqa: BLE001
                log(f"observer check failed: {exc.__class__.__name__}: {exc}")
            observer = reconcile_lan(
                observer,
                want=want_obs,
                spawn=spawn_obs,
                stop_child=stop_obs,
                name="observer",
            )
            _idle(stop, poll=poll)
        log("received shutdown signal; stopping")
        return 0
    finally:
        if child is not None:
            stop_child(child)
        if observer is not None:
            stop_obs(observer)


def _put_lib_on_path() -> None:
    """lanplane (and luci_shim's own imports) live in lib/."""
    root = repo_root()
    for extra in (root / "lib", _env_dir("XIAOMIHUB_LIB"), Path(__file__).resolve().parent):
        path = str(extra)
        if extra and path not in sys.path:
            sys.path.insert(0, path)


USAGE = """usage: run.py   (takes no arguments)
Sidecar PID 1: identity HTTP, gated LAN child, production observer.
Started by the container; help never starts any of it."""
_HELP_WORDS = ("-h", "--help", "help")
def _argless(argv: list[str] | None) -> int | None:
    """None to go on running, else the exit status for an argv we will not run.
    Help must never dispatch: non-empty argv is validated before launching the
    supervisor (identity HTTP, observer child). argv is None for callers that
    pass nothing; only __main__ hands over argv."""
    if not argv:
        return None
    if len(argv) == 1 and argv[0] in _HELP_WORDS:
        _write_line(sys.stdout, USAGE + "\n")
        return 0
    _write_line(
        sys.stderr,
        f"run.py: unexpected argument {str(argv[0])!r} (this takes none)\n{USAGE}\n",
    )
    return 2


def main(argv: list[str] | None = None) -> int:
    status = _argless(argv)
    if status is not None:
        return status
    stop = threading.Event()
    _install_signal_handlers(stop)
    # Imported here (not at module top) so the socket-bound luci worker is only
    # pulled in when actually running; keeps this module cheap to import/test.
    _put_lib_on_path()
    try:
        import luci_shim
    except Exception as exc:  # noqa: BLE001 - PID 1 must not exit with a traceback
        log(f"cannot start: worker import failed: {exc.__class__.__name__}: {exc}")
        return 1

    log("starting luci_shim (LAN child only while lan-armed + lan_plane.enabled; observer always on)")
    luci = threading.Thread(
        target=_call, args=(luci_shim.main, "luci_shim"), name="luci_shim", daemon=True
    )
    rc = 1
    try:
        rc = _loop(stop, luci)
    except Exception as exc:  # noqa: BLE001 - see the import guard above
        log(f"supervisor failed: {exc.__class__.__name__}: {exc}")
    finally:
        _shutdown_luci(luci, luci_shim.close)
    log(f"exit {rc}")
    return rc


if __name__ == "__main__":
    _rc = main(sys.argv[1:])
    _close_logging()
    raise SystemExit(_rc)
