#!/usr/bin/env python3
"""Single Mac-side process supervising all host workers under one pidfile.

Owns child workers, reconciles them against ``hub.yaml`` ``lan_plane`` gates,
restarts exits with backoff, and forwards SIGTERM/SIGINT under one pidfile
(``data/local/xh-mac.pid``) and one log (``data/log/xh-mac.log``). Modes
``all`` (``xh mesh up``) and ``observe`` (heartbeat only).
"""
from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

_BASE_ROOT = Path(__file__).resolve().parents[1]
_INIT_ROOT = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or _BASE_ROOT)
_LAN = Path(__file__).resolve().parent
for _p in (_INIT_ROOT / "lib", _INIT_ROOT, _LAN):
    s = str(_p)
    if s and s not in sys.path:
        sys.path.insert(0, s)

import lanplane
import mdns_advertise
import safeio
from hubconf import get
from loglimit import RateLimitedLog, flush_all, write_line


def repo_root() -> Path:
    return safeio.repo_root(_BASE_ROOT)


ROOT = repo_root()

PID_NAME = "xh-mac.pid"
PID_ENV = "XH_MAC_PIDFILE"
MODE_ALL = "all"
MODE_OBSERVE = "observe"
MODES = frozenset({MODE_ALL, MODE_OBSERVE})
# Leftover per-worker pidfiles reaped on `all` so nothing else holds :5353/:54321/:18883.
LEGACY_PIDFILES = (
    "mesh-up.pid",
    "central-pass.pid",
    "mdns-advertise.pid",
    "mdns-observer.pid",
    "miio-pass.pid",
    "prod-splice.pid",
)
_LEGACY_MODULES = {
    "mesh-up.pid": ("mesh_up", "mac_run"),
    "central-pass.pid": ("central_pass",),
    "mdns-advertise.pid": ("mdns_advertise",),
    "mdns-observer.pid": ("mdns_advertise",),
    "miio-pass.pid": ("miio_pass",),
    "prod-splice.pid": ("prod_splice",),
}
# `observe` leaves prod-splice / meshctl / advertiser untouched (`xh up` runs both).
OBSERVE_REAP = ("mdns-observer.pid",)
REFLECT_TO = "192.168.139.2"
REFLECT_PORT = "15353"
BACKOFF_START_S = 1.0
BACKOFF_CAP_S = 30.0
BACKOFF_RESET_AFTER_S = 10.0
CHILD_STOP_S = 5.0
POLL_S = 1.0
# Tighter than RateLimitedLog's 20/60 default to cap repeated bind-failure floods.
CHILD_LOG_BURST = 8
CHILD_LOG_WINDOW_S = 60.0
# Bound readline() per child stdout line in case a binary writes without newlines.
CHILD_LOG_LINE_MAX = 64 * 1024


def log(msg: str) -> None:
    sys.stderr.write(f"[xh-mac] {msg}\n")
    sys.stderr.flush()


def pidfile_path(root: Path | None = None) -> Path:
    raw = (os.environ.get(PID_ENV) or "").strip()
    if raw:
        return Path(raw)
    base = root if root is not None else repo_root()
    return base / "data" / "local" / PID_NAME


@dataclass(frozen=True)
class ChildSpec:
    """One Mac-side worker. `gate` must be open; `skip_if` must be closed.

    extra_env is applied only when a variable is unset in the environment.
    """

    name: str
    module: str
    argv: tuple[str, ...] = ()
    modes: frozenset[str] = field(default_factory=lambda: frozenset({MODE_ALL}))
    gate: str | None = None
    skip_if: str | None = None
    extra_env: tuple[tuple[str, str], ...] = ()


# Matches mesh-up.sh gates: central-pass runs unless mosquitto_18883 is open;
# prod-splice runs unconditionally in mode `all`.
CHILDREN: tuple[ChildSpec, ...] = (
    ChildSpec(
        name="meshctl",
        module="mesh.meshctl",
        argv=("up", "--no-join"),
        modes=frozenset({MODE_ALL}),
        gate="cab_meshd_join",
    ),
    ChildSpec(
        name="central-pass",
        module="lan.central_pass",
        modes=frozenset({MODE_ALL}),
        skip_if="mosquitto_18883",
    ),
    ChildSpec(
        name="mdns-advertise",
        module="lan.mdns_advertise",
        modes=frozenset({MODE_ALL}),
        gate="mdns_miot_central",
        # Omit MDNS_PROFILE_ROLE so hub.yaml controls the advertised role
        # (the advertised node is secondary prefix 04 -> live central).
        extra_env=(
            ("MDNS_REFLECT_TO", REFLECT_TO),
            ("MDNS_REFLECT_PORT", REFLECT_PORT),
        ),
    ),
    ChildSpec(
        name="miio-pass",
        module="lan.miio_pass",
        modes=frozenset({MODE_ALL}),
        gate="miio_udp_54321",
    ),
    ChildSpec(
        name="observer",
        module="lan.mdns_advertise",
        modes=frozenset({MODE_ALL, MODE_OBSERVE}),
        gate="allow_secondary",
        extra_env=(
            ("MDNS_REFLECT_TO", REFLECT_TO),
            ("MDNS_REFLECT_PORT", REFLECT_PORT),
        ),
    ),
    ChildSpec(
        name="prod-splice",
        module="lan.prod_splice",
        modes=frozenset({MODE_ALL}),
    ),
)


def children_for(mode: str) -> tuple[ChildSpec, ...]:
    return tuple(spec for spec in CHILDREN if mode in spec.modes)


def wanted(spec: ChildSpec, mode: str, *, gate_open=None) -> bool:
    """True when this mode should have the child running.

    gate_open is lanplane.open_gate; tests inject a fake so nothing
    reads the live hub.yaml.
    """
    if mode not in spec.modes:
        return False
    check = lanplane.open_gate if gate_open is None else gate_open
    if spec.skip_if and check(spec.skip_if):
        return False
    if spec.gate is not None and not check(spec.gate):
        return False
    return True


def reap_legacy(
    root: Path,
    *,
    names: tuple[str, ...] | None = None,
    log_fn=log,
    kill=os.kill,
    verify_identity=None,
) -> list[int]:
    """SIGTERM live leftover daemons only after verifying identity, then drop pidfiles.

    Returns the pids that were signalled. A symlink at the path is not a
    pid we wrote — drop it rather than follow it. Legacy bare-PID files or
    reused PIDs whose start-time/module/repo-root cannot be verified are
    removed without sending SIGTERM.
    """
    signalled: list[int] = []
    local = root / "data" / "local"
    for name in names if names is not None else LEGACY_PIDFILES:
        path = local / name
        pid, start_tok, gen_tok = mdns_advertise._parse_pidfile(path)
        if pid and mdns_advertise._pid_live(pid):
            if verify_identity is not None:
                trusted = bool(verify_identity(pid, start_tok, gen_tok, name, root))
            else:
                trusted = mdns_advertise._verify_pid_identity(
                    pid,
                    expected_start=start_tok,
                    expected_modules=_LEGACY_MODULES.get(name, ()),
                    root=root,
                )
            if trusted:
                log_fn(f"reaping leftover {name} pid {pid}")
                try:
                    kill(pid, signal.SIGTERM)
                except OSError:
                    pass
                else:
                    signalled.append(pid)
            else:
                log_fn(f"stale or unverified pidfile {name} pid {pid}; dropping without signalling")
        for target in (path, mdns_advertise._lease_path(path)):
            with contextlib.suppress(OSError):
                if target.is_symlink() or target.exists():
                    target.unlink()
    return signalled


def _child_env(spec: ChildSpec, root: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["XIAOMIHUB_ROOT"] = str(root)
    env["PYTHONUNBUFFERED"] = "1"
    lib = str(root / "lib")
    prefix = f"{lib}:{root}"
    existing = env.get("PYTHONPATH", "")
    if existing:
        if not existing.startswith(prefix):
            env["PYTHONPATH"] = f"{prefix}:{existing}"
    else:
        env["PYTHONPATH"] = prefix
    for key, value in spec.extra_env:
        if not (env.get(key) or "").strip():
            env[key] = value
    if spec.name == "observer":
        # Always, not if-unset: this child must not advertise this box.
        env["XH_MDNS_OBSERVER_ONLY"] = "1"
        if not (env.get("XH_PRODUCTION_SEEN_FILE") or "").strip():
            env["XH_PRODUCTION_SEEN_FILE"] = str(
                root / "data" / "local" / "production-central.seen"
            )
    if spec.name == "meshctl":
        if not (env.get("XH_TBUS_BIND") or "").strip():
            env["XH_TBUS_BIND"] = "0.0.0.0"
        if not (env.get("XH_CAP_LAN_MAC") or "").strip():
            try:
                mac = (get("production.lan_mac", "") or "").strip()
            except Exception:
                mac = ""
            if mac:
                env["XH_CAP_LAN_MAC"] = mac
    return env


def _argv(spec: ChildSpec, python: str) -> list[str]:
    return [python, "-m", spec.module, *spec.argv]


class ChildState:
    def __init__(self, spec: ChildSpec, emit) -> None:
        self.spec = spec
        self.proc: subprocess.Popen | None = None
        self.pump: threading.Thread | None = None
        self.backoff = BACKOFF_START_S
        self.next_start = 0.0
        self.up_since: float | None = None
        self.limiter = RateLimitedLog(
            emit, window=CHILD_LOG_WINDOW_S, burst=CHILD_LOG_BURST
        )


def _pump(proc: subprocess.Popen, emit, stop: threading.Event) -> None:
    stream = proc.stdout
    if stream is None:
        return
    try:
        while not stop.is_set():
            line = stream.readline(CHILD_LOG_LINE_MAX)
            if line == "" or line is None:
                break
            text = line if isinstance(line, str) else line.decode("utf-8", "replace")
            emit(text.rstrip("\n"))
    except (OSError, ValueError):
        pass
    try:
        stream.close()
    except OSError:
        pass


def _stop_proc(proc: subprocess.Popen, name: str, *, timeout: float = CHILD_STOP_S) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        try:
            proc.send_signal(signal.SIGTERM)
        except OSError:
            return
    deadline = time.monotonic() + timeout
    while proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.05)
    if proc.poll() is None:
        log(f"[{name}] still running after SIGTERM; sending SIGKILL")
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=1.0)
        except (subprocess.TimeoutExpired, OSError):
            pass


def _spawn(
    spec: ChildSpec,
    root: Path,
    *,
    python: str | None = None,
    popen=subprocess.Popen,
) -> subprocess.Popen:
    exe = python if python is not None else sys.executable
    return popen(
        _argv(spec, exe),
        cwd=str(root),
        env=_child_env(spec, root),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
        bufsize=1,
        text=True,
    )


def _escalate(signum: int) -> None:
    log(f"second signal {signum}; exiting immediately")
    try:
        signal.signal(signum, signal.SIG_DFL)
    except (ValueError, OSError):
        pass
    os.kill(os.getpid(), signum)


def _install_signal_handlers(stop: threading.Event) -> None:
    def _handler(signum, _frame):
        if stop.is_set():
            _escalate(signum)
            return
        stop.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(ValueError, OSError):
            signal.signal(sig, _handler)


def _supervise(
    states: list[ChildState],
    mode: str,
    stop: threading.Event,
    root: Path,
    *,
    poll: float = POLL_S,
    spawn=None,
    gate_open=None,
    python: str | None = None,
    time_fn=time.monotonic,
) -> int:
    """Start wanted children, restart exits with backoff, until stop."""
    start_child = spawn if spawn is not None else (
        lambda spec: _spawn(spec, root, python=python)
    )
    if stop.is_set():
        log("stop signal arrived before startup; not starting children")
        return 0
    while True:
        now = time_fn()
        mdns_advertise.refresh_role_lease()
        for state in states:
            spec = state.spec
            proc = state.proc
            if proc is not None:
                code = proc.poll()
                if code is None:
                    if not wanted(spec, mode, gate_open=gate_open):
                        state.limiter("gate closed; stopping child")
                        _stop_proc(proc, spec.name)
                        state.proc = None
                        state.up_since = None
                        state.backoff = BACKOFF_START_S
                        state.next_start = now
                        continue
                    if (
                        state.up_since is not None
                        and now - state.up_since >= BACKOFF_RESET_AFTER_S
                    ):
                        state.backoff = BACKOFF_START_S
                    continue
                state.limiter(
                    f"exited {code}; restart in {state.backoff:.1f}s"
                    if wanted(spec, mode, gate_open=gate_open)
                    else f"exited {code}; gate closed, not restarting"
                )
                state.proc = None
                state.up_since = None
                state.next_start = now + state.backoff
                state.backoff = min(BACKOFF_CAP_S, state.backoff * 2)
                proc = None
            if not wanted(spec, mode, gate_open=gate_open):
                continue
            if now < state.next_start:
                continue
            try:
                child = start_child(spec)
            except (OSError, ValueError) as exc:
                state.limiter(f"cannot start: {exc}")
                state.next_start = now + state.backoff
                state.backoff = min(BACKOFF_CAP_S, state.backoff * 2)
                continue
            state.proc = child
            state.up_since = now
            state.limiter(f"started pid {getattr(child, 'pid', '?')}")
            if getattr(child, "stdout", None) is not None:
                pump = threading.Thread(
                    target=_pump,
                    args=(child, state.limiter, stop),
                    name=f"pump-{spec.name}",
                    daemon=True,
                )
                pump.start()
                state.pump = pump
        if stop.wait(poll):
            break
    log("received shutdown signal; stopping children")
    for state in states:
        if state.proc is not None:
            _stop_proc(state.proc, state.spec.name)
            state.proc = None
    return 0


def _release_supervisor(path: Path) -> None:
    mdns_advertise._release_role()
    try:
        if path.is_symlink() or path.exists():
            path.unlink()
    except OSError:
        pass


def _ps_children(ppid: int) -> list[tuple[int, str]]:
    try:
        out = subprocess.check_output(
            ["ps", "-ax", "-o", "pid=,ppid=,command="],
            text=True,
            errors="replace",
        )
    except (OSError, subprocess.CalledProcessError):
        return []
    rows: list[tuple[int, str]] = []
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 2:
            continue
        try:
            pid = int(parts[0])
            parent = int(parts[1])
        except ValueError:
            continue
        if parent == ppid:
            cmd = parts[2] if len(parts) > 2 else ""
            rows.append((pid, cmd))
    return rows


def status_text(root: Path | None = None) -> str:
    base = root if root is not None else repo_root()
    path = pidfile_path(base)
    pid = mdns_advertise._read_pidfile(path)
    log_path = base / "data" / "log" / "xh-mac.log"
    if not pid or not mdns_advertise._pid_live(pid):
        return f"xh-mac: not running  log {log_path}"
    lines = [f"xh-mac: pid {pid} running  log {log_path}"]
    kids = _ps_children(pid)
    if not kids:
        lines.append("  (no children)")
    for cpid, cmd in kids:
        shown = cmd if len(cmd) <= 80 else cmd[:77] + "..."
        lines.append(f"  {cpid} {shown}")
    return "\n".join(lines)


def run(mode: str, *, stop: threading.Event | None = None) -> int:
    if mode not in MODES:
        log(f"unknown mode {mode!r}")
        return 2
    root = repo_root()
    path = pidfile_path(root)
    why = mdns_advertise.claim_pidfile(
        path, role="xh-mac", what="a second python -m lan.mac_run"
    )
    if why:
        log(why)
        return 1
    halt = stop if stop is not None else threading.Event()
    _install_signal_handlers(halt)
    reap_names = OBSERVE_REAP if mode == MODE_OBSERVE else LEGACY_PIDFILES
    reap_legacy(root, names=reap_names)
    log(f"mode {mode}; pid {os.getpid()} pidfile {path}")
    states: list[ChildState] = []
    for spec in children_for(mode):
        def _emit(msg: str, _name: str = spec.name) -> None:
            sys.stderr.write(f"[{_name}] {msg}\n")
            sys.stderr.flush()

        states.append(ChildState(spec, _emit))
        if wanted(spec, mode):
            log(f"{spec.name}: gate open, will start")
        else:
            why_gate = (
                f"skipped (lan_plane.{spec.skip_if} is true)"
                if spec.skip_if and lanplane.open_gate(spec.skip_if)
                else (
                    f"skipped ({lanplane.why_closed(spec.gate)})"
                    if spec.gate
                    else "skipped"
                )
            )
            log(f"{spec.name}: {why_gate}")
    rc = 0
    try:
        rc = _supervise(states, mode, halt, root)
    except Exception as exc:
        log(f"supervisor failed: {exc.__class__.__name__}: {exc}")
        rc = 1
    finally:
        for state in states:
            if state.proc is not None:
                _stop_proc(state.proc, state.spec.name)
                state.proc = None
        _release_supervisor(path)
        # Flush after stopping children so final suppressed counts are emitted.
        flush_all()
    log(f"exit {rc}")
    return rc


_HELP_WORDS = ("-h", "--help", "help")

USAGE = """usage: python3 -m lan.mac_run all|observe|status
  Single Mac-side supervisor for all host workers under one pidfile:
  it owns the children, reconciles them against the hub.yaml lan_plane gates,
  restarts one that exits with backoff, and forwards SIGTERM/SIGINT. One
  pidfile (data/local/xh-mac.pid), one log (data/log/xh-mac.log, via the
  caller's redirect).
    all      meshctl --no-join, central-pass, mdns-advertise, miio-pass,
             observer and prod-splice -- each one only when its own gate is
             open. This is what `xh mesh up` daemonizes.
    observe  the production-central heartbeat alone. Advertises nothing about
             this box.
    status   the pidfile and that pid's children, on stdout, then exit.
  A mode is required: no argument is a usage error (2), not a default."""


def main(argv: list[str] | None = None) -> int:
    # Only __main__ passes sys.argv[1:] so direct callers default cleanly to empty args.
    args = [] if argv is None else [str(word) for word in argv]
    # write_line avoids broken-pipe tracebacks; help goes to stdout with empty stderr.
    if not args:
        write_line(sys.stderr, f"lan.mac_run: no mode given\n{USAGE}")
        return 2
    cmd = args[0]
    if cmd in _HELP_WORDS:
        write_line(sys.stdout, USAGE)
        return 0
    if cmd == "status":
        try:
            sys.stdout.write(status_text() + "\n")
            sys.stdout.flush()
        except BrokenPipeError:
            return 1
        return 0
    if cmd not in MODES:
        write_line(sys.stderr,
                   f"lan.mac_run: unknown mode {cmd!r}\n{USAGE}")
        return 2
    return run(cmd)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
