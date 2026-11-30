#!/usr/bin/env python3
"""One Mac-side process for the host workers that used to be six pidfiles.

Compose's lan/run.py is PID 1 in the VM. This is the same shape on the Mac:
a parent that owns children, reconciles them against hub.yaml lan_plane
gates, and forwards SIGTERM/SIGINT. One pidfile (data/local/xh-mac.pid),
one log (data/log/xh-mac.log via the caller's redirect). Modes `all`
(`xh mesh up`) and `observe` (heartbeat only; does not advertise this box).

A child whose gate is closed is not started. A child that exits is
restarted with backoff; restart lines and child stdout go through
RateLimitedLog so a bind failure cannot fill the disk. On start, leftover
per-worker pidfiles from the pre-supervisor scripts are SIGTERM'd so they
cannot hold :5353 or :54321 beside this process.

The pidfile/lease is the helper lan/mdns_advertise.py already has. A second
implementation would be how two copies both thought they owned the box.
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path


def _env_dir(name: str) -> str:
    return (os.environ.get(name) or "").strip()


def repo_root() -> Path:
    raw = _env_dir("XIAOMIHUB_ROOT")
    if raw:
        return Path(raw)
    return Path(__file__).resolve().parents[1]


ROOT = repo_root()
_LAN = Path(__file__).resolve().parent
for _p in (ROOT / "lib", ROOT, _LAN):
    s = str(_p)
    if s and s not in sys.path:
        sys.path.insert(0, s)

import lanplane  # noqa: E402
from hubconf import get  # noqa: E402
from loglimit import RateLimitedLog, flush_all, write_line  # noqa: E402
import mdns_advertise  # noqa: E402

PID_NAME = "xh-mac.pid"
PID_ENV = "XH_MAC_PIDFILE"
MODE_ALL = "all"
MODE_OBSERVE = "observe"
MODES = frozenset({MODE_ALL, MODE_OBSERVE})
# Names mesh-up.sh used to write. Reaped on `all` so an upgrade does not
# leave a stray python holding :5353 / :54321 / :18883 beside this process.
LEGACY_PIDFILES = (
    "mesh-up.pid",
    "central-pass.pid",
    "mdns-advertise.pid",
    "mdns-observer.pid",
    "miio-pass.pid",
    "prod-splice.pid",
)
# observe must not reap prod-splice / meshctl / advertiser: `xh up` starts
# splice then observe, and killing splice here would drop the VM MQTT path.
OBSERVE_REAP = ("mdns-observer.pid",)
REFLECT_TO = "192.168.139.2"
REFLECT_PORT = "15353"
BACKOFF_START_S = 1.0
BACKOFF_CAP_S = 30.0
BACKOFF_RESET_AFTER_S = 10.0
CHILD_STOP_S = 5.0
POLL_S = 1.0
# Tighter than RateLimitedLog's 20/60: one child looping "bind failed" is
# what filled data/log/mdns-advertise.log to 600 KB of one repeated line.
CHILD_LOG_BURST = 8
CHILD_LOG_WINDOW_S = 60.0
# One line of a child's stdout. These are the workers' own log lines, and the
# workers already bound them -- miio_lan._MAX_LOG_FIELD is 64, mesh_icons'
# _MAX_LOG_LINE is 160 -- so this is far past anything they emit. It is here for
# the child that is not one of them: a vendor binary writing bytes with no
# newline would otherwise make readline() grow the pump's buffer without end,
# and with it the pump emits chunks rather than holding the lot.
CHILD_LOG_LINE_MAX = 64 * 1024


def log(msg: str) -> None:
    sys.stderr.write(f"[xh-mac] {msg}\n")
    sys.stderr.flush()


def pidfile_path(root: Path | None = None) -> Path:
    raw = _env_dir(PID_ENV)
    if raw:
        return Path(raw)
    base = root if root is not None else repo_root()
    return base / "data" / "local" / PID_NAME


@dataclass(frozen=True)
class ChildSpec:
    """One Mac-side worker. `gate` must be open; `skip_if` must be closed.

    extra_env is applied only when the key is unset, matching the
    `if [ -z "${VAR:-}" ]` exports mesh-up.sh used to do per worker.
    """

    name: str
    module: str
    argv: tuple[str, ...] = ()
    modes: frozenset[str] = field(default_factory=lambda: frozenset({MODE_ALL}))
    gate: str | None = None
    skip_if: str | None = None
    extra_env: tuple[tuple[str, str], ...] = ()


# Exact gates from scripts/mesh-up.sh start_* bodies. central-pass is
# inverted: mesh-up skipped it when mosquitto_18883 was open (local broker
# owns :18883). prod-splice had no lan_plane gate there; it lived in up.sh
# and is taken over here so reaping its pidfile does not drop the splice.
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
        # No MDNS_PROFILE_ROLE: mesh-up.sh used to export `primary` here.
        # profile_prefix() now lets that env only demote, so the export was
        # inert — but it would come back to life the moment allow_primary
        # opens, and the shape this box is accepted as is 备 (prefix 04,
        # SRV -> the live 中枢). Leave the role to hub.yaml.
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
) -> list[int]:
    """SIGTERM live leftover daemons, then drop their pidfiles (and leases).

    Returns the pids that were signalled. A symlink at the path is not a
    pid we wrote — drop it rather than follow it.
    """
    signalled: list[int] = []
    local = root / "data" / "local"
    for name in names if names is not None else LEGACY_PIDFILES:
        path = local / name
        pid = mdns_advertise._read_pidfile(path)
        if pid and mdns_advertise._pid_live(pid):
            log_fn(f"reaping leftover {name} pid {pid}")
            try:
                kill(pid, signal.SIGTERM)
            except OSError:
                pass
            else:
                signalled.append(pid)
        for target in (path, mdns_advertise._lease_path(path)):
            try:
                if target.is_symlink() or target.exists():
                    target.unlink()
            except OSError:
                pass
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
        try:
            signal.signal(sig, _handler)
        except (ValueError, OSError):
            pass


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
    except Exception as exc:  # noqa: BLE001 - parent must not traceback
        log(f"supervisor failed: {exc.__class__.__name__}: {exc}")
        rc = 1
    finally:
        for state in states:
            if state.proc is not None:
                _stop_proc(state.proc, state.spec.name)
                state.proc = None
        _release_supervisor(path)
        # After the children are stopped and the lease released, so the counts
        # are final: each child's restart lines and stdout go through its own
        # RateLimitedLog, and a child looping "bind failed" is exactly the flood
        # the limiter exists for -- the last window's suppressed count is the
        # size of it, which is the number an operator reading the log after a
        # supervisor that died needs and the only one the burst lines do not
        # carry.
        flush_all()
    log(f"exit {rc}")
    return rc


_HELP_WORDS = ("-h", "--help", "help")

USAGE = """usage: python3 -m lan.mac_run all|observe|status
  One Mac-side supervisor for the host workers that used to be six pidfiles:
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
    # argv is None for a caller that legitimately passes nothing, and only the
    # `__main__` block hands over sys.argv -- so this is never read as taking a
    # test runner's own flags for a mode.
    args = [] if argv is None else [str(word) for word in argv]
    # write_line(), not the bare sys.stderr.write these three were: usage is the
    # last thing this process does before returning a status it documents, so a
    # sink that has gone replaced that status with a traceback and a 1. And
    # `--help` answered on stderr, which is not where help says anything --
    # lib/test_xh_help.py reads stdout and requires stderr to be empty.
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
