#!/usr/bin/env python3
"""Unified single-interpreter supervisor for XiaomiHub (HAOS / Linux Docker / Apple container).

Consolidates all control-plane services into ONE Python 3 process (~27 MB
pure-native / ~95 MB PSS with full de-shelled central_software_pack, zero nginx):

1. OT plane (native `miio_client` + `helper_client` + `miio_spec_responder`, or `mock_ot`).
2. Native Geek UI + `/centrallinkws/` server (`lan.geek_ui` on `:18086`, zero nginx).
3. LuCI shim & Web configuration panel (`127.0.0.1:18088` by default).
4. WHC Mesh RE plane (`tbus_netapi :784` + `mqtt_whc` + `tbus_apinfo`, gated).
5. Central hub plane (`lan.central_secondary` mTLS backup client + bounded `:18883` splice).
6. Event-driven zero-fork UDP relay (`0.0.0.0:15432/udp <-> <SIDECAR_LAN_IP>:54321/udp`).
7. MiBeacon BLE broadcast + Mesh 2.0 GATT Proxy + optional Home Assistant MQTT bridge.
"""
from __future__ import annotations

import atexit
import contextlib
import errno
import gc
import os
import selectors
import signal
import socket
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT / "lan", ROOT / "luci", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from loglimit import LogFileCap as StderrLogCap, write_line as _write_line
from net import tcp_splice, wake_loop
import safeio

USAGE = """usage: supervisor.py   (takes no arguments)
Unified single-process supervisor for XiaomiHub."""
_HELP_WORDS = ("-h", "--help", "help")
_UDP_LISTEN_PORT = 15432
_UDP_TARGET_PORT = 54321
_UDP_IDLE_TTL_S = 30.0
_UDP_MAX_PEERS = 64
_MAX_SPLICE_CLIENTS = 24
_LOG_CAP_BYTES = 1024 * 1024
_LOG_CAP_CHECK_S = 60.0
# Where apple-container-init.sh points PID 1's stdout/stderr: a file on a tmpfs
# (the first is /dev/shm, the second the small tmpfs it mounts when /dev/shm is
# not one). Routine lines stay there; important ones also go to data/log.
_RAM_LOG_PATHS = (
    "/dev/shm/xiaomihub/apple-supervisor.log",
    "/run/xiaomihub-ram/apple-supervisor.log",
)


def log(msg: str) -> None:
    _write_line(sys.stderr, f"[supervisor] {msg}\n")


class UdpLanRelay:
    """Event-driven zero-fork UDP relay (`0.0.0.0:15432` <-> `sidecar_ip:54321`).

    Sleeps with `timeout=None` (0 wakeups/sec) while idle and wakes immediately
    via a socketpair on `close()`.
    """

    def __init__(
        self,
        sidecar_ip: str,
        listen_port: int = _UDP_LISTEN_PORT,
        target_port: int = _UDP_TARGET_PORT,
        listen_host: str = "0.0.0.0",
    ):
        self.sidecar_ip = sidecar_ip
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.target_port = target_port
        self._sock: socket.socket | None = None
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)
        self._peers: dict[tuple[str, int], tuple[socket.socket, float]] = {}
        self._state = threading.Lock()
        self._serving = False
        self._closing = False

    def _wait_sidecar_ip(self, stop: threading.Event, timeout_s: float = 15.0) -> bool:
        deadline = time.monotonic() + timeout_s
        while not stop.is_set():
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                probe.bind((self.sidecar_ip, 0))
                return True
            except OSError:
                pass
            finally:
                probe.close()
            if time.monotonic() >= deadline:
                return False
            stop.wait(0.5)
        return False

    def _drop_peer(self, sel: selectors.BaseSelector | None, peer: tuple[str, int]) -> None:
        entry = self._peers.pop(peer, None)
        if entry is not None:
            if sel is not None:
                with contextlib.suppress(Exception):
                    sel.unregister(entry[0])
            tcp_splice.close_sock(entry[0])

    def _prune(self, sel: selectors.BaseSelector, now: float) -> None:
        stale = [p for p, (_, ts) in self._peers.items() if now - ts >= _UDP_IDLE_TTL_S]
        for p in stale:
            self._drop_peer(sel, p)

    def close(self) -> None:
        """Ask `serve` to stop; the serving thread closes the wake pipe and sockets."""
        with self._state:
            self._closing = True
            serving = self._serving
        with contextlib.suppress(OSError):
            self._wake_w.send(b"\x01")
        if not serving:
            self._release()

    def _release(self) -> None:
        tcp_splice.close_sock(self._sock)
        self._sock = None
        for p in list(self._peers):
            self._drop_peer(None, p)
        tcp_splice.close_sock(self._wake_r)
        tcp_splice.close_sock(self._wake_w)

    def serve(self, stop: threading.Event) -> None:
        with self._state:
            if self._closing:
                return
            self._serving = True
        sock = None
        sel = None
        try:
            if not self._wait_sidecar_ip(stop):
                if not stop.is_set():
                    log(f"udp relay: {self.sidecar_ip} not present on eth0; continuing without bind")
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.listen_host, self.listen_port))
            sock.setblocking(False)
            self._sock = sock
            bound_port = sock.getsockname()[1]
            log(f"udp relay {self.listen_host}:{bound_port} -> {self.sidecar_ip}:{self.target_port}")
            sel = selectors.DefaultSelector()
            last_prune = time.monotonic()
            sel.register(sock, selectors.EVENT_READ, data=None)
            sel.register(self._wake_r, selectors.EVENT_READ, data="wake")
            rx_buf = bytearray(4096)
            rx_view = memoryview(rx_buf)
            while not stop.is_set():
                wait_s = 15.0 if self._peers else None
                try:
                    events = sel.select(timeout=wait_s)
                except (OSError, ValueError):
                    break
                now = time.monotonic()
                for key, _ in events:
                    if key.data == "wake":
                        return
                    if key.data is None:
                        for _ in range(32):
                            try:
                                n, peer = sock.recvfrom_into(rx_view)
                                payload = rx_view[:n]
                            except BlockingIOError:
                                break
                            except OSError:
                                break
                            entry = self._peers.get(peer)
                            if entry is None:
                                if len(self._peers) >= _UDP_MAX_PEERS:
                                    oldest = min(self._peers, key=lambda k: self._peers[k][1])
                                    self._drop_peer(sel, oldest)
                                us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                                with contextlib.suppress(OSError):
                                    us.bind((self.sidecar_ip, 0))
                                us.setblocking(False)
                                try:
                                    sel.register(us, selectors.EVENT_READ, data=peer)
                                except Exception:
                                    tcp_splice.close_sock(us)
                                    continue
                                self._peers[peer] = (us, now)
                            else:
                                us = entry[0]
                                self._peers[peer] = (us, now)
                            with contextlib.suppress(OSError):
                                us.sendto(payload, (self.sidecar_ip, self.target_port))
                    else:
                        owner = key.data
                        us = key.fileobj  # type: ignore[assignment]
                        for _ in range(32):
                            try:
                                n, _ = us.recvfrom_into(rx_view)
                                payload = rx_view[:n]
                            except BlockingIOError:
                                break
                            except OSError:
                                self._drop_peer(sel, owner)
                                break
                            if owner in self._peers:
                                self._peers[owner] = (us, now)
                                with contextlib.suppress(OSError):
                                    sock.sendto(payload, owner)
                if self._peers and (now - last_prune >= 15.0):
                    self._prune(sel, now)
                    last_prune = now
        finally:
            if sel is not None:
                with contextlib.suppress(Exception):
                    sel.close()
            tcp_splice.close_sock(sock)
            with self._state:
                self._serving = False
                self._closing = True
            self._release()


class CentralTcpSplice:
    """Bounded TCP splice on `0.0.0.0:18883` -> auto-negotiated live primary."""

    def __init__(
        self,
        resolve_endpoint,
        listen_port: int = 18883,
        listen_host: str = "0.0.0.0",
        max_clients: int = _MAX_SPLICE_CLIENTS,
    ):
        self._resolve = resolve_endpoint
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.max_clients = max_clients
        self._active = 0
        self._lock = threading.Lock()
        self._conns: set[socket.socket] = set()
        self._sock: socket.socket | None = None
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)
        self._state = threading.Lock()
        self._serving = False
        self._closing = False
        # Set once `listen_port` holds the bound port and the socket is listening.
        self.listening = threading.Event()

    def close(self) -> None:
        """Ask `serve` to stop; the serving thread closes the wake pipe and sockets."""
        with self._state:
            self._closing = True
            serving = self._serving
        with contextlib.suppress(OSError):
            self._wake_w.send(b"\x01")
        if not serving:
            self._release()

    def _release(self) -> None:
        tcp_splice.close_sock(self._sock)
        self._sock = None
        tcp_splice.close_sock(self._wake_r)
        tcp_splice.close_sock(self._wake_w)
        with self._lock:
            conns = list(self._conns)
            self._conns.clear()
        for c in conns:
            tcp_splice.close_sock(c)

    def _handle(self, client: socket.socket) -> None:
        upstream = None
        try:
            host, port = self._resolve()
            if not host:
                return
            upstream = socket.create_connection((host, port), timeout=5.0)
            client.settimeout(None)
            upstream.settimeout(None)
            with self._state:
                closing = self._closing
            if closing:
                return
            with self._lock:
                self._conns.add(client)
                self._conns.add(upstream)
            tcp_splice.splice(
                client,
                upstream,
                thread_name="central-splice-up",
                keepalive=True,
                nodelay=True,
                abort_on_eof=True,
                join_timeout=2.0,
                buf_size=16384,
                close_sockets=False,
            )
        except OSError:
            pass
        finally:
            with self._lock:
                self._conns.discard(client)
                if upstream is not None:
                    self._conns.discard(upstream)
            tcp_splice.close_sock(client)
            tcp_splice.close_sock(upstream)
            with self._lock:
                self._active = max(0, self._active - 1)

    def serve(self, stop: threading.Event) -> None:
        with self._state:
            if self._closing:
                return
            self._serving = True
        srv = None
        sel = None
        try:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind((self.listen_host, self.listen_port))
            srv.listen(min(32, max(4, self.max_clients)))
            srv.setblocking(False)
            self.listen_port = int(srv.getsockname()[1])
            self._sock = srv
            self.listening.set()
            log(f"central splice listening {self.listen_host}:{self.listen_port} -> auto-negotiated primary (max={self.max_clients})")
            sel = selectors.DefaultSelector()
            sel.register(srv, selectors.EVENT_READ, data="accept")
            sel.register(self._wake_r, selectors.EVENT_READ, data="wake")
            while not stop.is_set():
                try:
                    events = sel.select(timeout=None)
                except (OSError, ValueError):
                    break
                for key, _ in events:
                    if key.data == "wake":
                        return
                    try:
                        conn, _ = srv.accept()
                    except BlockingIOError:
                        continue
                    except OSError as exc:
                        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ECONNABORTED, errno.EINTR):
                            continue
                        if exc.errno in (errno.EMFILE, errno.ENFILE):
                            stop.wait(0.05)
                            continue
                        return
                    conn.setblocking(True)
                    with self._lock:
                        if self._active >= self.max_clients:
                            tcp_splice.close_sock(conn)
                            continue
                        self._active += 1
                    try:
                        threading.Thread(target=self._handle, args=(conn,), daemon=True, name="central-splice-conn").start()
                    except BaseException:
                        with self._lock:
                            self._active = max(0, self._active - 1)
                        tcp_splice.close_sock(conn)
                        raise
        finally:
            if sel is not None:
                with contextlib.suppress(Exception):
                    sel.close()
            tcp_splice.close_sock(srv)
            with self._state:
                self._serving = False
                self._closing = True
            self._release()


class _OrphanZombieReaper:
    """Reap orphaned grandchildren reparented to PID 1 without racing `Popen.poll()`.

    Only acts when running as PID 1 on Linux (`/proc` available). A zombie whose
    `PPid` is 1 must still be zombie across two consecutive checks before
    `waitpid(pid, WNOHANG)` is called, so direct `Popen` children handled by
    supervisor/pack loops are never touched while they are about to be reaped.
    """

    __slots__ = ("_seen",)

    def __init__(self) -> None:
        self._seen: set[int] = set()

    def sweep(self) -> int:
        if os.getpid() != 1 or not os.path.isdir("/proc"):
            return 0
        current: set[int] = set()
        try:
            entries = os.listdir("/proc")
        except OSError:
            return 0
        for name in entries:
            if not name.isdigit():
                continue
            pid = int(name)
            if pid <= 1:
                continue
            try:
                with open(f"/proc/{pid}/stat", "rb") as fh:
                    raw = fh.read(256)
            except OSError:
                continue
            rp = raw.rfind(b")")
            if rp < 0:
                continue
            fields = raw[rp + 2 :].split()
            if len(fields) >= 2 and fields[0] == b"Z" and fields[1] == b"1":
                current.add(pid)
        reaped = 0
        for pid in list(self._seen & current):
            reaped += self._reap_one(pid, current)
        self._seen = current
        return reaped

    @staticmethod
    def _reap_one(pid: int, current: set[int]) -> int:
        try:
            wpid, _ = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            current.discard(pid)
            return 0
        except OSError:
            return 0
        if wpid == pid:
            current.discard(pid)
            return 1
        return 0


def log_cap_for_stderr(environ, fd: int = 2) -> "StderrLogCap | None":
    """The cap for `$XIAOMIHUB_ROOT/data/log/apple-supervisor.log`, when stderr is that file.

    apple-container-init.sh starts PID 1 as `>>data/log/apple-supervisor.log 2>&1`
    with XIAOMIHUB_ROOT=/work. No other launch mode has stderr on that file, so
    no other mode is touched (and no new environment name is read).
    """
    root = (environ.get("XIAOMIHUB_ROOT") or "").strip()
    if not root:
        return None
    cap = StderrLogCap(os.path.join(root, "data", "log", "apple-supervisor.log"), cap=_LOG_CAP_BYTES, fd=fd)
    return cap if cap._is_path() else None


def ram_log_cap_for_stderr(fd: int = 1, paths=_RAM_LOG_PATHS) -> "StderrLogCap | None":
    """The cap for the tmpfs log file, when stdout (fd 1) is that file (see _RAM_LOG_PATHS).

    apple-container-init.sh starts PID 1 with stdout on the tmpfs file and stderr
    on data/log/apple-supervisor.log, so whatever happens before the RAM log is
    installed (an interpreter or import error) reaches disk. The file lives in
    RAM, so ~1 MiB + one `.1` (about 2 MiB) is the most it holds.
    """
    for path in paths:
        cap = StderrLogCap(path, fd=fd)
        if cap._is_path():
            return cap
    return None


_CRASH_FILE = None  # keeps the faulthandler file object alive


def install_ram_log(environ, fd: int = 1, paths=_RAM_LOG_PATHS):
    """Apple container: routine lines to the RAM file, important ones also to data/log.

    Returns (cap, uninstall); (None, None) in any other launch mode. Never
    raises. If the Tee cannot be installed, fd 2 stays on the disk log and every
    line reaches it as before. After a successful install, faulthandler keeps a
    dup of the disk file (a Python crash dump writes straight to a descriptor)
    and fd 2 is pointed at the RAM file, so the rest of what the process writes
    to stderr is routine too.
    """
    global _CRASH_FILE
    cap = ram_log_cap_for_stderr(fd, paths)
    if cap is None:
        return None, None
    try:
        import loglines

        root_dir = (environ.get("XIAOMIHUB_ROOT") or "").strip()
        disk_log = os.path.join(root_dir, "data", "log", "apple-supervisor.log") if root_dir else None
        _ring, _server, uninstall = loglines.install(disk_log, ring_maxlen=0)
    except Exception as exc:  # logging must never stop PID 1
        _write_line(sys.stderr, f"[supervisor] ram log not installed: {type(exc).__name__}: {exc}\n")
        return cap, None
    try:
        a, b = os.fstat(2), os.fstat(fd)
        if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino) and sys.stderr.crash_dumps_to_disk():
            _CRASH_FILE = sys.stderr
            os.dup2(fd, 2)
            cap.alias_fds = (2,)
    except Exception as exc:  # never raises: fd 2 stays on the disk log
        _write_line(sys.stderr, f"[supervisor] crash log not redirected: {type(exc).__name__}: {exc}\n")
    return cap, uninstall


class WorkerRegistry:
    """Track supervisor workers with state, ready signal, and bounded restart backoff."""

    _BASE_BACKOFF_S = 1.0
    _MAX_BACKOFF_S = 30.0

    def __init__(self, stop: threading.Event, failed: threading.Event) -> None:
        self._stop = stop
        self._failed = failed
        self._lock = threading.Lock()
        self._entries: dict[str, dict[str, object]] = {}
        self.threads: list[threading.Thread] = []

    def mark_degraded(self, name: str, reason: str) -> None:
        with self._lock:
            entry = self._entries.setdefault(
                name,
                {"state": "degraded", "fatal": False, "optional": True, "restarts": 0, "last_error": "", "ready": threading.Event()},
            )
            entry["state"] = "degraded"
            entry["last_error"] = reason[:200]
        log(f"worker {name} degraded: {reason[:200]}")

    def status_snapshot(self) -> dict[str, dict[str, object]]:
        with self._lock:
            return {
                name: {
                    "state": e["state"],
                    "fatal": e["fatal"],
                    "optional": e["optional"],
                    "restarts": e["restarts"],
                    "ready": bool(e["ready"].is_set()),  # type: ignore[union-attr]
                    "last_error": e["last_error"],
                }
                for name, e in self._entries.items()
            }

    def register(
        self,
        name: str,
        fn,
        *,
        fatal: bool = False,
        optional: bool = False,
        restart_max: int = 0,
        ready: threading.Event | None = None,
    ) -> threading.Thread:
        ready_ev = ready if ready is not None else threading.Event()
        with self._lock:
            self._entries[name] = {
                "state": "pending",
                "fatal": fatal,
                "optional": optional,
                "restarts": 0,
                "last_error": "",
                "ready": ready_ev,
            }

        def _runner() -> None:
            attempt = 0
            while not self._stop.is_set():
                with self._lock:
                    self._entries[name]["state"] = "running"
                err = ""
                try:
                    result = fn()
                    if isinstance(result, int) and result != 0:
                        err = f"returned exit code {result}"
                except SystemExit as exc:
                    if exc.code in (0, None):
                        with self._lock:
                            self._entries[name]["state"] = "stopped"
                        if not self._stop.is_set() and fatal:
                            self._mark_fatal(name, "exited unexpectedly with code 0")
                        elif not self._stop.is_set() and optional:
                            self.mark_degraded(name, "exited unexpectedly with code 0")
                        return
                    err = f"SystemExit({exc.code})"
                except Exception as exc:
                    err = f"{type(exc).__name__}: {exc}"
                if self._stop.is_set():
                    with self._lock:
                        self._entries[name]["state"] = "stopped"
                    return
                if not err:
                    with self._lock:
                        self._entries[name]["state"] = "stopped"
                    if fatal:
                        self._mark_fatal(name, "worker returned unexpectedly")
                    elif optional:
                        self.mark_degraded(name, "worker returned unexpectedly")
                    return
                log(f"{name} stopped unexpectedly ({err})")
                if not fatal and attempt < restart_max:
                    backoff = min(self._MAX_BACKOFF_S, self._BASE_BACKOFF_S * (2.0 ** attempt))
                    attempt += 1
                    with self._lock:
                        self._entries[name]["restarts"] = attempt
                        self._entries[name]["last_error"] = err[:200]
                        self._entries[name]["state"] = "restarting"
                    log(f"{name} restarting in {backoff:.1f}s (attempt {attempt}/{restart_max})")
                    if self._stop.wait(backoff):
                        with self._lock:
                            self._entries[name]["state"] = "stopped"
                        return
                    continue
                if fatal:
                    self._mark_fatal(name, err)
                else:
                    self.mark_degraded(name, err)
                return

        t = threading.Thread(target=_runner, name=name, daemon=True)
        self.threads.append(t)
        return t

    def _mark_fatal(self, name: str, reason: str) -> None:
        with self._lock:
            entry = self._entries[name]
            entry["state"] = "failed"
            entry["last_error"] = reason[:200]
        log(f"FATAL worker {name}: {reason[:200]}; terminating supervisor")
        self._failed.set()
        self._stop.set()


def _run_worker(
    fn,
    name: str,
    stop: threading.Event,
    *,
    fatal: bool = False,
    failed: threading.Event | None = None,
) -> None:
    try:
        fn()
    except SystemExit as exc:
        if exc.code in (0, None):
            return
        log(f"{name} exited with code {exc.code}")
        if fatal:
            if failed is not None:
                failed.set()
            stop.set()
    except Exception as exc:
        log(f"{name} failed: {type(exc).__name__}: {exc}")
        if fatal:
            if failed is not None:
                failed.set()
            stop.set()


def main(argv: list[str] | None = None, *, prog: str = "supervisor.py", usage_text: str = USAGE) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args:
        if len(args) == 1 and args[0] in _HELP_WORDS:
            _write_line(sys.stdout, usage_text + "\n")
            return 0
        _write_line(sys.stderr, f"{prog}: unexpected argument '{args[0]}'\n")
        _write_line(sys.stderr, usage_text + "\n")
        return 2

    # Apple container: stdout is a file in RAM. Routine lines stay there, the
    # important ones (roles, elections, lifecycle, errors, whole tracebacks) are
    # also appended to data/log/apple-supervisor.log, which stays PID 1's stderr
    # until the install. Installed before the imports below so that nothing
    # captures the plain stream first. Any other launch mode is left alone.
    ram_cap, uninstall_log = install_ram_log(os.environ)
    if uninstall_log is not None:
        # atexit, not the finally below: an exception escaping main() must still
        # find the Tee's excepthook (it runs before atexit), or its traceback
        # lands only in the RAM file, which dies with the container.
        atexit.register(uninstall_log)

    os.environ.setdefault("LUCI_BIND", "127.0.0.1")
    os.environ.setdefault("XH_TBUS_BIND", "0.0.0.0")
    os.environ.setdefault("XH_TBUS_PORT", "784")

    import hubconf
    import lanplane
    import luci_shim
    import ot.run as ot_run

    linux_host_mode = safeio.env_flag("XH_LINUX_HOST_MODE")

    stop: threading.Event = wake_loop.WakeableEvent()
    failed = threading.Event()

    def _on_sig(_signum, _frame) -> None:
        stop.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(ValueError):
            signal.signal(sig, _on_sig)

    def _close_if_loaded(mod_name: str) -> None:
        mod = sys.modules.get(mod_name)
        close_fn = getattr(mod, "close", None) if mod is not None else None
        if callable(close_fn):
            close_fn()

    closers: list = [
        luci_shim.close,
        lambda: _close_if_loaded("ha_mqtt"),
        lambda: _close_if_loaded("unihome_link"),
    ]
    registry = WorkerRegistry(stop, failed)
    threads = registry.threads
    miio_proc_box: list = [None]
    mesh_server = None

    raw_geek = (os.environ.get("XH_GEEK_NGINX_PORT") or "").strip()
    if not raw_geek:
        raw_geek = str(hubconf.get("local.geek_ui_port", "18086") or "18086").strip()
    geek_port = int(raw_geek) if raw_geek.isascii() and raw_geek.isdigit() and 0 <= int(raw_geek) <= 65535 else 18086

    # Apple container: trim bounded tmpfs/disk logs at start and rotate from MainThread.
    reaper = _OrphanZombieReaper() if os.getpid() == 1 else None
    log_caps: list[StderrLogCap] = []
    for log_cap in (ram_cap, log_cap_for_stderr(os.environ)):
        if log_cap is None:
            continue
        try:
            log_cap.trim_at_start()
        except OSError as exc:
            log(f"log cap: cannot trim {log_cap.path}: {exc}")
        log_caps.append(log_cap)

    try:
        # 1. OT plane (real aarch64 miio_client + helper + spec responder, or mock_ot)
        if ot_run.vendor_ot_wanted():
            import ble_config
            import helper_client

            closers.append(helper_client.close)
            if not ble_config.load_config().get("offline_mode"):
                miio_proc_box[0] = ot_run._start_miio_client()
            else:
                miio_proc_box[0] = None
                log("offline_mode enabled; keeping miio_client stopped")
            registry.register(
                "miio_client",
                lambda: ot_run.supervise_miio_client(miio_proc_box, stop),
                optional=True,
                restart_max=3,
            )
            registry.register("helper_client", helper_client.main, fatal=True)
            if ot_run._spec_responder_wanted():
                import miio_spec_responder

                closers.append(miio_spec_responder.close)
                registry.register("miio_spec_responder", miio_spec_responder.main, optional=True, restart_max=3)
            log("ot plane started (vendor miio_client + helper + spec_responder)")
        else:
            import mock_ot

            closers.append(mock_ot.close)
            registry.register("mock_ot", mock_ot.main, fatal=True)
            log("ot plane started (mock_ot)")

        # Only start standalone :18765 central_link when native Geek UI (:18086) is disabled.
        if geek_port <= 0:
            import central_link

            closers.append(central_link.close)
            registry.register("central_link", central_link.main, optional=True, restart_max=3)
        # 2. LuCI shim (127.0.0.1:18088 by default)
        registry.register("luci_shim", lambda: luci_shim.main([]), fatal=True)

        # 3. WHC Mesh RE plane (tbus :784 + MQTT WHC :8883 + tbus_apinfo)
        if lanplane.open_gate("cab_meshd_join"):
            from mesh import mqtt_whc, tbus_apinfo
            from mesh.tbus_netapi import NetapiServer, load_identity

            try:
                mesh_ident = load_identity()
                mesh_server = NetapiServer(identity=mesh_ident)
                registry.register(
                    "tbus-netapi",
                    lambda: mesh_server.serve_forever(stop),
                    optional=True,
                    restart_max=3,
                )
                mqtt_creds = mqtt_whc.load_creds()
                if mqtt_creds is None:
                    registry.mark_degraded(
                        "mqtt-whc",
                        f"missing creds ({mqtt_whc.CRED_ENV_USER}/{mqtt_whc.CRED_ENV_SECRET})",
                    )
                else:
                    registry.register(
                        "mqtt-whc",
                        lambda: mqtt_whc.serve_in_thread(stop, mqtt_creds),
                        optional=True,
                        restart_max=3,
                    )
                registry.register(
                    "tbus-apinfo",
                    lambda: tbus_apinfo.run_loop(stop, mesh_ident),
                    optional=True,
                    restart_max=3,
                )
                log(f"mesh RE plane started (tbus {mesh_server.bind_host}:{mesh_server.port} + mqtt_whc)")
            except Exception as exc:
                registry.mark_degraded("mesh-re", f"{type(exc).__name__}: {exc}")

        # 4. Central hub plane: full official central_software_pack (Secondary sync + Primary failover)
        #    when vendor rootfs is available, else lightweight passive mTLS backup client.
        if linux_host_mode and lanplane.enabled():
            import linux_mdns

            registry.register(
                "linux_mdns",
                lambda: linux_mdns.serve_forever(stop),
                optional=True,
                restart_max=3,
            )
            log("linux_mdns started (in-process mDNS auto-negotiator)")

        import ble_config as _ble_cfg

        _bcfg = _ble_cfg.load_config()
        _off_pri = bool(_bcfg.get("offline_mode") and _bcfg.get("offline_standalone_primary"))
        pack_active = False
        if ot_run.vendor_ot_wanted() or _off_pri:
            import central_pack_runtime

            pack_active = central_pack_runtime.is_available(allow_offline_primary=_off_pri)
        if not safeio.env_flag("XH_NATIVE_OTA_HANDLER") and not pack_active:
            import centralctl_peer

            closers.append(centralctl_peer.close)
            registry.register("centralctl_peer", centralctl_peer.main, optional=True, restart_max=3)
        if pack_active:
            if not central_pack_runtime.native_central_available():
                import dnssd_bridge  # only chroot central_service needs it

                closers.append(dnssd_bridge.close)
                registry.register(
                    "dnssd_bridge",
                    lambda: dnssd_bridge.serve_forever(stop),
                    optional=True,
                    restart_max=3,
                )
            registry.register(
                "central_pack_runtime",
                lambda: central_pack_runtime.serve_forever(stop),
                optional=True,
                restart_max=3,
            )
            log("central_pack_runtime started (official fileSync + hotDataSync + Primary failover)")
        elif lanplane.open_gate("allow_secondary") and not lanplane.open_gate("allow_primary") and not lanplane.flag("mosquitto_18883"):
            import central_secondary

            registry.register(
                "central_secondary",
                lambda: central_secondary.serve_forever(stop),
                optional=True,
                restart_max=3,
            )
            log("central_secondary started (mTLS backup client)")

        want_splice = safeio.env_flag("XH_ENABLE_MQTT_SPLICE", default=not pack_active)
        raw_mqtt_port = str(hubconf.get("local.mqtt_lan_port", "18883") or "18883").strip()
        mqtt_port = int(raw_mqtt_port) if raw_mqtt_port.isascii() and raw_mqtt_port.isdigit() else 18883
        if want_splice and not lanplane.flag("mosquitto_18883") and 1 <= mqtt_port <= 65535:
            import central_secondary

            splice = CentralTcpSplice(central_secondary.resolve_primary_endpoint, listen_port=mqtt_port)
            closers.append(splice.close)
            registry.register(
                "central-splice",
                lambda: splice.serve(stop),
                optional=True,
                restart_max=3,
                ready=splice.listening,
            )

        # 5. LAN miIO UDP (:54321)
        sidecar_ip = (
            os.environ.get("SIDECAR_LAN_IP")
            or hubconf.get("local.host", "")
            or "127.0.0.1"
        ).strip()
        if lanplane.open_gate("miio_udp_54321"):
            if linux_host_mode:
                if not ot_run.vendor_ot_wanted():
                    import miio_lan

                    closers.append(miio_lan.close)
                    registry.register("miio_lan", miio_lan.main, optional=True, restart_max=3)
                    log("miio_lan started (host-network UDP :54321 fallback)")
            else:
                relay = UdpLanRelay(sidecar_ip, _UDP_LISTEN_PORT, _UDP_TARGET_PORT)
                closers.append(relay.close)
                registry.register(
                    "udp-relay",
                    lambda: relay.serve(stop),
                    optional=True,
                    restart_max=3,
                )

        # 6. In-container OTA rootfs swap target (polled on MainThread, lazy-imports tarfile/ota on request)
        want_ota = safeio.env_flag("XH_OTA_APPLY", default=True)
        ota_target = None
        if linux_host_mode and want_ota:
            data_dir = Path((os.environ.get("XH_DATA_DIR") or "/data").strip() or "/data")
            rootfs_dir = Path((os.environ.get("XH_MIOT_ROOTFS") or str(data_dir / "miot_rootfs")).strip())
            ext_raw = (os.environ.get("EXTERNAL_DIR") or "").strip()
            ext_dir = Path(ext_raw) if ext_raw else (data_dir / "external")
            ota_target = (data_dir, rootfs_dir, ext_dir, ext_dir / "ota-apply.request")

        # 7. Native Geek UI + /centrallinkws/ HTTP server (zero nginx process)
        if geek_port > 0:
            import geek_ui

            closers.append(geek_ui.close)
            registry.register(
                "geek_ui",
                lambda: geek_ui.serve_forever(port=geek_port, stop=stop),
                optional=True,
                restart_max=3,
            )

        # 8. MiBeacon BLE broadcast gateway + experimental Mesh 2.0 GATT Proxy
        ble_offline = safeio.is_offline_env("XH_BLE_GATEWAY_OFFLINE")
        if not ble_offline:
            import ble_gateway

            closers.append(ble_gateway.close)
            registry.register(
                "ble_gateway",
                lambda: ble_gateway.serve_forever(shutdown=stop),
                optional=True,
                restart_max=3,
            )
            log("ble_gateway watcher started (enabled/mesh_enabled governed by ble-gateway.json or hub.yaml)")
            if linux_host_mode:
                def _serve_ble_scanner_lazy() -> int:
                    while not stop.is_set():
                        cur = _ble_cfg.load_config()
                        if cur.get("enabled") or cur.get("mesh_enabled"):
                            import ble_scanner

                            return ble_scanner.serve_forever(stop)
                        stop.wait(5.0)
                    return 0

                registry.register(
                    "ble_scanner",
                    _serve_ble_scanner_lazy,
                    optional=True,
                    restart_max=3,
                )

        with contextlib.suppress(ValueError, AttributeError):
            gc.set_threshold(2000, 12, 12)
        # Collect and freeze startup singletons before worker threads begin mutating objects.
        gc.collect()
        if hasattr(gc, "freeze"):
            gc.freeze()
        for t in threads:
            t.start()

        if reaper is None and not log_caps and ota_target is None:
            # Block with zero polling wakeups until SIGTERM/SIGINT or fatal worker exit.
            stop.wait()
        else:
            wake_r = wake_w = sel = None
            prev_sigchld = None
            sigchld_hooked = False
            unbind_wake = lambda: None
            try:
                if reaper is not None and hasattr(signal, "SIGCHLD") and hasattr(stop, "add_wake"):
                    wake_r, wake_w = socket.socketpair()
                    wake_r.setblocking(False)
                    wake_w.setblocking(False)

                    def _poke(*_args) -> None:
                        with contextlib.suppress(OSError):
                            wake_w.send(b"\x01")

                    stop.add_wake(_poke)
                    unbind_wake = lambda: stop.remove_wake(_poke)
                    with contextlib.suppress(ValueError, OSError):
                        prev_sigchld = signal.signal(signal.SIGCHLD, _poke)
                        sigchld_hooked = True
                    sel = selectors.DefaultSelector()
                    sel.register(wake_r, selectors.EVENT_READ)

                now = time.monotonic()
                next_log = now + _LOG_CAP_CHECK_S
                next_reap = now + 15.0
                next_ota = now
                next_gc = now + 60.0
                gc_warmed = False
                while not stop.is_set():
                    now = time.monotonic()
                    if reaper is not None and (sigchld_hooked or now >= next_reap):
                        reaper.sweep()
                        next_reap = now + 15.0
                    if log_caps and now >= next_log:
                        for log_cap in log_caps:
                            log_cap.rotate_if_needed()
                        next_log = now + _LOG_CAP_CHECK_S
                    if ota_target is not None and now >= next_ota:
                        data_dir, rootfs_dir, ext_dir, ota_req = ota_target
                        if ota_req.exists() or ota_req.is_symlink():
                            import linux_ota_apply

                            linux_ota_apply.watch_forever(stop, data_dir, rootfs_dir, ext_dir)
                            break
                        next_ota = now + 15.0
                    if now >= next_gc:
                        if not gc_warmed:
                            gc_warmed = True
                            gc.collect()
                        elif gc.get_count()[1] >= 4:
                            gc.collect()
                        next_gc = now + 300.0

                    deadlines: list[float] = []
                    if log_caps:
                        deadlines.append(next_log)
                    if reaper is not None:
                        deadlines.append(next_reap)
                    if ota_target is not None:
                        deadlines.append(next_ota)
                    wait_s = max(0.05, min(deadlines) - time.monotonic())
                    if sel is not None and wake_r is not None:
                        if sel.select(timeout=wait_s):
                            with contextlib.suppress(BlockingIOError, OSError):
                                while wake_r.recv(1024):
                                    pass
                    else:
                        stop.wait(wait_s)
            finally:
                if sigchld_hooked and prev_sigchld is not None:
                    with contextlib.suppress(ValueError, OSError):
                        signal.signal(signal.SIGCHLD, prev_sigchld)
                unbind_wake()
                if sel is not None:
                    with contextlib.suppress(OSError, KeyError):
                        sel.close()
                for s in (wake_r, wake_w):
                    if s is not None:
                        with contextlib.suppress(OSError):
                            s.close()
    except KeyboardInterrupt:
        stop.set()
    finally:
        stop.set()
        ot_run._stop_proc(miio_proc_box[0])
        for fn in closers:
            with contextlib.suppress(Exception):
                fn()
        if mesh_server is not None:
            with contextlib.suppress(Exception):
                mesh_server.close()
        join_deadline = time.monotonic() + 4.0
        for t in threads:
            if t.ident is not None:  # a start-up failure leaves some never started
                rem = join_deadline - time.monotonic()
                if rem <= 0.0:
                    break
                t.join(timeout=rem)
        ot_run._stop_proc(miio_proc_box[0])
        log("stopped")
    return 1 if failed.is_set() else 0


if __name__ == "__main__":
    raise SystemExit(main())
