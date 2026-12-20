#!/usr/bin/env python3
"""Native Python MIPS services consolidating `centralCtl`, `othook`, `fileSync`, `ot`, and `baseGw`.

Runs modular handler classes over a shared `MipsBusClient` MQTT/MIPS connection
(optionally shared with `MipsHttpService`) so PID 1 hosts all 6 MIPS services
without spawning per-daemon `qemu-arm` processes or extra MQTT connections.
"""
from __future__ import annotations

import concurrent.futures
import contextlib
import json
import os
import posixpath
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path, PurePosixPath
from typing import Callable

ROOT = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or Path(__file__).resolve().parents[2])
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from loglimit import RateLimitedLog, flush_all, write_line
from net import tcp_splice
import safeio
from wire import mips as mips_wire

import centralctl_peer
from ot.mips.bus import MipsBusClient

SERVICE_NAME = "mipsGlue"
CENTRALCTL_VERSION = "v0.0.5"
OTHOOK_VERSION = "0.0.8"
FILESYNC_VERSION = "v0.0.10"
OT_VERSION = "v0.0.9"
BASEGW_VERSION = "v0.2.4"

_MQTT_KEEPALIVE_S = 60
_DEFAULT_PORT = 8884
_DEFAULT_OT_PORT = 54322
_DEFAULT_STUNNEL_PORT = 18873
_MAX_HOOK_THREADS = 4
_HOOK_TIMEOUT_S = 30.0
_OTA_HOOK_TIMEOUT_S = 300.0
_ERR_INVALID = -1
_ERR_UNAUTHORIZED = -10005
_ERR_BUSY = -32000
_ERR_UNAVAILABLE = -32001
_ERR_TIMEOUT = -32002
_OT_MAX_BUF = 262144
_OT_MAX_PENDING = 512
_OT_REQ_TTL_S = 30.0
_CFG_READ_LIMIT = 65536
_STATE_READ_LIMIT = 16384

_FILESYNC_TOPICS: tuple[str, ...] = (
    "local/fileSync/getServiceReady",
    "local/fileSync/getServiceStatus",
    "local/fileSync/getDevicePSK",
)

_CONTROL_OR_UI_TOPICS = frozenset({
    "local/centralCtl/setUIState",
    "local/centralCtl/doReboot",
    "local/centralCtl/doReconfig",
    "local/centralCtl/doRestore",
})

_PERSIST_PROP_KEYS: tuple[tuple[str, str], ...] = (
    ("did", "persist.ot.did"),
    ("uid", "persist.ot.miio_uid"),
    ("homeid", "persist.ot.homeid"),
    ("homeName", "persist.basegw.homeinfo.name"),
    ("homeAddress", "persist.basegw.homeinfo.address"),
    ("homeLongitude", "persist.basegw.homeinfo.longitude"),
    ("homeLatitude", "persist.basegw.homeinfo.latitude"),
)


def log(msg: str) -> None:
    write_line(sys.stderr, f"[mips-glue] {msg}\n")


_log_limited = RateLimitedLog(log, burst=5, window=60.0)


def _get_ota_lock() -> threading.Lock:
    """Return shared OTA serialization lock without eager `miio_spec_responder` import."""
    try:
        import miio_spec_responder as mod
    except ImportError:
        try:
            from ot import miio_spec_responder as mod
        except ImportError:
            mod = None
    lock = getattr(mod, "_OTA_LOCK", None) if mod is not None else None
    if lock is not None and hasattr(lock, "acquire") and hasattr(lock, "release"):
        return lock
    return _FALLBACK_OTA_LOCK


_FALLBACK_OTA_LOCK = threading.Lock()


class CentralCtlHandler:
    """Native `centralCtl` (`v0.0.5`) handling `update` -> `ota-apply.request`."""

    def __init__(
        self,
        bus: MipsBusClient,
        data_dir: Path,
        *,
        auth_check: Callable[[str, mips_wire.MipsMessage], bool] | None = None,
    ) -> None:
        self.bus = bus
        self.data_dir = data_dir
        self._auth_check = auth_check

    def attach(self) -> None:
        for topic in (
            "local/centralCtl/getServiceReady",
            "local/centralCtl/getServiceStatus",
            "local/centralCtl/update",
            *_CONTROL_OR_UI_TOPICS,
        ):
            self.bus.register_topic(topic, self.handle)
        self.bus.register_on_connect(self._on_connect)

    def _on_connect(self, _conn_stop: threading.Event) -> None:
        self.bus.publish_mips("local/centralCtl/serviceReady", "{}")
        self.bus.publish_mips("local/centralCtl/serviceStatusChange", '{"resourceSynced":true}')

    def handle(self, topic: str, msg: mips_wire.MipsMessage) -> None:
        if topic == "local/centralCtl/getServiceReady":
            self.bus.reply(msg, '{"result":true}')
            return
        if topic == "local/centralCtl/getServiceStatus":
            self.bus.reply(msg, f'{{"version":"{CENTRALCTL_VERSION}","resourceSynced":true}}')
            return
        if topic in _CONTROL_OR_UI_TOPICS:
            action = topic.rsplit("/", 1)[-1]
            _log_limited(f"ignoring {action} without wiping or rebooting")
            self.bus.reply(msg, '{"result":{}}')
            return
        if topic != "local/centralCtl/update":
            return
        if self._auth_check is not None and not self._auth_check(topic, msg):
            _log_limited("centralCtl update denied by ACL")
            self.bus.reply_error(msg, _ERR_UNAUTHORIZED, "Unauthorized")
            return

        try:
            obj = json.loads(msg.payload.decode("utf-8", "replace"))
        except Exception:
            self.bus.reply_error(msg, _ERR_INVALID, "Invalid package")
            return
        package = obj.get("package") if isinstance(obj, dict) else None
        if not isinstance(package, str) or not package.strip() or "\x00" in package:
            self.bus.reply_error(msg, _ERR_INVALID, "Invalid package")
            return
        pkg_clean = package.strip()
        try:
            dest = centralctl_peer.write_request(pkg_clean, dest=self.data_dir / "external" / "ota-apply.request")
        except OSError as exc:
            _log_limited(f"cannot write ota request: {exc}")
            self.bus.reply_error(msg, _ERR_INVALID, "Invalid package")
            return
        log(f"centralCtl update queued {dest.name} package={pkg_clean}")
        self.bus.reply(msg, '{"leftTime":2000}')


class OtHookHandler:
    """Native `othook` (`0.0.8`) dispatching `/etc/othook_config.json` script hooks."""

    def __init__(
        self,
        bus: MipsBusClient,
        rootfs: Path,
        chroot_env: dict[str, str],
        hook_runner: Callable[[str, list[str], float], int] | None = None,
        *,
        auth_check: Callable[[str, mips_wire.MipsMessage], bool] | None = None,
    ) -> None:
        self.bus = bus
        self.rootfs = rootfs
        self._hook_env = chroot_env
        self._hook_runner = hook_runner
        self._auth_check = auth_check
        self._lock = threading.Lock()
        self._config_sig: tuple[int, int] | None = None
        self._message_hooks: dict[str, str] = {}
        self._online_hooks: list[tuple[str, bool]] = []
        self._online_once_done: set[str] = set()
        self._hook_sem = threading.BoundedSemaphore(_MAX_HOOK_THREADS)
        self._executor: concurrent.futures.ThreadPoolExecutor | None = None
        self._stop_evt: threading.Event | None = None

    def attach(self, stop_evt: threading.Event) -> None:
        self._stop_evt = stop_evt
        self.bus.register_topic("local/othook/getServiceReady", self.handle)
        self.bus.register_topic("local/othook/getServiceStatus", self.handle)
        self.bus.register_prefix("local/ot/rpcDown/", self.handle, subscribe_filter="local/ot/rpcDown/#")
        self.bus.register_on_connect(self._on_connect)

    def shutdown(self) -> None:
        if self._executor is not None:
            self._executor.shutdown(wait=False)
            self._executor = None

    def _on_connect(self, _conn_stop: threading.Event) -> None:
        self.bus.publish_mips("local/othook/serviceReady", "{}")
        self.bus.publish_mips("local/othook/serviceStatusChange", '{"resourceSynced":true}')

    def _reload_config_if_needed(self) -> tuple[dict[str, str], list[tuple[str, bool]]]:
        cfg_path = self.rootfs / "etc" / "othook_config.json"
        try:
            st = cfg_path.stat()
            sig = (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            with self._lock:
                return dict(self._message_hooks), list(self._online_hooks)

        with self._lock:
            if self._config_sig == sig:
                return dict(self._message_hooks), list(self._online_hooks)

        raw = safeio.read_bytes_capped(cfg_path, _CFG_READ_LIMIT)
        if raw is None:
            with self._lock:
                return dict(self._message_hooks), list(self._online_hooks)

        msg_hooks: dict[str, str] = {}
        online_hooks: list[tuple[str, bool]] = []
        try:
            data = json.loads(raw.decode("utf-8", "replace"))
        except Exception as exc:
            _log_limited(f"failed reading {cfg_path}: {exc!r}")
            with self._lock:
                return dict(self._message_hooks), list(self._online_hooks)

        if isinstance(data, dict):
            raw_msg = data.get("message_hooks")
            if isinstance(raw_msg, list):
                for item in raw_msg:
                    if not isinstance(item, dict):
                        continue
                    method = item.get("method")
                    cmd = item.get("cmd")
                    if isinstance(method, str) and method and isinstance(cmd, str) and cmd:
                        msg_hooks[method] = cmd
            raw_on = data.get("online_hooks")
            if isinstance(raw_on, list):
                for item in raw_on:
                    if not isinstance(item, dict):
                        continue
                    cmd = item.get("cmd")
                    if isinstance(cmd, str) and cmd:
                        online_hooks.append((cmd, bool(item.get("only_once", False))))

        with self._lock:
            self._config_sig = sig
            self._message_hooks = msg_hooks
            self._online_hooks = online_hooks
        return msg_hooks, online_hooks

    def resolve_cmd(self, cmd: str) -> str | None:
        if not isinstance(cmd, str):
            return None
        raw = cmd.strip()
        if not raw or "\x00" in raw or ("/" in raw[1:] and not raw.startswith("/")):
            return None
        if raw.startswith("-") or "\\" in raw:
            return None
        posix = PurePosixPath(raw)
        if ".." in posix.parts:
            return None
        in_rootfs = posixpath.normpath(raw if raw.startswith("/") else f"/usr/bin/{raw}")
        if not in_rootfs.startswith("/") or in_rootfs == "/" or ".." in PurePosixPath(in_rootfs).parts:
            return None
        try:
            rootfs_real = self.rootfs.resolve()
            target = (self.rootfs / in_rootfs.lstrip("/")).resolve()
            if not target.is_relative_to(rootfs_real):
                return None
        except OSError:
            return None
        if self._hook_runner is None and not target.is_file():
            return None
        return in_rootfs

    def _spawn(self, in_rootfs_cmd: str, args: list[str], *, is_ota: bool = False) -> None:
        if not self._hook_sem.acquire(blocking=False):
            _log_limited(f"hook concurrency limit ({_MAX_HOOK_THREADS}) reached; dropping {in_rootfs_cmd}")
            return
        try:
            ex = self._executor
            if ex is None:
                ex = concurrent.futures.ThreadPoolExecutor(
                    max_workers=_MAX_HOOK_THREADS,
                    thread_name_prefix="xh-mips-hook",
                )
                self._executor = ex
            ex.submit(self.run_worker, in_rootfs_cmd, args, is_ota)
        except RuntimeError:
            self._hook_sem.release()

    def run_worker(self, in_rootfs_cmd: str, args: list[str], is_ota: bool) -> None:
        ota_lock: threading.Lock | None = None
        timeout_s = _OTA_HOOK_TIMEOUT_S if is_ota else _HOOK_TIMEOUT_S
        try:
            if is_ota:
                lock = _get_ota_lock()
                if not lock.acquire(blocking=False):
                    _log_limited(f"OTA already in progress; skipping {in_rootfs_cmd}")
                    return
                ota_lock = lock
            if self._hook_runner is not None:
                self._hook_runner(in_rootfs_cmd, list(args), timeout_s)
                return
            proc = subprocess.Popen(
                ["chroot", str(self.rootfs), in_rootfs_cmd, *args],
                env=self._hook_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            deadline = time.monotonic() + timeout_s
            stop_evt = self._stop_evt
            while proc.poll() is None:
                if (stop_evt is not None and stop_evt.is_set()) or time.monotonic() >= deadline:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        with contextlib.suppress(subprocess.TimeoutExpired):
                            proc.wait(timeout=1.0)
                    return
                time.sleep(0.1)
        except Exception as exc:
            _log_limited(f"hook {in_rootfs_cmd} failed: {exc!r}")
        finally:
            if ota_lock is not None:
                ota_lock.release()
            self._hook_sem.release()

    def handle(self, topic: str, msg: mips_wire.MipsMessage) -> None:
        if topic == "local/othook/getServiceReady":
            self.bus.reply(msg, '{"result":true}')
            return
        if topic == "local/othook/getServiceStatus":
            self.bus.reply(msg, f'{{"version":"{OTHOOK_VERSION}","resourceSynced":true}}')
            return
        if not topic.startswith("local/ot/rpcDown/"):
            return
        if self._auth_check is not None and not self._auth_check(topic, msg):
            _log_limited(f"othook denied by ACL topic={topic!r}")
            return

        method = topic[len("local/ot/rpcDown/"):]
        msg_hooks, online_hooks = self._reload_config_if_needed()
        if method == "local.status":
            is_online = False
            try:
                obj = json.loads(msg.payload.decode("utf-8", "replace"))
                params = obj.get("params") if isinstance(obj, dict) else None
                is_online = params == "cloud_connected" or (
                    isinstance(params, list) and "cloud_connected" in params
                )
            except Exception:
                is_online = b"cloud_connected" in msg.payload
            if is_online:
                for cmd, only_once in online_hooks:
                    if only_once:
                        with self._lock:
                            if cmd in self._online_once_done:
                                continue
                            self._online_once_done.add(cmd)
                    resolved = self.resolve_cmd(cmd)
                    if resolved is None:
                        _log_limited(f"rejected unsafe online hook cmd={cmd!r}")
                        continue
                    self._spawn(resolved, [], is_ota=False)
            return

        cmd = msg_hooks.get(method)
        if not cmd:
            return
        resolved = self.resolve_cmd(cmd)
        if resolved is None:
            _log_limited(f"rejected unsafe message hook method={method!r} cmd={cmd!r}")
            return
        payload_text = msg.payload.decode("utf-8", "replace")
        reply_topic = msg.reply_topic or ""
        is_ota = method == "miIO.ota_central" or posixpath.basename(resolved) == "miio_ota.sh"
        self._spawn(resolved, [payload_text, str(msg.msg_id), reply_topic], is_ota=is_ota)


class FileSyncSecondaryHandler:
    """Native `fileSync` secondary (`v0.0.10`) with clean handoff on `primary` failover."""

    def __init__(
        self,
        bus: MipsBusClient,
        rootfs: Path,
        *,
        auth_check: Callable[[str, mips_wire.MipsMessage], bool] | None = None,
    ) -> None:
        self.bus = bus
        self.rootfs = rootfs
        self._auth_check = auth_check
        self._lock = threading.Lock()
        self._enabled = False
        self._did = ""
        self._port = _DEFAULT_STUNNEL_PORT

    def attach(self) -> None:
        for topic in _FILESYNC_TOPICS:
            self.bus.register_topic(topic, self.handle, subscribe=False)
        self.bus.register_on_connect(self._on_connect)

    def _on_connect(self, _conn_stop: threading.Event) -> None:
        with self._lock:
            enabled = self._enabled
            did = self._did
            port = self._port
        if enabled:
            self._publish_ready(did, port)

    def _read_psk(self) -> tuple[str, str] | None:
        raw_bytes = safeio.read_bytes_capped(self.rootfs / "tmp" / "stunnel" / "PSK" / "serverpsk.txt", 4096)
        if not raw_bytes:
            return None
        for line in raw_bytes.decode("utf-8", "replace").splitlines():
            entry = line.strip()
            if ":" not in entry:
                continue
            file_did, psk = entry.split(":", 1)
            file_did = file_did.strip()
            psk = psk.strip()
            if psk:
                return file_did, psk
        return None

    def _publish_ready(self, did: str, port: int) -> None:
        self.bus.publish_mips("local/fileSync/serviceReady", "{}")
        self.bus.publish_mips("local/fileSync/serviceStatusChange", '{"resourceSynced":true}')
        psk_info = self._read_psk()
        if psk_info is None:
            return
        file_did, psk = psk_info
        eff_did = did or file_did
        if not eff_did:
            return
        body = json.dumps({"did": eff_did, "psk": psk, "port": port}, separators=(",", ":"))
        self.bus.publish_mips("master/fileSync/slaveReady", body)
        log(f"fileSync secondary ready (did={eff_did}, port={port})")

    def set_enabled(self, enabled: bool, *, did: str = "", port: int = _DEFAULT_STUNNEL_PORT) -> None:
        with self._lock:
            self._enabled = bool(enabled)
            if did:
                self._did = did
            self._port = int(port)
            eff_did = self._did
            eff_port = self._port
        if enabled:
            if self.bus.subscribe_dynamic(_FILESYNC_TOPICS) and self.bus.is_connected():
                self._publish_ready(eff_did, eff_port)
        else:
            if self.bus.unsubscribe_dynamic(_FILESYNC_TOPICS) and self.bus.is_connected():
                log("fileSync secondary unsubscribed for role transition")

    def handle(self, topic: str, msg: mips_wire.MipsMessage) -> None:
        with self._lock:
            enabled = self._enabled
            port = self._port
        if not enabled:
            return
        if topic == "local/fileSync/getServiceReady":
            self.bus.reply(msg, '{"result":true}')
            return
        if topic == "local/fileSync/getServiceStatus":
            self.bus.reply(msg, f'{{"version":"{FILESYNC_VERSION}","resourceSynced":true}}')
            return
        if topic == "local/fileSync/getDevicePSK":
            if self._auth_check is not None and not self._auth_check(topic, msg):
                _log_limited("fileSync getDevicePSK denied by ACL")
                self.bus.reply_error(msg, _ERR_UNAUTHORIZED, "Unauthorized")
                return
            psk_info = self._read_psk()
            if psk_info is None:
                self.bus.reply_error(msg, _ERR_INVALID, "Can not get psk")
                return
            _, psk = psk_info
            self.bus.reply(msg, json.dumps({"psk": psk, "port": port}, separators=(",", ":")))


class OtBridgeHandler:
    """Native `ot_service` (`v0.0.9`) bridging `miio_client:54322` onto MIPS."""

    def __init__(self, bus: MipsBusClient, ot_endpoint: tuple[str, int] | None) -> None:
        self.bus = bus
        self.ot_endpoint = ot_endpoint
        self._lock = threading.Lock()
        self._ot_sock: socket.socket | None = None
        self._rx_buf = b""
        self._next_ot_id = (int.from_bytes(os.urandom(4), "little") & 0x7FFFFFFF) or 1
        self._pending: dict[int, tuple[object, bool, int, str, float]] = {}
        self._next_retry_mono = 0.0
        self._retry_s = 1.0

    def attach(self) -> None:
        for topic in (
            "local/ot/getServiceReady",
            "local/ot/getServiceStatus",
            "local/ot/rpcReq",
            "local/ot/rpcResponse",
        ):
            self.bus.register_topic(topic, self.handle)
        self.bus.register_on_connect(self._on_connect)
        if self.ot_endpoint is not None:
            self.bus.register_extra_fd(self._extra_fd)
            self.bus.register_periodic(self._periodic_wait_s, self._periodic_tick)

    def _reply_error(
        self,
        orig_id: object,
        has_orig_id: bool,
        orig_mid: int,
        reply_topic: str,
        code: int,
        message: str,
    ) -> None:
        if not reply_topic:
            return
        err_obj: dict[str, object] = {"error": {"code": code, "message": message}}
        if has_orig_id:
            err_obj["id"] = orig_id
        body = json.dumps(err_obj, separators=(",", ":"), ensure_ascii=False)
        self.bus.publish_mips(reply_topic, body, msg_id=orig_mid, version="local")

    def close(self) -> None:
        with self._lock:
            sock = self._ot_sock
            self._ot_sock = None
            self._rx_buf = b""
            pending = list(self._pending.values())
            self._pending.clear()
        tcp_splice.close_sock(sock)
        for orig_id, has_orig_id, orig_mid, reply_topic, _exp in pending:
            self._reply_error(orig_id, has_orig_id, orig_mid, reply_topic, _ERR_UNAVAILABLE, "OT bridge shutting down")

    def _on_connect(self, _conn_stop: threading.Event) -> None:
        self.bus.publish_mips("local/ot/serviceReady", "{}")
        if self.ot_endpoint is not None:
            self._ensure_connected(time.monotonic())

    def _extra_fd(self) -> tuple[socket.socket | None, Callable[[], None]]:
        with self._lock:
            return self._ot_sock, self._on_ot_readable

    def _periodic_wait_s(self) -> float:
        with self._lock:
            if self._ot_sock is None:
                return 1.0
            if self._pending:
                earliest = min(v[4] for v in self._pending.values())
                return max(0.2, min(1.0, earliest - time.monotonic()))
        return 10.0

    def _periodic_tick(self, now: float) -> None:
        self._sweep_expired(now)
        self._ensure_connected(now)

    def _sweep_expired(self, now: float) -> None:
        expired: list[tuple[object, bool, int, str, float]] = []
        with self._lock:
            exp_keys = [k for k, v in self._pending.items() if now >= v[4]]
            for k in exp_keys:
                item = self._pending.pop(k, None)
                if item is not None:
                    expired.append(item)
        for orig_id, has_orig_id, orig_mid, reply_topic, _exp in expired:
            self._reply_error(orig_id, has_orig_id, orig_mid, reply_topic, _ERR_TIMEOUT, "OT request timed out")

    def _ensure_connected(self, now: float) -> socket.socket | None:
        if self.ot_endpoint is None:
            return None
        with self._lock:
            if self._ot_sock is not None:
                return self._ot_sock
            if now < self._next_retry_mono:
                return None
        try:
            sock = socket.create_connection(self.ot_endpoint, timeout=1.5)
            tcp_splice.tune_socket(sock, keepalive=True, nodelay=True)
            sock.setblocking(False)
        except OSError:
            with self._lock:
                self._next_retry_mono = time.monotonic() + self._retry_s
                self._retry_s = min(5.0, self._retry_s * 1.5)
            return None
        with self._lock:
            if self._ot_sock is not None:
                tcp_splice.close_sock(sock)
                return self._ot_sock
            self._ot_sock = sock
            self._rx_buf = b""
            self._retry_s = 1.0
            self._next_retry_mono = 0.0
        self.bus.poke()
        return sock

    def _drop_ot_sock(self, sock: socket.socket) -> None:
        with self._lock:
            if self._ot_sock is sock:
                self._ot_sock = None
                self._rx_buf = b""
                self._next_retry_mono = time.monotonic() + 1.0
        tcp_splice.close_sock(sock)
        self.bus.poke()

    def _send_ot_json(self, line_bytes: bytes) -> bool:
        sock = self._ensure_connected(time.monotonic())
        if sock is None:
            return False
        try:
            tcp_splice.send_all_nb(sock, line_bytes, stall_s=2.0)
            return True
        except (OSError, TimeoutError, ValueError):
            self._drop_ot_sock(sock)
            return False

    def _alloc_ot_id_locked(self) -> int:
        oid = (self._next_ot_id + 1) & 0x7FFFFFFF
        if oid == 0:
            oid = 1
        self._next_ot_id = oid
        return oid

    def handle(self, topic: str, msg: mips_wire.MipsMessage) -> None:
        if topic == "local/ot/getServiceReady":
            self.bus.reply(msg, '{"result":true}')
            return
        if topic == "local/ot/getServiceStatus":
            self.bus.reply(msg, f'{{"version":"{OT_VERSION}"}}')
            return
        if topic == "local/ot/rpcResponse":
            raw = msg.payload.strip()
            if raw:
                self._send_ot_json(raw + b"\n")
            return
        if topic != "local/ot/rpcReq":
            return

        try:
            obj = json.loads(msg.payload.decode("utf-8", "replace"))
        except Exception:
            self._reply_error(None, False, msg.msg_id, msg.reply_topic or "", _ERR_INVALID, "Invalid request")
            return
        if not isinstance(obj, dict):
            self._reply_error(None, False, msg.msg_id, msg.reply_topic or "", _ERR_INVALID, "Invalid request")
            return

        now = time.monotonic()
        has_orig_id = "id" in obj
        orig_id = obj.get("id")
        reply_topic = msg.reply_topic or ""
        with self._lock:
            if len(self._pending) >= _OT_MAX_PENDING:
                rejected = True
                ot_id = 0
            else:
                rejected = False
                ot_id = self._alloc_ot_id_locked()
                self._pending[ot_id] = (orig_id, has_orig_id, msg.msg_id, reply_topic, now + _OT_REQ_TTL_S)
        if rejected:
            self._reply_error(
                orig_id,
                has_orig_id,
                msg.msg_id,
                reply_topic,
                _ERR_BUSY,
                "OT bridge pending limit reached",
            )
            return
        obj["id"] = ot_id
        encoded = (json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        if not self._send_ot_json(encoded):
            with self._lock:
                self._pending.pop(ot_id, None)
            self._reply_error(
                orig_id,
                has_orig_id,
                msg.msg_id,
                reply_topic,
                _ERR_UNAVAILABLE,
                "OT client unavailable",
            )

    def _on_ot_readable(self) -> None:
        with self._lock:
            sock = self._ot_sock
        if sock is None:
            return
        try:
            chunk = sock.recv(65536)
        except BlockingIOError:
            return
        except OSError:
            self._drop_ot_sock(sock)
            return
        if not chunk:
            self._drop_ot_sock(sock)
            return

        buf = self._rx_buf + chunk
        if len(buf) > _OT_MAX_BUF:
            buf = chunk[-_OT_MAX_BUF:]
        objs, rem = mips_wire.extract_json_objects(buf)
        self._rx_buf = rem
        for obj in objs:
            self._dispatch_ot_obj(obj)

    def _dispatch_ot_obj(self, obj: dict) -> None:
        method = obj.get("method")
        if isinstance(method, str) and method:
            version = "cloud" if obj.get("miio_client_from") == "cloud" else "local"
            raw_id = obj.get("id")
            if isinstance(raw_id, (int, float)) and not isinstance(raw_id, bool):
                mid = (int(raw_id) & 0xFFFFFFFF) or 1
            else:
                mid = self.bus.alloc_msg_id()
            body = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
            self.bus.publish_mips(
                f"local/ot/rpcDown/{method}",
                body,
                msg_id=mid,
                reply_topic="local/ot/rpcResponse",
                version=version,
            )
            return

        raw_id = obj.get("id")
        if not isinstance(raw_id, (int, float)) or isinstance(raw_id, bool):
            return
        with self._lock:
            entry = self._pending.pop(int(raw_id), None)
        if entry is None:
            return
        orig_id, has_orig_id, orig_mid, reply_topic, _exp = entry
        if not reply_topic:
            return
        if has_orig_id:
            obj["id"] = orig_id
        else:
            obj.pop("id", None)
        body = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
        self.bus.publish_mips(reply_topic, body, msg_id=orig_mid, version="local")


class BaseGwHandler:
    """Native `basegw_service` (`v0.2.4`) serving gateway info, status, and role changes."""

    def __init__(
        self,
        bus: MipsBusClient,
        rootfs: Path,
        data_dir: Path,
        chroot_env: dict[str, str],
        *,
        did: str = "",
        lan_ip: str = "",
        on_role_change: Callable[[str], None] | None = None,
        prop_reader: Callable[[], dict[str, str]] | None = None,
        prop_writer: Callable[[dict[str, str]], None] | None = None,
        prop_svc: object | None = None,
        hotdatasync_compat: object | None = None,
    ) -> None:
        self.bus = bus
        self.rootfs = rootfs
        self.data_dir = data_dir
        self._chroot_env = chroot_env
        self._on_role_change = on_role_change
        self._prop_reader = prop_reader
        self._prop_writer = prop_writer
        self._prop_svc = prop_svc
        self._lock = threading.Lock()
        self._init_thread: threading.Thread | None = None

        plat = self._load_platform_conf()
        self._model = plat.get("ro.sys.model") or "xiaomi.router.rd08"
        self._priority = plat.get("ro.sys.priority") or "160.0.0"
        self._interfaces = self._parse_json_list(
            plat.get("ro.sys.phylist"),
            [{"name": "eth0", "type": "ethernet"}],
        )
        self._loopback = self._parse_json_list(plat.get("ro.sys.loopback"), [])
        try:
            self._veventsiid = int(plat.get("ro.sys.veventsiid") or 7)
        except ValueError:
            self._veventsiid = 7
        self._ip = lan_ip.strip() or plat.get("ro.sys.lanip") or "192.168.1.206"
        self._online = False

        self._did = did.strip()
        self._uid = ""
        self._homeid = ""
        self._home_name = ""
        self._home_addr = ""
        self._home_lon = 0.0
        self._home_lat = 0.0
        self._load_persisted_state()

    @property
    def _state_path(self) -> Path:
        return self.data_dir / "local" / "basegw_state.json"

    def _load_platform_conf(self) -> dict[str, str]:
        raw = safeio.read_bytes_capped(self.rootfs / "etc" / "platform.conf", _STATE_READ_LIMIT)
        out: dict[str, str] = {}
        if not raw:
            return out
        for line in raw.decode("utf-8", "replace").splitlines():
            ln = line.strip()
            if not ln or ln.startswith("#") or "=" not in ln:
                continue
            k, v = ln.split("=", 1)
            out[k.strip()] = v.strip()
        return out

    @staticmethod
    def _parse_json_list(raw: str | None, default: list) -> list:
        if not raw:
            return list(default)
        try:
            obj = json.loads(raw)
            if isinstance(obj, list):
                return obj
        except Exception:
            pass
        return list(default)

    @staticmethod
    def _to_float(val: object, default: float = 0.0) -> float:
        try:
            return float(val)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return default

    def _read_props_batched(self) -> dict[str, str]:
        if self._prop_reader is not None:
            return dict(self._prop_reader())
        if self._prop_svc is not None:
            get_fn = getattr(self._prop_svc, "get_prop", None)
            if callable(get_fn):
                out_svc: dict[str, str] = {}
                for state_k, prop_k in _PERSIST_PROP_KEYS:
                    val = get_fn(prop_k)
                    if isinstance(val, str) and val.strip():
                        out_svc[state_k] = val.strip()
                return out_svc
        mget = self.rootfs / "usr" / "bin" / "mgetprop"
        if not mget.is_file() or os.geteuid() != 0:
            return {}
        script = " ; ".join(
            f'printf "%s\\t%s\\n" "{state_k}" "$(/usr/bin/mgetprop {prop_k} 2>/dev/null)"'
            for state_k, prop_k in _PERSIST_PROP_KEYS
        )
        try:
            r = subprocess.run(
                ["chroot", str(self.rootfs), "/bin/sh", "-c", script],
                env=self._chroot_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=3.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return {}
        out: dict[str, str] = {}
        if r.returncode == 0:
            for ln in r.stdout.decode("utf-8", "replace").splitlines():
                if "\t" not in ln:
                    continue
                k, v = ln.split("\t", 1)
                v = v.strip()
                if v:
                    out[k] = v
        return out

    def _write_props_batched(self, updates: dict[str, str]) -> None:
        if not updates:
            return
        if self._prop_writer is not None:
            self._prop_writer(updates)
            return
        if self._prop_svc is not None:
            set_fn = getattr(self._prop_svc, "set_prop", None)
            if callable(set_fn):
                key_map_svc = dict(_PERSIST_PROP_KEYS)
                for k, v in updates.items():
                    if k in key_map_svc:
                        set_fn(key_map_svc[k], v)
                return
        mset = self.rootfs / "usr" / "bin" / "msetprop"
        if not mset.is_file() or os.geteuid() != 0:
            return
        key_map = dict(_PERSIST_PROP_KEYS)
        args_pairs = [(key_map[k], v) for k, v in updates.items() if k in key_map]
        if not args_pairs:
            return
        cmd = [
            "chroot",
            str(self.rootfs),
            "/bin/sh",
            "-c",
            'while [ "$#" -ge 2 ]; do /usr/bin/msetprop "$1" "$2" >/dev/null 2>&1 || true; shift 2; done',
            "sh",
        ]
        for pk, val in args_pairs:
            cmd.extend((pk, val))
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run(
                cmd,
                env=self._chroot_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3.0,
                check=False,
            )

    def _load_persisted_state(self) -> None:
        raw = safeio.read_bytes_capped(self._state_path, _STATE_READ_LIMIT)
        loaded: dict[str, object] = {}
        if raw:
            try:
                obj = json.loads(raw.decode("utf-8", "replace"))
                if isinstance(obj, dict):
                    loaded = obj
            except Exception:
                loaded = {}

        if not loaded.get("uid") or not loaded.get("homeid") or not self._did:
            props = self._read_props_batched()
            for k, val in props.items():
                loaded.setdefault(k, val)

        if not self._did and isinstance(loaded.get("did"), str):
            self._did = str(loaded["did"]).strip()
        self._uid = str(loaded.get("uid") or "").strip()
        self._homeid = str(loaded.get("homeid") or "").strip()
        self._home_name = str(loaded.get("homeName") or "").strip()
        self._home_addr = str(loaded.get("homeAddress") or "").strip()
        self._home_lon = self._to_float(loaded.get("homeLongitude"), 0.0)
        self._home_lat = self._to_float(loaded.get("homeLatitude"), 0.0)
        if not raw and (self._uid or self._homeid):
            self._save_state_locked()

    def _save_state_locked(self, prop_updates: dict[str, str] | None = None) -> None:
        payload = {
            "did": self._did,
            "uid": self._uid,
            "homeid": self._homeid,
            "homeName": self._home_name,
            "homeAddress": self._home_addr,
            "homeLongitude": self._home_lon,
            "homeLatitude": self._home_lat,
        }
        with contextlib.suppress(OSError):
            safeio.atomic_write_bytes(
                self._state_path,
                json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
                tmp_prefix=".basegw_state.",
                tmp_suffix=".tmp",
            )
        if prop_updates:
            self._write_props_batched(prop_updates)

    def _status_dict_locked(self) -> dict[str, object]:
        return {
            "bindStatus": bool(self._did and self._uid),
            "online": self._online,
            "homeid": self._homeid,
            "homeName": self._home_name,
            "homeAddress": self._home_addr,
            "homeLongitude": self._home_lon,
            "homeLatitude": self._home_lat,
            "linkType": 0,
            "ip": self._ip,
        }

    def _info_dict_locked(self) -> dict[str, object]:
        return {
            "did": self._did,
            "uid": self._uid,
            "model": self._model,
            "priority": self._priority,
            "interfaces": self._interfaces,
            "loopback": self._loopback,
        }

    def _broadcast_status(self) -> None:
        with self._lock:
            st = self._status_dict_locked()
        self.bus.publish_mips(
            "local/baseGw/statusChange",
            json.dumps(st, separators=(",", ":"), ensure_ascii=False),
        )

    def attach(self) -> None:
        for topic in (
            "local/baseGw/getServiceReady",
            "local/baseGw/getServiceStatus",
            "local/baseGw/getGwInfo",
            "local/baseGw/getGwStatus",
            "local/baseGw/reboot",
            "local/baseGw/restore",
            "local/central/selfRoleChange",
            "local/ota/otaState",
            "local/ot/rpcDown/local.status",
            "local/ot/rpcDown/local.did",
            "local/ot/rpcDown/local.bind",
            "local/ot/rpcDown/miIO.update_homeid",
            "local/ot/rpcDown/miIO.update_home_info_notify",
            "local/ot/rpcDown/action",
        ):
            self.bus.register_topic(topic, self.handle)
        self.bus.register_topic("local/baseGw/rpcReply", lambda _t, m: self.bus.resolve_reply(m))
        self.bus.register_on_connect(self._on_connect)
        self.bus.register_on_disconnect(self._on_disconnect)

    def _on_connect(self, conn_stop: threading.Event) -> None:
        self.bus.publish_mips("local/baseGw/serviceReady", "{}")
        self.bus.publish_mips("local/baseGw/serviceStatusChange", '{"resourceSynced":true}')
        t = threading.Thread(
            target=self._bootstrap,
            args=(conn_stop,),
            name="xh-mips-basegw-init",
            daemon=True,
        )
        t.start()
        self._init_thread = t

    def _on_disconnect(self) -> None:
        t = self._init_thread
        if t is not None:
            t.join(timeout=2.0)
            self._init_thread = None

    def _query_homeroom_and_address(self, conn_stop: threading.Event) -> None:
        if conn_stop.is_set():
            return
        with self._lock:
            need_uid_home = (not self._uid) or (not self._homeid)
            online = self._online
        if need_uid_home and online:
            resp = self.bus.call_mips_api(
                "local/ot/rpcReq",
                json.dumps({"id": self.bus.alloc_msg_id(), "method": "_sync.get_homeroom_info", "params": {}}, separators=(",", ":")),
                reply_topic="local/baseGw/rpcReply",
                timeout_s=4.0,
            )
            res = resp.get("result") if isinstance(resp, dict) else None
            if isinstance(res, dict):
                uid = str(res.get("uid") or "").strip()
                hid = str(res.get("homeid") or "").strip()
                updates: dict[str, str] = {}
                with self._lock:
                    if uid and uid != self._uid:
                        self._uid = uid
                        updates["uid"] = uid
                    if hid and hid != self._homeid:
                        self._homeid = hid
                        updates["homeid"] = hid
                    if updates:
                        self._save_state_locked(updates)

        if conn_stop.is_set():
            return
        with self._lock:
            need_addr = bool(self._uid and self._online and ((not self._home_name) or (not self._home_addr)))
        if need_addr:
            resp = self.bus.call_mips_api(
                "local/http/get",
                '{"url":"/home/address","body":{}}',
                reply_topic="local/baseGw/rpcReply",
                timeout_s=5.0,
            )
            res = resp.get("result") if isinstance(resp, dict) else None
            data = res.get("data") if isinstance(res, dict) and isinstance(res.get("data"), dict) else res
            if isinstance(data, dict):
                self._apply_home_info(data)

    def _apply_home_info(self, info: dict) -> bool:
        hname = str(info.get("homeName") or info.get("name") or "").strip()
        haddr = str(info.get("homeAddress") or info.get("address") or info.get("desc") or "").strip()
        hlon = info.get("homeLongitude") if "homeLongitude" in info else info.get("longitude")
        hlat = info.get("homeLatitude") if "homeLatitude" in info else info.get("latitude")
        updates: dict[str, str] = {}
        changed = False
        with self._lock:
            if hname and hname != self._home_name:
                self._home_name = hname
                updates["homeName"] = hname
                changed = True
            if haddr and haddr != self._home_addr:
                self._home_addr = haddr
                updates["homeAddress"] = haddr
                changed = True
            if hlon is not None:
                vlon = self._to_float(hlon, self._home_lon)
                if vlon != self._home_lon:
                    self._home_lon = vlon
                    updates["homeLongitude"] = str(vlon)
                    changed = True
            if hlat is not None:
                vlat = self._to_float(hlat, self._home_lat)
                if vlat != self._home_lat:
                    self._home_lat = vlat
                    updates["homeLatitude"] = str(vlat)
                    changed = True
            if changed:
                self._save_state_locked(updates)
        return changed

    def _bootstrap(self, conn_stop: threading.Event) -> None:
        with self._lock:
            has_did = bool(self._did)
        if not has_did and not conn_stop.is_set():
            resp = self.bus.call_mips_api(
                "local/ot/rpcReq",
                json.dumps({"id": self.bus.alloc_msg_id(), "method": "local.query_did", "params": {}}, separators=(",", ":")),
                reply_topic="local/baseGw/rpcReply",
                timeout_s=2.0,
            )
            res = resp.get("result") if isinstance(resp, dict) else None
            if res is not None:
                did = str(res).strip() if not isinstance(res, dict) else str(res.get("did") or "").strip()
                if did:
                    with self._lock:
                        if did != self._did:
                            self._did = did
                            self._save_state_locked({"did": did})

        for _ in range(3):
            if conn_stop.is_set():
                return
            resp = self.bus.call_mips_api(
                "local/ot/rpcReq",
                json.dumps({"id": self.bus.alloc_msg_id(), "method": "local.query_status", "params": {}}, separators=(",", ":")),
                reply_topic="local/baseGw/rpcReply",
                timeout_s=2.0,
            )
            res = resp.get("result") if isinstance(resp, dict) else None
            if res is not None:
                online = res == "cloud_connected" or (isinstance(res, list) and "cloud_connected" in res)
                with self._lock:
                    self._online = online
                break
            if conn_stop.wait(0.4):
                return

        self._query_homeroom_and_address(conn_stop)
        if conn_stop.is_set():
            return
        self._broadcast_status()
        with self._lock:
            bound = bool(self._did and self._uid)
        if bound and self._on_role_change is not None:
            self._on_role_change("bind")

    def handle(self, topic: str, msg: mips_wire.MipsMessage) -> None:
        if topic == "local/baseGw/getServiceReady":
            self.bus.reply(msg, '{"result":true}')
            return
        if topic == "local/baseGw/getServiceStatus":
            self.bus.reply(msg, f'{{"version":"{BASEGW_VERSION}","resourceSynced":true}}')
            return
        if topic == "local/baseGw/getGwInfo":
            with self._lock:
                body = {"result": self._info_dict_locked()}
            self.bus.reply(msg, json.dumps(body, separators=(",", ":"), ensure_ascii=False))
            return
        if topic == "local/baseGw/getGwStatus":
            with self._lock:
                body = {"result": self._status_dict_locked()}
            self.bus.reply(msg, json.dumps(body, separators=(",", ":"), ensure_ascii=False))
            return
        if topic == "local/baseGw/reboot":
            self.bus.reply(msg, '{"leftTime":1000}')
            return
        if topic in ("local/baseGw/restore", "local/ota/otaState"):
            return

        try:
            obj = json.loads(msg.payload.decode("utf-8", "replace"))
        except Exception:
            return
        if not isinstance(obj, dict):
            return

        if topic == "local/central/selfRoleChange":
            params = obj.get("params")
            raw_role = params.get("newRole") if isinstance(params, dict) else obj.get("newRole")
            if isinstance(raw_role, int) and not isinstance(raw_role, bool) and raw_role in (0, 1, 2):
                with self._lock:
                    bound = bool(self._did and self._uid)
                level = "primary" if raw_role == 1 else ("secondary" if raw_role == 2 else ("bind" if bound else "unbind"))
                if self._on_role_change is not None:
                    self._on_role_change(level)
            return

        if topic == "local/ot/rpcDown/local.did":
            did = str(obj.get("params") or "").strip()
            if did:
                with self._lock:
                    if did != self._did:
                        self._did = did
                        self._save_state_locked({"did": did})
            return

        if topic == "local/ot/rpcDown/local.status":
            params = obj.get("params")
            is_cloud = params == "cloud_connected" or (isinstance(params, list) and "cloud_connected" in params)
            is_offline = params in ("offline", "wifi_connected", "uninit", "updating") or (
                isinstance(params, list) and any(x in ("offline", "wifi_connected") for x in params)
            )
            if not is_cloud and not is_offline:
                return
            with self._lock:
                changed = self._online != is_cloud
                self._online = is_cloud
                bound = bool(self._did and self._uid)
            if changed:
                self._broadcast_status()
            if is_cloud and bound and self._on_role_change is not None:
                self._on_role_change("bind")
            return

        if topic == "local/ot/rpcDown/local.bind":
            params = obj.get("params")
            if isinstance(params, dict):
                uid = str(params.get("uid") or "").strip()
                hid = str(params.get("homeid") or "").strip()
                updates: dict[str, str] = {}
                with self._lock:
                    if uid and uid != self._uid:
                        self._uid = uid
                        updates["uid"] = uid
                    if hid and hid != self._homeid:
                        self._homeid = hid
                        updates["homeid"] = hid
                    if updates:
                        self._save_state_locked(updates)
                    bound = bool(self._did and self._uid)
                if updates:
                    self._broadcast_status()
                if bound and self._on_role_change is not None:
                    self._on_role_change("bind")
            return

        if topic == "local/ot/rpcDown/miIO.update_homeid":
            params = obj.get("params")
            hid = str(params.get("homeid") if isinstance(params, dict) else (params or "")).strip()
            if hid:
                with self._lock:
                    changed = hid != self._homeid
                    if changed:
                        self._homeid = hid
                        self._save_state_locked({"homeid": hid})
                if changed:
                    self._broadcast_status()
            return

        if topic == "local/ot/rpcDown/miIO.update_home_info_notify":
            params = obj.get("params")
            if isinstance(params, dict) and self._apply_home_info(params):
                self._broadcast_status()
            return

        if topic == "local/ot/rpcDown/action":
            rid = obj.get("id")
            params = obj.get("params")
            items = params if isinstance(params, list) else ([params] if isinstance(params, dict) else [])
            for item in items:
                if not isinstance(item, dict):
                    continue
                if item.get("siid") == self._veventsiid:
                    ev_body = json.dumps(
                        {
                            "id": self.bus.alloc_msg_id(),
                            "method": "event_occured",
                            "params": item,
                        },
                        separators=(",", ":"),
                        ensure_ascii=False,
                    )
                    self.bus.publish_mips("local/ot/rpcReq", ev_body)
            if rid is not None:
                self.bus.reply(msg, json.dumps({"id": rid, "result": ["ok"]}, separators=(",", ":")))


class MipsGlueService:
    """Single shared MQTT/MIPS client orchestrating native Tier-1 + Tier-2 handlers."""

    def __init__(
        self,
        *,
        rootfs: Path | str = "/opt/miot_rootfs",
        data_dir: Path | str = "/data",
        unix_sock: Path | str | None = None,
        tcp_endpoint: tuple[str, int] | None = None,
        ot_endpoint: tuple[str, int] | None = ("127.0.0.1", _DEFAULT_OT_PORT),
        did: str = "",
        lan_ip: str = "",
        chroot_env: dict[str, str] | None = None,
        hook_runner: Callable[[str, list[str], float], int] | None = None,
        auth_check: Callable[[str, mips_wire.MipsMessage], bool] | None = None,
        on_role_change: Callable[[str], None] | None = None,
        prop_reader: Callable[[], dict[str, str]] | None = None,
        prop_writer: Callable[[dict[str, str]], None] | None = None,
        prop_svc: object | None = None,
        hotdatasync_compat: object | None = None,
    ) -> None:
        self.rootfs = Path(rootfs)
        self.data_dir = Path(data_dir)
        self.unix_sock = Path(unix_sock) if unix_sock is not None else (self.rootfs / "tmp" / "mosquitto.sock")
        self.tcp_endpoint = tcp_endpoint

        env = dict(chroot_env if chroot_env is not None else os.environ)
        env.setdefault("MALLOC_ARENA_MAX", "1")
        env.setdefault("QEMU_STACK_SIZE", "524288")
        self._hook_env = env

        self.bus = MipsBusClient(
            client_id=SERVICE_NAME,
            unix_sock=self.unix_sock,
            tcp_endpoint=self.tcp_endpoint,
            keepalive_s=_MQTT_KEEPALIVE_S,
            ping_interval_fn=lambda: 30.0,
            log_fn=log,
        )
        self._centralctl = CentralCtlHandler(self.bus, self.data_dir, auth_check=auth_check)
        self._othook = OtHookHandler(
            self.bus,
            self.rootfs,
            self._hook_env,
            hook_runner=hook_runner,
            auth_check=auth_check,
        )
        self._filesync = FileSyncSecondaryHandler(self.bus, self.rootfs, auth_check=auth_check)
        self._ot = OtBridgeHandler(self.bus, ot_endpoint)
        self._basegw = BaseGwHandler(
            self.bus,
            self.rootfs,
            self.data_dir,
            self._hook_env,
            did=did,
            lan_ip=lan_ip,
            on_role_change=on_role_change,
            prop_reader=prop_reader,
            prop_writer=prop_writer,
            prop_svc=prop_svc,
        )
        self._hook_sem = self._othook._hook_sem

        self._hotdatasync = None
        if hotdatasync_compat is not None:
            try:
                import mips_hotdatasync
            except ImportError:
                from ot import mips_hotdatasync  # type: ignore[no-redef]

            self._hotdatasync = mips_hotdatasync.HotDataSyncSecondaryHandler(
                self.bus,
                self.data_dir,
                version=str(getattr(hotdatasync_compat, "version", "v3.4") or "v3.4"),
                db_name=str(getattr(hotdatasync_compat, "db_name", "hot_data_v2.db") or "hot_data_v2.db"),
            )

        self._centralctl.attach()
        self._filesync.attach()
        if self._hotdatasync is not None:
            self._hotdatasync.attach()
        self._ot.attach()
        self._basegw.attach()
        self._stop_evt = threading.Event()
        self._othook.attach(self._stop_evt)
        self.bus.register_on_connect(self._log_ready)

    def _log_ready(self, _conn_stop: threading.Event) -> None:
        log(
            f"glue service ready (centralCtl={CENTRALCTL_VERSION}, othook={OTHOOK_VERSION}, "
            f"fileSync={FILESYNC_VERSION}, ot={OT_VERSION}, baseGw={BASEGW_VERSION})"
        )

    def _resolve_hook_cmd(self, cmd: str) -> str | None:
        return self._othook.resolve_cmd(cmd)

    def _run_hook_worker(self, in_rootfs_cmd: str, args: list[str], is_ota: bool) -> None:
        self._othook.run_worker(in_rootfs_cmd, args, is_ota)

    def set_filesync_secondary(
        self,
        enabled: bool,
        *,
        did: str = "",
        port: int = _DEFAULT_STUNNEL_PORT,
    ) -> None:
        self._filesync.set_enabled(enabled, did=did, port=port)

    def set_hotdatasync_secondary(self, enabled: bool) -> None:
        if self._hotdatasync is not None:
            self._hotdatasync.set_enabled(enabled)

    def close(self) -> None:
        self._stop_evt.set()
        if self._hotdatasync is not None:
            self._hotdatasync.close()
        self.bus.close()

    def serve_forever(self, stop: threading.Event | None = None, *, wake_via_close: bool = False) -> int:
        evt = stop if stop is not None else self._stop_evt
        self._stop_evt = evt
        self._othook._stop_evt = evt
        try:
            return self.bus.serve_forever(evt, wake_via_close=wake_via_close)
        finally:
            evt.set()
            if self._hotdatasync is not None:
                self._hotdatasync.close()
            self._ot.close()
            self._othook.shutdown()
            flush_all()
