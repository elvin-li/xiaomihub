#!/usr/bin/env python3
"""Cross-platform Xiaomi 0xFE95 MiBeacon + optional Mesh 2.0 GATT Proxy scanner bridge.

Runs on macOS CoreBluetooth or Linux BlueZ via optional `bleak`:
  1. Standard BLE (DEFAULT ON, configurable via `:18088/identity`):
     Passively scans `0xFE95` MiBeacon advertisements, deduplicates bursts,
     and forwards compact JSON datagrams over localhost UDP (`127.0.0.1:15433`)
     to `ot/ble_gateway.py`. Zero GATT connections!
  2. Experimental BLE Mesh 2.0 GATT Proxy (DEFAULT OFF, configurable via `:18088/identity`):
     ONLY when `mesh_enabled: true`: connects to `ot/ble_gateway.py` on
     loopback TCP `127.0.0.1:15434`, receives the public 8-byte `k3(NetKey)`
     Network ID (zero raw keys on scanner!), discovers matching `0x1828` GATT
     Proxy nodes, connects via `BleakClient` to the strongest candidate, and
     bridges `0x2ADD`/`0x2ADE` SAR frames. Disconnects immediately when disabled.

Zero secrets handled on the scanner side; never logs MAC addresses.
Respects `XH_OFFLINE` and `XH_BLE_GATEWAY_OFFLINE`.
"""
from __future__ import annotations

import asyncio
import contextlib
import gc
import importlib.util
import json
import os
import socket
import struct
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ble_config
import safeio
from esphome import EspHomeGattTarget, EspHomeProxyEntry, EspHomeScannerPool
from loglimit import RateLimitedLog, flush_all, write_line
from net import tcp_splice, wake_loop

USAGE = """usage: ble_scanner.py   (takes no arguments)
Passive Xiaomi 0xFE95 MiBeacon + optional Mesh 2.0 GATT Proxy scanner."""
_HELP_WORDS = ("-h", "--help", "help")
_OFFLINE_ENVS = ("XH_OFFLINE", "XH_BLE_GATEWAY_OFFLINE")

DEFAULT_TARGET_HOST = "127.0.0.1"
DEFAULT_UDP_PORT = 15433
DEFAULT_MESH_PORT = 15434
FE95_SERVICE_UUID = "0000fe95-0000-1000-8000-00805f9b34fb"
MESH_PROXY_SERVICE_UUID = "00001828-0000-1000-8000-00805f9b34fb"
GATT_PROXY_DATA_IN_UUID = "00002add-0000-1000-8000-00805f9b34fb"
GATT_PROXY_DATA_OUT_UUID = "00002ade-0000-1000-8000-00805f9b34fb"
PROV_CHAR_VERSION_UUID = "00000004-0000-1000-8000-00805f9b34fb"
PROV_CHAR_CONTROL_UUID = "00000010-0000-1000-8000-00805f9b34fb"
PROV_CHAR_SECURE_AUTH_UUID = "00000016-0000-1000-8000-00805f9b34fb"

_DEDUP_WINDOW_S = 10.0
_MAX_DEDUP_ENTRIES = 2048
_RETRY_SLEEP_S = 10.0
_CONFIG_POLL_S = 1.0
_STATUS_FLUSH_S = 30.0
# Rate-limit counter-only status writes; state changes bypass this up to _STATUS_STATE_MIN_S.
_STATUS_FRAMES_S = 120.0
_STATUS_STATE_MIN_S = 5.0
# First forwarded frame logs immediately, then once per this interval.
_FORWARD_LOG_S = 600.0
_PROXY_STALE_S = 60.0
_MAX_PROXIES = 32
_MAX_FE95_DEVS = 64
_FE95_DEV_STALE_S = 120.0
# Clear bleak's unbounded backend seen_devices map once it exceeds this cap.
_SEEN_DEVICES_MAX = 256
_MAX_UUID_MAC = 512


def log(msg: str) -> None:
    write_line(sys.stderr, f"[ble-scan] {msg}\n")


_scan_log = RateLimitedLog(log, burst=10, window=60.0)
# Rate-limit connect/disconnect retry chatter to one line per minute per class;
# recovery logs its own line separately.
_proxy_try_log = RateLimitedLog(log, burst=1, window=60.0)
_proxy_end_log = RateLimitedLog(log, burst=1, window=60.0)
_prov_try_log = RateLimitedLog(log, burst=1, window=60.0)
_prov_end_log = RateLimitedLog(log, burst=1, window=60.0)
_mismatch_log = RateLimitedLog(log, burst=2, window=60.0)


def _offline_env() -> str | None:
    return safeio.first_env_flag(_OFFLINE_ENVS)


def _endpoint(port_env: str, default_port: int) -> tuple[str, int]:
    host = (os.environ.get("XH_BLE_TARGET_HOST") or DEFAULT_TARGET_HOST).strip() or DEFAULT_TARGET_HOST
    raw = (os.environ.get(port_env) or "").strip()
    port = int(raw) if raw.isascii() and raw.isdigit() and 1 <= int(raw) <= 65535 else default_port
    return host, port


def _find_service_bytes(service_data: dict[str, bytes] | None, exact_uuid: str, needle: str) -> bytes | None:
    if not service_data:
        return None
    direct = service_data.get(exact_uuid)
    if type(direct) is bytes:
        return direct
    if isinstance(direct, bytearray):
        return bytes(direct)
    for uuid, raw in service_data.items():
        if isinstance(raw, (bytes, bytearray)):
            u = uuid.lower() if isinstance(uuid, str) else str(uuid).lower()
            if needle in u:
                return raw if type(raw) is bytes else bytes(raw)
    return None


_HEX_UPPER = tuple(f"{i:02X}" for i in range(256))
_STRUCT_FCTRL = struct.Struct("<HHB")
_STRUCT_UDP_BIN = struct.Struct("<BBbH")


def _parse_mibeacon_raw(
    data: bytes | None,
    fallback_mac: str = "",
) -> tuple[str, int, int, bytes] | None:
    if data is None or len(data) < 5 or len(data) > 256:
        return None
    fctrl, pdid, cnt = _STRUCT_FCTRL.unpack_from(data, 0)
    has_mac = bool(fctrl & 0x0010)
    if has_mac:
        if len(data) < 11:
            return None
        b5, b4, b3, b2, b1, b0 = data[5:11]
        mac = f"{_HEX_UPPER[b0]}:{_HEX_UPPER[b1]}:{_HEX_UPPER[b2]}:{_HEX_UPPER[b3]}:{_HEX_UPPER[b4]}:{_HEX_UPPER[b5]}"
    elif fallback_mac and len(fallback_mac) == 17 and fallback_mac.count(":") == 5:
        mac = fallback_mac.upper()
    else:
        return None
    return mac, pdid, cnt, data


def _clamp_rssi(rssi: int) -> int:
    rval = rssi if type(rssi) is int else (int(rssi) if isinstance(rssi, int) and not isinstance(rssi, bool) else -75)
    return -75 if rval >= 0 or rval < -127 else rval


def _encode_mibeacon_payload(mac: str, pdid: int, rssi: int, data: bytes) -> bytes:
    return f'{{"m":"{mac}","p":{int(pdid)},"r":{_clamp_rssi(rssi)},"d":"{data.hex()}"}}'.encode("utf-8")


def _encode_mibeacon_binary(mac: str, pdid: int, rssi: int, data: bytes) -> bytes:
    """Compact 11-byte binary header (`0x95 0x01 <rssi:i8> <pdid:u16le> <mac:6B>`) + raw `0xFE95` bytes."""
    rval = _clamp_rssi(rssi)
    if len(data) >= 11 and (data[0] & 0x10):
        mac_b = data[10:4:-1]
    else:
        try:
            mac_b = bytes.fromhex(mac.replace(":", ""))
        except ValueError:
            mac_b = b"\x00\x00\x00\x00\x00\x00"
        if len(mac_b) != 6:
            mac_b = b"\x00\x00\x00\x00\x00\x00"
    return _STRUCT_UDP_BIN.pack(0x95, 0x01, rval, int(pdid) & 0xFFFF) + mac_b + data


def extract_mibeacon_datagram(
    service_data: dict[str, bytes] | None,
    rssi: int,
    fallback_mac: str = "",
) -> tuple[str, int, bytes] | None:
    """Extract `(mac, frame_cnt, udp_json_bytes)` from a BLE `service_data` dict."""
    parsed = _parse_mibeacon_raw(
        _find_service_bytes(service_data, FE95_SERVICE_UUID, "fe95"),
        fallback_mac=fallback_mac,
    )
    if parsed is None:
        return None
    mac, pdid, cnt, data = parsed
    return mac, cnt, _encode_mibeacon_payload(mac, pdid, rssi, data)


def extract_mesh_proxy_service_data(service_data: dict[str, bytes] | None) -> bytes | None:
    """Extract raw `0x1828` SIG Mesh Proxy service data bytes, if present."""
    data = _find_service_bytes(service_data, MESH_PROXY_SERVICE_UUID, "1828")
    if data is not None and len(data) >= 9:
        return data
    return None


def match_network_id(proxy_svc_data: bytes | None, network_id: bytes) -> bool:
    """Verify `0x1828` service data Network ID matches our Mesh network (`k3(NetKey)`)."""
    if not proxy_svc_data or len(network_id) != 8:
        return False
    return proxy_svc_data[0] == 0x00 and len(proxy_svc_data) >= 9 and proxy_svc_data[1:9] == network_id


def _extract_network_pdus_from_proxy_chunks(chunks: list[bytes]) -> list[bytes]:
    """Reassemble complete Mesh Network PDUs (SAR type 0x00) from GATT Proxy chunks."""
    out: list[bytes] = []
    seg_buf = bytearray()
    in_seg = False
    for chunk in chunks:
        if not chunk:
            continue
        hdr = chunk[0]
        sar = (hdr >> 6) & 0x03
        msg_type = hdr & 0x3F
        if msg_type != 0:
            in_seg = False
            seg_buf.clear()
            continue
        body = chunk[1:]
        if sar == 0:
            in_seg = False
            seg_buf.clear()
            if len(body) >= 14:
                out.append(body)
        elif sar == 1:
            seg_buf = bytearray(body)
            in_seg = True
        elif sar == 2 and in_seg:
            seg_buf.extend(body)
        elif sar == 3 and in_seg:
            seg_buf.extend(body)
            in_seg = False
            if len(seg_buf) >= 14:
                out.append(bytes(seg_buf))
            seg_buf.clear()
        else:
            in_seg = False
            seg_buf.clear()
    return out


class FrameDeduplicator:
    """Suppress duplicate MiBeacon advertisement bursts within `_DEDUP_WINDOW_S`."""

    __slots__ = ("_window_s", "_seen")

    def __init__(self, window_s: float = _DEDUP_WINDOW_S) -> None:
        self._window_s = window_s
        self._seen: dict[tuple[object, int], float] = {}

    def allow(self, mac: object, frame_cnt: int, now: float) -> bool:
        key = (mac, frame_cnt)
        prev = self._seen.get(key)
        if prev is not None and (now - prev) < self._window_s:
            return False
        if prev is not None:
            self._seen.pop(key, None)
        elif len(self._seen) >= _MAX_DEDUP_ENTRIES:
            cutoff = now - self._window_s
            while self._seen:
                k0, ts0 = next(iter(self._seen.items()))
                if ts0 < cutoff:
                    self._seen.pop(k0, None)
                else:
                    break
            if len(self._seen) >= _MAX_DEDUP_ENTRIES:
                self._seen.pop(next(iter(self._seen)), None)
        self._seen[key] = now
        return True


def _pick_best_proxy(
    proxies: dict[str, tuple[object, str, int, float]],
    *,
    rssi_min: int,
    name_filter: str,
    now: float,
    cooldown: dict[str, float] | None = None,
) -> tuple[str, object, int] | None:
    """Select the strongest fresh matching `0x1828` GATT Proxy candidate."""
    filt = name_filter.strip().lower()
    best: tuple[int, int, str, object] | None = None
    for key, (dev, name, rssi, seen) in list(proxies.items()):
        if (now - seen) > _PROXY_STALE_S:
            proxies.pop(key, None)
            continue
        if rssi < rssi_min:
            continue
        if filt and filt not in name.lower() and filt not in key.lower():
            continue
        ready = 0 if (cooldown is not None and cooldown.get(key, 0.0) > now) else 1
        cand = (ready, rssi, key, dev)
        if best is None or cand[:2] > best[:2]:
            best = cand
    if best is None:
        return None
    return best[2], best[3], best[1]


_MACOS_ARP_CHECKED = False
_MACOS_ARP_FN = None
_CB_UUIDS_CHECKED = False
_CB_UUIDS_PAIR: tuple[object, object] | None = None


def _macos_autorelease_pool():
    global _MACOS_ARP_CHECKED, _MACOS_ARP_FN
    if sys.platform != "darwin":
        return None
    if not _MACOS_ARP_CHECKED:
        _MACOS_ARP_CHECKED = True
        try:
            import objc  # type: ignore[import-not-found]

            _MACOS_ARP_FN = getattr(objc, "autorelease_pool", None)
        except Exception:
            _MACOS_ARP_FN = None
    return _MACOS_ARP_FN


def _install_macos_autorelease_loop(loop: asyncio.AbstractEventLoop) -> bool:
    """Drain PyObjC's thread-local @autoreleasepool on every asyncio loop turn on macOS."""
    arp = _macos_autorelease_pool()
    run_once = getattr(loop, "_run_once", None)
    if arp is None or not callable(run_once) or getattr(loop, "_xh_arp_installed", False):
        return False

    def _wrapped_run_once(_orig=run_once, _pool=arp):
        with _pool():
            return _orig()

    try:
        loop._run_once = _wrapped_run_once  # type: ignore[attr-defined]
        loop._xh_arp_installed = True  # type: ignore[attr-defined]
        return True
    except (AttributeError, TypeError):
        return False


def _cb_target_uuids() -> tuple[object, object] | None:
    global _CB_UUIDS_CHECKED, _CB_UUIDS_PAIR
    if sys.platform != "darwin":
        return None
    if not _CB_UUIDS_CHECKED:
        _CB_UUIDS_CHECKED = True
        try:
            from CoreBluetooth import CBUUID  # type: ignore[import-not-found]

            _CB_UUIDS_PAIR = (CBUUID.UUIDWithString_("FE95"), CBUUID.UUIDWithString_("1828"))
        except Exception:
            _CB_UUIDS_PAIR = None
    return _CB_UUIDS_PAIR


def _install_cb_service_data_filter(scanner: object, *, fast_fe95=None) -> None:
    """Drop non-Xiaomi/non-Mesh advertisements in O(1), fast-path passive 0xFE95, and drain autorelease pool."""
    backend = getattr(scanner, "_backend", None)
    manager = getattr(backend, "_manager", None)
    cb_map = getattr(manager, "callbacks", None)
    if not isinstance(cb_map, dict) or not cb_map:
        return
    arp = _macos_autorelease_pool()
    uuids = _cb_target_uuids()
    cb_fe95, cb_1828 = uuids if uuids is not None else (None, None)
    for key, orig_cb in list(cb_map.items()):
        if callable(orig_cb) and not getattr(orig_cb, "_xh_sd_filtered", False):
            if arp is not None or fast_fe95 is not None:

                def _filtered(
                    p,
                    a,
                    r,
                    _orig=orig_cb,
                    _pool=arp,
                    _u1=cb_fe95,
                    _u2=cb_1828,
                    _fast=fast_fe95,
                ):
                    def _run() -> None:
                        obj_for_key = getattr(a, "objectForKey_", None)
                        if obj_for_key is not None:
                            sd = obj_for_key("kCBAdvDataServiceData")
                            if not sd:
                                return
                            sd_get = getattr(sd, "objectForKey_", None)
                            if sd_get is not None:
                                fe95_obj = sd_get(_u1) if _u1 is not None else sd_get("FE95")
                                mesh_obj = sd_get(_u2) if _u2 is not None else sd_get("1828")
                                if fe95_obj is None and mesh_obj is None:
                                    return
                                if _fast is not None and fe95_obj is not None and mesh_obj is None:
                                    raw_bytes = bytes(fe95_obj)
                                    uuid_str = (
                                        ""
                                        if (len(raw_bytes) >= 11 and (raw_bytes[0] & 0x10))
                                        else str(p.identifier().UUIDString())
                                    )
                                    if _fast(uuid_str, int(r), raw_bytes):
                                        return
                            _orig(p, a, r)
                        elif a.get("kCBAdvDataServiceData"):
                            _orig(p, a, r)

                    if _pool is not None:
                        with _pool():
                            _run()
                    else:
                        _run()

            else:

                def _filtered(p, a, r, _orig=orig_cb):
                    if a.get("kCBAdvDataServiceData"):
                        _orig(p, a, r)

            _filtered._xh_sd_filtered = True  # type: ignore[attr-defined]
            cb_map[key] = _filtered


def _trim_seen_devices(scanner: object, *, force: bool = False) -> int:
    """Clear bleak's `_backend.seen_devices` dict when forced or above `_SEEN_DEVICES_MAX`."""
    seen = getattr(getattr(scanner, "_backend", None), "seen_devices", None)
    if not isinstance(seen, dict) or (not force and len(seen) <= _SEEN_DEVICES_MAX):
        return 0
    dropped = len(seen)
    seen.clear()
    return dropped


class _StatusGate:
    """Rate-limit `ble-scanner-status.json` writes while flushing state changes promptly."""

    __slots__ = ("_flush_s", "_frames_s", "_state_min_s", "_last_ts", "_state", "_frames", "_frames_ts")

    def __init__(
        self,
        flush_s: float = _STATUS_FLUSH_S,
        frames_s: float = _STATUS_FRAMES_S,
        state_min_s: float = _STATUS_STATE_MIN_S,
    ) -> None:
        self._flush_s = flush_s
        self._frames_s = frames_s
        self._state_min_s = state_min_s
        self._last_ts: float | None = None
        self._state: object = None
        self._frames = 0
        self._frames_ts = 0.0

    def due(self, now: float, forwarded: int, state: object, dirty: bool = False) -> int | None:
        """Return the `frames_tx` to write now, or None when no write is due."""
        changed = (
            dirty
            or self._last_ts is None
            or (state != self._state and (now - self._last_ts) >= self._state_min_s)
        )
        if not changed and (now - self._last_ts) < self._flush_s:  # type: ignore[operator]
            return None
        if changed or (now - self._frames_ts) >= self._frames_s:
            self._frames = forwarded
            self._frames_ts = now
        self._state = state
        self._last_ts = now
        return self._frames


class _AsyncWakeGate:
    """Monotonic lock-guarded wake gate preventing clear/check lost wakeups."""

    __slots__ = ("_lock", "_seq", "event")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seq = 0
        self.event = asyncio.Event()

    def snapshot(self) -> int:
        with self._lock:
            return self._seq

    def set(self) -> None:
        with self._lock:
            self._seq += 1
        self.event.set()

    def prepare_wait(self, seen_seq: int) -> bool:
        """Clear event if no wakeup occurred since `seen_seq`; return True if ready to wait."""
        with self._lock:
            if self._seq != seen_seq:
                return False
            self.event.clear()
            return True


class _ThreadWakeGate:
    """Thread-safe monotonic wake gate for `serve_forever` idling."""

    __slots__ = ("_lock", "_seq", "event")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seq = 0
        self.event = threading.Event()

    def snapshot(self) -> int:
        with self._lock:
            return self._seq

    def set(self) -> None:
        with self._lock:
            self._seq += 1
            self.event.set()

    def wait_if_unchanged(self, seen_seq: int, timeout_s: float) -> bool:
        with self._lock:
            if self._seq != seen_seq:
                return True
            self.event.clear()
        return self.event.wait(timeout_s)


async def _get_or_wake(
    queue: "asyncio.Queue",
    wake: asyncio.Event,
    *,
    wake_lock: threading.Lock | threading.RLock | None = None,
    get_seq=None,
    should_wake=None,
):
    """Return the next item of `queue`, or None when `wake` is set first (no timeout, no polling).

    When `wake_lock`/`get_seq`/`should_wake` are provided, a monotonic sequence
    check prevents lost wakeups between event clearing and queue inspection, and
    returns None immediately if the session has already been disabled.
    """
    if should_wake is not None and should_wake():
        return None
    if wake_lock is not None and get_seq is not None:
        with wake_lock:
            seq: int | None = get_seq()
            wake.clear()
    else:
        seq = None
        wake.clear()
    try:
        item = queue.get_nowait()
        if should_wake is not None and should_wake():
            return None
        return item
    except asyncio.QueueEmpty:
        pass
    if should_wake is not None and should_wake():
        return None
    if wake_lock is not None and get_seq is not None and seq is not None:
        with wake_lock:
            if get_seq() != seq or wake.is_set():
                return None
    getter = asyncio.ensure_future(queue.get())
    waker = asyncio.ensure_future(wake.wait())
    try:
        await asyncio.wait({getter, waker}, return_when=asyncio.FIRST_COMPLETED)
        if should_wake is not None and should_wake() and not getter.done():
            return None
        return getter.result() if getter.done() else None
    finally:
        for task in (getter, waker):
            if not task.done():
                task.cancel()
        await asyncio.gather(getter, waker, return_exceptions=True)


async def _wait_event_or_sleep(ev: asyncio.Event, timeout: float) -> None:
    """Wait until `ev` is set or `asyncio.sleep(timeout)` finishes."""
    if ev.is_set():
        return
    sleep_task = asyncio.ensure_future(asyncio.sleep(timeout))
    ev_task = asyncio.ensure_future(ev.wait())
    woke = [False]

    def _on_ev(_t: asyncio.Future) -> None:
        woke[0] = True
        if not sleep_task.done():
            sleep_task.cancel()

    ev_task.add_done_callback(_on_ev)
    try:
        await sleep_task
    except asyncio.CancelledError:
        if not woke[0]:
            raise
    finally:
        if not ev_task.done():
            ev_task.cancel()


_HAS_BLEAK_CACHE: bool | None = None


def _has_bleak() -> bool:
    global _HAS_BLEAK_CACHE
    if "bleak" in sys.modules:
        return sys.modules["bleak"] is not None
    cached = _HAS_BLEAK_CACHE
    if cached is not None:
        return cached
    try:
        found = importlib.util.find_spec("bleak") is not None
    except ValueError:
        found = True
    _HAS_BLEAK_CACHE = found
    return found


async def _scan_once(stop: threading.Event, target: tuple[str, int], mesh_target: tuple[str, int]) -> None:
    cfg = ble_config.load_config()
    want_local = bool(cfg.get("local_ble_enabled", True))
    BleakClient = None
    BleakScanner = None
    if want_local:
        try:
            from bleak import BleakClient as _BC, BleakScanner as _BS  # type: ignore[import-not-found]

            BleakClient, BleakScanner = _BC, _BS
        except ImportError:
            pass

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    try:
        await _scan_once_with_sock(sock, stop, target, mesh_target, BleakClient, BleakScanner)
    finally:
        try:
            sock.close()
        except OSError:
            pass


async def _scan_once_with_sock(
    sock: socket.socket,
    stop: threading.Event,
    target: tuple[str, int],
    mesh_target: tuple[str, int],
    BleakClient,
    BleakScanner,
) -> None:
    if sys.platform == "darwin" and (
        "objc" in sys.modules
        or str(getattr(BleakScanner, "__module__", "")).startswith("bleak")
        or str(getattr(BleakClient, "__module__", "")).startswith("bleak")
    ):
        _install_macos_autorelease_loop(asyncio.get_running_loop())
    dedup = FrameDeduplicator()
    forwarded = 0
    cfg = ble_config.load_config()

    mesh_state: dict[str, object] = {
        "net_id": b"",
        "gw_enabled": False,
        "prov_enabled": False,
        "rssi_min": cfg["mesh_proxy_rssi_min"],
        "filter": cfg["mesh_proxy_filter"],
        "reconnect_s": cfg["mesh_reconnect_s"],
        "connected": False,
        "proxy_rssi": 0,
        "error": "",
        "mismatched_network_ids": {},
    }
    # key -> (BLEDevice, name, rssi, last_seen_monotonic)
    proxies: dict[str, tuple[object, str, int, float]] = {}
    # real hardware MAC -> (BLEDevice, last_seen_monotonic) for macOS CoreBluetooth 0xFE95 GATT provisioning
    fe95_devices: dict[str, tuple[object, float]] = {}
    # CoreBluetooth peripheral UUID -> (mac, pdid, monotonic_ts) recovered from earlier 0xFE95 frames
    _uuid_meta: dict[str, tuple[str, int, float]] = {}
    _UUID_META_TTL_S = 60.0
    _seen_trim_ctr = 0
    scanner_holder: list[object | None] = [None]
    tx_queue: asyncio.Queue[list[bytes]] = asyncio.Queue(maxsize=64)
    rx_queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=128)
    prov_cmd_queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=64)
    status_dirty = True
    fwd_log_ts: float | None = None
    # One Event per open GATT session (Proxy tx loop, provisioning relay), signaled whenever gateway
    # link, provisioning, or config state changes so sessions can wait cleanly on their queue.
    mesh_wake: set[asyncio.Event] = set()
    active_sessions: set[str] = set()
    wake_lock = threading.RLock()
    wake_seq = [0]
    proxy_ready_gate = _AsyncWakeGate()
    bridge_wake_gate = _AsyncWakeGate()
    cfg_wake_gate = _AsyncWakeGate()
    proxy_ready_ev = proxy_ready_gate.event
    bridge_wake_ev = bridge_wake_gate.event
    cfg_wake_ev = cfg_wake_gate.event
    loop = asyncio.get_running_loop()

    def _rx_put(msg: dict[str, object]) -> bool:
        try:
            rx_queue.put_nowait(msg)
            return True
        except asyncio.QueueFull:
            return False

    def _bump_wake_seq() -> int:
        with wake_lock:
            wake_seq[0] += 1
            return wake_seq[0]

    def _read_wake_seq() -> int:
        with wake_lock:
            return wake_seq[0]

    def _wake_sessions() -> None:
        _bump_wake_seq()
        proxy_ready_gate.set()
        bridge_wake_gate.set()
        for ev in list(mesh_wake):
            ev.set()

    def _wake_loop_all() -> None:
        _wake_sessions()
        cfg_wake_gate.set()

    def _wake_from_thread() -> None:
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(_wake_loop_all)

    unbind_stop = wake_loop.bind_stop_wake(stop, _wake_from_thread, name="ble-scan-stop")
    add_cfg_listener = getattr(ble_config, "add_change_listener", None)
    unsub_cfg = add_cfg_listener(_wake_from_thread) if callable(add_cfg_listener) else None

    def _cache_uuid_meta(raw_addr: str, hw_mac: str, pdid: int, now: float) -> None:
        if raw_addr in _uuid_meta:
            _uuid_meta.pop(raw_addr, None)
        elif len(_uuid_meta) >= _MAX_UUID_MAC:
            _uuid_meta.pop(next(iter(_uuid_meta)), None)
        _uuid_meta[raw_addr] = (hw_mac, pdid, now)

    def _lookup_uuid_mac(raw_addr: str, now: float) -> str:
        ent = _uuid_meta.get(raw_addr)
        if ent is None:
            return raw_addr
        if (now - ent[2]) > _UUID_META_TTL_S:
            _uuid_meta.pop(raw_addr, None)
            return raw_addr
        return ent[0]

    def _ingest_adv_bytes(
        addr: str,
        rval: int,
        fe95_raw: bytes | None,
        psvc: bytes | None,
        dev_ref: object,
        dev_name: str,
    ) -> None:
        nonlocal forwarded, fwd_log_ts
        now: float | None = None

        # Layer 1 + Mesh discovery: passive 0xFE95 MiBeacon forwarding
        if fe95_raw is not None:
            prov_on = bool(cfg["mesh_enabled"] and cfg.get("mesh_prov_enabled"))
            is_non_mac_addr = bool(addr and (len(addr) != 17 or addr.count(":") != 5))
            if not prov_on and rval < int(cfg.get("rssi_min", -92)):
                fe95_raw = None
            elif not prov_on and 11 <= len(fe95_raw) <= 256 and (fe95_raw[0] & 0x10):
                now = time.monotonic()
                if is_non_mac_addr and addr not in _uuid_meta:
                    b5, b4, b3, b2, b1, b0 = fe95_raw[5:11]
                    _cache_uuid_meta(
                        addr,
                        f"{_HEX_UPPER[b0]}:{_HEX_UPPER[b1]}:{_HEX_UPPER[b2]}:{_HEX_UPPER[b3]}:{_HEX_UPPER[b4]}:{_HEX_UPPER[b5]}",
                        _STRUCT_FCTRL.unpack_from(fe95_raw, 0)[1],
                        now,
                    )
                if not dedup.allow(fe95_raw[5:11], fe95_raw[4], now):  # type: ignore[arg-type]
                    fe95_raw = None
            if fe95_raw is not None:
                if now is None:
                    now = time.monotonic()
                fb_mac = _lookup_uuid_mac(addr, now) if is_non_mac_addr else addr
                parsed = _parse_mibeacon_raw(fe95_raw, fallback_mac=fb_mac)
                if parsed is not None:
                    mac, pdid, cnt, raw_bytes = parsed
                    if is_non_mac_addr and (fe95_raw[0] & 0x10):
                        _cache_uuid_meta(addr, mac, pdid, now)
                    if prov_on:
                        if len(fe95_devices) >= _MAX_FE95_DEVS and mac not in fe95_devices:
                            oldest_m = min(fe95_devices, key=lambda k: fe95_devices[k][1])
                            fe95_devices.pop(oldest_m, None)
                        fe95_devices[mac] = (dev_ref, now)
                        allowed = dedup.allow(mac, cnt, now)
                    elif fe95_raw[0] & 0x10:
                        allowed = True
                    else:
                        allowed = dedup.allow(mac, cnt, now)
                    if allowed:
                        dgram = _encode_mibeacon_binary(mac, pdid, rval, raw_bytes)
                        try:
                            sock.sendto(dgram, target)
                            forwarded += 1
                            if fwd_log_ts is None or (now - fwd_log_ts) >= _FORWARD_LOG_S:
                                fwd_log_ts = now
                                _scan_log(f"forwarded {forwarded} MiBeacon frames -> {target[0]}:{target[1]}")
                        except OSError:
                            pass

        # Layer 2: passive 0x1828 Mesh Proxy discovery (verified against k3(NetKey))
        if psvc is not None and len(psvc) >= 9 and psvc[0] == 0x00 and mesh_state["net_id"]:
            if now is None:
                now = time.monotonic()
            if match_network_id(psvc, mesh_state["net_id"]):  # type: ignore[arg-type]
                pkey = addr or dev_name or str(id(dev_ref))
                prev_proxy = proxies.get(pkey)
                is_new = prev_proxy is None
                if is_new and len(proxies) >= _MAX_PROXIES:
                    oldest = min(proxies, key=lambda k: proxies[k][3])
                    proxies.pop(oldest, None)
                if (
                    prev_proxy is not None
                    and (now - prev_proxy[3]) < 15.0
                    and rval < (prev_proxy[2] - 12)
                ):
                    pass
                else:
                    proxies[pkey] = (dev_ref, dev_name, rval, now)
                if is_new:
                    proxy_ready_gate.set()
            else:
                nid_hex = psvc[1:9].hex()
                mismatches = mesh_state["mismatched_network_ids"]
                if isinstance(mismatches, dict):
                    if nid_hex not in mismatches and len(mismatches) >= 16:
                        mismatches.pop(next(iter(mismatches)), None)
                    mismatches[nid_hex] = now
                pool.record_mismatched_network_id(nid_hex, dev_name or "ble")
                _mismatch_log(
                    f"0x1828 proxy NetworkID mismatch (saw={nid_hex}, expected={bytes(mesh_state['net_id']).hex()})"  # type: ignore[arg-type]
                )

    def on_adv(dev, adv) -> None:
        nonlocal _seen_trim_ctr
        _seen_trim_ctr += 1
        if (_seen_trim_ctr & 0x7F) == 0 and scanner_holder[0] is not None:
            _trim_seen_devices(scanner_holder[0])
        sdata = getattr(adv, "service_data", None)
        if not sdata:
            return
        want_fe95 = bool(cfg["enabled"] or cfg["mesh_enabled"])
        want_mesh = bool(cfg["mesh_enabled"] and mesh_state["net_id"])
        fe95_raw = _find_service_bytes(sdata, FE95_SERVICE_UUID, "fe95") if want_fe95 else None
        psvc = _find_service_bytes(sdata, MESH_PROXY_SERVICE_UUID, "1828") if want_mesh else None
        if fe95_raw is None and (psvc is None or len(psvc) < 9):
            return
        rssi = getattr(adv, "rssi", -70)
        rval = rssi if isinstance(rssi, int) else -70
        addr = getattr(dev, "address", "") or ""
        name = getattr(dev, "name", "") or getattr(adv, "local_name", "") or ""
        _ingest_adv_bytes(addr, rval, fe95_raw, psvc, dev, name)

    def _fast_cb_fe95(uuid_str: str, rssi_i: int, fe95_raw: bytes) -> bool:
        if mesh_state["prov_enabled"] or cfg.get("mesh_prov_enabled"):
            return False
        if not (cfg["enabled"] or cfg["mesh_enabled"]):
            return True
        _ingest_adv_bytes(uuid_str, rssi_i, fe95_raw, None, None, "")
        return True

    def _on_esphome_adv(proxy_key: str, adv) -> None:
        want_fe95 = bool(cfg["enabled"] or cfg["mesh_enabled"])
        want_mesh = bool(cfg["mesh_enabled"] and mesh_state["net_id"])
        fe95_raw = adv.mibeacon_raw if want_fe95 else None
        psvc = adv.mesh_proxy_data if want_mesh else None
        if fe95_raw is None and (psvc is None or len(psvc) < 9):
            return
        need_target = (psvc is not None and len(psvc) >= 9) or bool(cfg["mesh_enabled"] and cfg.get("mesh_prov_enabled"))
        target_ref = EspHomeGattTarget(proxy_key, adv.mac, adv.address_type) if need_target else None
        _ingest_adv_bytes(adv.mac, adv.rssi, fe95_raw, psvc, target_ref, adv.local_name)

    pool = EspHomeScannerPool(on_adv=_on_esphome_adv)
    pool_task: asyncio.Task | None = None

    def _want_esphome(cur_cfg: dict) -> bool:
        return bool(cur_cfg.get("esphome_enabled", True) and cur_cfg.get("esphome_proxies"))

    def _to_proxy_entries(cur_cfg: dict) -> list[EspHomeProxyEntry]:
        return [
            EspHomeProxyEntry(
                host=str(item["host"]),
                port=int(item.get("port") or 6053),
                noise_psk=str(item.get("noise_psk") or ""),
                name=str(item.get("name") or ""),
            )
            for item in cur_cfg.get("esphome_proxies") or ()
            if isinstance(item, dict) and item.get("host")
        ]

    last_esphome_entries: list[EspHomeProxyEntry] | None = None

    async def _sync_esphome_pool(cur_cfg: dict) -> None:
        nonlocal pool_task, last_esphome_entries
        if _want_esphome(cur_cfg):
            entries = _to_proxy_entries(cur_cfg)
            if entries != last_esphome_entries:
                pool.set_proxies(entries)
                last_esphome_entries = entries
            if pool_task is None or pool_task.done():
                pool_task = asyncio.create_task(pool.run(stop.is_set), name="esphome-pool")
        elif pool_task is not None:
            pool_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await pool_task
            pool_task = None
            last_esphome_entries = None
            await pool.close()

    adv_tx_tasks: set[asyncio.Task] = set()

    def _spawn_adv_tx(pdus: list[bytes]) -> None:
        if not pdus or stop.is_set():
            return
        task = loop.create_task(pool.send_adv_pdus(pdus), name="esphome-adv-tx")
        adv_tx_tasks.add(task)
        task.add_done_callback(lambda t: adv_tx_tasks.discard(t))

    async def _mesh_bridge_task() -> None:
        """Maintain loopback TCP :15434 session with `ot/ble_gateway.py` ONLY when Mesh 2.0 is ON."""
        while not stop.is_set() and (cfg["enabled"] or cfg["mesh_enabled"]):
            if not cfg["mesh_enabled"]:
                b_seq = bridge_wake_gate.snapshot()
                mesh_state["gw_enabled"] = False
                mesh_state["net_id"] = b""
                proxies.clear()
                _wake_sessions()
                if not stop.is_set() and not cfg["mesh_enabled"] and bridge_wake_gate.prepare_wait(b_seq):
                    with contextlib.suppress(TimeoutError, asyncio.TimeoutError):
                        await asyncio.wait_for(bridge_wake_ev.wait(), timeout=30.0)
                continue
            reader = writer = None
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(mesh_target[0], mesh_target[1]),
                    timeout=3.0,
                )
                bsock = writer.get_extra_info("socket")
                if bsock is not None:
                    tcp_splice.tune_socket(bsock, keepalive=True, nodelay=True)
                log(f"Mesh 2.0 bridge connected -> {mesh_target[0]}:{mesh_target[1]}")

                async def _writer_loop(w: asyncio.StreamWriter | None = writer) -> None:
                    assert w is not None
                    # Ends when the reader loop below cancels it; stop / mesh off cancel the whole bridge task.
                    while True:
                        msg = await rx_queue.get()
                        lines = [(json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8")]
                        for _ in range(15):
                            try:
                                nxt = rx_queue.get_nowait()
                            except asyncio.QueueEmpty:
                                break
                            lines.append((json.dumps(nxt, separators=(",", ":")) + "\n").encode("utf-8"))
                        w.write(b"".join(lines))
                        await w.drain()

                wtask = asyncio.create_task(_writer_loop())
                rbuf = bytearray()
                try:
                    while True:
                        chunk = await reader.read(4096)
                        if not chunk:
                            break
                        rbuf.extend(chunk)
                        if len(rbuf) > 16384:
                            rbuf.clear()
                            continue
                        pos = 0
                        while True:
                            nl = rbuf.find(b"\n", pos)
                            if nl < 0:
                                break
                            raw_line = bytes(rbuf[pos:nl])
                            pos = nl + 1
                            try:
                                obj = json.loads(raw_line.decode("utf-8"))
                            except (UnicodeDecodeError, json.JSONDecodeError):
                                continue
                            if not isinstance(obj, dict):
                                continue
                            op = str(obj.get("op") or "")
                            if op == "mesh_cfg":
                                mesh_state["gw_enabled"] = bool(obj.get("enabled", False))
                                mesh_state["prov_enabled"] = bool(obj.get("prov_enabled", False))
                                nid_hex = str(obj.get("network_id") or "").strip()
                                try:
                                    nid = bytes.fromhex(nid_hex) if len(nid_hex) == 16 else b""
                                except ValueError:
                                    nid = b""
                                if nid != mesh_state["net_id"]:
                                    mismatches = mesh_state["mismatched_network_ids"]
                                    if isinstance(mismatches, dict):
                                        mismatches.clear()
                                mesh_state["net_id"] = nid
                                if isinstance(obj.get("rssi_min"), int):
                                    mesh_state["rssi_min"] = int(obj["rssi_min"])
                                if isinstance(obj.get("filter"), str):
                                    mesh_state["filter"] = obj["filter"]
                                if isinstance(obj.get("reconnect_s"), int):
                                    mesh_state["reconnect_s"] = int(obj["reconnect_s"])
                                _wake_sessions()
                            elif op == "proxy_tx":
                                raw_chunks = obj.get("chunks")
                                if isinstance(raw_chunks, list):
                                    parsed: list[bytes] = []
                                    for item in raw_chunks[:32]:
                                        if isinstance(item, str) and len(item) <= 1024:
                                            try:
                                                parsed.append(bytes.fromhex(item))
                                            except ValueError:
                                                pass
                                    if parsed:
                                        if mesh_state["connected"]:
                                            try:
                                                tx_queue.put_nowait(parsed)
                                            except asyncio.QueueFull:
                                                pass
                                        elif _want_esphome(cfg) and pool.supports_adv_tx:
                                            adv_pdus = _extract_network_pdus_from_proxy_chunks(parsed)
                                            if adv_pdus:
                                                _spawn_adv_tx(adv_pdus)
                            elif op == "adv_tx":
                                raw_pdus = obj.get("pdus") if isinstance(obj.get("pdus"), list) else obj.get("chunks")
                                if isinstance(raw_pdus, list) and _want_esphome(cfg) and pool.supports_adv_tx:
                                    adv_pdus = []
                                    for item in raw_pdus[:32]:
                                        if isinstance(item, str) and 2 <= len(item) <= 512:
                                            try:
                                                adv_pdus.append(bytes.fromhex(item))
                                            except ValueError:
                                                pass
                                    if adv_pdus:
                                        _spawn_adv_tx(adv_pdus)
                            elif op in ("prov_connect", "prov_write", "prov_disconnect"):
                                try:
                                    prov_cmd_queue.put_nowait(obj)
                                except asyncio.QueueFull:
                                    pass
                        if pos:
                            del rbuf[:pos]
                finally:
                    wtask.cancel()
                    try:
                        await wtask
                    except asyncio.CancelledError:
                        pass
            except Exception:
                b_seq = bridge_wake_gate.snapshot()
                if not stop.is_set() and bridge_wake_gate.prepare_wait(b_seq):
                    with contextlib.suppress(TimeoutError, asyncio.TimeoutError):
                        await asyncio.wait_for(bridge_wake_ev.wait(), timeout=2.0)
            finally:
                mesh_state["gw_enabled"] = False
                mesh_state["prov_enabled"] = False
                _wake_sessions()
                for q in (tx_queue, rx_queue, prov_cmd_queue):
                    with contextlib.suppress(asyncio.QueueEmpty):
                        while not q.empty():
                            q.get_nowait()
                if writer is not None:
                    with contextlib.suppress(Exception):
                        writer.close()
                        await writer.wait_closed()

    failed_sessions = {"proxy": 0, "prov": 0}

    def _note_recovered(kind: str, what: str) -> None:
        n = failed_sessions[kind]
        if n:
            failed_sessions[kind] = 0
            log(f"{what} connected again after {n} failed attempt(s)")

    proxy_cooldown: dict[str, float] = {}
    last_proxy_state_msg: tuple | None = None

    def _emit_proxy_state(connected: bool, count: int, rssi: int, mtu: int | None, error: str) -> None:
        nonlocal last_proxy_state_msg
        key = (connected, count, rssi, mtu, error)
        if key == last_proxy_state_msg:
            return
        msg: dict[str, object] = {
            "op": "proxy_state",
            "connected": connected,
            "count": count,
            "rssi": rssi,
            "error": error,
        }
        if mtu is not None:
            msg["mtu"] = mtu
        if _rx_put(msg):
            last_proxy_state_msg = key

    async def _gatt_proxy_task() -> None:
        """Connect to one verified `0x1828` GATT Proxy node ONLY while `mesh_enabled=True`."""
        while not stop.is_set() and (cfg["enabled"] or cfg["mesh_enabled"]):
            p_seq = proxy_ready_gate.snapshot()
            if not (cfg["mesh_enabled"] and mesh_state["gw_enabled"] and mesh_state["net_id"]):
                mesh_state["connected"] = False
                mesh_state["proxy_rssi"] = 0
                if (
                    not stop.is_set()
                    and not (cfg["mesh_enabled"] and mesh_state["gw_enabled"] and mesh_state["net_id"])
                    and proxy_ready_gate.prepare_wait(p_seq)
                ):
                    with contextlib.suppress(TimeoutError, asyncio.TimeoutError):
                        await asyncio.wait_for(proxy_ready_ev.wait(), timeout=30.0)
                continue

            now = time.monotonic()
            picked = _pick_best_proxy(
                proxies,
                rssi_min=int(mesh_state["rssi_min"]),  # type: ignore[arg-type]
                name_filter=str(mesh_state["filter"] or ""),
                now=now,
                cooldown=proxy_cooldown,
            )
            if picked is None:
                _emit_proxy_state(False, len(proxies), 0, None, "")
                next_cd = [exp - now for exp in proxy_cooldown.values() if exp > now]
                idle_wait = max(0.5, min(30.0, min(next_cd))) if next_cd else 30.0
                if not stop.is_set() and proxy_ready_gate.prepare_wait(p_seq):
                    with contextlib.suppress(TimeoutError, asyncio.TimeoutError):
                        await asyncio.wait_for(proxy_ready_ev.wait(), timeout=idle_wait)
                continue

            _pkey, dev, prssi = picked
            disconnected = asyncio.Event()
            tx_wake = asyncio.Event()
            mesh_wake.add(tx_wake)
            active_sessions.add("proxy")

            def _on_disc(_client, ev: asyncio.Event = disconnected, wk: asyncio.Event = tx_wake) -> None:
                _bump_wake_seq()
                ev.set()
                wk.set()

            def _on_notify(_sender, data: bytes | bytearray) -> None:
                _rx_put({"op": "proxy_rx", "chunk": data.hex()})

            def _proxy_should_stop(ev: asyncio.Event = disconnected) -> bool:
                return bool(
                    stop.is_set()
                    or ev.is_set()
                    or not cfg["mesh_enabled"]
                    or not mesh_state["gw_enabled"]
                )

            try:
                _proxy_try_log(f"Mesh 2.0 connecting verified 0x1828 GATT Proxy (rssi={prssi}, candidates={len(proxies)})")
                if isinstance(dev, EspHomeGattTarget):

                    def _esp_on_conn(mtu: int, cur_rssi: int = prssi) -> None:
                        mesh_state["connected"] = True
                        mesh_state["proxy_rssi"] = cur_rssi
                        _note_recovered("proxy", "Mesh 2.0 GATT Proxy")
                        mesh_state["error"] = ""
                        _emit_proxy_state(True, len(proxies), cur_rssi, mtu, "")

                    end_reason = await pool.run_gatt_proxy_session(
                        dev,
                        on_connected=_esp_on_conn,
                        on_notify=lambda raw, cb=_on_notify: cb(None, raw),
                        get_tx_chunks=lambda wk=tx_wake, sw=_proxy_should_stop: _get_or_wake(
                            tx_queue,
                            wk,
                            wake_lock=wake_lock,
                            get_seq=_read_wake_seq,
                            should_wake=lambda: sw() or not _want_esphome(cfg),
                        ),
                        should_stop=lambda: bool(_proxy_should_stop() or not _want_esphome(cfg)),
                    )
                    if end_reason not in ("closed", "cancelled"):
                        raise RuntimeError(end_reason)
                elif BleakClient is not None:
                    async with BleakClient(dev, disconnected_callback=_on_disc, timeout=12.0) as client:
                        if int(getattr(client, "mtu_size", 23) or 23) <= 23:
                            acq_mtu = getattr(getattr(client, "_backend", None), "_acquire_mtu", None)
                            if callable(acq_mtu):
                                with contextlib.suppress(Exception):
                                    await acq_mtu()
                        mtu = int(getattr(client, "mtu_size", 23) or 23)
                        await client.start_notify(GATT_PROXY_DATA_OUT_UUID, _on_notify)
                        svcs = getattr(client, "services", None)
                        in_char = (
                            svcs.get_characteristic(GATT_PROXY_DATA_IN_UUID)
                            if svcs is not None and hasattr(svcs, "get_characteristic")
                            else None
                        ) or GATT_PROXY_DATA_IN_UUID
                        mesh_state["connected"] = True
                        mesh_state["proxy_rssi"] = prssi
                        _note_recovered("proxy", "Mesh 2.0 GATT Proxy")
                        mesh_state["error"] = ""
                        _emit_proxy_state(True, len(proxies), prssi, mtu, "")
                        while not _proxy_should_stop():
                            chunks = await _get_or_wake(
                                tx_queue,
                                tx_wake,
                                wake_lock=wake_lock,
                                get_seq=_read_wake_seq,
                                should_wake=_proxy_should_stop,
                            )
                            if chunks is None:
                                continue
                            for c in chunks:
                                await client.write_gatt_char(in_char, c, response=False)
                else:
                    raise RuntimeError("bleak unavailable for local GATT target")
            except Exception as exc:
                mesh_state["error"] = f"{type(exc).__name__}: {exc}"[:160]
                _proxy_end_log(f"Mesh 2.0 GATT Proxy session ended: {mesh_state['error']}")
                failed_sessions["proxy"] += 1
                proxies.pop(_pkey, None)
                now_cd = time.monotonic()
                if len(proxy_cooldown) >= 256:
                    for ck in [k for k, exp in proxy_cooldown.items() if exp <= now_cd]:
                        proxy_cooldown.pop(ck, None)
                    while len(proxy_cooldown) >= 256:
                        proxy_cooldown.pop(next(iter(proxy_cooldown)), None)
                proxy_cooldown[_pkey] = now_cd + max(15.0, float(mesh_state["reconnect_s"]))  # type: ignore[arg-type]
            finally:
                active_sessions.discard("proxy")
                mesh_wake.discard(tx_wake)
                mesh_state["connected"] = False
                _emit_proxy_state(False, len(proxies), 0, None, str(mesh_state["error"] or ""))

            if cfg["mesh_enabled"] and not stop.is_set():
                w_seq = proxy_ready_gate.snapshot()
                now_w = time.monotonic()
                has_other = any(proxy_cooldown.get(k, 0.0) <= now_w for k in proxies)
                wait_s = 1 if has_other else max(5, int(mesh_state["reconnect_s"]))  # type: ignore[arg-type]
                if not stop.is_set() and cfg["mesh_enabled"] and proxy_ready_gate.prepare_wait(w_seq):
                    with contextlib.suppress(TimeoutError, asyncio.TimeoutError):
                        await asyncio.wait_for(proxy_ready_ev.wait(), timeout=float(wait_s))

    async def _prov_gatt_task() -> None:
        """Opaque `0xFE95` GATT relay for `prov_mesh_secure` ONLY when `mesh_prov_enabled=True`."""
        char_uuids = {
            "control": PROV_CHAR_CONTROL_UUID,
            "secure_auth": PROV_CHAR_SECURE_AUTH_UUID,
        }
        while not stop.is_set() and (cfg["enabled"] or cfg["mesh_enabled"]):
            cmd = await prov_cmd_queue.get()
            if cmd.get("op") != "prov_connect":
                continue
            if not (cfg["mesh_enabled"] and cfg.get("mesh_prov_enabled") and mesh_state["prov_enabled"]):
                _rx_put({"op": "prov_connected", "ok": False, "error": "provisioning disabled"})
                continue
            mac = str(cmd.get("mac") or "").strip().upper()
            now = time.monotonic()
            cached = fe95_devices.get(mac)
            if cached is None or (now - cached[1]) > _FE95_DEV_STALE_S:
                _rx_put({"op": "prov_connected", "ok": False, "error": "device not in scan cache"})
                continue
            dev = cached[0]
            disc_evt = asyncio.Event()
            prov_wake = asyncio.Event()
            mesh_wake.add(prov_wake)
            active_sessions.add("prov")

            def _on_prov_disc(_client, ev: asyncio.Event = disc_evt, wk: asyncio.Event = prov_wake) -> None:
                _bump_wake_seq()
                ev.set()
                wk.set()

            def _prov_should_stop(ev: asyncio.Event = disc_evt) -> bool:
                return bool(
                    stop.is_set()
                    or ev.is_set()
                    or not cfg["mesh_enabled"]
                    or not cfg.get("mesh_prov_enabled")
                    or not mesh_state["prov_enabled"]
                )

            def _make_notify_cb(cname: str):
                def _cb(_sender, data: bytearray) -> None:
                    _rx_put({"op": "prov_notify", "char": cname, "data": bytes(data).hex()})

                return _cb

            try:
                _prov_try_log("Mesh provision connecting 0xFE95 GATT target")
                if isinstance(dev, EspHomeGattTarget):

                    def _esp_prov_conn(mtu: int, ver_str: str) -> None:
                        _note_recovered("prov", "Mesh provision GATT target")
                        _rx_put({"op": "prov_connected", "ok": True, "mtu": mtu, "version": ver_str, "error": ""})

                    end_reason = await pool.run_prov_session(
                        dev,
                        on_connected=_esp_prov_conn,
                        on_notify=lambda cname, raw, mk=_make_notify_cb: mk(cname)(None, bytearray(raw)),
                        next_cmd=lambda wk=prov_wake, sw=_prov_should_stop: _get_or_wake(
                            prov_cmd_queue,
                            wk,
                            wake_lock=wake_lock,
                            get_seq=_read_wake_seq,
                            should_wake=sw,
                        ),
                        should_stop=_prov_should_stop,
                    )
                    if end_reason not in ("closed", "cancelled"):
                        raise RuntimeError(end_reason)
                elif BleakClient is not None:
                    async with BleakClient(dev, disconnected_callback=_on_prov_disc, timeout=12.0) as client:
                        mtu = int(getattr(client, "mtu_size", 23) or 23)
                        ver_str = ""
                        with contextlib.suppress(Exception):
                            vraw = await client.read_gatt_char(PROV_CHAR_VERSION_UUID)
                            ver_str = bytes(vraw).decode("ascii", errors="ignore").strip("\x00 ")[:32]
                        await client.start_notify(PROV_CHAR_CONTROL_UUID, _make_notify_cb("control"))
                        await client.start_notify(PROV_CHAR_SECURE_AUTH_UUID, _make_notify_cb("secure_auth"))
                        _note_recovered("prov", "Mesh provision GATT target")
                        _rx_put({"op": "prov_connected", "ok": True, "mtu": mtu, "version": ver_str, "error": ""})
                        while not _prov_should_stop():
                            op_msg = await _get_or_wake(
                                prov_cmd_queue,
                                prov_wake,
                                wake_lock=wake_lock,
                                get_seq=_read_wake_seq,
                                should_wake=_prov_should_stop,
                            )
                            if op_msg is None:
                                continue
                            sub_op = str(op_msg.get("op") or "")
                            if sub_op == "prov_disconnect":
                                break
                            if sub_op == "prov_write":
                                cname = str(op_msg.get("char") or "")
                                cuuid = char_uuids.get(cname)
                                dhex = str(op_msg.get("data") or "").strip()
                                if cuuid and dhex and len(dhex) <= 1024:
                                    try:
                                        raw_w = bytes.fromhex(dhex)
                                    except ValueError:
                                        raw_w = b""
                                    if raw_w:
                                        await client.write_gatt_char(
                                            cuuid, raw_w, response=(cname == "control")
                                        )
                else:
                    raise RuntimeError("bleak unavailable for local provisioning target")
            except Exception as exc:
                err_txt = f"{type(exc).__name__}: {exc}"[:160]
                _prov_end_log(f"Mesh provision GATT session ended: {err_txt}")
                failed_sessions["prov"] += 1
                _rx_put({"op": "prov_disconnected", "reason": err_txt})
            else:
                _rx_put({"op": "prov_disconnected", "reason": "closed"})
            finally:
                active_sessions.discard("prov")
                mesh_wake.discard(prov_wake)

    mesh_tasks: list[asyncio.Task] = []

    async def _sync_mesh_tasks(want: bool) -> None:
        if want and not mesh_tasks:
            mesh_tasks.extend(
                [
                    asyncio.create_task(_mesh_bridge_task()),
                    asyncio.create_task(_gatt_proxy_task()),
                    asyncio.create_task(_prov_gatt_task()),
                ]
            )
        elif not want and mesh_tasks:
            _wake_sessions()
            old_tasks = list(mesh_tasks)
            for mt in old_tasks:
                mt.cancel()
            results = await asyncio.gather(*old_tasks, return_exceptions=True)
            for res in results:
                if isinstance(res, BaseException) and not isinstance(res, asyncio.CancelledError):
                    raise res
            mesh_tasks.clear()
            mesh_state["gw_enabled"] = False
            mesh_state["prov_enabled"] = False
            mesh_state["connected"] = False
            mesh_state["net_id"] = b""
            mesh_state["proxy_rssi"] = 0
            proxies.clear()
            fe95_devices.clear()
            for ev in list(mesh_wake):
                ev.set()
            mesh_wake.clear()
            for q in (tx_queue, rx_queue, prov_cmd_queue):
                with contextlib.suppress(asyncio.QueueEmpty):
                    while not q.empty():
                        q.get_nowait()
            if active_sessions or any(not t.done() for t in old_tasks):
                log(f"warning: clearing lingering BLE mesh session state ({sorted(active_sessions)})")
                active_sessions.clear()

    scanner_ref = None
    try:
        await _sync_mesh_tasks(bool(cfg["mesh_enabled"]))
        await _sync_esphome_pool(cfg)
        scanner_ctx = (
            BleakScanner(detection_callback=on_adv)
            if (BleakScanner is not None and bool(cfg.get("local_ble_enabled", True)))
            else contextlib.nullcontext(None)
        )
        local_active = BleakScanner is not None and bool(cfg.get("local_ble_enabled", True))
        async with scanner_ctx as scanner:
            scanner_ref = scanner
            scanner_holder[0] = scanner
            if scanner is not None:
                _install_cb_service_data_filter(scanner, fast_fe95=_fast_cb_fe95)
                log(f"CoreBluetooth/BlueZ passive scan active -> {target[0]}:{target[1]}")
            if _want_esphome(cfg):
                log(f"ESPHome Bluetooth Proxy pool active ({len(_to_proxy_entries(cfg))} node(s))")
            gate = _StatusGate()
            next_gc = time.monotonic() + 300.0
            while not stop.is_set():
                cfg_poll_s = _CONFIG_POLL_S
                c_seq = cfg_wake_gate.snapshot()
                if not stop.is_set() and cfg_wake_gate.prepare_wait(c_seq):
                    await _wait_event_or_sleep(cfg_wake_ev, cfg_poll_s)
                if stop.is_set():
                    break
                if scanner is not None:
                    _trim_seen_devices(
                        scanner,
                        force=not (mesh_state["gw_enabled"] or mesh_state["prov_enabled"]),
                    )
                now = time.monotonic()
                if now >= next_gc:
                    next_gc = now + 300.0
                    arp = _macos_autorelease_pool()
                    if arp is not None:
                        with arp():
                            gc.collect()
                    else:
                        gc.collect()
                prev_mesh = bool(cfg["mesh_enabled"])
                prev_prov = bool(cfg.get("mesh_prov_enabled"))
                cfg = ble_config.load_config()
                if not (cfg["enabled"] or cfg["mesh_enabled"]):
                    log("both BLE and Mesh disabled via :18088; stopping scan")
                    break
                want_local_now = bool(cfg.get("local_ble_enabled", True)) and _has_bleak()
                if not want_local_now and not _want_esphome(cfg):
                    log("both local BLE and ESPHome proxies disabled; stopping scan")
                    break
                if want_local_now != local_active:
                    log("local BLE toggle changed; cycling scanner session")
                    break
                await _sync_esphome_pool(cfg)
                if bool(cfg["mesh_enabled"]) != prev_mesh:
                    await _sync_mesh_tasks(bool(cfg["mesh_enabled"]))
                    status_dirty = True
                if bool(cfg.get("mesh_prov_enabled")) != prev_prov:
                    _wake_sessions()
                if not cfg.get("mesh_prov_enabled"):
                    fe95_devices.clear()
                elif fe95_devices:
                    cutoff = now - _FE95_DEV_STALE_S
                    for m in [k for k, v in fe95_devices.items() if v[1] < cutoff]:
                        fe95_devices.pop(m, None)
                esp_stats = pool.stats()
                frames_tx = gate.due(
                    now,
                    forwarded,
                    (str(mesh_state["error"] or ""), bool(mesh_state["connected"]), esp_stats[:3]),
                    status_dirty,
                )
                if frames_tx is not None:
                    ble_config.write_scanner_status(
                        scanning=True,
                        bleak_available=local_active or _has_bleak(),
                        frames_tx=frames_tx,
                        error=str(mesh_state["error"] or ""),
                        proxy_connected=bool(mesh_state["connected"]),
                        proxy_count=len(proxies),
                        proxy_rssi=int(mesh_state["proxy_rssi"] or 0),  # type: ignore[arg-type]
                        esphome_configured=esp_stats[0],
                        esphome_connected=esp_stats[1],
                        esphome_conflict=esp_stats[2],
                        esphome_adv_tx=esp_stats[3],
                    )
                    status_dirty = False
    finally:
        unbind_stop()
        if callable(unsub_cfg):
            with contextlib.suppress(Exception):
                unsub_cfg()
        seen = getattr(getattr(scanner_ref, "_backend", None), "seen_devices", None)
        if isinstance(seen, dict):
            seen.clear()
        pending_adv = list(adv_tx_tasks)
        for t in pending_adv:
            t.cancel()
        if pending_adv:
            await asyncio.gather(*pending_adv, return_exceptions=True)
        if pool_task is not None:
            pool_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await pool_task
        await pool.close()
        await _sync_mesh_tasks(False)
        sock.close()


def _write_stopped(bleak_ok: bool, error: str = "") -> None:
    ble_config.write_scanner_status(scanning=False, bleak_available=bleak_ok, frames_tx=0, error=error)


def serve_forever(stop: threading.Event | None = None) -> int:
    evt = stop if stop is not None else threading.Event()
    offline = _offline_env()
    if offline:
        log(f"offline mode ({offline}); idling")
        return 0

    target = _endpoint("XH_BLE_UDP_PORT", DEFAULT_UDP_PORT)
    mesh_target = _endpoint("XH_BLE_MESH_PORT", DEFAULT_MESH_PORT)
    idle_logged = False
    missing_logged = False
    bleak_ok = _has_bleak()
    idle_gate = _ThreadWakeGate()
    unbind_stop = wake_loop.bind_stop_wake(evt, idle_gate.set, name="ble-serve-stop")
    add_cfg_listener = getattr(ble_config, "add_change_listener", None)
    unsub_cfg = add_cfg_listener(idle_gate.set) if callable(add_cfg_listener) else None

    def _wait_idle(seen_seq: int, timeout_s: float) -> None:
        if not evt.is_set():
            if callable(unsub_cfg):
                idle_gate.wait_if_unchanged(seen_seq, timeout_s)
            else:
                evt.wait(timeout_s)

    try:
        while not evt.is_set():
            idle_seq = idle_gate.snapshot()
            cfg = ble_config.load_config()
            if not (cfg["enabled"] or cfg["mesh_enabled"]):
                if not idle_logged:
                    _write_stopped(bleak_ok)
                    log("disabled via :18088 config; scanner idling")
                    idle_logged = True
                _wait_idle(idle_seq, _CONFIG_POLL_S)
                continue

            want_local = bool(cfg.get("local_ble_enabled", True))
            want_esp = bool(cfg.get("esphome_enabled", True) and cfg.get("esphome_proxies"))
            if not want_local and not want_esp:
                if not idle_logged:
                    _write_stopped(bleak_ok)
                    log("local BLE and ESPHome proxies disabled via :18088; scanner idling")
                    idle_logged = True
                _wait_idle(idle_seq, _CONFIG_POLL_S)
                continue

            idle_logged = False
            if not bleak_ok and not want_esp:
                if not missing_logged:
                    _write_stopped(False, "bleak not installed on host (pip3 install bleak)")
                    log("bleak not installed; BLE scanner idling (install bleak to enable)")
                    missing_logged = True
                _wait_idle(idle_seq, _RETRY_SLEEP_S)
                continue

            missing_logged = False
            try:
                asyncio.run(_scan_once(evt, target, mesh_target))
            except Exception as exc:
                err_msg = f"{type(exc).__name__}: {exc}"[:160]
                _write_stopped(bleak_ok, err_msg)
                log(f"scanner error: {err_msg}; retrying in {_RETRY_SLEEP_S:.0f}s")
                _wait_idle(idle_seq, _RETRY_SLEEP_S)
    finally:
        unbind_stop()
        if callable(unsub_cfg):
            with contextlib.suppress(Exception):
                unsub_cfg()
        _write_stopped(_has_bleak())
        flush_all()
    return 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args:
        if len(args) == 1 and args[0] in _HELP_WORDS:
            write_line(sys.stdout, USAGE + "\n")
            return 0
        write_line(sys.stderr, f"ble_scanner.py: unexpected argument '{args[0]}'\n")
        write_line(sys.stderr, USAGE + "\n")
        return 2
    return serve_forever()


if __name__ == "__main__":
    raise SystemExit(main())
