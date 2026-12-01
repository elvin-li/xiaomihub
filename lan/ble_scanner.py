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

import ble_config  # noqa: E402
from loglimit import RateLimitedLog, flush_all, write_line  # noqa: E402

USAGE = """usage: ble_scanner.py   (takes no arguments)
Passive Xiaomi 0xFE95 MiBeacon + optional Mesh 2.0 GATT Proxy scanner."""
_HELP_WORDS = ("-h", "--help", "help")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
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

_DEDUP_WINDOW_S = 1.5
_MAX_DEDUP_ENTRIES = 512
_RETRY_SLEEP_S = 10.0
_CONFIG_POLL_S = 2.0
_STATUS_FLUSH_S = 30.0
# `frames_tx` grows with every forwarded frame, so a write for it alone is the
# one that used to happen every 30 s forever; it is refreshed this often instead.
_STATUS_FRAMES_S = 120.0
# A changed state (error text, proxy link) is written at once unless the last
# write was less than this long ago; then on the first tick after it. A proxy
# link that flaps every reconnect cycle costs at most 12 writes a minute.
_STATUS_STATE_MIN_S = 5.0
# "forwarded N MiBeacon frames": the first frame, then one line per this many seconds.
_FORWARD_LOG_S = 600.0
_PROXY_STALE_S = 60.0
_MAX_PROXIES = 32
_MAX_FE95_DEVS = 64
_FE95_DEV_STALE_S = 120.0
# bleak keeps one (BLEDevice, AdvertisementData) per address in the backend's
# `seen_devices` and drops them only when a scan (re)starts. This scanner runs
# for the whole process and neighbours' phones rotate random addresses, so the
# map grew without bound (~0.5 MiB/min of dirty memory in hostd). Nothing here
# reads it (we keep our own `proxies` / `fe95_devices`), so it is emptied once
# it passes this many entries.
_SEEN_DEVICES_MAX = 256


def log(msg: str) -> None:
    write_line(sys.stderr, f"[ble-scan] {msg}\n")


_scan_log = RateLimitedLog(log, burst=10, window=60.0)
# One reachable-but-failing Mesh proxy or provisioning target is retried every
# reconnect_s (5 s minimum) and used to log two lines per retry. These four
# allow one line per minute each; the window's count of suppressed lines is
# logged when it closes. A success after failures gets one line of its own.
_proxy_try_log = RateLimitedLog(log, burst=1, window=60.0)
_proxy_end_log = RateLimitedLog(log, burst=1, window=60.0)
_prov_try_log = RateLimitedLog(log, burst=1, window=60.0)
_prov_end_log = RateLimitedLog(log, burst=1, window=60.0)


def _offline_env() -> str | None:
    for name in _OFFLINE_ENVS:
        val = (os.environ.get(name) or "").strip().lower()
        if val in _TRUE_FLAGS:
            return name
    return None


def _target_endpoint() -> tuple[str, int]:
    host = (os.environ.get("XH_BLE_TARGET_HOST") or DEFAULT_TARGET_HOST).strip() or DEFAULT_TARGET_HOST
    raw = (os.environ.get("XH_BLE_UDP_PORT") or "").strip()
    port = int(raw) if raw.isascii() and raw.isdigit() and 1 <= int(raw) <= 65535 else DEFAULT_UDP_PORT
    return host, port


def _mesh_endpoint() -> tuple[str, int]:
    host = (os.environ.get("XH_BLE_TARGET_HOST") or DEFAULT_TARGET_HOST).strip() or DEFAULT_TARGET_HOST
    raw = (os.environ.get("XH_BLE_MESH_PORT") or "").strip()
    port = int(raw) if raw.isascii() and raw.isdigit() and 1 <= int(raw) <= 65535 else DEFAULT_MESH_PORT
    return host, port


def _find_service_bytes(service_data: dict[str, bytes] | None, exact_uuid: str, needle: str) -> bytes | None:
    if not service_data:
        return None
    direct = service_data.get(exact_uuid)
    if isinstance(direct, (bytes, bytearray)):
        return bytes(direct)
    for uuid, raw in service_data.items():
        if needle in str(uuid).lower() and isinstance(raw, (bytes, bytearray)):
            return bytes(raw)
    return None


def extract_mibeacon_datagram(
    service_data: dict[str, bytes] | None,
    rssi: int,
    fallback_mac: str = "",
) -> tuple[str, int, bytes] | None:
    """Extract `(mac, frame_cnt, udp_json_bytes)` from a BLE `service_data` dict."""
    data = _find_service_bytes(service_data, FE95_SERVICE_UUID, "fe95")
    if data is None or len(data) < 5 or len(data) > 256:
        return None
    fctrl, pdid, cnt = struct.unpack_from("<HHB", data, 0)
    has_mac = bool(fctrl & 0x0010)
    if has_mac:
        if len(data) < 11:
            return None
        mac = ":".join(f"{b:02X}" for b in data[5:11][::-1])
    elif fallback_mac and len(fallback_mac) == 17 and fallback_mac.count(":") == 5:
        mac = fallback_mac.upper()
    else:
        return None
    rval = int(rssi) if isinstance(rssi, int) and not isinstance(rssi, bool) else -75
    if rval >= 0 or rval < -127:
        rval = -75
    payload = json.dumps(
        {"m": mac, "p": pdid, "r": rval, "d": data.hex()},
        separators=(",", ":"),
    ).encode("utf-8")
    return mac, cnt, payload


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


class FrameDeduplicator:
    """Suppress duplicate MiBeacon advertisement bursts within `_DEDUP_WINDOW_S`."""

    def __init__(self, window_s: float = _DEDUP_WINDOW_S) -> None:
        self._window_s = window_s
        self._seen: dict[tuple[str, int], float] = {}

    def allow(self, mac: str, frame_cnt: int, now: float) -> bool:
        key = (mac, frame_cnt)
        prev = self._seen.get(key)
        if prev is not None and (now - prev) < self._window_s:
            return False
        if len(self._seen) >= _MAX_DEDUP_ENTRIES:
            cutoff = now - self._window_s
            self._seen = {k: ts for k, ts in self._seen.items() if ts >= cutoff}
            if len(self._seen) >= _MAX_DEDUP_ENTRIES:
                self._seen.clear()
        self._seen[key] = now
        return True


def _pick_best_proxy(
    proxies: dict[str, tuple[object, str, int, float]],
    *,
    rssi_min: int,
    name_filter: str,
    now: float,
) -> tuple[str, object, int] | None:
    """Select the strongest fresh matching `0x1828` GATT Proxy candidate."""
    filt = name_filter.strip().lower()
    best: tuple[int, str, object] | None = None
    for key, (dev, name, rssi, seen) in list(proxies.items()):
        if (now - seen) > _PROXY_STALE_S:
            proxies.pop(key, None)
            continue
        if rssi < rssi_min:
            continue
        if filt and filt not in name.lower() and filt not in key.lower():
            continue
        if best is None or rssi > best[0]:
            best = (rssi, key, dev)
    if best is None:
        return None
    return best[1], best[2], best[0]


def _trim_seen_devices(scanner: object) -> int:
    """Empty bleak's backend `seen_devices` once it holds more than `_SEEN_DEVICES_MAX` entries.

    Returns the number of entries dropped. `_backend.seen_devices` is a bleak
    private attribute: when it is missing or not a dict (other bleak version or
    backend) nothing happens. Runs on the event loop, like bleak's own
    detection callbacks, so it cannot interleave with an insert. bleak 3.0.2
    never reads an old entry back; a future bleak that merged scan responses
    through this map would lose one merge per clear.
    """
    seen = getattr(getattr(scanner, "_backend", None), "seen_devices", None)
    if not isinstance(seen, dict) or len(seen) <= _SEEN_DEVICES_MAX:
        return 0
    dropped = len(seen)
    seen.clear()
    return dropped


class _StatusGate:
    """Decide when `ble-scanner-status.json` is rewritten and which `frames_tx` it carries.

    A write is due at once when `dirty` is set. A changed `state` (error text, proxy
    link) is due at once too, unless the last write was under `state_min_s` ago; then
    the first tick after that writes it (a flapping link is not one write per flip).
    Otherwise a write is due every `flush_s`, as before (ble_config skips the disk
    write when the bytes are unchanged, and a deleted file comes back). Only `frames_tx`
    is held back: unless a write is forced by a state change it keeps the value written
    last, and moves on at most every `frames_s`.
    """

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


async def _get_or_wake(queue: "asyncio.Queue", wake: asyncio.Event):
    """Return the next item of `queue`, or None when `wake` is set first (no timeout, no polling).

    `wake` is cleared on entry: the caller has just evaluated its loop condition
    with no await in between, so a change that set it earlier is already seen.
    """
    wake.clear()
    getter = asyncio.ensure_future(queue.get())
    waker = asyncio.ensure_future(wake.wait())
    try:
        await asyncio.wait({getter, waker}, return_when=asyncio.FIRST_COMPLETED)
        return getter.result() if getter.done() else None
    finally:
        getter.cancel()
        waker.cancel()


async def _scan_once(stop: threading.Event, target: tuple[str, int], mesh_target: tuple[str, int]) -> None:
    from bleak import BleakClient, BleakScanner  # type: ignore[import-not-found]

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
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
    }
    # key -> (BLEDevice, name, rssi, last_seen_monotonic)
    proxies: dict[str, tuple[object, str, int, float]] = {}
    # real hardware MAC -> (BLEDevice, last_seen_monotonic) for macOS CoreBluetooth 0xFE95 GATT provisioning
    fe95_devices: dict[str, tuple[object, float]] = {}
    tx_queue: asyncio.Queue[list[bytes]] = asyncio.Queue(maxsize=64)
    rx_queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=128)
    prov_cmd_queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=64)
    status_dirty = True
    fwd_log_ts: float | None = None
    # One Event per open GATT session (Proxy tx loop, provisioning relay). Set whenever a flag the
    # session loops used to poll once a second changes (gateway link, prov flag, config), so they
    # can block on their queue instead of waking up to look.
    mesh_wake: set[asyncio.Event] = set()

    def _wake_sessions() -> None:
        for ev in list(mesh_wake):
            ev.set()

    def on_adv(dev, adv) -> None:
        nonlocal forwarded, fwd_log_ts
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
        now = time.monotonic()

        # Layer 1 + Mesh discovery: passive 0xFE95 MiBeacon forwarding
        if fe95_raw is not None:
            item = extract_mibeacon_datagram({FE95_SERVICE_UUID: fe95_raw}, rval, fallback_mac=addr)
            if item is not None:
                mac, cnt, dgram = item
                if cfg["mesh_enabled"] and cfg.get("mesh_prov_enabled"):
                    if len(fe95_devices) >= _MAX_FE95_DEVS and mac not in fe95_devices:
                        oldest_m = min(fe95_devices, key=lambda k: fe95_devices[k][1])
                        fe95_devices.pop(oldest_m, None)
                    fe95_devices[mac] = (dev, now)
                if dedup.allow(mac, cnt, now):
                    try:
                        sock.sendto(dgram, target)
                        forwarded += 1
                        if fwd_log_ts is None or (now - fwd_log_ts) >= _FORWARD_LOG_S:
                            fwd_log_ts = now
                            _scan_log(f"forwarded {forwarded} MiBeacon frames -> {target[0]}:{target[1]}")
                    except OSError:
                        pass

        # Layer 2: passive 0x1828 Mesh Proxy discovery (verified against k3(NetKey))
        if psvc is not None and len(psvc) >= 9:
            if match_network_id(psvc, mesh_state["net_id"]):  # type: ignore[arg-type]
                name = getattr(dev, "name", "") or getattr(adv, "local_name", "") or ""
                pkey = addr or name or str(id(dev))
                if len(proxies) >= _MAX_PROXIES and pkey not in proxies:
                    oldest = min(proxies, key=lambda k: proxies[k][3])
                    proxies.pop(oldest, None)
                proxies[pkey] = (dev, name, rval, now)

    async def _mesh_bridge_task() -> None:
        """Maintain loopback TCP :15434 session with `ot/ble_gateway.py` ONLY when Mesh 2.0 is ON."""
        while not stop.is_set() and (cfg["enabled"] or cfg["mesh_enabled"]):
            if not cfg["mesh_enabled"]:
                mesh_state["gw_enabled"] = False
                mesh_state["net_id"] = b""
                proxies.clear()
                _wake_sessions()
                await asyncio.sleep(1.0)
                continue
            reader = writer = None
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(mesh_target[0], mesh_target[1]),
                    timeout=3.0,
                )
                log(f"Mesh 2.0 bridge connected -> {mesh_target[0]}:{mesh_target[1]}")

                async def _writer_loop() -> None:
                    assert writer is not None
                    # Ends when the reader loop below cancels it; stop / mesh off cancel the whole bridge task.
                    while True:
                        msg = await rx_queue.get()
                        writer.write((json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8"))
                        await writer.drain()

                wtask = asyncio.create_task(_writer_loop())
                rbuf = b""
                try:
                    while True:
                        chunk = await reader.read(4096)
                        if not chunk:
                            break
                        rbuf += chunk
                        if len(rbuf) > 16384:
                            rbuf = b""
                            continue
                        while b"\n" in rbuf:
                            nl = rbuf.index(b"\n")
                            raw_line = rbuf[:nl]
                            rbuf = rbuf[nl + 1 :]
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
                                        try:
                                            tx_queue.put_nowait(parsed)
                                        except asyncio.QueueFull:
                                            pass
                            elif op in ("prov_connect", "prov_write", "prov_disconnect"):
                                try:
                                    prov_cmd_queue.put_nowait(obj)
                                except asyncio.QueueFull:
                                    pass
                finally:
                    wtask.cancel()
                    try:
                        await wtask
                    except asyncio.CancelledError:
                        pass
            except Exception:  # noqa: BLE001
                await asyncio.sleep(2.0)
            finally:
                mesh_state["gw_enabled"] = False
                mesh_state["prov_enabled"] = False
                _wake_sessions()
                for q in (tx_queue, prov_cmd_queue):
                    while not q.empty():
                        try:
                            q.get_nowait()
                        except asyncio.QueueEmpty:
                            break
                if writer is not None:
                    try:
                        writer.close()
                        await writer.wait_closed()
                    except Exception:  # noqa: BLE001
                        pass

    failed_sessions = {"proxy": 0, "prov": 0}

    def _note_recovered(kind: str, what: str) -> None:
        n = failed_sessions[kind]
        if n:
            failed_sessions[kind] = 0
            log(f"{what} connected again after {n} failed attempt(s)")

    async def _gatt_proxy_task() -> None:
        """Connect to one verified `0x1828` GATT Proxy node ONLY while `mesh_enabled=True`."""
        while not stop.is_set() and (cfg["enabled"] or cfg["mesh_enabled"]):
            if not (cfg["mesh_enabled"] and mesh_state["gw_enabled"] and mesh_state["net_id"]):
                mesh_state["connected"] = False
                mesh_state["proxy_rssi"] = 0
                await asyncio.sleep(1.0)
                continue

            now = time.monotonic()
            picked = _pick_best_proxy(
                proxies,
                rssi_min=int(mesh_state["rssi_min"]),  # type: ignore[arg-type]
                name_filter=str(mesh_state["filter"] or ""),
                now=now,
            )
            if picked is None:
                try:
                    rx_queue.put_nowait(
                        {
                            "op": "proxy_state",
                            "connected": False,
                            "count": len(proxies),
                            "rssi": 0,
                            "error": "",
                        }
                    )
                except asyncio.QueueFull:
                    pass
                await asyncio.sleep(2.0)
                continue

            _pkey, dev, prssi = picked
            disconnected = asyncio.Event()
            tx_wake = asyncio.Event()
            mesh_wake.add(tx_wake)

            def _on_disc(_client) -> None:
                disconnected.set()
                tx_wake.set()

            def _on_notify(_sender, data: bytearray) -> None:
                try:
                    rx_queue.put_nowait({"op": "proxy_rx", "chunk": bytes(data).hex()})
                except asyncio.QueueFull:
                    pass

            try:
                _proxy_try_log(f"Mesh 2.0 connecting verified 0x1828 GATT Proxy (rssi={prssi}, candidates={len(proxies)})")
                async with BleakClient(dev, disconnected_callback=_on_disc, timeout=12.0) as client:
                    mtu = int(getattr(client, "mtu_size", 23) or 23)
                    await client.start_notify(GATT_PROXY_DATA_OUT_UUID, _on_notify)
                    mesh_state["connected"] = True
                    mesh_state["proxy_rssi"] = prssi
                    _note_recovered("proxy", "Mesh 2.0 GATT Proxy")
                    mesh_state["error"] = ""
                    try:
                        rx_queue.put_nowait(
                            {
                                "op": "proxy_state",
                                "connected": True,
                                "count": len(proxies),
                                "rssi": prssi,
                                "mtu": mtu,
                                "error": "",
                            }
                        )
                    except asyncio.QueueFull:
                        pass
                    while (
                        not stop.is_set()
                        and not disconnected.is_set()
                        and cfg["mesh_enabled"]
                        and mesh_state["gw_enabled"]
                    ):
                        chunks = await _get_or_wake(tx_queue, tx_wake)
                        if chunks is None:
                            continue
                        for c in chunks:
                            await client.write_gatt_char(GATT_PROXY_DATA_IN_UUID, c, response=False)
            except Exception as exc:  # noqa: BLE001
                mesh_state["error"] = f"{type(exc).__name__}: {exc}"[:160]
                _proxy_end_log(f"Mesh 2.0 GATT Proxy session ended: {mesh_state['error']}")
                failed_sessions["proxy"] += 1
            finally:
                mesh_wake.discard(tx_wake)
                mesh_state["connected"] = False
                try:
                    rx_queue.put_nowait(
                        {
                            "op": "proxy_state",
                            "connected": False,
                            "count": len(proxies),
                            "rssi": 0,
                            "error": str(mesh_state["error"] or ""),
                        }
                    )
                except asyncio.QueueFull:
                    pass

            if cfg["mesh_enabled"] and not stop.is_set():
                wait_s = max(5, int(mesh_state["reconnect_s"]))  # type: ignore[arg-type]
                for _ in range(wait_s):
                    if stop.is_set() or not cfg["mesh_enabled"]:
                        break
                    await asyncio.sleep(1.0)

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
                try:
                    rx_queue.put_nowait({"op": "prov_connected", "ok": False, "error": "provisioning disabled"})
                except asyncio.QueueFull:
                    pass
                continue
            mac = str(cmd.get("mac") or "").strip().upper()
            now = time.monotonic()
            cached = fe95_devices.get(mac)
            if cached is None or (now - cached[1]) > _FE95_DEV_STALE_S:
                try:
                    rx_queue.put_nowait({"op": "prov_connected", "ok": False, "error": "device not in scan cache"})
                except asyncio.QueueFull:
                    pass
                continue
            dev = cached[0]
            disc_evt = asyncio.Event()
            prov_wake = asyncio.Event()
            mesh_wake.add(prov_wake)

            def _on_prov_disc(_client) -> None:
                disc_evt.set()
                prov_wake.set()

            def _make_notify_cb(cname: str):
                def _cb(_sender, data: bytearray) -> None:
                    try:
                        rx_queue.put_nowait({"op": "prov_notify", "char": cname, "data": bytes(data).hex()})
                    except asyncio.QueueFull:
                        pass

                return _cb

            try:
                _prov_try_log("Mesh provision connecting 0xFE95 GATT target")
                async with BleakClient(dev, disconnected_callback=_on_prov_disc, timeout=12.0) as client:
                    mtu = int(getattr(client, "mtu_size", 23) or 23)
                    ver_str = ""
                    try:
                        vraw = await client.read_gatt_char(PROV_CHAR_VERSION_UUID)
                        ver_str = bytes(vraw).decode("ascii", errors="ignore").strip("\x00 ")[:32]
                    except Exception:  # noqa: BLE001
                        pass
                    await client.start_notify(PROV_CHAR_CONTROL_UUID, _make_notify_cb("control"))
                    await client.start_notify(PROV_CHAR_SECURE_AUTH_UUID, _make_notify_cb("secure_auth"))
                    _note_recovered("prov", "Mesh provision GATT target")
                    try:
                        rx_queue.put_nowait(
                            {"op": "prov_connected", "ok": True, "mtu": mtu, "version": ver_str, "error": ""}
                        )
                    except asyncio.QueueFull:
                        pass
                    while (
                        not stop.is_set()
                        and not disc_evt.is_set()
                        and cfg["mesh_enabled"]
                        and cfg.get("mesh_prov_enabled")
                        and mesh_state["prov_enabled"]
                    ):
                        op_msg = await _get_or_wake(prov_cmd_queue, prov_wake)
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
            except Exception as exc:  # noqa: BLE001
                err_txt = f"{type(exc).__name__}: {exc}"[:160]
                _prov_end_log(f"Mesh provision GATT session ended: {err_txt}")
                failed_sessions["prov"] += 1
                try:
                    rx_queue.put_nowait({"op": "prov_disconnected", "reason": err_txt})
                except asyncio.QueueFull:
                    pass
            else:
                try:
                    rx_queue.put_nowait({"op": "prov_disconnected", "reason": "closed"})
                except asyncio.QueueFull:
                    pass
            finally:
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
            for mt in mesh_tasks:
                mt.cancel()
            for mt in mesh_tasks:
                try:
                    await mt
                except asyncio.CancelledError:
                    pass
            mesh_tasks.clear()
            mesh_state["gw_enabled"] = False
            mesh_state["prov_enabled"] = False
            mesh_state["connected"] = False
            mesh_state["net_id"] = b""
            mesh_state["proxy_rssi"] = 0
            proxies.clear()

    try:
        await _sync_mesh_tasks(bool(cfg["mesh_enabled"]))
        scanner = BleakScanner(detection_callback=on_adv)
        async with scanner:
            log(f"CoreBluetooth/BlueZ passive scan active -> {target[0]}:{target[1]}")
            last_cfg_ts = time.monotonic()
            gate = _StatusGate()
            while not stop.is_set():
                await asyncio.sleep(1.0)
                _trim_seen_devices(scanner)
                now = time.monotonic()
                if (now - last_cfg_ts) >= _CONFIG_POLL_S:
                    last_cfg_ts = now
                    prev_mesh = bool(cfg["mesh_enabled"])
                    prev_prov = bool(cfg.get("mesh_prov_enabled"))
                    cfg = ble_config.load_config()
                    if not (cfg["enabled"] or cfg["mesh_enabled"]):
                        log("both BLE and Mesh disabled via :18088; stopping scan")
                        break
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
                frames_tx = gate.due(
                    now, forwarded, (str(mesh_state["error"] or ""), bool(mesh_state["connected"])), status_dirty
                )
                if frames_tx is not None:
                    ble_config.write_scanner_status(
                        scanning=True,
                        bleak_available=True,
                        frames_tx=frames_tx,
                        error=str(mesh_state["error"] or ""),
                        proxy_connected=bool(mesh_state["connected"]),
                        proxy_count=len(proxies),
                        proxy_rssi=int(mesh_state["proxy_rssi"] or 0),  # type: ignore[arg-type]
                    )
                    status_dirty = False
    finally:
        await _sync_mesh_tasks(False)
        sock.close()


def serve_forever(stop: threading.Event | None = None) -> int:
    evt = stop if stop is not None else threading.Event()
    offline = _offline_env()
    if offline:
        log(f"offline mode ({offline}); idling")
        return 0

    target = _target_endpoint()
    mesh_target = _mesh_endpoint()
    idle_logged = False
    missing_logged = False
    try:
        while not evt.is_set():
            cfg = ble_config.load_config()
            bleak_ok = importlib.util.find_spec("bleak") is not None
            if not (cfg["enabled"] or cfg["mesh_enabled"]):
                if not idle_logged:
                    ble_config.write_scanner_status(
                        scanning=False,
                        bleak_available=bleak_ok,
                        frames_tx=0,
                        error="",
                    )
                    log("disabled via :18088 config; scanner idling")
                    idle_logged = True
                evt.wait(_CONFIG_POLL_S)
                continue

            idle_logged = False
            if not bleak_ok:
                if not missing_logged:
                    ble_config.write_scanner_status(
                        scanning=False,
                        bleak_available=False,
                        frames_tx=0,
                        error="bleak not installed on host (pip3 install bleak)",
                    )
                    log("bleak not installed; BLE scanner idling (install bleak to enable)")
                    missing_logged = True
                evt.wait(_RETRY_SLEEP_S)
                continue

            missing_logged = False
            try:
                asyncio.run(_scan_once(evt, target, mesh_target))
            except Exception as exc:  # noqa: BLE001
                err_msg = f"{type(exc).__name__}: {exc}"[:160]
                ble_config.write_scanner_status(
                    scanning=False,
                    bleak_available=True,
                    frames_tx=0,
                    error=err_msg,
                )
                log(f"scanner error: {err_msg}; retrying in {_RETRY_SLEEP_S:.0f}s")
                evt.wait(_RETRY_SLEEP_S)
    finally:
        ble_config.write_scanner_status(
            scanning=False,
            bleak_available=importlib.util.find_spec("bleak") is not None,
            frames_tx=0,
            error="",
        )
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
