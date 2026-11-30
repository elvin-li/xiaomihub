#!/usr/bin/env python3
"""Cross-platform Xiaomi 0xFE95 MiBeacon BLE scanner bridge (macOS CoreBluetooth / Linux BlueZ).

Passively scans BLE advertisements using `bleak` (optional dependency),
extracts Xiaomi `0xFE95` MiBeacon service data carrying a 6-byte device MAC,
deduplicates rapid advertisement bursts, and forwards compact JSON datagrams
over localhost UDP (`127.0.0.1:15433`) to `ot/ble_gateway.py`.

Zero secrets handled on the scanner side; never logs MAC addresses.
Respects `lan_plane.ble_mesh`, `XH_OFFLINE`, and `XH_BLE_GATEWAY_OFFLINE`.
"""
from __future__ import annotations

import asyncio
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

import lanplane  # noqa: E402
from loglimit import RateLimitedLog, flush_all, write_line  # noqa: E402

USAGE = """usage: ble_scanner.py   (takes no arguments)
Passive Xiaomi 0xFE95 MiBeacon scanner forwarding frames to 127.0.0.1:15433."""
_HELP_WORDS = ("-h", "--help", "help")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_OFFLINE_ENVS = ("XH_OFFLINE", "XH_BLE_GATEWAY_OFFLINE")

DEFAULT_TARGET_HOST = "127.0.0.1"
DEFAULT_UDP_PORT = 15433
_DEDUP_WINDOW_S = 1.5
_MAX_DEDUP_ENTRIES = 512
_RETRY_SLEEP_S = 10.0


def log(msg: str) -> None:
    write_line(sys.stderr, f"[ble-scan] {msg}\n")


_scan_log = RateLimitedLog(log, burst=10, window=60.0)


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


def extract_mibeacon_datagram(
    service_data: dict[str, bytes] | None,
    rssi: int,
    fallback_mac: str = "",
) -> tuple[str, int, bytes] | None:
    """Extract `(mac, frame_cnt, udp_json_bytes)` from a BLE `service_data` dict."""
    if not service_data:
        return None
    for uuid, raw in service_data.items():
        if "fe95" not in str(uuid).lower():
            continue
        if not isinstance(raw, (bytes, bytearray)) or len(raw) < 5 or len(raw) > 256:
            continue
        data = bytes(raw)
        fctrl, pdid, cnt = struct.unpack_from("<HHB", data, 0)
        has_mac = bool(fctrl & 0x0010)
        if has_mac:
            if len(data) < 11:
                continue
            mac = ":".join(f"{b:02X}" for b in data[5:11][::-1])
        elif fallback_mac and len(fallback_mac) == 17 and fallback_mac.count(":") == 5:
            mac = fallback_mac.upper()
        else:
            continue
        rval = max(-127, min(0, int(rssi))) if isinstance(rssi, int) else -70
        payload = json.dumps(
            {"m": mac, "p": pdid, "r": rval, "d": data.hex()},
            separators=(",", ":"),
        ).encode("utf-8")
        return mac, cnt, payload
    return None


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


async def _scan_once(stop: threading.Event, target: tuple[str, int]) -> None:
    from bleak import BleakScanner  # type: ignore[import-not-found]

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dedup = FrameDeduplicator()
    forwarded = 0

    def on_adv(dev, adv) -> None:
        nonlocal forwarded
        sdata = getattr(adv, "service_data", None)
        rssi = getattr(adv, "rssi", -70)
        addr = getattr(dev, "address", "") or ""
        item = extract_mibeacon_datagram(sdata, rssi if isinstance(rssi, int) else -70, fallback_mac=addr)
        if item is None:
            return
        mac, cnt, dgram = item
        now = time.monotonic()
        if not dedup.allow(mac, cnt, now):
            return
        try:
            sock.sendto(dgram, target)
            forwarded += 1
            if forwarded == 1 or forwarded % 100 == 0:
                _scan_log(f"forwarded {forwarded} MiBeacon frames -> {target[0]}:{target[1]}")
        except OSError:
            pass

    try:
        async with BleakScanner(detection_callback=on_adv):
            log(f"CoreBluetooth/BlueZ passive 0xFE95 scan active -> {target[0]}:{target[1]}")
            while not stop.is_set():
                await asyncio.sleep(0.5)
    finally:
        sock.close()


def serve_forever(stop: threading.Event | None = None) -> int:
    evt = stop if stop is not None else threading.Event()
    offline = _offline_env()
    if offline:
        log(f"offline mode ({offline}); idling")
        return 0
    if not lanplane.open_gate("ble_mesh"):
        log("lan_plane.ble_mesh gate closed; idling")
        return 0

    try:
        import bleak  # noqa: F401  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001
        log("bleak not installed; BLE scanner disabled (install bleak to enable)")
        return 0

    target = _target_endpoint()
    try:
        while not evt.is_set():
            try:
                asyncio.run(_scan_once(evt, target))
            except Exception as exc:  # noqa: BLE001
                log(f"scanner error: {type(exc).__name__}: {exc}; retrying in {_RETRY_SLEEP_S:.0f}s")
                evt.wait(_RETRY_SLEEP_S)
    finally:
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
