#!/usr/bin/env python3
"""Xiaomi MiBeacon BLE + Experimental BLE Mesh 2.0 GATT Proxy Gateway worker.

Bridges host/BlueZ BLE (`lan/ble_scanner.py`) to `miio_client` (`127.0.0.1:54322`):

Layer 1 — MiBeacon BLE Broadcast Gateway (default on, `:18088`):
  - Receives 0xFE95 MiBeacon frames over local UDP (`0.0.0.0:15433`).
  - Publishes gateway props, handles downlink RPCs, authorizes `(mac, pdid)`
    devices via `_sync.ble_query_dev_list`, and fetches rules via `_sync.ble_query_prod`.
  - Decrypts MiBeacon payloads in RAM using `beaconkey` and emits keepalive,
    offline, and `_async.ble_event` uplinks.

Layer 2 — BLE Mesh 1.0/2.0 GATT Proxy Control Plane (default off, `:18088`):
  - Inactive when `mesh_enabled: false`.
  - When enabled, loads Mesh keys into RAM via `_sync.ble_mesh_ctl_info`, opens
    TCP proxy bridge (`0.0.0.0:15434`, sharing only `k3(NetKey)` Network ID),
    and translates SIG Mesh / Xiaomi `0x038F` PDUs bidirectionally.

Security invariants:
  - Never logs or persists `beaconkey`, `NetKey`, `AppKey`, `token`, MAC, or DID.
  - Respects `XH_OFFLINE` and `XH_BLE_GATEWAY_OFFLINE`.
"""
from __future__ import annotations

import codecs
import collections
import errno
import json
import math
import os
import selectors
import signal
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ble_config
import ble_mesh_provision as bmprov
import ble_mesh_proxy as bmp
import ha_mqtt
import mips_bt_bridge
from offline import store as offline_store
import safeio
from net import tcp_splice
import unihome_link
from loglimit import RateLimitedLog, flush_all, write_line

USAGE = """usage: ble_gateway.py   (takes no arguments)
Xiaomi MiBeacon BLE + optional Mesh 2.0 GATT Proxy gateway worker."""
_HELP_WORDS = ("-h", "--help", "help")
_OFFLINE_ENVS = ("XH_OFFLINE", "XH_BLE_GATEWAY_OFFLINE")

LOOPBACK = "127.0.0.1"
DEFAULT_MIIO_PORT = 54322
DEFAULT_UDP_PORT = 15433
DEFAULT_MESH_PORT = 15434
_BT_GW_VERSION = "4.0.11_0016"
_BT_GW_SDK_VER = "4.0.11_0000"
_BT_GW_FEATURE = "BLE-CG-MG-PB1-OTA-GC-AC"
_BT_GW_BUILD_INFO = "stable-4.0/V4.0.11-0-gfb4b359/2025-09-11-15:26:00"
_FILTER_RSSI_DELTA = 20

_MAX_UDP_BYTES = 1024
_MAX_TCP_LINE = 128 * 1024
_MAX_MESH_LINE = 16 * 1024
_MAX_CACHED_DEVS = 256
_MAX_INFLIGHT = 128
_MAX_CACHED_PRODS = 64
_DENIED_TTL_S = 1800.0
_DEFAULT_AUTH_TTL_S = 1800.0
_DEFAULT_PROD_TTL_S = 1800.0
_QUERY_BATCH_INTERVAL_S = 2.0
_MESH_QUERY_INTERVAL_S = 1.0
# The loop's select() pause: never longer than this (the loop's own timers are
# polled on it), shorter when a Mesh query flush falls due sooner.
_SELECT_MAX_S = 1.0
_SELECT_MIN_S = 0.02
_MESH_RPC_TIMEOUT_S = 3.0
_MESH_GET_TIMEOUT_S = 2.5
_MAX_PENDING_MESH_QUERIES = 32
_MAX_PENDING_MESH_RPCS = 32
_RECONNECT_SLEEP_S = 2.0
_CONFIG_POLL_S = 15.0
_STATUS_FLUSH_S = 30.0
_COUNTER_STATUS_FLUSH_S = 120.0
_MESH_CTL_RETRY_S = 30.0
_SEQ_BLOCK_RESERVE = 256
_MAC_RE = bmp._MAC_RE

_SHUTDOWN = threading.Event()
_WAKE_LOCK = threading.Lock()
_ACTIVE_WAKE_W: socket.socket | None = None
_RELOAD_EVT = threading.Event()


def _wake_loop() -> None:
    with _WAKE_LOCK:
        ww = _ACTIVE_WAKE_W
    if ww is not None:
        try:
            ww.send(b"\x01")
        except OSError:
            pass


def reload_offline_keys() -> None:
    """Wake running BLE gateway loop to hot-reload offline config and key bundle."""
    _RELOAD_EVT.set()
    _wake_loop()


def log(msg: str) -> None:
    write_line(sys.stderr, f"[ble-gw] {msg}\n")


_evt_log = RateLimitedLog(log, burst=5, window=60.0)
_ka_err_log = RateLimitedLog(lambda m: log(m), burst=2, window=300.0)
# Messages dropped because a handler could not digest them (see _guarded()).
_drop_log = RateLimitedLog(log, burst=3, window=60.0)
# "connected miio_client" once a minute however fast miio_client flaps; the
# window's count of suppressed lines is logged when it closes. A link that then
# holds for _LINK_STABLE_S gets one line of its own (see serve_forever()).
_conn_log = RateLimitedLog(log, burst=1, window=60.0)
_LINK_STABLE_S = 10.0
# Mesh GATT Proxy up/down lines: one of each per minute however fast the proxy
# flaps (the suppressed count is logged when the window closes), and one line
# when the proxy has held for _LINK_STABLE_S after short-lived connections.
_proxy_up_log = RateLimitedLog(log, burst=1, window=60.0)
_proxy_down_log = RateLimitedLog(log, burst=1, window=60.0)


class _PeriodicLog(RateLimitedLog):
    """One line per kind of routine event, then one summary every `interval` s.

    The first event after start (or after `rearm()`, which a failure calls)
    is logged as it is. After that the events are only counted; the next event
    that arrives once `interval` has passed emits one line with the totals
    since the last line. An event the caller marks `urgent`, or whose `key`
    differs from the previous one, is logged at once. There is no timer
    thread: like RateLimitedLog the window closes on the next call, and
    flush() (registered with flush_all()) reports what is still pending.
    """

    def __init__(self, emit, label: str, *, interval: float = 600.0, time_fn=time.monotonic):
        super().__init__(emit, window=interval, burst=1, time_fn=time_fn)
        self._label = label
        self._interval = float(interval)
        self._last: float | None = None
        self._key = None
        self._n = 0
        self._items = 0

    def event(self, msg: str, items: int = 1, *, key=None, urgent: bool = False) -> None:
        now = self._time()
        out: list[str] = []
        with self._lock:
            changed = self._last is not None and key != self._key
            if self._last is None or urgent or changed:
                if self._n:
                    out.append(self._summary_locked(now))
                out.append(msg)
                self._last = now
                self._key = key
            else:
                self._n += 1
                self._items += items
                if now - self._last >= self._interval:
                    out.append(self._summary_locked(now))
                    self._last = now
        for line in out:
            self._emit(line)

    def _summary_locked(self, now: float) -> str:
        span = 0.0 if self._last is None else now - self._last
        line = f"{self._label}: {self._n} more in the last {span:.0f}s (count total={self._items})"
        self._n = 0
        self._items = 0
        return line

    def rearm(self) -> None:
        """A failure happened: the next event is logged in full."""
        with self._lock:
            pending = self._summary_locked(self._time()) if self._n else ""
            self._last = None
            self._key = None
        if pending:
            self._emit(pending)

    def flush(self) -> None:
        with self._lock:
            pending = self._summary_locked(self._time()) if self._n else ""
        if pending:
            self._emit(pending.replace(" more in the last ", " more in the final ", 1))

    def reset(self) -> None:
        with self._lock:
            self._last = None
            self._key = None
            self._n = 0
            self._items = 0


# Routine keepalives and their acks: first one, then a summary every 10 minutes.
# A failure (keepalive error), a changed interval or a non-zero `demoted` is
# still logged at once.
_KA_LOG_S = 600.0
_ka_ack_log = _PeriodicLog(log, "keepalive ack", interval=_KA_LOG_S)
_mesh_ka_ack_log = _PeriodicLog(log, "mesh keepalive ack", interval=_KA_LOG_S)
_ka_sent_log = _PeriodicLog(log, "keepalive(uptype=2)", interval=_KA_LOG_S)
_mesh_ka_sent_log = _PeriodicLog(log, "mesh keepalive(uptype=2)", interval=_KA_LOG_S)
_ka_logs = (_ka_ack_log, _mesh_ka_ack_log, _ka_sent_log, _mesh_ka_sent_log)


def close() -> None:
    _SHUTDOWN.set()
    _wake_loop()


def _offline_env() -> str | None:
    for name in _OFFLINE_ENVS:
        if safeio.env_flag(name):
            return name
    return None


_DC_SLOTS = {"slots": True} if sys.version_info >= (3, 10) else {}
_HEX_UPPER = tuple(f"{i:02X}" for i in range(256))
_STRUCT_FCTRL = struct.Struct("<HHB")
_STRUCT_U16LE = struct.Struct("<H")
_STRUCT_TLV = struct.Struct("<HB")
_STRUCT_NONCE_V4 = struct.Struct("<6sH4B")
_STRUCT_NONCE_V2 = struct.Struct("<HHB3B5s")
_STRUCT_I16_LE = struct.Struct("<h")
_STRUCT_I16_U16_LE = struct.Struct("<hH")
_STRUCT_U32_LE = struct.Struct("<I")
_STRUCT_F32_LE = struct.Struct("<f")
_CLOUD_OFFLINE_CODES = frozenset({-30011, -30013})
_PLACEHOLDER_BKEY_BYTES = frozenset({b"\x00" * 12, b"\xff" * 12, b"\x00" * 16, b"\xff" * 16})
_CTR_CIPHER_MOD: tuple | None = None
_CTR_CIPHER_CHECKED = False


def is_placeholder_beaconkey(raw: str | bytes | bytearray | memoryview | None) -> bool:
    """Return True when `raw` is an all-zero or all-F Xiaomi placeholder beaconkey."""
    if raw is None:
        return False
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return len(raw) in (12, 16) and bytes(raw) in _PLACEHOLDER_BKEY_BYTES
    if isinstance(raw, str):
        s = raw.strip().lower()
        return len(s) in (24, 32) and (s == "0" * len(s) or s == "f" * len(s))
    return False


def expand_legacy_beaconkey(beaconkey: bytes) -> bytes:
    """Expand a 12-byte MiBeacon v2/v3 key to 16 bytes with fixed Xiaomi padding."""
    if len(beaconkey) == 12:
        return beaconkey[:6] + b"\x8d\x3d\x3c\x97" + beaconkey[6:12]
    return beaconkey


def _get_ctr_cipher():
    global _CTR_CIPHER_MOD, _CTR_CIPHER_CHECKED
    if not _CTR_CIPHER_CHECKED:
        _CTR_CIPHER_CHECKED = True
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # type: ignore[import-not-found]

            _CTR_CIPHER_MOD = (Cipher, algorithms, modes)
        except Exception:
            _CTR_CIPHER_MOD = None
    return _CTR_CIPHER_MOD


def _ccm_keystream_xor(key16: bytes, nonce13: bytes, data: bytes) -> bytes | None:
    """Decrypt legacy MiBeacon v2/v3 payload via AES-CCM counter keystream (block 1)."""
    if len(key16) != 16 or len(nonce13) != 13 or len(data) > 65535 * 16:
        return None
    if not data:
        return b""
    mod = _get_ctr_cipher()
    if mod is None:
        return None
    cipher_cls, algorithms, modes = mod
    enc = cipher_cls(algorithms.AES(key16), modes.CTR(b"\x01" + nonce13 + b"\x00\x01")).encryptor()
    return enc.update(data) + enc.finalize()


@dataclass(frozen=True, **_DC_SLOTS)
class MiBeaconFrame:
    """Parsed 0xFE95 MiBeacon service-data frame."""

    version: int
    frame_ctrl: int
    pdid: int
    frame_cnt: int
    mac: str
    mac_le: bytes
    is_encrypted: bool
    has_object: bool
    is_mesh: bool
    payload: bytes
    rssi: int = -70
    auth_mode: int = 0
    bond_ability: int = 0
    mesh_info: int = 0
    pb_type: int = 0
    mesh_ver: int = 0
    is_unprov: bool = False


class MiBeaconObject(NamedTuple):
    """One decoded MiBeacon TLV object `(eid, edata)`."""

    eid: int
    edata: bytes


@dataclass(**_DC_SLOTS)
class AuthedDevice:
    mac: str
    did: str
    pdid: int
    beaconkey: bytes
    spec_supported: bool
    expires_at: float
    last_rssi: int = -70
    last_seen: float = 0.0
    last_keepalive: float = 0.0
    last_ka_rssi: int = -128
    offline_s: float = 0.0
    filter_until: float = 0.0
    last_frm_cnt: int = -1
    last_event_ts: dict[int, float] = field(default_factory=dict)
    last_event_val: dict[int, bytes] = field(default_factory=dict)
    _aesccm_key: bytes = field(default=b"", repr=False)
    _aesccm_obj: object | None = field(default=None, repr=False)
    _key16_legacy: bytes = field(default=b"", repr=False)
    _key16_src: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        self._sync_legacy_key()

    def _sync_legacy_key(self) -> None:
        if self.beaconkey != self._key16_src:
            self._key16_src = self.beaconkey
            self._key16_legacy = expand_legacy_beaconkey(self.beaconkey)
            if self._aesccm_key and self._aesccm_key != self.beaconkey:
                self._aesccm_obj = None
                self._aesccm_key = b""

    def legacy_key16(self) -> bytes:
        if self.beaconkey != self._key16_src:
            self._sync_legacy_key()
        return self._key16_legacy


@dataclass(**_DC_SLOTS)
class ProdRules:
    pdid: int
    expires_at: float
    rssi_thr: int = -100
    # eid -> (intvl_s, delta)
    obj_rules: dict[int, tuple[int, int]] = field(default_factory=dict)


def parse_mibeacon(raw: bytes, rssi: int = -70, fallback_mac: str = "") -> MiBeaconFrame | None:
    """Parse raw Xiaomi 0xFE95 service data bytes into a `MiBeaconFrame`."""
    if not raw:
        return None
    rlen = len(raw)
    if rlen < 5 or rlen > 256:
        return None
    fctrl, pdid, frame_cnt = _STRUCT_FCTRL.unpack_from(raw, 0)
    version = (fctrl >> 12) & 0x0F
    is_encrypted = bool(fctrl & 0x0008)
    has_mac = bool(fctrl & 0x0010)
    has_cap = bool(fctrl & 0x0020)
    has_obj = bool(fctrl & 0x0040)
    is_mesh = bool(fctrl & 0x0080)

    pos = 5
    if has_mac:
        if pos + 6 > rlen:
            return None
        mac_le = raw[pos : pos + 6]
        b5, b4, b3, b2, b1, b0 = mac_le
        mac = f"{_HEX_UPPER[b0]}:{_HEX_UPPER[b1]}:{_HEX_UPPER[b2]}:{_HEX_UPPER[b3]}:{_HEX_UPPER[b4]}:{_HEX_UPPER[b5]}"
        pos += 6
    elif fallback_mac and _MAC_RE.fullmatch(fallback_mac):
        mac = fallback_mac.upper()
        mac_le = bytes.fromhex(mac.replace(":", ""))[::-1]
    else:
        return None

    bond_ability = 0
    if has_cap:
        if pos >= rlen:
            return None
        cap = raw[pos]
        pos += 1
        bond_ability = (cap >> 3) & 0x03
        # Combo Wi-Fi+BLE appends 2-byte Wi-Fi MAC suffix before IO cap.
        if bond_ability == 3:
            if pos + 2 > rlen:
                return None
            pos += 2
        if version >= 4 and (cap & 0x20):
            if pos + 2 > rlen:
                return None
            pos += 2

    registered = bool(fctrl & 0x0100)
    end = rlen
    mesh_info = 0
    pb_type = 0
    mesh_ver = 0
    is_unprov = False
    if version == 5 and is_mesh and (end - pos) >= 2:
        mesh_info = _STRUCT_U16LE.unpack_from(raw, end - 2)[0]
        end -= 2
        pb_type = mesh_info & 0x0003
        mesh_ver = (mesh_info >> 4) & 0x000F
        is_unprov = (not registered) and (mesh_info & 0xFFFC) == 0

    rval = int(rssi)
    if rval >= 0 or rval < -127:
        rval = -75
    return MiBeaconFrame(
        version=version,
        frame_ctrl=fctrl,
        pdid=pdid,
        frame_cnt=frame_cnt,
        mac=mac,
        mac_le=mac_le,
        is_encrypted=is_encrypted,
        has_object=has_obj,
        is_mesh=is_mesh,
        payload=raw[pos:end],
        rssi=rval,
        auth_mode=(fctrl >> 10) & 0x03,
        bond_ability=bond_ability,
        mesh_info=mesh_info,
        pb_type=pb_type,
        mesh_ver=mesh_ver,
        is_unprov=is_unprov,
    )


_get_aesccm = bmprov._get_aesccm


def decrypt_mibeacon(
    frame: MiBeaconFrame,
    beaconkey: bytes,
    *,
    _cipher=None,
    _key16: bytes = b"",
    full_cnt: int | None = None,
) -> tuple[bytes, int] | None:
    """Decrypt MiBeacon object payload. Returns `(plaintext, full_frm_cnt)` or None."""
    payload = frame.payload
    if not frame.has_object or not payload:
        return b"", frame.frame_cnt
    if not frame.is_encrypted:
        return payload, frame.frame_cnt
    if len(beaconkey) not in (12, 16) or is_placeholder_beaconkey(beaconkey):
        return None
    if frame.version >= 4:
        if len(payload) < 8 or len(beaconkey) != 16:
            return None
        key16 = beaconkey
        if _cipher is None:
            aesccm = _get_aesccm()
            if aesccm is None:
                return None
            _cipher = aesccm(key16, tag_length=4)
        c0, c1, c2 = payload[-7], payload[-6], payload[-5]
        eff_cnt = (
            full_cnt
            if full_cnt is not None
            else (frame.frame_cnt | (c0 << 8) | (c1 << 16) | (c2 << 24))
        )
        nonce = _STRUCT_NONCE_V4.pack(frame.mac_le, frame.pdid, frame.frame_cnt, c0, c1, c2)
        try:
            plain = _cipher.decrypt(nonce, payload[:-7] + payload[-4:], b"\x11")
            return plain, eff_cnt
        except Exception:
            return None

    if len(payload) < 5:
        return None
    key16 = _key16 if len(_key16) == 16 else expand_legacy_beaconkey(beaconkey)
    c0, c1, c2 = payload[-4], payload[-3], payload[-2]
    eff_cnt = (
        full_cnt
        if full_cnt is not None
        else (frame.frame_cnt | (c0 << 8) | (c1 << 16) | (c2 << 24))
    )
    nonce = _STRUCT_NONCE_V2.pack(frame.frame_ctrl, frame.pdid, frame.frame_cnt, c0, c1, c2, frame.mac_le)
    plain = _ccm_keystream_xor(key16, nonce, payload[:-4])
    if plain is None:
        return None
    pos, objs_ok, n_plain = 0, 0, len(plain)
    unpack_tlv = _STRUCT_TLV.unpack_from
    while pos + 3 <= n_plain:
        _eid, ln = unpack_tlv(plain, pos)
        pos += 3
        end = pos + ln
        if ln == 0 or end > n_plain:
            break
        pos = end
        objs_ok += 1
    if pos != n_plain or objs_ok == 0:
        return None
    return plain, eff_cnt


_EID_FLOAT_SPECS: dict[int, tuple[str, str, float, float]] = {
    0x4801: ("temperature", "sensor", -60.0, 125.0),
    0x4C01: ("temperature", "sensor", -60.0, 125.0),
    0x4805: ("illuminance", "sensor", 0.0, 200000.0),
    0x4807: ("illuminance", "sensor", 0.0, 200000.0),
    0x4808: ("humidity", "sensor", 0.0, 100.0),
    0x4C08: ("humidity", "sensor", 0.0, 100.0),
}
_EID_BOOL_BINARY: dict[int, str] = {
    0x1014: "moisture",
    0x4A12: "moisture",
    0x4806: "moisture",
    0x487B: "moisture",
    0x1015: "smoke",
    0x1016: "gas",
    0x1018: "light",
    0x483C: "motion",
    0x4A01: "motion",
    0x5412: "occupancy_close_range",
    0x5413: "occupancy_close_range",
}
_EID_BTN_PAIR: dict[int, str] = {0x4E01: "single", 0x4E02: "double"}
_EID_BTN_NIBBLE: dict[int, str] = {0xC: "single", 0xD: "double", 0xE: "long"}
_EID_BUTTON_NAMES: dict[int, str] = {0: "single", 1: "double", 2: "long"}
_EID_LOCK_ACTIONS: dict[int, str] = {
    0: "unlock_outside",
    1: "lock",
    2: "anti_lock_on",
    3: "anti_lock_off",
    4: "unlock_inside",
    5: "lock_inside",
    6: "child_lock_on",
    7: "child_lock_off",
    8: "lock_outside",
    15: "abnormal",
}
_EID_LOCK_METHODS: dict[int, str] = {
    0: "bluetooth",
    1: "password",
    2: "fingerprint",
    3: "nfc",
    4: "turntable",
    5: "face",
    6: "finger_vein",
    7: "palm_vein",
    15: "manual",
}


def decode_mibeacon_eid(eid: int, edata: bytes) -> list[tuple[str, object, str, dict]]:
    """Decode MiBeacon v2-v5 EIDs (including `0x4801..0x560E` and lock events)."""
    out: list[tuple[str, object, str, dict]] = []
    n = len(edata)
    if eid == 0x1004 and n == 2:
        out.append(("temperature", round(_STRUCT_I16_LE.unpack_from(edata, 0)[0] / 10.0, 1), "sensor", {}))
    elif eid == 0x1006 and n == 2:
        out.append(("humidity", round(_STRUCT_U16LE.unpack_from(edata, 0)[0] / 10.0, 1), "sensor", {}))
    elif eid == 0x100D and n == 4:
        t, h = _STRUCT_I16_U16_LE.unpack_from(edata, 0)
        out.append(("temperature", round(t / 10.0, 1), "sensor", {}))
        out.append(("humidity", round(h / 10.0, 1), "sensor", {}))
    elif eid in _EID_FLOAT_SPECS and n >= 4:
        val = _STRUCT_F32_LE.unpack_from(edata, 0)[0]
        if math.isfinite(val):
            v_r = round(val, 1)
            key, comp, lo, hi = _EID_FLOAT_SPECS[eid]
            if lo <= v_r <= hi:
                out.append((key, v_r, comp, {}))
    elif eid in (0x4802, 0x4C02) and n in (1, 4):
        val = float(edata[0]) if n == 1 else _STRUCT_F32_LE.unpack_from(edata, 0)[0]
        if math.isfinite(val):
            v_r = round(val, 1) if n == 4 else val
            if 0.0 <= v_r <= 100.0:
                out.append(("humidity", v_r, "sensor", {}))
    elif eid in (0x100A, 0x4803, 0x4C03, 0x5003) and n >= 1:
        out.append(("battery", min(100, max(0, int(edata[0]))), "sensor", {}))
    elif eid == 0x1007 and n == 3:
        out.append(("illuminance", int.from_bytes(edata, "little"), "sensor", {}))
    elif eid == 0x4C1D and n >= 2:
        co2 = _STRUCT_U16LE.unpack_from(edata, 0)[0]
        if 200 <= co2 <= 10000:
            out.append(("co2", co2, "sensor", {}))
    elif eid == 0x484E and n >= 1:
        mask = edata[0]
        out.append(("motion", "ON" if mask > 0 else "OFF", "binary_sensor", {}))
        out.append(("occupancy_zones_mask", mask, "sensor", {}))
        if mask > 0:
            low_bit = (mask & -mask).bit_length() - 1
            dist_m = round((low_bit + 1) * 0.75, 2)
            if math.isfinite(dist_m) and 0.0 < dist_m <= 10.0:
                out.append(("occupancy_distance_m", dist_m, "sensor", {}))
    elif eid == 0x4818 and n >= 2:
        idle = _STRUCT_U16LE.unpack_from(edata, 0)[0] if n < 4 else _STRUCT_U32_LE.unpack_from(edata, 0)[0]
        out.append(("no_motion_seconds", idle, "sensor", {}))
        out.append(("motion", "ON" if idle == 0 else "OFF", "binary_sensor", {}))
    elif eid == 0x1017 and n == 4:
        idle = _STRUCT_U32_LE.unpack_from(edata, 0)[0]
        out.append(("no_motion_seconds", idle, "sensor", {}))
        if idle > 0:
            out.append(("motion", "OFF", "binary_sensor", {}))
    elif eid == 0x4A08 and n >= 1:
        out.append(("motion", "ON", "binary_sensor", {}))
        if n >= 4:
            lux_f = _STRUCT_F32_LE.unpack_from(edata, 0)[0]
            if math.isfinite(lux_f):
                lux_r = round(lux_f, 1)
                if 0.0 <= lux_r <= 200000.0:
                    out.append(("illuminance", lux_r, "sensor", {}))
    elif eid == 0x4804 and n >= 1:
        if edata[0] == 1:
            out.append(("opening", "ON", "binary_sensor", {}))
        elif edata[0] == 2:
            out.append(("opening", "OFF", "binary_sensor", {}))
            out.append(("tamper", "OFF", "binary_sensor", {}))
    elif eid == 0x480C and n >= 1 and edata[0] in (0, 1):
        out.append(("opening", "ON" if edata[0] == 0 else "OFF", "binary_sensor", {}))
    elif eid == 0x1019 and n >= 1 and edata[0] in (0, 1, 2):
        out.append(("opening", "ON" if edata[0] != 1 else "OFF", "binary_sensor", {}))
    elif eid == 0x4A0F and n >= 1 and edata[0] == 1:
        out.append(("opening", "ON", "binary_sensor", {}))
        out.append(("tamper", "ON", "binary_sensor", {}))
    elif eid == 0x4A1A and n >= 1 and edata[0] == 1:
        out.append(("opening", "ON", "binary_sensor", {}))
        out.append(("door_left_open", "ON", "binary_sensor", {}))
    elif eid == 0x4E16:
        if n == 0 or edata[0] != 0:
            out.append(("motion", "ON", "binary_sensor", {}))
    elif eid == 0x4E17:
        if n == 0 or edata[0] != 0:
            out.append(("motion", "OFF", "binary_sensor", {}))
    elif eid in _EID_BOOL_BINARY and n >= 1:
        out.append((_EID_BOOL_BINARY[eid], "ON" if edata[0] != 0 else "OFF", "binary_sensor", {}))
    elif eid == 0x100E and n == 1:
        out.append(("lock", "LOCK" if (edata[0] & 0x01) else "UNLOCK", "lock", {}))
    elif eid == 0x000B and n >= 9:
        act_code, method_code = edata[0] & 0x0F, edata[0] >> 4
        act_name = _EID_LOCK_ACTIONS.get(act_code)
        if act_name is not None:
            method_name = _EID_LOCK_METHODS.get(method_code, f"method_{method_code}")
            key_num = int.from_bytes(edata[1:5], "little")
            dev_time = _STRUCT_U32_LE.unpack_from(edata, 5)[0]
            out.append(
                (
                    "lock_action",
                    act_name,
                    "sensor",
                    {"method": method_name, "key_id": "admin" if key_num == 0 else str(key_num), "device_time": dev_time},
                )
            )
            if act_code in (0, 4):
                out.append(("lock", "UNLOCK", "lock", {}))
            elif act_code in (1, 2, 5, 6, 7, 8):
                out.append(("lock", "LOCK", "lock", {}))
    elif eid == 0x1001 and n >= 3:
        btype = _EID_BUTTON_NAMES.get(edata[2], f"type_{edata[2]}")
        act = f"button_{edata[0]}_{btype}" if edata[0] > 0 else btype
        out.append(("action", act, "sensor", {}))
    elif eid in _EID_BTN_PAIR:
        suffix = f"_{edata[0]}" if n >= 1 and edata[0] not in (0, 1) else ""
        out.append(("action", f"{_EID_BTN_PAIR[eid]}{suffix}", "sensor", {}))
    elif eid in (0x4A0C, 0x4A0D, 0x4A0E, 0x4E0C, 0x4E0D, 0x4E0E, 0x560C, 0x560D, 0x560E):
        press = _EID_BTN_NIBBLE[eid & 0xF]
        suffix = f"_{edata[0]}" if n >= 1 and edata[0] not in (0, 1) else ""
        out.append(("action", f"{press}{suffix}", "sensor", {}))
    return out


def parse_mibeacon_objects(plaintext: bytes) -> list[MiBeaconObject]:
    """Decode TLV objects `[eid:u16le][len:u8][data:len]` from decrypted payload."""
    out: list[MiBeaconObject] = []
    pos = 0
    n = len(plaintext)
    unpack_tlv = _STRUCT_TLV.unpack_from
    while pos + 3 <= n:
        eid, elen = unpack_tlv(plaintext, pos)
        pos += 3
        if pos + elen > n:
            break
        out.append(MiBeaconObject(eid, plaintext[pos : pos + elen]))
        pos += elen
    return out


def _obj_delta_exceeds(old: bytes, new: bytes, delta: int) -> bool:
    if old == new:
        return False
    n = len(old)
    if delta <= 0 or n != len(new):
        return True
    if n <= 4:
        return abs(int.from_bytes(new, "little") - int.from_bytes(old, "little")) >= delta
    if old[:-4] != new[:-4]:
        return True
    return abs(int.from_bytes(new[-4:], "little") - int.from_bytes(old[-4:], "little")) >= delta


def _guarded(label: str, fn, *args, **kwargs):
    """Call a per-message handler; a message it cannot digest costs only itself.

    serve_forever() re-raises OSError to reconnect, while catching non-OSError
    handler exceptions (malformed JSON, NaN, out-of-range ints) so one bad message
    drops only itself instead of terminating the BLE/Mesh worker. Only the exception
    type name is logged to avoid leaking key or device material.
    """
    try:
        return fn(*args, **kwargs)
    except OSError:
        raise
    except Exception as exc:
        _drop_log(f"dropped malformed {label} ({type(exc).__name__})")
        return None


def _encode(body: dict) -> bytes:
    return (json.dumps(body, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


_MAX_JSON_DEPTH = 64


def _exceeds_json_depth(segment: str, limit: int = _MAX_JSON_DEPTH) -> bool:
    """True when `segment` opens more than `limit` nested `{`/`[` outside strings."""
    depth = 0
    in_str = False
    esc = False
    for ch in segment:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > limit:
                return True
        elif ch in "}]" and depth > 0:
            depth -= 1
    return False


def _extract_objects(
    buf: bytes, udec: codecs.IncrementalDecoder | None = None
) -> tuple[list[dict], bytes]:
    """Split the miio_client stream into JSON objects; return them and the unparsed tail.

    The tail is what a later call must be given in front of the next recv():

    * a UTF-8 character cut by the recv() boundary stays as raw bytes in the tail
      (an incremental decoder holds it back) instead of being turned into U+FFFD
      for good;
    * top-level non-object lines (e.g. stray `[` floods) and objects that cannot
      be parsed (or exceed `_MAX_JSON_DEPTH` across a newline) are dropped up to
      the next newline so one bad line does not block later messages regardless of
      Python's C stack limit. An unfinished object waits for the rest.
    """
    objs: list[dict] = []
    dec = mips_bt_bridge.FINITE_DECODER
    if udec is None:
        udec = codecs.getincrementaldecoder("utf-8")("replace")
    else:
        udec.setstate((b"", 0))
    text = udec.decode(buf, False)
    pending = udec.getstate()[0]  # bytes of a character that has not fully arrived
    pos = 0
    n = len(text)
    while pos < n:
        while pos < n and text[pos] in " \t\r\n":
            pos += 1
        if pos >= n:
            return objs, pending
        if text[pos] != "{":
            nl = text.find("\n", pos)
            if nl < 0:
                break
            pos = nl + 1
            continue
        try:
            obj, end = dec.raw_decode(text, pos)
        except mips_bt_bridge.JSON_ERRORS as exc:
            if isinstance(exc, json.JSONDecodeError) and (
                exc.msg.startswith("Unterminated string") or exc.pos >= len(text.rstrip())
            ):
                nl = text.find("\n", pos)
                if nl >= 0 and _exceeds_json_depth(text[pos:nl]):
                    pos = nl + 1
                    continue
                break  # unfinished, not malformed: wait for more bytes
            # Search from where the parser gave up, not from the object's start: a
            # multi-line object still arriving has newlines of its own before that.
            nl = text.find("\n", exc.pos if isinstance(exc, json.JSONDecodeError) else pos)
            if nl < 0:
                break  # no boundary to resynchronise on yet
            pos = nl + 1
            continue
        if isinstance(obj, dict):
            objs.append(obj)
        pos = end
    return objs, text[pos:].encode("utf-8") + pending


def _rule_int(value: object) -> int:
    """A product rule's interval / delta as a non-negative int; junk counts as 0.

    Clamps cloud JSON upRule values (null, strings, lists, infinite floats) safely
    to 0 without raising out of int().
    """
    try:
        return max(0, int(value))  # type: ignore[call-overload]
    except (TypeError, ValueError, OverflowError):
        return 0


class BleGatewayState:
    """In-memory state machine for Layer 1 MiBeacon + optional Layer 2 Mesh 1.0/2.0."""

    def __init__(self, *, local_did: str = "") -> None:
        self.local_did: str = local_did.strip()
        self.enabled: bool = True
        self.rssi_min: int = ble_config.DEFAULT_RSSI_MIN
        self.keepalive_s: float = float(ble_config.DEFAULT_KEEPALIVE_S)
        self._cloud_keepalive_s: float = 0.0
        self._cloud_mesh_keepalive_s: float = 0.0
        self._cloud_backoff_until: float = 0.0
        self.offline_s: float = float(ble_config.DEFAULT_OFFLINE_S)
        self.offline_mode: bool = False
        self.gateway_mode: str = ble_config.DEFAULT_GATEWAY_MODE
        self.gateway_mode_effective: str = "parallel"
        self.central_bt_connected: bool = False
        self.central_bt_role: int = 0
        self.mesh_keys_source: str = ""
        self.mesh_enabled: bool = False
        self.mesh_prov_enabled: bool = False
        self.mesh_proxy_rssi_min: int = ble_config.DEFAULT_MESH_PROXY_RSSI_MIN
        self.mesh_proxy_filter: str = ""
        self.mesh_reconnect_s: int = ble_config.DEFAULT_MESH_RECONNECT_S
        self.mesh: bmp.BleMeshProxyState = bmp.BleMeshProxyState()
        self.prov: bmprov.MeshProvisionManager = bmprov.MeshProvisionManager()
        self.proxy_mtu: int = 23
        self._last_mesh_ctl_req: float = -999.0
        self._last_mesh_query_flush: float = 0.0
        self._proxy_up_at: float | None = None
        self._proxy_short: int = 0
        self._seq: int = 96000
        self.authed: dict[str, AuthedDevice] = {}  # mac -> AuthedDevice
        self.denied: dict[str, float] = {}  # mac -> expires_at
        self.prods: dict[int, ProdRules] = {}  # pdid -> ProdRules
        self._pending_auth: dict[str, tuple[int, int, float]] = {}  # mac -> (pdid, rssi, seen_at)
        self._pending_rssi: dict[str, int] = {}  # mac -> rssi while query_dev_list is inflight
        self._inflight: dict[int, tuple[str, object]] = {}  # req_id -> (kind, meta)
        self._last_query_flush: float = 0.0
        self.props_acked: bool = False
        self._cap_acked: bool = False
        self.ctl_info_acked: bool = False
        self.ctl_uni_address: int = -1
        self._started_at: float = 0.0
        self.bt_role_acked: int = 0
        # Layer 2 Mesh 1.0/2.0 control plane & provisioning state
        self._prod_query_inflight: set[int] = set()
        self._pending_mesh_queries: dict[tuple[str, object], dict] = {}
        self._mesh_queries_inflight: set[tuple[str, object]] = set()
        self._mesh_denied: dict[str, float] = {}
        self._mesh_rules_fetched: set[int] = set()
        self._mesh_rules_inflight: set[int] = set()
        self._pending_mesh_rpcs: list[dict] = []
        self._pending_get_props: list[dict] = []
        self.pending_cloud_rpcs: list[dict] = []
        self.pending_mips_replies: list[tuple[str, int, dict]] = []
        self.frames_rx: int = 0
        self.events_sent: int = 0
        self.keepalives_sent: int = 0
        self.last_event_ts: int = 0
        self._preload_cache: bool = False
        self._bt_rpc_db_sig: tuple[int, int] | None = None
        self._offline_sig: tuple | None = None
        self.pending_proxy_tx: list[bytes] = []
        self.pending_scanner_ops: list[dict] = []
        self.seq_watermark_path: Path | None = None
        self._seq_persisted: tuple[int, int] | None = None
        self._seq_reserved: int = 0
        self._last_unprov_prune: float = 0.0
        self._learned_ctl: dict | None = None
        self._learned_ble_devs: list[dict] = []
        self._learned_ble_prods: list[dict] = []
        self._learned_mesh_devs: list[dict] = []
        self._learned_mesh_rules: list[dict] = []
        self._last_learned_flush: float = 0.0

    def flush_learned(self, now: float, *, force: bool = False) -> None:
        if not force and (now - self._last_learned_flush) < 20.0:
            return
        if not any(
            (
                self._learned_ctl,
                self._learned_ble_devs,
                self._learned_ble_prods,
                self._learned_mesh_devs,
                self._learned_mesh_rules,
            )
        ):
            return
        self._last_learned_flush = now
        ctl, self._learned_ctl = self._learned_ctl, None
        ble_devs, self._learned_ble_devs = self._learned_ble_devs, []
        ble_prods, self._learned_ble_prods = self._learned_ble_prods, []
        mesh_devs, self._learned_mesh_devs = self._learned_mesh_devs, []
        mesh_rules, self._learned_mesh_rules = self._learned_mesh_rules, []
        try:
            if offline_store.persist_learned_batch(
                mesh_ctl=ctl,
                ble_devs=ble_devs or None,
                ble_prods=ble_prods or None,
                mesh_devs=mesh_devs or None,
                mesh_rules=mesh_rules or None,
            ):
                self._offline_sig = self._combined_offline_sig()
        except OSError:
            pass

    def _load_seq_watermark(self) -> tuple[int, int] | None:
        p = self.seq_watermark_path
        if p is None:
            return None
        doc = safeio.read_json_capped(p, 4096)
        if not isinstance(doc, dict):
            return None
        iv = doc.get("iv_index")
        seq = doc.get("seq")
        if (
            isinstance(iv, int)
            and not isinstance(iv, bool)
            and isinstance(seq, int)
            and not isinstance(seq, bool)
            and seq > 0
        ):
            return (iv & 0xFFFFFFFF, seq)
        return None

    def _save_seq_watermark(self, *, force: bool = False) -> None:
        p = self.seq_watermark_path
        if p is None or not self.mesh.keys_ready:
            return
        iv = self.mesh.iv_index & 0xFFFFFFFF
        seq = int(self.mesh.seq)
        prev = self._seq_persisted
        if not force:
            if prev is not None and prev[0] == iv and (seq < self._seq_reserved or self._seq_reserved >= 0xFFFFFF):
                return
            target_seq = min(0xFFFFFF, seq + _SEQ_BLOCK_RESERVE) if seq <= 0xFFFFFF else seq
        else:
            target_seq = seq
        if prev == (iv, target_seq):
            self._seq_reserved = target_seq
            return
        try:
            safeio.atomic_write_json(p, {"iv_index": iv, "seq": target_seq}, mode=0o600, sync=False)
            self._seq_persisted = (iv, target_seq)
            self._seq_reserved = target_seq
        except OSError:
            pass

    def _clear_mesh_runtime(self) -> None:
        saved_unprov = dict(self.mesh.unprov_devs) if self.enabled else {}
        self.mesh.clear()
        if saved_unprov:
            self.mesh.unprov_devs = saved_unprov
        self.prov.clear()
        self.proxy_mtu = 23
        self._seq_persisted = None
        self._seq_reserved = 0
        self.pending_proxy_tx.clear()
        self.pending_scanner_ops.clear()
        self.pending_cloud_rpcs.clear()
        self.pending_mips_replies.clear()
        self._pending_mesh_queries.clear()
        self._mesh_queries_inflight.clear()
        self._mesh_denied.clear()
        self._mesh_rules_fetched.clear()
        self._mesh_rules_inflight.clear()
        self._pending_mesh_rpcs.clear()
        self._pending_get_props.clear()
        self._bt_rpc_db_sig = None
        self._offline_sig = None
        self.mesh_keys_source = ""
        self._last_mesh_ctl_req = -999.0

    def apply_config(self, cfg: dict) -> tuple[bool, bool]:
        """Apply runtime config; returns `(ble_changed, mesh_changed)`."""
        prev_ble = self.enabled
        prev_mesh = self.mesh_enabled
        prev_prov = self.mesh_prov_enabled
        prev_offline = self.offline_mode
        self.enabled = bool(cfg.get("enabled", ble_config.DEFAULT_ENABLED))
        self.offline_mode = bool(cfg.get("offline_mode", ble_config.DEFAULT_OFFLINE_MODE))
        gm = str(cfg.get("gateway_mode") or ble_config.DEFAULT_GATEWAY_MODE).strip().lower()
        self.gateway_mode = gm if gm in ble_config.GATEWAY_MODES else ble_config.DEFAULT_GATEWAY_MODE
        self.rssi_min = int(cfg.get("rssi_min", ble_config.DEFAULT_RSSI_MIN))
        self.keepalive_s = float(cfg.get("keepalive_s", ble_config.DEFAULT_KEEPALIVE_S))
        self.offline_s = float(cfg.get("offline_s", ble_config.DEFAULT_OFFLINE_S))
        self.mesh_enabled = bool(cfg.get("mesh_enabled", ble_config.DEFAULT_MESH_ENABLED))
        self.mesh_prov_enabled = bool(cfg.get("mesh_prov_enabled", ble_config.DEFAULT_MESH_PROV_ENABLED))
        self.mesh_proxy_rssi_min = int(
            cfg.get("mesh_proxy_rssi_min", ble_config.DEFAULT_MESH_PROXY_RSSI_MIN)
        )
        self.mesh_proxy_filter = str(cfg.get("mesh_proxy_filter") or "")
        self.mesh_reconnect_s = int(cfg.get("mesh_reconnect_s", ble_config.DEFAULT_MESH_RECONNECT_S))
        if not self.enabled:
            self.authed.clear()
            self.denied.clear()
            self._pending_auth.clear()
            self._pending_rssi.clear()
            if not self.mesh_enabled:
                self.mesh.unprov_devs.clear()
        if not self.mesh_enabled:
            self._clear_mesh_runtime()
        else:
            if not prev_mesh and not self.mesh.keys_ready:
                self.ctl_info_acked = False
                self._last_mesh_ctl_req = -999.0
            if not self.mesh_prov_enabled:
                self.prov.clear()
                self.pending_scanner_ops.clear()
        if prev_offline and not self.offline_mode:
            for dev in self.authed.values():
                if math.isinf(dev.expires_at):
                    dev.expires_at = 0.0
                    dev.last_keepalive = 0.0
            for prod in self.prods.values():
                if math.isinf(prod.expires_at):
                    prod.expires_at = 0.0
            if self.mesh_enabled and self.mesh_keys_source != "cloud":
                self.ctl_info_acked = False
                self._last_mesh_ctl_req = -999.0
        return self.enabled != prev_ble, (self.mesh_enabled != prev_mesh or self.mesh_prov_enabled != prev_prov)

    def _sync_mesh_unihome_link(self) -> None:
        """Pre-register / sync all unicast-mapped Mesh devices into UniHome link."""
        m = self.mesh
        if not self.mesh_enabled or not m.devices_by_did:
            return
        try:
            unihome_link.server().register_mesh_devices(
                [(did, int(getattr(dev, "pdid", 0) or 0)) for did, dev in m.devices_by_did.items()]
            )
        except Exception:
            pass

    def _combined_offline_sig(self, db_path: Path | None = None, bundle_path: Path | None = None) -> tuple:
        eff_db = offline_store.bt_rpc_db_path(db_path)
        return (
            offline_store._stat_sig(eff_db),
            offline_store.bundle_stat_sig(bundle_path),
        )

    def _refresh_mesh_cache_if_updated(self, now: float) -> None:
        """Reload cached BLE/Mesh keys & nodes when bt_service_rpc.db or offline-keys.json changes."""
        if (not self.enabled and not self.mesh_enabled) or not self._preload_cache:
            return
        sig = self._combined_offline_sig()
        if sig == self._offline_sig:
            return
        self._offline_sig = sig
        if self.offline_mode:
            self.preload_offline_state(now)
        elif self.mesh_enabled:
            self.preload_mesh_cache(now)

    def _mark_mesh_rules_fetched(self, pdid: int) -> None:
        self._mesh_rules_fetched.add(pdid)
        if len(self._mesh_rules_fetched) > 256:
            valid = set(self.mesh.rules_by_pdid)
            self._mesh_rules_fetched.intersection_update(valid)
            while len(self._mesh_rules_fetched) > 256:
                self._mesh_rules_fetched.discard(next(iter(self._mesh_rules_fetched)))

    def _preload_mesh_nodes_and_rules(self, now: float, merged: dict) -> int:
        if not self.mesh_enabled:
            return 0
        for rule in merged["mesh_rules"]:
            pdid = rule.get("pdid")
            loaded, total = self.mesh.load_format_rules(rule)
            if isinstance(pdid, int) and not isinstance(pdid, bool) and total > 0 and loaded >= total:
                self._mark_mesh_rules_fetched(pdid)
        mesh_added = 0
        new_devs: list[bmp.MeshDevice] = []
        for doc in merged["mesh_devices"]:
            did = str(doc.get("did") or "").strip()
            if not did or did in self.mesh.devices_by_did:
                continue
            dev = self.mesh.register_device(doc, now=now, rssi=-75)
            if dev is None:
                continue
            new_devs.append(dev)
            mesh_added += 1
        self._sync_mesh_unihome_link()
        if new_devs:
            try:
                ha_mqtt.bridge().register_node_dids([dev.did for dev in new_devs])
            except Exception:
                pass
            try:
                srv = unihome_link.server()
                for dev in new_devs:
                    srv.publish_mesh_props(did=dev.did, pdid=dev.pdid, rssi=dev.last_rssi, props=[])
            except Exception:
                pass
        return mesh_added

    def preload_offline_state(
        self,
        now: float,
        *,
        db_path: Path | None = None,
        bundle_path: Path | None = None,
    ) -> tuple[int, int]:
        """Seed BLE beaconkeys, prods, Mesh CTL keys, nodes & format rules when offline."""
        if not self.offline_mode:
            mesh_only = self.preload_mesh_cache(now, db_path=db_path, bundle_path=bundle_path)
            return 0, mesh_only
        self._offline_sig = self._combined_offline_sig(db_path, bundle_path)
        eff_db = offline_store.bt_rpc_db_path(db_path)
        if eff_db is not None:
            sig = offline_store._stat_sig(eff_db)
            if sig is not None and sig[0] != -1:
                self._bt_rpc_db_sig = (sig[1], sig[2])

        merged = offline_store.load_merged_offline_state(db_path=db_path, bundle_path=bundle_path)
        for p in merged["ble_prods"]:
            pdid = int(p["pdid"])
            rules: dict[int, tuple[int, int]] = {}
            for item in p.get("upRule") or []:
                rules[int(item["eid"])] = (int(item.get("intvl", 0)), int(item.get("delta", 0)))
            self.prods[pdid] = ProdRules(
                pdid=pdid,
                expires_at=float("inf"),
                rssi_thr=int(p.get("thr", 0)),
                obj_rules=rules,
            )

        ble_added = 0
        if self.enabled:
            for item in merged["ble_devices"]:
                mac = str(item["mac"])
                did = str(item["did"])
                pdid = int(item["pdid"])
                try:
                    bkey = bytes.fromhex(str(item["beaconkey"]))
                except ValueError:
                    continue
                if len(bkey) not in (12, 16) or is_placeholder_beaconkey(bkey):
                    continue
                spec_sup = bool(item.get("spec_supported", 1))
                prev = self.authed.get(mac)
                if prev is not None:
                    prev.did = did
                    if pdid > 0:
                        prev.pdid = pdid
                    prev.beaconkey = bkey
                    prev._sync_legacy_key()
                    prev.spec_supported = spec_sup
                    prev.expires_at = float("inf")
                    prev.last_keepalive = max(prev.last_keepalive, now)
                else:
                    if len(self.authed) >= _MAX_CACHED_DEVS:
                        oldest = min(self.authed, key=lambda k: (bool(self.authed[k].beaconkey), self.authed[k].last_seen))
                        self.authed.pop(oldest, None)
                    self.authed[mac] = AuthedDevice(
                        mac=mac,
                        did=did,
                        pdid=pdid,
                        beaconkey=bkey,
                        spec_supported=spec_sup,
                        expires_at=float("inf"),
                        last_rssi=-75,
                        last_ka_rssi=-75,
                        last_seen=now,
                        last_keepalive=now,
                    )
                    ble_added += 1
                    try:
                        unihome_link.server().register_ble_device(did=did, pdid=pdid, rssi=-75)
                    except Exception:
                        pass

        if self.mesh_enabled:
            ctl = merged["mesh_ctl"]
            src = str(merged["mesh_keys_source"])
            if ctl and (not self.mesh.keys_ready or (src == "offline-keys" and self.mesh_keys_source != "offline-keys")):
                if self.mesh.load_ctl_info(ctl, watermark=self._load_seq_watermark()):
                    self.ctl_uni_address = self.mesh.uni_address
                    self.ctl_info_acked = True
                    self.mesh_keys_source = src
                    self._save_seq_watermark(force=True)
        mesh_added = self._preload_mesh_nodes_and_rules(now, merged)
        if ble_added > 0 or mesh_added > 0:
            log(f"preloaded offline state (ble={ble_added} mesh={mesh_added} src={self.mesh_keys_source or 'none'})")
        return ble_added, mesh_added

    def preload_mesh_cache(
        self,
        now: float,
        *,
        db_path: Path | None = None,
        bundle_path: Path | None = None,
    ) -> int:
        """Seed all cached BLE Mesh nodes & format rules from local cache."""
        if not self.mesh_enabled:
            return 0
        self._offline_sig = self._combined_offline_sig(db_path, bundle_path)
        eff_path = offline_store.bt_rpc_db_path(db_path)
        if eff_path is not None:
            sig = offline_store._stat_sig(eff_path)
            if sig is not None and sig[0] != -1:
                self._bt_rpc_db_sig = (sig[1], sig[2])
        merged = offline_store.load_mesh_cache_only(db_path=db_path, bundle_path=bundle_path)
        mesh_added = self._preload_mesh_nodes_and_rules(now, merged)
        if mesh_added > 0:
            log(f"preloaded {mesh_added} cached BLE Mesh node(s) from bt_service_rpc.db")
        return mesh_added

    def _trim_inflight(self) -> None:
        """Keep at most _MAX_INFLIGHT unanswered requests by forgetting the oldest.

        The dict is insertion-ordered, so evicting from the front discards the
        longest-waiting entries first while keeping live in-flight props /
        mesh_ctl_info / query_dev_list requests intact.
        """
        while len(self._inflight) > _MAX_INFLIGHT:
            _rid, (kind, meta) = next(iter(self._inflight.items()))
            del self._inflight[_rid]
            # the "in flight" markers that gate re-sending go with their request
            if kind == "mesh_query_dev" and isinstance(meta, tuple):
                self._mesh_queries_inflight.discard(meta[0])
            elif kind == "mesh_format_rules" and isinstance(meta, tuple):
                self._mesh_rules_inflight.discard(meta[0])
            elif kind == "query_prod" and isinstance(meta, int):
                self._prod_query_inflight.discard(meta)

    def next_id(self) -> int:
        self._seq += 1
        if self._seq > 999999:
            self._seq = 96001
        return self._seq

    def build_props_rpc(self) -> dict:
        rid = self.next_id()
        gw_on = self.enabled or self.mesh_enabled
        self._inflight[rid] = ("props", "enable" if gw_on else "disable")
        return {
            "id": rid,
            "method": "props",
            "params": {
                "ble_mesh_switch": "enable" if gw_on else "disable",
                "ota_ble_ability": 1 if gw_on else 0,
                "subdev_bind_support": 1 if gw_on else 0,
                "group_mesh_ability": 2 if gw_on else 0,
                "auto_ota_ability": 1 if gw_on else 0,
                "bt_gateway_version": _BT_GW_VERSION,
                "bt_gateway_sdk_ver": _BT_GW_SDK_VER,
                "miio_bt_module_version": _BT_GW_VERSION,
                "miio_bt_module_channel": "miio_bt",
                "miio_bt_module_cur_rom": "1.0.0_0003",
            },
        }

    def apply_ble_filter(self, flt: list, now: float) -> int:
        """Apply cloud/Primary `filter` / `local.bt_ble_demote` without denying the device.

        Matches official `miio_bt` (`mible_gateway_refresh_filter_ttl`, `0x41ad28`):
        demoted multi-gateway passive BLE devices stay in `self.authed`, keep updating
        `last_seen`/`last_rssi`, and keep sending periodic `uptype=2` keepalives so
        they remain simultaneously bound to multiple gateways; only redundant cloud
        `_async.ble_event` uplinks are suppressed until `ttl` expires or RSSI shifts
        by >= 20 dBm.
        """
        updated = 0
        by_did: dict[str, AuthedDevice] | None = None
        for item in flt:
            if not isinstance(item, dict):
                continue
            fttl = item.get("ttl")
            ttl_s = float(fttl) if isinstance(fttl, (int, float)) and not isinstance(fttl, bool) and 60 <= fttl <= 86400 else _DENIED_TTL_S
            fmac = str(item.get("mac") or "").strip().upper()
            fdid = str(item.get("did") or "").strip()
            dev: AuthedDevice | None = None
            if _MAC_RE.fullmatch(fmac):
                dev = self.authed.get(fmac)
            if dev is None and fdid:
                if by_did is None:
                    by_did = {d.did: d for d in self.authed.values()}
                dev = by_did.get(fdid)
            if dev is not None:
                dev.filter_until = now + ttl_s
                dev.last_ka_rssi = dev.last_rssi
                updated += 1
        return updated

    def build_snapshot_keepalive_rpcs(self, wall_ts: int) -> list[dict]:
        """Build `uptype=1` keepalive RPCs for all currently online BLE & Mesh children."""
        out: list[dict] = []
        if wall_ts <= 0:
            return out
        if self.enabled and self.authed:
            ble_items = [
                {"did": d.did, "rssi": d.last_rssi, "ts": wall_ts}
                for d in self.authed.values()
            ]
            out.extend(
                {
                    "id": self.next_id(),
                    "method": "_sync.ble_keep_alive",
                    "uptype": 1,
                    "params": ble_items[idx : idx + 10],
                }
                for idx in range(0, len(ble_items), 10)
            )
        if self.mesh_enabled and self.mesh.devices_by_did:
            mesh_items = [
                {"did": md.did, "rssi": md.last_rssi, "hops": 0, "ts": wall_ts}
                for md in self.mesh.devices_by_did.values()
            ]
            out.extend(
                {
                    "id": self.next_id(),
                    "method": "_sync.ble_mesh_keep_alive",
                    "uptype": 1,
                    "params": mesh_items[idx : idx + 10],
                }
                for idx in range(0, len(mesh_items), 10)
            )
        return out

    def build_mesh_ctl_info_params(self, now: float = 0.0) -> dict:
        """Build official RD08 `miio_bt` (`0x439eb0`) `_sync.ble_mesh_ctl_info` params."""
        life = (
            max(1, int(now - self._started_at))
            if (self._started_at > 0.0 and now > self._started_at)
            else 1
        )
        params: dict[str, object] = {
            "uni_address": self.ctl_uni_address if self.ctl_uni_address > 0 else -1,
            "life": life,
            "cm_version": _BT_GW_SDK_VER,
            "cm_commit_id": _BT_GW_BUILD_INFO,
        }
        if self.local_did:
            params["did"] = self.local_did
        return params

    def build_mesh_ctl_info_rpc(self, now: float = 0.0) -> dict:
        rid = self.next_id()
        self._inflight[rid] = ("mesh_ctl_info", None)
        return {
            "id": rid,
            "method": "_sync.ble_mesh_ctl_info",
            "params": self.build_mesh_ctl_info_params(now),
        }

    def build_mesh_cfg_msg(self) -> dict:
        """Sanitized config message for `lan/ble_scanner.py` (NO NetKey/AppKey!)."""
        mesh_ready = bool(self.mesh_enabled and self.mesh.keys_ready)
        return {
            "op": "mesh_cfg",
            "enabled": mesh_ready,
            "prov_enabled": bool(mesh_ready and self.mesh_prov_enabled),
            "network_id": self.mesh.network_id.hex() if mesh_ready else "",
            "rssi_min": self.mesh_proxy_rssi_min,
            "filter": self.mesh_proxy_filter,
            "reconnect_s": self.mesh_reconnect_s,
        }

    def _queue_mesh_query(self, key: tuple[str, object], payload: dict, now: float) -> None:
        dk = f"{key[0]}:{key[1]}"
        if self._mesh_denied.get(dk, 0.0) > now:
            return
        if key in self._mesh_queries_inflight or key in self._pending_mesh_queries:
            return
        if len(self._pending_mesh_queries) >= _MAX_PENDING_MESH_QUERIES:
            return
        self._pending_mesh_queries[key] = payload

    def _send_mesh_query_now(self, key: tuple[str, object], payload: dict, out: list[dict]) -> None:
        if key in self._mesh_queries_inflight:
            return
        self._pending_mesh_queries.pop(key, None)
        self._mesh_queries_inflight.add(key)
        rssi = int(payload.get("_rssi", -75)) if isinstance(payload.get("_rssi"), int) else -75
        clean = {k: v for k, v in payload.items() if not k.startswith("_")}
        rid = self.next_id()
        self._inflight[rid] = ("mesh_query_dev", (key, rssi))
        out.append({"id": rid, "method": "_sync.ble_mesh_query_dev", "params": clean})

    def _request_mesh_format_rules(self, pdid: int, offset: int, out: list[dict]) -> None:
        self._mesh_rules_inflight.add(pdid)
        rid = self.next_id()
        self._inflight[rid] = ("mesh_format_rules", (pdid, offset))
        out.append(
            {
                "id": rid,
                "method": "_sync.ble_mesh_format_rules",
                "params": {"req_type": 0, "pdid": pdid, "offset": offset},
            }
        )

    def _deny_mesh_key(self, key: tuple[str, object], now: float) -> None:
        cap = _MAX_CACHED_DEVS * 4
        if len(self._mesh_denied) >= cap:
            for k in [k for k, exp in self._mesh_denied.items() if exp <= now]:
                self._mesh_denied.pop(k, None)
            while len(self._mesh_denied) >= cap:
                self._mesh_denied.pop(next(iter(self._mesh_denied)), None)
        self._mesh_denied[f"{key[0]}:{key[1]}"] = now + _DENIED_TTL_S

    def _emit_rpc_reply(
        self,
        out: list[dict],
        payload: dict,
        mips_reply: tuple[str, int] | None,
        *,
        deferred: bool = False,
    ) -> None:
        """Route a JSON-RPC reply to `out` (sync/miio_client) or `pending_mips_replies` (deferred MIPS)."""
        if mips_reply is not None and deferred:
            reply_topic, msg_id = mips_reply
            if reply_topic:
                if len(self.pending_mips_replies) >= _MAX_PENDING_MESH_RPCS * 4:
                    self.pending_mips_replies.pop(0)
                self.pending_mips_replies.append((reply_topic, msg_id, payload))
            return
        out.append(payload)

    def _flush_ready_mesh_rpcs(self, now: float, wall_ts: int, out: list[dict]) -> None:
        if not self._pending_mesh_rpcs:
            return
        still_waiting: list[dict] = []
        for entry in self._pending_mesh_rpcs:
            dids: set[str] = entry["dids"]
            mips_reply = entry.get("mips_reply")
            local_only = bool(entry.get("local_only"))
            req_id = entry["msg"].get("id")
            if any(self._mesh_denied.get(f"did:{d}", 0.0) > now for d in dids):
                if mips_reply is not None and not local_only and req_id is not None:
                    self._emit_rpc_reply(
                        out,
                        {"id": req_id, "error": {"code": -4004, "message": "device not found"}},
                        mips_reply,
                        deferred=True,
                    )
                continue
            ready = True
            for d in dids:
                dev = self.mesh.devices_by_did.get(d)
                if dev is None or dev.pdid in self._mesh_rules_inflight:
                    ready = False
                    break
            if ready:
                self._execute_mesh_rpc(
                    entry["msg"],
                    now,
                    wall_ts,
                    out,
                    allow_park=False,
                    local_only=local_only,
                    mips_reply=mips_reply,
                    deferred=True,
                )
            elif now >= entry["deadline"]:
                # Timed out waiting for format_rules; execute with fallback if device resolved
                if all(d in self.mesh.devices_by_did for d in dids):
                    self._execute_mesh_rpc(
                        entry["msg"],
                        now,
                        wall_ts,
                        out,
                        allow_park=False,
                        local_only=local_only,
                        mips_reply=mips_reply,
                        deferred=True,
                    )
                elif mips_reply is not None and not local_only and req_id is not None:
                    self._emit_rpc_reply(
                        out,
                        {"id": req_id, "error": {"code": -4004, "message": "mesh query timeout"}},
                        mips_reply,
                        deferred=True,
                    )
            else:
                still_waiting.append(entry)
        self._pending_mesh_rpcs = still_waiting

    def _execute_mesh_rpc(
        self,
        msg: dict,
        now: float,
        wall_ts: int,
        out: list[dict],
        *,
        allow_park: bool,
        local_only: bool = False,
        mips_reply: tuple[str, int] | None = None,
        deferred: bool = False,
    ) -> bool:
        """Execute or park cloud/App `set_properties`, `get_properties`, or `action` for Mesh DIDs."""
        local_only = local_only or bool(msg.get("_local_only"))
        req_id = msg.get("id")
        method = msg.get("method")
        if req_id is None or method not in ("set_properties", "get_properties", "action"):
            return False
        if not self.mesh_enabled or not self.mesh.keys_ready:
            if mips_reply is not None and not local_only:
                err_msg = "mesh gateway disabled" if not self.mesh_enabled else "mesh keys not ready"
                self._emit_rpc_reply(
                    out,
                    {"id": req_id, "error": {"code": -4004, "message": err_msg}},
                    mips_reply,
                    deferred=deferred,
                )
            return False

        def _mips_err(code: int, message: str) -> bool:
            if mips_reply is not None and not local_only:
                self._emit_rpc_reply(
                    out,
                    {"id": req_id, "error": {"code": code, "message": message}},
                    mips_reply,
                    deferred=deferred,
                )
            return False

        if method in ("set_properties", "get_properties"):
            params = msg.get("params")
            if not isinstance(params, list) or not params:
                return _mips_err(-10004, "invalid params")
            parsed_items: list[tuple[str, int, int, object]] = []
            dids: set[str] = set()
            for item in params:
                if not isinstance(item, dict):
                    return _mips_err(-10004, "invalid params")
                did = str(item.get("did") or "").strip()
                siid = item.get("siid")
                piid = item.get("piid")
                if not did or isinstance(siid, bool) or not isinstance(siid, int):
                    return _mips_err(-10004, "invalid params")
                if isinstance(piid, bool) or not isinstance(piid, int):
                    return _mips_err(-10004, "invalid params")
                if method == "set_properties" and "value" not in item:
                    return _mips_err(-10004, "invalid params")
                if method == "set_properties" and isinstance(item["value"], float) and not math.isfinite(item["value"]):
                    return _mips_err(-10004, "invalid params")
                if self.local_did and did == self.local_did:
                    return _mips_err(-4004, "device not found")
                if self._mesh_denied.get(f"did:{did}", 0.0) > now:
                    return _mips_err(-4004, "device not found")
                dids.add(did)
                parsed_items.append((did, siid, piid, item.get("value")))

            missing = [d for d in dids if d not in self.mesh.devices_by_did]
            rules_wait = [
                d for d in dids if d in self.mesh.devices_by_did and self.mesh.devices_by_did[d].pdid in self._mesh_rules_inflight
            ]
            if (missing or rules_wait) and allow_park:
                for d in missing:
                    self._send_mesh_query_now(("did", d), {"did": d}, out)
                if len(self._pending_mesh_rpcs) < _MAX_PENDING_MESH_RPCS:
                    self._pending_mesh_rpcs.append(
                        {
                            "msg": msg,
                            "dids": dids,
                            "deadline": now + _MESH_RPC_TIMEOUT_S,
                            "wall_ts": wall_ts,
                            "local_only": local_only,
                            "mips_reply": mips_reply,
                        }
                    )
                    return True
                return _mips_err(-4004, "mesh rpc queue full")
            if missing:
                return _mips_err(-4004, "device not found")

            if method == "set_properties":
                res_items: list[dict] = []
                ok_cnt = 0
                for did, siid, piid, val in parsed_items:
                    chunks = self.mesh.build_set_property_tx(did, siid, piid, val, ack=True, mtu=self.proxy_mtu)
                    if chunks:
                        self.pending_proxy_tx.extend(chunks)
                        bmp.BleMeshProxyState.record_last_value(self.mesh.devices_by_did[did], siid, piid, val)
                        res_items.append({"did": did, "siid": siid, "piid": piid, "code": 0})
                        ok_cnt += 1
                    else:
                        res_items.append({"did": did, "siid": siid, "piid": piid, "code": -4004})
                if not local_only:
                    self._emit_rpc_reply(out, {"id": req_id, "result": res_items}, mips_reply, deferred=deferred)
                _evt_log(f"mesh set_properties count={len(res_items)} ok={ok_cnt}")
                return True

            # get_properties
            sent_any = False
            get_items: list[dict] = []
            for did, siid, piid, _val in parsed_items:
                get_items.append({"did": did, "siid": siid, "piid": piid})
                chunks = self.mesh.build_get_property_tx(did, siid, piid, mtu=self.proxy_mtu)
                if chunks:
                    self.pending_proxy_tx.extend(chunks)
                    sent_any = True
            if self.mesh.proxy_connected and sent_any and len(self._pending_get_props) < _MAX_PENDING_MESH_RPCS:
                if not local_only:
                    self._pending_get_props.append(
                        {
                            "req_id": req_id,
                            "items": get_items,
                            "expected": {(it["did"], it["siid"], it["piid"]) for it in get_items},
                            "results": {},
                            "deadline": now + _MESH_GET_TIMEOUT_S,
                            "mips_reply": mips_reply,
                        }
                    )
                return True
            # Proxy disconnected: answer immediately from cache if available
            if not local_only:
                self._emit_rpc_reply(
                    out,
                    {"id": req_id, "result": self._finalize_get_props(get_items, {})},
                    mips_reply,
                    deferred=deferred,
                )
            return True

        # action
        params = msg.get("params")
        if not isinstance(params, dict):
            return _mips_err(-10004, "invalid params")
        did = str(params.get("did") or "").strip()
        siid = params.get("siid")
        aiid = params.get("aiid")
        if not did or isinstance(siid, bool) or not isinstance(siid, int):
            return _mips_err(-10004, "invalid params")
        if isinstance(aiid, bool) or not isinstance(aiid, int):
            return _mips_err(-10004, "invalid params")
        if self.local_did and did == self.local_did:
            return _mips_err(-4004, "device not found")
        if self._mesh_denied.get(f"did:{did}", 0.0) > now:
            return _mips_err(-4004, "device not found")
        dev = self.mesh.devices_by_did.get(did)
        if (dev is None or dev.pdid in self._mesh_rules_inflight) and allow_park:
            if dev is None:
                self._send_mesh_query_now(("did", did), {"did": did}, out)
            if len(self._pending_mesh_rpcs) < _MAX_PENDING_MESH_RPCS:
                self._pending_mesh_rpcs.append(
                    {
                        "msg": msg,
                        "dids": {did},
                        "deadline": now + _MESH_RPC_TIMEOUT_S,
                        "wall_ts": wall_ts,
                        "local_only": local_only,
                        "mips_reply": mips_reply,
                    }
                )
                return True
            return _mips_err(-4004, "mesh rpc queue full")
        if dev is None:
            return _mips_err(-4004, "device not found")
        chunks = self.mesh.build_action_tx(did, siid, aiid, params.get("in"), mtu=self.proxy_mtu)
        if not local_only:
            if chunks:
                self.pending_proxy_tx.extend(chunks)
                self._emit_rpc_reply(
                    out,
                    {"id": req_id, "result": {"did": did, "siid": siid, "aiid": aiid, "code": 0, "out": []}},
                    mips_reply,
                    deferred=deferred,
                )
            else:
                self._emit_rpc_reply(
                    out,
                    {"id": req_id, "result": {"did": did, "siid": siid, "aiid": aiid, "code": -4004, "out": []}},
                    mips_reply,
                    deferred=deferred,
                )
        elif chunks:
            self.pending_proxy_tx.extend(chunks)
        _evt_log(f"mesh action siid={siid} aiid={aiid} ok={int(bool(chunks))}")
        return True

    def _finalize_get_props(self, items: list[dict], live: dict[tuple[str, int, int], object]) -> list[dict]:
        res: list[dict] = []
        for it in items:
            did, siid, piid = it["did"], it["siid"], it["piid"]
            key = (did, siid, piid)
            if key in live:
                res.append({"did": did, "siid": siid, "piid": piid, "value": live[key], "code": 0})
                continue
            dev = self.mesh.devices_by_did.get(did)
            if dev is not None and (siid, piid) in dev.last_values:
                res.append({"did": did, "siid": siid, "piid": piid, "value": dev.last_values[(siid, piid)], "code": 0})
            else:
                res.append({"did": did, "siid": siid, "piid": piid, "code": -4004})
        return res

    def _satisfy_pending_gets(self, props: list[dict]) -> None:
        if not self._pending_get_props or not props:
            return
        remaining: list[dict] = []
        for entry in self._pending_get_props:
            res_map: dict[tuple[str, int, int], object] = entry["results"]
            expected = entry["expected"]
            for p in props:
                k = (p["did"], p["siid"], p["piid"])
                if k in expected:
                    res_map[k] = p["value"]
            if len(res_map) >= len(expected):
                payload = {"id": entry["req_id"], "result": self._finalize_get_props(entry["items"], res_map)}
                mips_reply = entry.get("mips_reply")
                if mips_reply is not None:
                    self._emit_rpc_reply(self.pending_cloud_rpcs, payload, mips_reply, deferred=True)
                else:
                    self.pending_cloud_rpcs.append(payload)
            else:
                remaining.append(entry)
        self._pending_get_props = remaining

    def handle_downlink(
        self,
        msg: dict,
        now: float,
        wall_ts: int = 0,
        *,
        mips_reply: tuple[str, int] | None = None,
    ) -> list[dict]:
        """Handle a JSON message from `miio_client:54322` (response or downlink RPC)."""
        out: list[dict] = []
        req_id = msg.get("id")
        method = msg.get("method")

        # 1. Response to one of our outbound _sync.* RPCs
        if method is None and isinstance(req_id, int) and req_id in self._inflight:
            kind, meta = self._inflight.pop(req_id)
            result = msg.get("result")
            if not isinstance(msg.get("error"), dict):
                self._cloud_backoff_until = 0.0
            if kind == "props":
                if result is not None and not isinstance(msg.get("error"), dict):
                    was_acked = self.props_acked
                    self.props_acked = True
                    if not was_acked:
                        log(f"cloud props accepted (ble_mesh_switch={meta})")
                    if not self._cap_acked and (self.enabled or self.mesh_enabled):
                        cid = self.next_id()
                        self._inflight[cid] = ("miot_capability", None)
                        out.append(
                            {
                                "id": cid,
                                "method": "_sync.miot_capability",
                                "params": {
                                    "op": "set",
                                    "persist_storage": True,
                                    "list": {"btConsistGroupSupport": 1},
                                },
                            }
                        )
                    if (self.enabled or self.mesh_enabled) and not self.ctl_info_acked and self.local_did:
                        self._last_mesh_ctl_req = now
                        out.append(self.build_mesh_ctl_info_rpc(now))
            elif kind == "miot_capability":
                if result is not None and not isinstance(msg.get("error"), dict):
                    self._cap_acked = True
            elif kind == "bt_gateway_changed":
                if result is not None and not isinstance(msg.get("error"), dict) and isinstance(meta, int):
                    if self.bt_role_acked != meta:
                        log(f"cloud _sync.bt_gateway_changed accepted (role={meta})")
                    self.bt_role_acked = meta
            elif kind == "query_dev_list" and isinstance(result, dict):
                self._on_dev_list_result(result, now, wall_ts, out)
            elif kind == "query_prod" and isinstance(meta, int):
                self._prod_query_inflight.discard(meta)
                if isinstance(result, dict):
                    self._on_prod_result(meta, result, now)
            elif kind == "keep_alive":
                if isinstance(result, dict):
                    intvl = result.get("intvl")
                    if isinstance(intvl, (int, float)) and not isinstance(intvl, bool) and 60 <= intvl <= 86400:
                        self._cloud_keepalive_s = float(intvl)
                    flt = result.get("filter")
                    flt_n = self.apply_ble_filter(flt, now) if isinstance(flt, list) else 0
                    _ka_ack_log.event(
                        f"keepalive ack count={meta} intvl={intvl} demoted={flt_n}",
                        meta if isinstance(meta, int) else 1,
                        key=(intvl, flt_n),
                        urgent=False,
                    )
                elif isinstance(msg.get("error"), dict):
                    for ka_log in _ka_logs:
                        ka_log.rearm()
                    err = msg["error"]
                    code = err.get("code")
                    if isinstance(code, int) and not isinstance(code, bool) and code in _CLOUD_OFFLINE_CODES:
                        self._cloud_backoff_until = max(self._cloud_backoff_until, now + 15.0)
                    _ka_err_log(f"keepalive error code={code} msg={err.get('message')}")
            elif kind == "mesh_ctl_info" and isinstance(result, dict):
                uni_addr = result.get("uni_address")
                if isinstance(uni_addr, int) and not isinstance(uni_addr, bool) and uni_addr > 0:
                    self.ctl_uni_address = uni_addr
                was_ctl_acked = self.ctl_info_acked
                self.ctl_info_acked = True
                if not was_ctl_acked:
                    log(f"cloud _sync.ble_mesh_ctl_info accepted (uni_address={self.ctl_uni_address})")
                if self.mesh_enabled:
                    if self.mesh.load_ctl_info(
                        result,
                        seq_seed=max(1, wall_ts),
                        watermark=self._load_seq_watermark(),
                    ):
                        self.mesh_keys_source = "cloud"
                        self._save_seq_watermark(force=True)
                        log("Mesh 1.0/2.0 keys loaded in RAM (NetworkID verified; GATT Proxy ready)")
                        if self.seq_watermark_path is not None and isinstance(result, dict):
                            self._learned_ctl = dict(result)
                        if self._preload_cache:
                            self.preload_mesh_cache(now)
                        self._sync_mesh_unihome_link()
                        out.append(self.build_props_rpc())
                    else:
                        log(f"Mesh ctl_info load failed: {self.mesh.last_error}")
                if not was_ctl_acked and wall_ts > 0 and (self.authed or (self.mesh_enabled and self.mesh.devices_by_did)):
                    out.extend(self.build_snapshot_keepalive_rpcs(wall_ts))
            elif kind == "mesh_query_dev" and self.mesh_enabled and isinstance(meta, tuple) and len(meta) == 2:
                qkey, rssi = meta
                self._mesh_queries_inflight.discard(qkey)
                dev = self.mesh.register_device(result, now=now, rssi=rssi) if isinstance(result, dict) else None
                if dev is not None:
                    self._mesh_denied.pop(f"did:{dev.did}", None)
                    if dev.mac:
                        self._mesh_denied.pop(f"mac:{dev.mac}", None)
                    for off in range(max(1, int(dev.ele_num))):
                        self._mesh_denied.pop(f"addr:{dev.pri_address + off}", None)
                    log(
                        f"mapped Mesh child pdid={dev.pdid} ele={dev.ele_num} "
                        f"type={dev.mesh_type} total_mesh={len(self.mesh.devices_by_did)}"
                    )
                    try:
                        unihome_link.server().register_mesh_device(
                            did=dev.did,
                            pdid=dev.pdid,
                            rssi=dev.last_rssi,
                        )
                    except Exception:
                        pass
                    if self.seq_watermark_path is not None and isinstance(result, dict):
                        if len(self._learned_mesh_devs) < 512:
                            self._learned_mesh_devs.append(result)
                    if dev.last_keepalive <= 0.0 and wall_ts > 0:
                        dev.last_keepalive = now
                        rid = self.next_id()
                        self._inflight[rid] = ("mesh_keep_alive", 1)
                        out.append(
                            {
                                "id": rid,
                                "method": "_sync.ble_mesh_keep_alive",
                                "uptype": 1,
                                "params": [{"did": dev.did, "rssi": dev.last_rssi, "hops": 0, "ts": wall_ts}],
                            }
                        )
                    if dev.pdid not in self._mesh_rules_fetched and dev.pdid not in self._mesh_rules_inflight:
                        self._request_mesh_format_rules(dev.pdid, 0, out)
                    if dev.pdid not in self._mesh_rules_inflight:
                        self._flush_ready_mesh_rpcs(now, wall_ts, out)
                else:
                    self._deny_mesh_key(qkey, now)
                    self._flush_ready_mesh_rpcs(now, wall_ts, out)
            elif kind == "mesh_format_rules" and self.mesh_enabled and isinstance(meta, tuple) and len(meta) == 2:
                pdid, _offset = meta
                prev_cnt = len(self.mesh.rules_by_pdid.get(pdid, {}))
                loaded, total = self.mesh.load_format_rules(result) if isinstance(result, dict) else (prev_cnt, prev_cnt)
                if loaded < total and loaded > prev_cnt:
                    self._request_mesh_format_rules(pdid, loaded, out)
                else:
                    self._mesh_rules_inflight.discard(pdid)
                    self._mark_mesh_rules_fetched(pdid)
                    log(f"loaded Mesh format rules pdid={pdid} rules={loaded}")
                    if self.seq_watermark_path is not None and isinstance(result, dict):
                        if len(self._learned_mesh_rules) < 256:
                            self._learned_mesh_rules.append(result)
                    self._flush_ready_mesh_rpcs(now, wall_ts, out)
            elif kind == "mesh_keep_alive":
                if isinstance(result, dict):
                    m_intvl = result.get("intvl")
                    if isinstance(m_intvl, (int, float)) and not isinstance(m_intvl, bool) and 60 <= m_intvl <= 86400:
                        self._cloud_mesh_keepalive_s = float(m_intvl)
                    _mesh_ka_ack_log.event(
                        f"mesh keepalive ack count={meta}", meta if isinstance(meta, int) else 1
                    )
                elif isinstance(msg.get("error"), dict):
                    for ka_log in _ka_logs:
                        ka_log.rearm()
                    err = msg["error"]
                    code = err.get("code")
                    if isinstance(code, int) and not isinstance(code, bool) and code in _CLOUD_OFFLINE_CODES:
                        self._cloud_backoff_until = max(self._cloud_backoff_until, now + 15.0)
                    _ka_err_log(f"mesh keepalive error code={code} msg={err.get('message')}")
            elif kind == "prov_dev_auth" and self.mesh_enabled and self.mesh_prov_enabled:
                s_ops, c_rpcs = self.prov.on_cloud_auth_result(
                    result if isinstance(result, dict) else None,
                    expected_mac=str(meta or ""),
                    now=now,
                    next_id_fn=self.next_id,
                )
                self.pending_scanner_ops.extend(s_ops)
                out.extend(c_rpcs)
            elif kind == "prov_dev_bind" and self.mesh_enabled and self.mesh_prov_enabled and self.mesh.keys_ready:
                s_ops, c_rpcs = self.prov.on_cloud_bind_result(
                    result if isinstance(result, dict) else None,
                    expected_mac=str(meta or ""),
                    net_key=self.mesh.net_key,
                    default_net_key_index=self.mesh.net_key_index,
                    iv_index=self.mesh.iv_index,
                    default_app_key=self.mesh.app_key,
                    default_app_key_index=self.mesh.app_key_index,
                    now=now,
                    next_id_fn=self.next_id,
                )
                self.pending_scanner_ops.extend(s_ops)
                out.extend(c_rpcs)
            return out

        # 2. Cloud/App downlink RPC directed at the BLE / Mesh gateway
        if not isinstance(method, str) or req_id is None:
            return out
        if method == "miIO.bt_gateway_version":
            out.append(
                {
                    "id": req_id,
                    "result": {
                        "bt_gateway_version": _BT_GW_VERSION,
                        "app_version": _BT_GW_VERSION,
                        "app_sdk": _BT_GW_SDK_VER,
                        "build_feature": _BT_GW_FEATURE,
                        "cm_build_info": _BT_GW_BUILD_INFO,
                    },
                }
            )
        elif method == "bt_gateway_status":
            gw_on = self.enabled or self.mesh_enabled
            out.append(
                {
                    "id": req_id,
                    "result": {
                        "gateway_version": _BT_GW_VERSION,
                        "gateway_status": "enable" if gw_on else "disable",
                    },
                }
            )
            log(f"replied bt_gateway_status -> {'enable' if gw_on else 'disable'}")
        elif method == "miIO.ble_gateway_state":
            gw_on = self.enabled or self.mesh_enabled
            out.append({"id": req_id, "result": {"state": 1 if gw_on else 0}})
        elif method == "miIO.ble_gateway_enable":
            params = msg.get("params")
            if isinstance(params, dict) and "state" in params:
                raw_st = params.get("state")
                if isinstance(raw_st, bool):
                    self.enabled = raw_st
                elif isinstance(raw_st, int):
                    self.enabled = raw_st != 0
                else:
                    st = str(raw_st or "").strip().lower()
                    self.enabled = st in ("enable", "1", "true", "on")
                out.append({"id": req_id, "result": ["ok"]})
                self.props_acked = False
                out.append(self.build_props_rpc())
                log(f"miIO.ble_gateway_enable -> {'enable' if self.enabled else 'disable'}")
            else:
                gw_on = self.enabled or self.mesh_enabled
                out.append({"id": req_id, "result": {"state": 1 if gw_on else 0}})
        elif method == "bt_gateway_enable":
            self.enabled = True
            self.props_acked = False
            out.append({"id": req_id, "result": ["ok"]})
            out.append(self.build_props_rpc())
            log("bt_gateway_enable -> enable")
        elif method == "bt_gateway_disable":
            self.enabled = False
            self.props_acked = False
            self._pending_rssi.clear()
            out.append({"id": req_id, "result": ["ok"]})
            out.append(self.build_props_rpc())
            log("bt_gateway_disable -> disable")
        elif method in ("miIO.ble_bind_notified", "miIO.ble_unbind_notified"):
            self.denied.clear()
            self._mesh_denied.clear()
            out.append({"id": req_id, "result": ["ok"]})
        elif method == "miIO.ble_mesh_dev_changed" and self.mesh_enabled:
            params = msg.get("params")
            if isinstance(params, dict):
                did = str(params.get("did") or "").strip()
                mac = str(params.get("mac") or "").strip().upper()
                pdid = params.get("pdid")
                flag = params.get("flag")
                if flag in (2, "delete", "unbind"):
                    if did:
                        self.mesh.remove_device(did)
                        log("removed Mesh child via ble_mesh_dev_changed")
                else:
                    if did:
                        self._mesh_denied.pop(f"did:{did}", None)
                    if _MAC_RE.fullmatch(mac):
                        self._mesh_denied.pop(f"mac:{mac}", None)
                        self.mesh.unprov_devs.pop(mac, None)
                    if self.mesh.keys_ready:
                        if did:
                            self._send_mesh_query_now(("did", did), {"did": did}, out)
                        elif _MAC_RE.fullmatch(mac) and isinstance(pdid, int) and not isinstance(pdid, bool):
                            self._send_mesh_query_now(("mac", mac), {"mac": mac, "pdid": pdid}, out)
                    log("refreshed Mesh child via ble_mesh_dev_changed")
            out.append({"id": req_id, "result": ["ok"]})
        elif method == "miIO.ble_mesh_delete_dev" and self.mesh_enabled:
            params = msg.get("params")
            removed = 0
            if isinstance(params, dict):
                did = str(params.get("did") or "").strip()
                if did and self.mesh.remove_device(did):
                    removed += 1
            elif isinstance(params, list):
                for item in params[:32]:
                    did = str(item.get("did") if isinstance(item, dict) else item or "").strip()
                    if did and self.mesh.remove_device(did):
                        removed += 1
            if removed:
                log(f"deleted Mesh child count={removed}")
            out.append({"id": req_id, "result": ["ok"]})
        elif method == "miIO.get_subdev_list":
            params = msg.get("params")
            qtype = str(params.get("type") or "").strip().lower() if isinstance(params, dict) else ""
            raw_off = params.get("offset", 0) if isinstance(params, dict) else 0
            offset = int(raw_off) if isinstance(raw_off, int) and not isinstance(raw_off, bool) and raw_off >= 0 else 0
            entries: list[tuple[str, int]] = []
            seen_dids: set[str] = set()
            if qtype != "mesh":
                for d in self.authed.values():
                    seen_dids.add(d.did)
                    entries.append((d.did, d.last_rssi))
            if qtype != "ble" and self.mesh_enabled:
                for md in self.mesh.devices_by_did.values():
                    if md.did not in seen_dids:
                        seen_dids.add(md.did)
                        entries.append((md.did, md.last_rssi))
            page = entries[offset : offset + 10]
            next_off = offset + 10 if len(entries) > offset + 10 else 0
            res_map: dict[str, object] = {"next_offset": next_off}
            for did_k, rssi_v in page:
                res_map[did_k] = {"rssi": rssi_v}
            out.append({"id": req_id, "result": res_map})
        elif method == "miIO.check_subdev_list":
            params = msg.get("params")
            raw_dids: list = []
            if isinstance(params, list):
                raw_dids = params
            elif isinstance(params, dict):
                cand = params.get("did")
                if not isinstance(cand, list):
                    cand = params.get("list")
                if isinstance(cand, list):
                    raw_dids = cand
            known_rssi: dict[str, int] = {d.did: d.last_rssi for d in self.authed.values()}
            if self.mesh_enabled:
                for md in self.mesh.devices_by_did.values():
                    known_rssi.setdefault(md.did, md.last_rssi)
            chk_res: dict[str, object] = {}
            unknown_list: list[str] = []
            for item in raw_dids[:64]:
                did_k = str(item.get("did") if isinstance(item, dict) else item or "").strip()
                if not did_k:
                    continue
                if did_k in known_rssi:
                    chk_res[did_k] = {"rssi": known_rssi[did_k]}
                else:
                    unknown_list.append(did_k)
            chk_res["unkown_list"] = unknown_list
            out.append({"id": req_id, "result": chk_res})
        elif method == "local.bt_ble_demote":
            params = msg.get("params")
            flt_list = None
            if isinstance(params, list):
                flt_list = params
            elif isinstance(params, dict):
                flt_list = params.get("filter") if isinstance(params.get("filter"), list) else params.get("list")
            if isinstance(flt_list, list):
                self.apply_ble_filter(flt_list, now)
            out.append({"id": req_id, "result": ["ok"]})
        elif method == "local.ble_dev_info_changed":
            params = msg.get("params")
            if isinstance(params, dict):
                mac = str(params.get("mac") or "").strip().upper()
                did = str(params.get("did") or "").strip()
                if _MAC_RE.fullmatch(mac):
                    self.denied.pop(mac, None)
                    dev = self.authed.get(mac)
                    if dev is not None:
                        dev.expires_at = 0.0
                        dev.filter_until = 0.0
                elif did:
                    for dev in self.authed.values():
                        if dev.did == did:
                            dev.expires_at = 0.0
                            dev.filter_until = 0.0
                    self.denied.clear()
                else:
                    self.denied.clear()
            else:
                self.denied.clear()
            out.append({"id": req_id, "result": ["ok"]})
        elif method == "miIO.miot_scan_device" and self.mesh_enabled and self.mesh_prov_enabled and self.mesh.keys_ready:
            params = msg.get("params")
            if isinstance(params, dict):
                ctype = params.get("connect_type", 16)
                if ctype in (16, "16", None):
                    r_thr = params.get("rssi_threshold", -80)
                    t_off = params.get("time_offset", 10)
                    lim = params.get("limit_num", 40)
                    found = self.mesh.list_unprov(
                        now=now,
                        rssi_min=int(r_thr) if isinstance(r_thr, int) and not isinstance(r_thr, bool) else -80,
                        time_offset_s=int(t_off) if isinstance(t_off, int) and not isinstance(t_off, bool) else 10,
                        limit=int(lim) if isinstance(lim, int) and not isinstance(lim, bool) else 40,
                        only_gatt_secure=True,
                    )
                    out.append({"id": req_id, "result": found})
                    log(f"miIO.miot_scan_device returned {len(found)} unprov device(s)")
        elif method == "miIO.miot_bind_device" and self.mesh_enabled and self.mesh_prov_enabled and self.mesh.keys_ready:
            params = msg.get("params")
            if isinstance(params, dict):
                ctype = params.get("connect_type", 16)
                raw_list = params.get("list")
                if ctype in (16, "16", None) and isinstance(raw_list, list):
                    unknown: list[str] = []
                    queued_n = 0
                    for item in raw_list[:16]:
                        if not isinstance(item, dict):
                            continue
                        did_hint = str(item.get("did") or "").strip()
                        mac = str(item.get("mac") or "").strip().upper()
                        pdid = item.get("pdid")
                        u = self.mesh.unprov_devs.get(mac) if _MAC_RE.fullmatch(mac) else None
                        if u is not None:
                            pb = u.pb_type
                            eff_pdid = u.pdid
                        elif _MAC_RE.fullmatch(mac) and isinstance(pdid, int) and not isinstance(pdid, bool):
                            pb = 2
                            eff_pdid = pdid
                        else:
                            if did_hint:
                                unknown.append(did_hint)
                            continue
                        ok, _why = self.prov.enqueue(mac, eff_pdid, did_hint=did_hint, pb_type=pb)
                        if ok:
                            queued_n += 1
                        elif did_hint:
                            unknown.append(did_hint)
                    out.append({"id": req_id, "result": {"unknown_dev": unknown}})
                    log(f"miIO.miot_bind_device queued={queued_n} unknown={len(unknown)}")
        elif method in ("set_properties", "get_properties", "action"):
            self._execute_mesh_rpc(msg, now, wall_ts, out, allow_park=True, mips_reply=mips_reply)
        elif method == "miIO.ble_mesh_raw_data" and self.mesh_enabled and self.mesh.keys_ready:
            params = msg.get("params")
            sent = False
            if isinstance(params, dict):
                dst = params.get("dst")
                data_hex = str(params.get("data") or "").strip()
                if isinstance(dst, int) and 1 <= dst <= 0xFFFF and data_hex and len(data_hex) <= 512:
                    try:
                        access = bytes.fromhex(data_hex)
                    except ValueError:
                        access = b""
                    if access:
                        chunks = self.mesh.build_mesh_access_tx(dst, access, mtu=self.proxy_mtu)
                        if chunks:
                            self.pending_proxy_tx.extend(chunks)
                            sent = True
            out.append({"id": req_id, "result": ["ok"] if sent else {"code": -1}})
        return out

    def _on_dev_list_result(
        self,
        result: dict,
        now: float,
        wall_ts: int,
        out: list[dict],
    ) -> None:
        authed_list = result.get("authed_devs")
        first_ka_items: list[dict] = []
        if isinstance(authed_list, list):
            for entry in authed_list:
                if not isinstance(entry, dict):
                    continue
                mac = str(entry.get("mac") or "").strip().upper()
                did = str(entry.get("did") or "").strip()
                pdid = entry.get("pdid")
                bkey_hex = str(entry.get("beaconkey") or "").strip()
                if not (_MAC_RE.fullmatch(mac) and did and isinstance(pdid, int)):
                    continue
                try:
                    raw_bkey = bytes.fromhex(bkey_hex) if bkey_hex else b""
                except ValueError:
                    raw_bkey = b""
                bkey = (
                    raw_bkey
                    if len(raw_bkey) in (12, 16) and not is_placeholder_beaconkey(raw_bkey)
                    else b""
                )
                ttl = entry.get("ttl")
                ttl_s = (
                    float(ttl)
                    if isinstance(ttl, (int, float)) and not isinstance(ttl, bool) and 60 <= ttl <= 86400
                    else _DEFAULT_AUTH_TTL_S
                )
                raw_off = entry.get("offline")
                if isinstance(raw_off, (int, float)) and not isinstance(raw_off, bool) and 60 <= raw_off <= 86400:
                    dev_off = float(raw_off)
                elif entry.get("car_iot") is True:
                    dev_off = 60.0
                else:
                    dev_off = 0.0
                spec_sup = bool(entry.get("spec_supported"))
                seen_rssi = self._pending_rssi.pop(mac, -75)
                prev = self.authed.get(mac)
                if prev is not None:
                    prev.did = did
                    prev.pdid = pdid
                    if bkey:
                        prev.beaconkey = bkey
                        prev._sync_legacy_key()
                    prev.spec_supported = spec_sup
                    prev.expires_at = now + ttl_s
                    prev.offline_s = dev_off
                else:
                    if len(self.authed) >= _MAX_CACHED_DEVS:
                        oldest = min(self.authed, key=lambda k: (bool(self.authed[k].beaconkey), self.authed[k].last_seen))
                        self.authed.pop(oldest, None)
                    self.authed[mac] = AuthedDevice(
                        mac=mac,
                        did=did,
                        pdid=pdid,
                        beaconkey=bkey,
                        spec_supported=spec_sup,
                        expires_at=now + ttl_s,
                        last_rssi=seen_rssi,
                        last_ka_rssi=seen_rssi if wall_ts > 0 else -128,
                        last_seen=now,
                        last_keepalive=now if wall_ts > 0 else 0.0,
                        offline_s=dev_off,
                    )
                    log(f"authorized BLE child pdid={pdid} spec={int(spec_sup)} rssi={seen_rssi} total_authed={len(self.authed)}")
                    unihome_link.server().register_ble_device(did=did, pdid=pdid, rssi=seen_rssi)
                    if wall_ts > 0:
                        first_ka_items.append({"did": did, "rssi": seen_rssi, "ts": wall_ts})
                self.denied.pop(mac, None)
                if (pdid not in self.prods or self.prods[pdid].expires_at <= now) and pdid not in self._prod_query_inflight:
                    rid = self.next_id()
                    self._prod_query_inflight.add(pdid)
                    self._inflight[rid] = ("query_prod", pdid)
                    out.append({"id": rid, "method": "_sync.ble_query_prod", "params": {"pdid": pdid}})

        if first_ka_items:
            rid = self.next_id()
            self.keepalives_sent += len(first_ka_items)
            self._inflight[rid] = ("keep_alive", len(first_ka_items))
            out.append({"id": rid, "method": "_sync.ble_keep_alive", "uptype": 1, "params": first_ka_items})
            _evt_log(f"keepalive(first,uptype=1) count={len(first_ka_items)}")
        if self.seq_watermark_path is not None and isinstance(authed_list, list) and authed_list:
            if len(self._learned_ble_devs) < 512:
                self._learned_ble_devs.extend(authed_list[: 512 - len(self._learned_ble_devs)])

        denied_list = result.get("denied_devs")
        if isinstance(denied_list, list):
            for entry in denied_list:
                if not isinstance(entry, dict):
                    continue
                mac = str(entry.get("mac") or "").strip().upper()
                self._pending_rssi.pop(mac, None)
                if _MAC_RE.fullmatch(mac):
                    self.authed.pop(mac, None)
                    den_cap = _MAX_CACHED_DEVS * 4
                    if len(self.denied) >= den_cap:
                        for k in [k for k, exp in self.denied.items() if exp <= now]:
                            self.denied.pop(k, None)
                        while len(self.denied) >= den_cap:
                            self.denied.pop(next(iter(self.denied)), None)
                    self.denied[mac] = now + _DENIED_TTL_S

    def _on_prod_result(self, pdid: int, result: dict, now: float) -> None:
        ttl = result.get("ttl")
        ttl_s = float(ttl) if isinstance(ttl, (int, float)) and 60 <= ttl <= 86400 else _DEFAULT_PROD_TTL_S
        thr = result.get("thr")
        rssi_thr = int(thr) if isinstance(thr, int) and -127 <= thr <= 0 else -100
        rules: dict[int, tuple[int, int]] = {}
        up_rule = result.get("upRule")
        if isinstance(up_rule, list):
            for item in up_rule:
                if not isinstance(item, dict):
                    continue
                eid = item.get("eid")
                intvl = item.get("intvl", 0)
                delta = item.get("delta", 0)
                if isinstance(eid, int):
                    rules[eid] = (_rule_int(intvl), _rule_int(delta))
        prev_prod = self.prods.get(pdid)
        if len(self.prods) >= _MAX_CACHED_PRODS and prev_prod is None:
            oldest = min(self.prods, key=lambda k: self.prods[k].expires_at)
            self.prods.pop(oldest, None)
        self.prods[pdid] = ProdRules(pdid=pdid, expires_at=now + ttl_s, rssi_thr=rssi_thr, obj_rules=rules)
        if prev_prod is None or prev_prod.rssi_thr != rssi_thr or prev_prod.obj_rules != rules:
            log(f"loaded prod rules pdid={pdid} rules={len(rules)}")
        if self.seq_watermark_path is not None and isinstance(result, dict):
            if len(self._learned_ble_prods) < 256:
                self._learned_ble_prods.append({"pdid": pdid, **result})

    def ingest_frame(self, frame: MiBeaconFrame, now: float, wall_ts: int) -> list[dict]:
        """Process one scanned MiBeacon frame and return outbound cloud RPCs."""
        if not self.enabled and not self.mesh_enabled:
            return []
        self.frames_rx += 1
        mac = frame.mac
        out: list[dict] = []

        # Passive unprovisioned Mesh discovery (0 GATT connections, 0 cloud RPCs)
        if frame.is_mesh and frame.is_unprov:
            mesh_thr = min(self.rssi_min, self.mesh_proxy_rssi_min)
            if frame.rssi >= mesh_thr:
                self.mesh.record_unprov(
                    mac,
                    frame.pdid,
                    frame.rssi,
                    pb_type=frame.pb_type,
                    mesh_ver=frame.mesh_ver,
                    now=now,
                    was_known=(mac in self.mesh.devices_by_mac),
                )
            return out

        # Layer 2 passive provisioned Mesh node discovery from 0xFE95 advertisements
        if self.mesh_enabled and self.mesh.keys_ready and frame.is_mesh:
            mesh_thr = min(self.rssi_min, self.mesh_proxy_rssi_min)
            if frame.rssi >= mesh_thr:
                mdev = self.mesh.devices_by_mac.get(mac)
                if mdev is not None:
                    mdev.last_seen = now
                    mdev.last_rssi = frame.rssi
                    if not self.offline_mode and mdev.last_keepalive <= 0.0 and wall_ts > 0:
                        mdev.last_keepalive = now
                        rid = self.next_id()
                        self._inflight[rid] = ("mesh_keep_alive", 1)
                        out.append(
                            {
                                "id": rid,
                                "method": "_sync.ble_mesh_keep_alive",
                                "uptype": 1,
                                "params": [{"did": mdev.did, "rssi": mdev.last_rssi, "hops": 0, "ts": wall_ts}],
                            }
                        )
                elif not self.offline_mode:
                    self._queue_mesh_query(
                        ("mac", mac),
                        {"mac": mac, "pdid": frame.pdid, "_rssi": frame.rssi},
                        now,
                    )

        if not self.enabled:
            return out
        if frame.rssi < self.rssi_min:
            return out

        dev = self.authed.get(mac)
        if dev is None:
            if self.offline_mode:
                return out
            # Negative-cached neighbor/unbound device
            den_exp = self.denied.get(mac)
            if den_exp is not None and den_exp > now:
                return out
            if mac not in self._pending_auth and len(self._pending_auth) < 32:
                self._pending_auth[mac] = (frame.pdid, frame.rssi, now)
            return out

        dev.last_seen = now
        dev.last_rssi = frame.rssi
        if dev.pdid == 0 and frame.pdid > 0:
            dev.pdid = frame.pdid

        # Official miio_bt (0x420130..0x420158): clear multi-gateway demotion early
        # if RSSI shifts by >= 20 dBm relative to the last keepalive RSSI.
        if dev.filter_until > now:
            if dev.last_ka_rssi > -128 and abs(frame.rssi - dev.last_ka_rssi) >= _FILTER_RSSI_DELTA:
                dev.filter_until = 0.0

        # Non-blocking auth TTL refresh: keep updating last_seen & processing frames
        # while refreshing beaconkey/TTL in the background.
        if not self.offline_mode and dev.expires_at <= now:
            if mac not in self._pending_auth and len(self._pending_auth) < 32:
                self._pending_auth[mac] = (frame.pdid, frame.rssi, now)

        # First-time keepalive (uptype=1, matches miio_bt 0x41fd70 & hardware gateways)
        if not self.offline_mode and dev.last_keepalive <= 0.0:
            dev.last_keepalive = now
            dev.last_ka_rssi = dev.last_rssi
            self.keepalives_sent += 1
            rid = self.next_id()
            self._inflight[rid] = ("keep_alive", 1)
            out.append(
                {
                    "id": rid,
                    "method": "_sync.ble_keep_alive",
                    "uptype": 1,
                    "params": [{"did": dev.did, "rssi": dev.last_rssi, "ts": wall_ts}],
                }
            )
            _evt_log(f"keepalive(first,uptype=1) pdid={dev.pdid} rssi={dev.last_rssi}")

        if not frame.has_object or not frame.payload:
            return out

        if frame.is_encrypted:
            if len(dev.beaconkey) not in (12, 16) or is_placeholder_beaconkey(dev.beaconkey):
                return out
            if frame.version >= 4:
                if len(frame.payload) < 8 or len(dev.beaconkey) != 16:
                    return out
                ext_cnt = frame.payload[-7:-4]
                full_cnt = frame.frame_cnt | (ext_cnt[0] << 8) | (ext_cnt[1] << 16) | (ext_cnt[2] << 24)
                if full_cnt == dev.last_frm_cnt:
                    return out
                key16 = dev.beaconkey
                if dev._aesccm_obj is None or dev._aesccm_key != key16:
                    aesccm_cls = _get_aesccm()
                    if aesccm_cls is not None:
                        dev._aesccm_obj = aesccm_cls(key16, tag_length=4)
                        dev._aesccm_key = key16
                    else:
                        dev._aesccm_obj = None
                        dev._aesccm_key = b""
                dec = decrypt_mibeacon(
                    frame,
                    dev.beaconkey,
                    _cipher=dev._aesccm_obj,
                    full_cnt=full_cnt,
                )
            else:
                if len(frame.payload) < 5:
                    return out
                ext_cnt = frame.payload[-4:-1]
                full_cnt = frame.frame_cnt | (ext_cnt[0] << 8) | (ext_cnt[1] << 16) | (ext_cnt[2] << 24)
                if full_cnt == dev.last_frm_cnt:
                    return out
                dec = decrypt_mibeacon(
                    frame,
                    dev.beaconkey,
                    _key16=dev.legacy_key16(),
                    full_cnt=full_cnt,
                )
        else:
            dec = decrypt_mibeacon(frame, dev.beaconkey)
        if dec is None:
            return out
        plain, full_cnt = dec
        if full_cnt == dev.last_frm_cnt:
            return out
        dev.last_frm_cnt = full_cnt

        objs = parse_mibeacon_objects(plain)
        if not objs:
            return out

        # Local <5ms direct push to Home Assistant (unthrottled by cloud prod rules / demote).
        ha_mqtt.bridge().publish_mibeacon(
            did=dev.did,
            pdid=dev.pdid,
            rssi=dev.last_rssi,
            objs=objs,
        )
        unihome_link.server().publish_mibeacon(
            did=dev.did,
            pdid=dev.pdid,
            rssi=dev.last_rssi,
            objs=objs,
        )

        # Official miio_bt (0x42111c): while demoted by multi-gateway filter, suppress
        # duplicate cloud _async.ble_event uplinks while staying bound via periodic keepalives.
        if self.offline_mode or dev.filter_until > now:
            return out

        prod = self.prods.get(dev.pdid)
        report_evts: list[dict] = []
        for obj in objs:
            if prod is not None and prod.obj_rules:
                rule = prod.obj_rules.get(obj.eid)
                if rule is None:
                    continue
                intvl_s, delta = rule
                prev_ts = dev.last_event_ts.get(obj.eid, 0.0)
                prev_val = dev.last_event_val.get(obj.eid)
                if prev_val is not None:
                    if intvl_s > 0 and (now - prev_ts) < intvl_s:
                        continue
                    if delta > 0 and not _obj_delta_exceeds(prev_val, obj.edata, delta):
                        continue
            if obj.eid not in dev.last_event_ts and len(dev.last_event_ts) >= 64:
                oldest_eid = next(iter(dev.last_event_ts))
                dev.last_event_ts.pop(oldest_eid, None)
                dev.last_event_val.pop(oldest_eid, None)
            dev.last_event_ts[obj.eid] = now
            dev.last_event_val[obj.eid] = obj.edata
            report_evts.append({"eid": obj.eid, "edata": obj.edata.hex()})

        if report_evts:
            self.events_sent += 1
            self.last_event_ts = wall_ts
            out.append(
                {
                    "id": self.next_id(),
                    "method": "_async.ble_event",
                    "params": {
                        "dev": {"did": dev.did, "mac": dev.mac, "pdid": dev.pdid},
                        "evt": report_evts,
                        "frmCnt": full_cnt,
                        "gwts": wall_ts,
                    },
                }
            )
            eids = ",".join(str(e["eid"]) for e in report_evts[:4])
            _evt_log(f"ble_event pdid={dev.pdid} eids={eids} cnt={full_cnt} rssi={dev.last_rssi}")
        return out

    def _drain_provisioned_devices(self, now: float, wall_ts: int, out: list[dict]) -> None:
        if not self.prov.completed_devices:
            return
        items = self.prov.completed_devices[:]
        self.prov.completed_devices.clear()
        added_any = False
        for info in items:
            dev = self.mesh.register_device(info, now=now, rssi=-65)
            if dev is None:
                continue
            added_any = True
            self._mesh_denied.pop(f"did:{dev.did}", None)
            if dev.mac:
                self._mesh_denied.pop(f"mac:{dev.mac}", None)
            log(f"provisioned Mesh child pdid={dev.pdid} ele={dev.ele_num} total_mesh={len(self.mesh.devices_by_did)}")
            if wall_ts > 0:
                dev.last_keepalive = now
                rid = self.next_id()
                self._inflight[rid] = ("mesh_keep_alive", 1)
                out.append(
                    {
                        "id": rid,
                        "method": "_sync.ble_mesh_keep_alive",
                        "uptype": 1,
                        "params": [{"did": dev.did, "rssi": dev.last_rssi, "hops": 0, "ts": wall_ts}],
                    }
                )
            if dev.pdid not in self._mesh_rules_fetched and dev.pdid not in self._mesh_rules_inflight:
                self._request_mesh_format_rules(dev.pdid, 0, out)
        if added_any:
            self._sync_mesh_unihome_link()

    def handle_scanner_proxy_msg(self, msg: dict, now: float = 0.0, wall_ts: int = 0) -> list[dict]:
        """Handle one JSON message from `lan/ble_scanner.py` over `:15434`."""
        op = str(msg.get("op") or "")
        replies: list[dict] = []
        if now <= 0.0:
            now = time.monotonic()
        if op in ("prov_connected", "prov_notify", "prov_disconnected"):
            if self.mesh_enabled and self.mesh_prov_enabled:
                s_ops, c_rpcs = self.prov.on_scanner_event(
                    msg,
                    now=now,
                    next_id_fn=self.next_id,
                    register_inflight_fn=lambda rid, kind, meta: self._inflight.__setitem__(rid, (kind, meta)),
                )
                replies.extend(s_ops)
                self.pending_cloud_rpcs.extend(c_rpcs)
                self._drain_provisioned_devices(now, wall_ts, self.pending_cloud_rpcs)
            return replies
        if op == "proxy_state":
            was_conn = self.mesh.proxy_connected
            self.mesh.proxy_connected = bool(msg.get("connected", False))
            cnt = msg.get("count")
            if isinstance(cnt, int) and not isinstance(cnt, bool):
                self.mesh.proxy_count = max(0, cnt)
            rssi = msg.get("rssi")
            if isinstance(rssi, int) and not isinstance(rssi, bool):
                self.mesh.proxy_rssi = max(-127, min(0, rssi))
            err = msg.get("error")
            if isinstance(err, str):
                self.mesh.last_error = err[:160]
            if self.mesh.proxy_connected and not was_conn and self.mesh.keys_ready:
                mtu = msg.get("mtu", 23)
                eff_mtu = int(mtu) if isinstance(mtu, int) and 23 <= mtu <= 517 else 23
                self.proxy_mtu = eff_mtu
                chunks = self.mesh.build_proxy_set_filter_blacklist(mtu=eff_mtu)
                if chunks:
                    replies.append({"op": "proxy_tx", "chunks": [c.hex() for c in chunks]})
                    _proxy_up_log(
                        f"Mesh GATT Proxy connected (rssi={self.mesh.proxy_rssi}, mtu={eff_mtu}, filter=blacklist)"
                    )
                self._proxy_up_at = now
            elif not self.mesh.proxy_connected and was_conn:
                self.proxy_mtu = 23
                self.mesh._sar.reset()
                self.mesh._segs.clear()
                if self._proxy_up_at is not None and (now - self._proxy_up_at) < _LINK_STABLE_S:
                    self._proxy_short += 1
                self._proxy_up_at = None
                _proxy_down_log("Mesh GATT Proxy disconnected")
        elif op == "proxy_rx" and self.mesh_enabled and self.mesh.keys_ready:
            chunk_hex = str(msg.get("chunk") or "").strip()
            if chunk_hex and len(chunk_hex) <= 1024:
                try:
                    raw = bytes.fromhex(chunk_hex)
                except ValueError:
                    raw = b""
                if raw:
                    evts = self.mesh.ingest_proxy_chunk(raw)
                    for evt in evts:
                        kind = evt.get("kind")
                        if kind in ("mesh_beacon", "proxy_filter_status"):
                            continue
                        dev, props, ev_out = self.mesh.resolve_decoded_event(evt, now, wall_ts)
                        if dev is None:
                            src = evt.get("src")
                            if isinstance(src, int) and 1 <= src <= 0x7FFF and not self.mesh.is_provisioner_address(src):
                                self._queue_mesh_query(("addr", src), {"uni_address": src}, now)
                            continue
                        if (
                            evt.get("indication")
                            and self.mesh.proxy_connected
                            and (
                                self.offline_mode
                                or (
                                    self.gateway_mode != "central_slave"
                                    and self.gateway_mode_effective != "central_slave"
                                    and not (self.central_bt_connected and self.central_bt_role == 2)
                                )
                            )
                        ):
                            raw_params = evt.get("_raw_params")
                            src_addr = evt.get("src")
                            if isinstance(raw_params, (bytes, bytearray)) and isinstance(src_addr, int):
                                raw_b = bytes(raw_params)
                                if self.mesh.should_send_indication_ack(src_addr, raw_b, now):
                                    ack_chunks = self.mesh.build_indication_ack_tx(
                                        src_addr, raw_b, mtu=self.proxy_mtu
                                    )
                                    if ack_chunks:
                                        self.pending_proxy_tx.extend(ack_chunks)
                        if props:
                            self._satisfy_pending_gets(props)
                            self.mesh.events_sent += len(props)
                            self.pending_cloud_rpcs.append(
                                {"id": self.next_id(), "method": "properties_changed", "params": props}
                            )
                            _evt_log(f"mesh properties_changed pdid={dev.pdid} count={len(props)}")
                        if ev_out is not None:
                            self.mesh.events_sent += 1
                            self.pending_cloud_rpcs.append(
                                {"id": self.next_id(), "method": "event_occured", "params": ev_out}
                            )
                            _evt_log(f"mesh event_occured pdid={dev.pdid} siid={ev_out['siid']} eiid={ev_out['eiid']}")
                        if props or ev_out is not None:
                            mesh_evts = [ev_out] if ev_out is not None else None
                            ha_mqtt.bridge().publish_mesh_props(
                                did=dev.did,
                                pdid=dev.pdid,
                                rssi=dev.last_rssi,
                                props=props,
                                events=mesh_evts,
                            )
                            unihome_link.server().publish_mesh_props(
                                did=dev.did,
                                pdid=dev.pdid,
                                rssi=dev.last_rssi,
                                props=props,
                                events=mesh_evts,
                            )
        return replies

    def select_timeout(self, now: float, *, max_s: float = _SELECT_MAX_S, mips_bridge=None) -> float:
        """Seconds the loop may wait in select() before the next timer falls due."""
        wait = max(_SELECT_MIN_S, max_s)
        if self._pending_auth:
            wait = min(wait, self._last_query_flush + _QUERY_BATCH_INTERVAL_S - now)
        if self.mesh_enabled and self.mesh.keys_ready and self._pending_mesh_queries:
            wait = min(wait, self._last_mesh_query_flush + _MESH_QUERY_INTERVAL_S - now)
        if self.mesh_enabled and self.mesh_prov_enabled:
            active_prov = self.prov._active
            if active_prov is not None:
                wait = min(wait, active_prov.started_at + bmprov._PROV_TOTAL_TIMEOUT_S - now)
                wait = min(wait, active_prov.step_at + bmprov._PROV_STEP_TIMEOUT_S - now)
            elif self.prov._queue:
                wait = min(wait, 0.05)
        for entry in self._pending_get_props:
            wait = min(wait, entry["deadline"] - now)
        for entry in self._pending_mesh_rpcs:
            wait = min(wait, entry["deadline"] - now)
        if mips_bridge is not None:
            nd_fn = getattr(mips_bridge, "next_deadline", None)
            if callable(nd_fn):
                dl = nd_fn(now)
                if dl is not None:
                    wait = min(wait, dl - now)
        return max(_SELECT_MIN_S, wait)

    def tick(self, now: float, wall_ts: int) -> list[dict]:
        """Flush auth queries, keepalives, offline notices, Mesh control & provisioning."""
        out: list[dict] = []

        if (
            self._proxy_short
            and self._proxy_up_at is not None
            and self.mesh.proxy_connected
            and (now - self._proxy_up_at) >= _LINK_STABLE_S
        ):
            log(f"Mesh GATT Proxy stable again after {self._proxy_short} short-lived connection(s)")
            self._proxy_short = 0
        if (now - self._last_unprov_prune) >= 5.0:
            self._last_unprov_prune = now
            self.mesh.prune_unprov(now)
        if self.offline_mode:
            self.pending_cloud_rpcs.clear()
            self._save_seq_watermark()
            self.flush_learned(now)
            return out
        if self.pending_cloud_rpcs:
            out.extend(self.pending_cloud_rpcs)
            self.pending_cloud_rpcs.clear()

        # Register BLE/Mesh gateway controller node via _sync.ble_mesh_ctl_info
        if self.enabled and not self.mesh_enabled and self.local_did and not self.ctl_info_acked:
            if (now - self._last_mesh_ctl_req) >= _MESH_CTL_RETRY_S:
                self._last_mesh_ctl_req = now
                out.append(self.build_mesh_ctl_info_rpc(now))

        # Layer 2: Fetch Mesh NetKey/AppKey + device queries + provisioning + keepalive/offline
        if self.mesh_enabled:
            if not self.mesh.keys_ready:
                if (now - self._last_mesh_ctl_req) >= _MESH_CTL_RETRY_S:
                    self._last_mesh_ctl_req = now
                    out.append(self.build_mesh_ctl_info_rpc(now))
            else:
                if self.mesh_prov_enabled:
                    s_ops, c_rpcs = self.prov.tick(now, next_id_fn=self.next_id)
                    self.pending_scanner_ops.extend(s_ops)
                    out.extend(c_rpcs)
                    self._drain_provisioned_devices(now, wall_ts, out)

                if self._pending_mesh_queries and (now - self._last_mesh_query_flush) >= _MESH_QUERY_INTERVAL_S:
                    for qkey, qpayload in list(self._pending_mesh_queries.items())[:4]:
                        self._send_mesh_query_now(qkey, qpayload, out)
                    self._last_mesh_query_flush = now

                self._flush_ready_mesh_rpcs(now, wall_ts, out)

                if self._pending_get_props:
                    still_gets: list[dict] = []
                    for entry in self._pending_get_props:
                        if now >= entry["deadline"]:
                            payload = {
                                "id": entry["req_id"],
                                "result": self._finalize_get_props(entry["items"], entry["results"]),
                            }
                            mips_reply = entry.get("mips_reply")
                            if mips_reply is not None:
                                self._emit_rpc_reply(out, payload, mips_reply, deferred=True)
                            else:
                                out.append(payload)
                        else:
                            still_gets.append(entry)
                    self._pending_get_props = still_gets

                eff_mesh_ka = (
                    self._cloud_mesh_keepalive_s
                    if self._cloud_mesh_keepalive_s > 0.0 and self.keepalive_s == float(ble_config.DEFAULT_KEEPALIVE_S)
                    else self.keepalive_s
                )
                m_ka: list[dict] = []
                m_off: list[dict] = []
                drop_dids: list[str] = []
                for did, mdev in self.mesh.devices_by_did.items():
                    if (now - mdev.last_seen) >= self.offline_s:
                        m_off.append({"did": mdev.did, "rssi": mdev.last_rssi, "ts": wall_ts})
                        drop_dids.append(did)
                    elif now >= self._cloud_backoff_until and (now - mdev.last_keepalive) >= eff_mesh_ka:
                        mdev.last_keepalive = now
                        m_ka.append({"did": mdev.did, "rssi": mdev.last_rssi, "hops": 0, "ts": wall_ts})
                for did in drop_dids:
                    self.mesh.remove_device(did)
                if m_ka:
                    for idx in range(0, len(m_ka), 10):
                        chunk = m_ka[idx : idx + 10]
                        rid = self.next_id()
                        self._inflight[rid] = ("mesh_keep_alive", len(chunk))
                        out.append(
                            {
                                "id": rid,
                                "method": "_sync.ble_mesh_keep_alive",
                                "uptype": 2,
                                "params": chunk,
                            }
                        )
                    _mesh_ka_sent_log.event(f"mesh keepalive(uptype=2) count={len(m_ka)}", len(m_ka))
                if m_off:
                    out.append(
                        {"id": self.next_id(), "method": "_sync.ble_mesh_offline", "params": {"list": m_off}}
                    )
                    log(f"mesh offline count={len(m_off)}")

        if not self.enabled:
            self._trim_inflight()
            return out

        # Layer 1: Batch unknown MACs into one _sync.ble_query_dev_list RPC
        if self._pending_auth and (now - self._last_query_flush) >= _QUERY_BATCH_INTERVAL_S:
            batch = []
            for mac, (pdid, rssi, _seen) in list(self._pending_auth.items())[:16]:
                self._pending_auth.pop(mac, None)
                if mac not in self._pending_rssi and len(self._pending_rssi) >= _MAX_CACHED_DEVS * 4:
                    self._pending_rssi.pop(next(iter(self._pending_rssi)), None)
                self._pending_rssi[mac] = rssi
                batch.append({"pdid": pdid, "mac": mac})
            rid = self.next_id()
            self._inflight[rid] = ("query_dev_list", len(batch))
            out.append({"id": rid, "method": "_sync.ble_query_dev_list", "params": {"devices": batch}})
            self._last_query_flush = now

        # Periodic keepalives (uptype=2) & offline eviction for authorized devices
        eff_ka = (
            self._cloud_keepalive_s
            if self._cloud_keepalive_s > 0.0 and self.keepalive_s == float(ble_config.DEFAULT_KEEPALIVE_S)
            else self.keepalive_s
        )
        ka_items: list[dict] = []
        off_items: list[dict] = []
        drop_macs: list[str] = []
        for mac, dev in self.authed.items():
            if dev.filter_until > 0.0 and now >= dev.filter_until:
                dev.filter_until = 0.0
            dev_off = dev.offline_s if dev.offline_s > 0.0 else self.offline_s
            if (now - dev.last_seen) >= dev_off:
                off_items.append({"did": dev.did, "rssi": dev.last_rssi, "ts": wall_ts})
                drop_macs.append(mac)
            elif now >= self._cloud_backoff_until and (now - dev.last_keepalive) >= eff_ka:
                dev.last_keepalive = now
                dev.last_ka_rssi = dev.last_rssi
                ka_items.append({"did": dev.did, "rssi": dev.last_rssi, "ts": wall_ts})

        for mac in drop_macs:
            self.authed.pop(mac, None)

        if ka_items:
            # Batch at most 10 per RPC like miio_bt (0x4207e0 cmp w21, #0x9)
            for idx in range(0, len(ka_items), 10):
                chunk = ka_items[idx : idx + 10]
                rid = self.next_id()
                self.keepalives_sent += len(chunk)
                self._inflight[rid] = ("keep_alive", len(chunk))
                out.append({"id": rid, "method": "_sync.ble_keep_alive", "uptype": 2, "params": chunk})
            _ka_sent_log.event(f"keepalive(uptype=2) count={len(ka_items)}", len(ka_items))
        if off_items:
            out.append({"id": self.next_id(), "method": "_sync.ble_dev_offline", "params": {"list": off_items}})
            log(f"offline count={len(off_items)}")

        # Bound inflight dict if cloud never replied
        self._trim_inflight()
        self.flush_learned(now)
        return out


_ST_UDP_BIN_HDR = struct.Struct("<BBbH")


def decode_udp_datagram(raw: bytes | memoryview, *, rssi_min: int | None = None) -> MiBeaconFrame | None:
    """Decode one local UDP binary (`0x95`) or JSON datagram from `lan/ble_scanner.py`."""
    if not raw or len(raw) > _MAX_UDP_BYTES:
        return None
    if len(raw) >= 16 and raw[0] == 0x95 and raw[1] == 0x01:
        if len(raw) - 11 > 256:
            return None
        _m0, _v1, rssi_b, _pdid = _ST_UDP_BIN_HDR.unpack_from(raw, 0)
        if rssi_min is not None and -127 <= rssi_b < 0 and rssi_b < rssi_min:
            return None
        svc_bytes = bytes(raw[11:])
        if svc_bytes[0] & 0x10:
            fb_mac = ""
        else:
            mb = raw[5:11]
            fb_mac = (
                f"{_HEX_UPPER[mb[0]]}:{_HEX_UPPER[mb[1]]}:{_HEX_UPPER[mb[2]]}:"
                f"{_HEX_UPPER[mb[3]]}:{_HEX_UPPER[mb[4]]}:{_HEX_UPPER[mb[5]]}"
                if any(mb)
                else ""
            )
        return parse_mibeacon(svc_bytes, rssi=rssi_b, fallback_mac=fb_mac)
    raw_bytes = raw if isinstance(raw, bytes) else bytes(raw)
    try:
        obj = mips_bt_bridge.FINITE_DECODER.decode(raw_bytes.decode("utf-8"))
    except mips_bt_bridge.JSON_ERRORS:
        return None
    if not isinstance(obj, dict):
        return None
    rssi_raw = obj.get("r", -70)
    rssi_val = rssi_raw if isinstance(rssi_raw, int) and not isinstance(rssi_raw, bool) else -70
    if rssi_min is not None and -127 <= rssi_val < 0 and rssi_val < rssi_min:
        return None
    hex_data = str(obj.get("d") or "").strip()
    if not hex_data or len(hex_data) > 512:
        return None
    try:
        svc_bytes = bytes.fromhex(hex_data)
    except ValueError:
        return None
    mac = str(obj.get("m") or "").strip()
    return parse_mibeacon(svc_bytes, rssi=rssi_val, fallback_mac=mac)


def _env_port(name: str, default: int) -> int:
    raw = (os.environ.get(name) or "").strip()
    if raw.isascii() and raw.isdigit() and 1 <= int(raw) <= 65535:
        return int(raw)
    return default


def _read_local_did() -> str:
    """Read this gateway's own DID so Mesh control never intercepts router-self RPCs."""
    try:
        from identity_store import IdentityStore, usable_root

        raw = (os.environ.get("IDENTITY_DIR") or "").strip()
        root = usable_root(raw) if raw else None
        if root is None:
            root = ROOT / "identity" / "current"
        info = IdentityStore(root).dinfo()
        did = info.get("did")
        if isinstance(did, int) and not isinstance(did, bool):
            did = str(did)
        return did.strip() if isinstance(did, str) else ""
    except Exception:
        return ""


def _publish_status(state: BleGatewayState | None, *, running: bool, connected: bool) -> None:
    m = state.mesh if state is not None else None
    p = state.prov if state is not None else None
    ble_config.write_gateway_status(
        running=running,
        connected=connected,
        authed_count=len(state.authed) if state is not None else 0,
        events_sent=state.events_sent if state is not None else 0,
        keepalives_sent=state.keepalives_sent if state is not None else 0,
        frames_rx=state.frames_rx if state is not None else 0,
        last_event_ts=state.last_event_ts if state is not None else 0,
        mesh_active=bool(state is not None and state.mesh_enabled),
        mesh_keys_ready=bool(m is not None and m.keys_ready),
        mesh_proxy_connected=bool(m is not None and m.proxy_connected),
        mesh_proxy_count=m.proxy_count if m is not None else 0,
        mesh_proxy_rssi=m.proxy_rssi if m is not None else 0,
        mesh_dev_count=len(m.devices_by_did) if m is not None else 0,
        mesh_cmds_sent=m.cmds_sent if m is not None else 0,
        mesh_unprov_count=len(m.unprov_devs) if m is not None else 0,
        mesh_prov_active=bool(state is not None and state.mesh_enabled and state.mesh_prov_enabled),
        mesh_prov_count=p.provisioned_count if p is not None else 0,
        mesh_prov_stage=p.active_stage if p is not None else "idle",
        mesh_prov_error=p.last_error if p is not None else "",
        mesh_rx_pdus=m.rx_pdus if m is not None else 0,
        mesh_tx_pdus=m.tx_pdus if m is not None else 0,
        mesh_events_sent=m.events_sent if m is not None else 0,
        mesh_error=m.last_error if m is not None else "",
        offline_mode=bool(state is not None and state.offline_mode),
        mesh_keys_source=state.mesh_keys_source if state is not None else "",
        gateway_mode_effective=state.gateway_mode_effective if state is not None else "parallel",
        central_bt_connected=bool(state is not None and state.central_bt_connected),
        central_bt_role=int(state.central_bt_role) if state is not None else 0,
    )


def _seq_watermark_path() -> Path:
    return safeio.data_dir(ROOT) / "local" / "ble-mesh-seq.json"


def _mesh_cli_healthy(sock: socket.socket | None) -> bool:
    """Return True when an existing `:15434` scanner bridge socket is still open."""
    if sock is None:
        return False
    try:
        peek = sock.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
        return len(peek) > 0
    except OSError as exc:
        return exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR)


def _send_or_buffer(
    sock: socket.socket,
    wbuf: bytearray,
    blocked_since: float | None,
    data: bytes,
    now_ts: float,
    max_bytes: int,
    stall_s: float,
) -> tuple[bool, float | None, str]:
    """Send `data` non-blockingly or append remainder to bounded `wbuf`.

    Returns `(ok, new_blocked_since, fail_reason)`.
    """
    if not data:
        return True, blocked_since, ""
    if not wbuf:
        try:
            sent = sock.send(data)
        except OSError as exc:
            if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                return False, None, "disconnected"
            sent = 0
        if sent >= len(data):
            return True, None, ""
        data = data[sent:]
    if len(wbuf) + len(data) > max_bytes or (blocked_since is not None and (now_ts - blocked_since) >= stall_s):
        return False, None, "write stalled"
    wbuf.extend(data)
    return True, (now_ts if blocked_since is None else blocked_since), ""


def _flush_tx_wbuf(
    sock: socket.socket | None,
    wbuf: bytearray,
    blocked_since: float | None,
    now_ts: float,
    stall_s: float,
) -> tuple[bool, float | None, str]:
    """Flush queued `wbuf` bytes; returns `(ok, new_blocked_since, fail_reason)`."""
    if sock is None or not wbuf:
        return True, None, ""
    try:
        sent = sock.send(wbuf)
    except OSError as exc:
        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
            if blocked_since is not None and (now_ts - blocked_since) >= stall_s:
                return False, None, "write stalled"
            return True, blocked_since, ""
        return False, None, "disconnected"
    if sent > 0:
        del wbuf[:sent]
        return True, (None if not wbuf else now_ts), ""
    if blocked_since is not None and (now_ts - blocked_since) >= stall_s:
        return False, None, "write stalled"
    return True, blocked_since, ""


def serve_forever(
    miio_host: str = LOOPBACK,
    miio_port: int = DEFAULT_MIIO_PORT,
    udp_port: int | None = None,
    shutdown: threading.Event | None = None,
) -> int:
    stop = shutdown if shutdown is not None else _SHUTDOWN
    offline = _offline_env()
    if offline:
        log(f"offline mode ({offline}); idling")
        return 0

    listen_port = udp_port if udp_port is not None else _env_port("XH_BLE_UDP_PORT", DEFAULT_UDP_PORT)
    mesh_listen_port = _env_port("XH_BLE_MESH_PORT", DEFAULT_MESH_PORT)
    started_mono = time.monotonic()
    state = BleGatewayState(local_did=_read_local_did())
    state._preload_cache = True
    state._started_at = started_mono
    state.seq_watermark_path = _seq_watermark_path()
    state.apply_config(ble_config.load_config())
    mips_bridge = mips_bt_bridge.MipsBtBridge(
        state,
        bt_gw_version=_BT_GW_VERSION,
        started_at=started_mono,
    )
    mips_bridge.enable_async_tx(True)

    _MAX_TX_BUF_BYTES = 512 * 1024
    _TX_STALL_S = mips_bt_bridge.SEND_STALL_S
    _HA_CMD_QUEUE_MAX = 256

    udp_sock: socket.socket | None = None
    mesh_srv: socket.socket | None = None
    mesh_cli: socket.socket | None = None
    mesh_buf = bytearray()
    mesh_wbuf = bytearray()
    mesh_blocked_since: float | None = None
    tcp_wbuf = bytearray()
    tcp_blocked_since: float | None = None
    last_mesh_cfg_sent: dict | None = None
    ha_cmd_lock = threading.Lock()
    ha_cmd_q: collections.deque[dict] = collections.deque()
    ha_wake_r, ha_wake_w = socket.socketpair()
    ha_wake_r.setblocking(False)
    ha_wake_w.setblocking(False)
    with _WAKE_LOCK:
        global _ACTIVE_WAKE_W
        _ACTIVE_WAKE_W = ha_wake_w

    def _effective_gateway_mode() -> str:
        if state.offline_mode or state.gateway_mode == "parallel":
            return "parallel"
        if state.gateway_mode == "central_slave":
            return "central_slave"
        live_sec = bool(getattr(mips_bridge, "connected", False) and getattr(mips_bridge, "role", 0) == 2)
        return "central_slave" if live_sec else "parallel"

    def _mips_owns_mesh_tx() -> bool:
        return _effective_gateway_mode() == "central_slave"

    mips_bridge.set_enabled(
        state.gateway_mode != "parallel" and not state.offline_mode,
        started_mono,
        int(time.time()),
    )

    def _can_mesh_tx() -> bool:
        return bool(
            state.mesh_enabled
            and state.mesh.keys_ready
            and state.mesh.proxy_connected
            and mesh_cli is not None
            and not _mips_owns_mesh_tx()
        )

    def _enqueue_ha_mesh_cmd(rpc: dict) -> bool:
        if not _can_mesh_tx():
            return False
        with ha_cmd_lock:
            if len(ha_cmd_q) >= _HA_CMD_QUEUE_MAX:
                return False
            was_empty = not ha_cmd_q
            ha_cmd_q.append(rpc)
        if was_empty:
            try:
                ha_wake_w.send(b"\x01")
            except OSError:
                pass
        return True

    last_mesh_link_state: tuple[bool, bool, int] | None = None
    last_mesh_sync_key: tuple[int, int] | None = None
    last_mesh_sync_dids: set[str] = set()
    selector = selectors.DefaultSelector()
    sel_masks: dict[socket.socket, int] = {}

    def _close_sel_sock(sock: socket.socket | None) -> None:
        if sock is not None:
            if sock in sel_masks:
                sel_masks.pop(sock, None)
                try:
                    selector.unregister(sock)
                except (OSError, ValueError, KeyError):
                    pass
            tcp_splice.close_sock(sock)

    def _sync_mesh_writable(*, force: bool = False) -> None:
        nonlocal last_mesh_link_state
        srv = unihome_link.server()
        gen = srv.start_generation
        can_tx = _can_mesh_tx()
        cur_state = (bool(state.mesh_enabled), can_tx, gen)
        if not force and cur_state == last_mesh_link_state:
            return
        last_mesh_link_state = cur_state
        if not state.mesh_enabled:
            srv.clear_mesh_devices()
            srv.set_mesh_writable(False)
            return
        srv.set_mesh_writable(can_tx)

    def _maybe_sync_mesh_unihome_link(*, force: bool = False) -> None:
        nonlocal last_mesh_sync_key, last_mesh_sync_dids
        dids = state.mesh.devices_by_did
        if not (state.mesh_enabled and dids):
            last_mesh_sync_key = None
            last_mesh_sync_dids.clear()
            return
        gen = unihome_link.server().start_generation
        key = (len(dids), gen)
        if not force and key == last_mesh_sync_key and dids.keys() == last_mesh_sync_dids:
            return
        last_mesh_sync_key = key
        last_mesh_sync_dids = set(dids)
        state._sync_mesh_unihome_link()

    ha_mqtt.bridge().set_mesh_command_handler(_enqueue_ha_mesh_cmd)
    ha_mqtt.bridge().reload_config()
    unihome_link.server().set_mesh_command_handler(_enqueue_ha_mesh_cmd)
    unihome_link.server().reload_config()
    _sync_mesh_writable(force=True)
    if state.offline_mode and (state.enabled or state.mesh_enabled):
        state.preload_offline_state(started_mono)
        _maybe_sync_mesh_unihome_link(force=True)
        _sync_mesh_writable(force=True)
    elif state.mesh_enabled:
        state.preload_mesh_cache(started_mono)
        _maybe_sync_mesh_unihome_link(force=True)
        _sync_mesh_writable(force=True)

    def _sync_local_sockets() -> None:
        nonlocal udp_sock, mesh_srv, mesh_cli, last_mesh_cfg_sent, mesh_blocked_since
        if state.enabled or state.mesh_enabled:
            if udp_sock is None:
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    u.bind(("0.0.0.0", listen_port))
                    u.setblocking(False)
                    udp_sock = u
                    log(
                        f"BLE receiver active: UDP 0.0.0.0:{listen_port} "
                        f"(ble={int(state.enabled)} mesh={int(state.mesh_enabled)} rssi_min={state.rssi_min})"
                    )
                except OSError as exc:
                    u.close()
                    log(f"UDP bind :{listen_port} failed ({exc})")
        else:
            if udp_sock is not None:
                _close_sel_sock(udp_sock)
                udp_sock = None
                log("BLE receiver paused (listening on miio_client for App/UI re-enable)")

        if state.mesh_enabled:
            if mesh_srv is None:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    s.bind(("0.0.0.0", mesh_listen_port))
                    s.listen(2)
                    s.setblocking(False)
                    mesh_srv = s
                    log(f"Mesh 1.0/2.0 GATT Proxy bridge listening 0.0.0.0:{mesh_listen_port}")
                except OSError as exc:
                    s.close()
                    state.mesh.last_error = f"mesh bridge bind :{mesh_listen_port} failed: {exc}"
        else:
            if mesh_cli is not None:
                try:
                    mesh_cli.send(_encode({"op": "mesh_cfg", "enabled": False}))
                except OSError:
                    pass
                _close_sel_sock(mesh_cli)
                mesh_cli = None
                mesh_buf.clear()
                mesh_wbuf.clear()
                mesh_blocked_since = None
            if mesh_srv is not None:
                _close_sel_sock(mesh_srv)
                mesh_srv = None
                log("Mesh 1.0/2.0 GATT Proxy bridge stopped (disabled)")
            last_mesh_cfg_sent = None

    def _drop_mesh_client(reason: str, *, clear_buf: bool = False, now_ts: float | None = None, wall_ts: int = 0) -> None:
        nonlocal mesh_cli, last_mesh_cfg_sent, mesh_blocked_since
        _close_sel_sock(mesh_cli)
        mesh_cli = None
        mesh_wbuf.clear()
        mesh_blocked_since = None
        if clear_buf:
            mesh_buf.clear()
        state.mesh.proxy_connected = False
        state.mesh._sar.reset()
        state.mesh._segs.clear()
        last_mesh_cfg_sent = None
        if state.prov.busy:
            _guarded(
                "mesh scanner message",
                state.handle_scanner_proxy_msg,
                {"op": "prov_disconnected", "reason": reason},
                now=time.monotonic() if now_ts is None else now_ts,
                wall_ts=wall_ts,
            )

    def _send_mesh_cli(payload: dict, now_ts: float | None = None) -> bool:
        nonlocal mesh_blocked_since
        if mesh_cli is None:
            return False
        data = _encode(payload)
        cur = time.monotonic() if now_ts is None else now_ts
        ok, mesh_blocked_since, reason = _send_or_buffer(
            mesh_cli, mesh_wbuf, mesh_blocked_since, data, cur, _MAX_TX_BUF_BYTES, _TX_STALL_S
        )
        if not ok:
            _drop_mesh_client(f"scanner bridge {reason}", now_ts=cur)
        return ok

    def _flush_mesh_wbuf(now_ts: float) -> None:
        nonlocal mesh_blocked_since
        ok, mesh_blocked_since, reason = _flush_tx_wbuf(
            mesh_cli, mesh_wbuf, mesh_blocked_since, now_ts, _TX_STALL_S
        )
        if not ok:
            _drop_mesh_client(f"scanner bridge {reason}", now_ts=now_ts)

    def _sync_mode_status() -> None:
        state.gateway_mode_effective = _effective_gateway_mode()
        state.central_bt_connected = bool(getattr(mips_bridge, "connected", False))
        state.central_bt_role = int(getattr(mips_bridge, "role", 0) or 0)

    def _status_snap() -> tuple:
        # State only. The event / keep-alive / PDU counters are in the status file
        # too but not in this tuple: they change on nearly every pass of a busy
        # loop and rewrote ble-gateway-status.json each time. They ride the
        # _STATUS_FLUSH_S flush below (its only reader, luci_shim via
        # ble_config.public_payload(), shows them and does not look at mtime).
        _sync_mode_status()
        return (
            state.enabled,
            len(state.authed),
            state.mesh_enabled,
            state.mesh_prov_enabled,
            state.mesh.keys_ready,
            state.mesh.proxy_connected,
            len(state.mesh.devices_by_did),
            len(state.mesh.unprov_devs),
            state.prov.provisioned_count,
            state.prov.active_stage,
            state.offline_mode,
            state.mesh_keys_source,
            state.gateway_mode,
            state.gateway_mode_effective,
            state.central_bt_connected,
            state.central_bt_role,
        )

    short_links = 0
    tcp_sock: socket.socket | None = None
    link_started: float | None = None
    connected_at = started_mono
    next_tcp_try = 0.0
    tcp_backoff_s = _RECONNECT_SLEEP_S
    last_cfg_check = started_mono
    last_status_flush = started_mono
    last_cache_check = started_mono
    last_tick_at = started_mono
    last_aux_at = started_mono
    last_props_sent = started_mono
    last_snap = _status_snap()
    buf = b""
    tcp_udec = codecs.getincrementaldecoder("utf-8")("replace")
    udp_buf = bytearray(_MAX_UDP_BYTES)
    udp_view = memoryview(udp_buf)

    def _on_enabled_changed(now_ts: float, wall_ts: int) -> None:
        try:
            ble_config.save_config({"enabled": state.enabled})
        except OSError:
            pass
        if not state.enabled:
            state.authed.clear()
            state.denied.clear()
            state._pending_auth.clear()
        _sync_local_sockets()
        _guarded("MIPS notify", mips_bridge.notify_gateway_state_change, now_ts, wall_ts)

    def _drop_tcp(now_ts: float) -> None:
        nonlocal tcp_sock, link_started, short_links, next_tcp_try, buf, tcp_udec, tcp_backoff_s, tcp_blocked_since
        if tcp_sock is not None:
            _close_sel_sock(tcp_sock)
            tcp_sock = None
        buf = b""
        tcp_wbuf.clear()
        tcp_blocked_since = None
        tcp_udec = codecs.getincrementaldecoder("utf-8")("replace")
        if link_started is not None and (now_ts - link_started) < _LINK_STABLE_S:
            short_links += 1
            tcp_backoff_s = min(15.0, tcp_backoff_s * 1.5)
        elif link_started is not None:
            tcp_backoff_s = _RECONNECT_SLEEP_S
        else:
            tcp_backoff_s = min(15.0, tcp_backoff_s * 1.5)
        link_started = None
        next_tcp_try = now_ts + tcp_backoff_s
        _sync_mode_status()
        _publish_status(
            state,
            running=bool(state.enabled or state.mesh_enabled),
            connected=False,
        )

    def _queue_tcp_tx(data: bytes, now_ts: float) -> bool:
        nonlocal tcp_blocked_since
        if tcp_sock is None:
            return False
        ok, tcp_blocked_since, _reason = _send_or_buffer(
            tcp_sock, tcp_wbuf, tcp_blocked_since, data, now_ts, _MAX_TX_BUF_BYTES, _TX_STALL_S
        )
        if not ok:
            _drop_tcp(now_ts)
        return ok

    def _flush_tcp_wbuf(now_ts: float) -> None:
        nonlocal tcp_blocked_since
        ok, tcp_blocked_since, _reason = _flush_tx_wbuf(
            tcp_sock, tcp_wbuf, tcp_blocked_since, now_ts, _TX_STALL_S
        )
        if not ok:
            _drop_tcp(now_ts)

    try:
        _sync_mode_status()
        _publish_status(
            state,
            running=bool(state.enabled or state.mesh_enabled),
            connected=False,
        )
        while not stop.is_set():
            loop_now = time.monotonic()
            if state.offline_mode:
                if tcp_sock is not None:
                    _drop_tcp(loop_now)
                _sync_local_sockets()
            elif tcp_sock is None and loop_now >= next_tcp_try:
                cfg = ble_config.load_config()
                state.apply_config(cfg)
                if not state.local_did:
                    state.local_did = _read_local_did()
                _sync_local_sockets()
                if state.offline_mode:
                    next_tcp_try = loop_now + _RECONNECT_SLEEP_S
                else:
                    try:
                        cand = socket.create_connection((miio_host, miio_port), timeout=0.5)
                        tcp_splice.tune_socket(cand, keepalive=True, nodelay=True)
                        cand.setblocking(False)
                        tcp_sock = cand
                        _conn_log(
                            f"connected miio_client {miio_host}:{miio_port} "
                            f"(ble={int(state.enabled)} mesh={int(state.mesh_enabled)} prov={int(state.mesh_prov_enabled)})"
                        )
                        connected_at = time.monotonic()
                        link_started = connected_at
                        tcp_backoff_s = _RECONNECT_SLEEP_S
                        state.props_acked = False
                        state.ctl_info_acked = False
                        state.bt_role_acked = 0
                        state._cloud_backoff_until = 0.0
                        state._inflight.clear()
                        state._prod_query_inflight.clear()
                        state._mesh_queries_inflight.clear()
                        state._mesh_rules_inflight.clear()
                        state._pending_rssi.clear()
                        tcp_wbuf.clear()
                        tcp_blocked_since = None
                        if not _queue_tcp_tx(_encode(state.build_props_rpc()), connected_at):
                            continue
                        last_cfg_check = connected_at
                        last_status_flush = connected_at
                        last_cache_check = connected_at
                        last_tick_at = connected_at
                        last_props_sent = connected_at
                        last_snap = _status_snap()
                        buf = b""
                        tcp_udec = codecs.getincrementaldecoder("utf-8")("replace")
                        _sync_mode_status()
                        _publish_status(
                            state,
                            running=bool(state.enabled or state.mesh_enabled),
                            connected=True,
                        )
                    except OSError:
                        _drop_tcp(time.monotonic())
            elif tcp_sock is None:
                _sync_local_sockets()

            mips_sock = mips_bridge.fileno_sock()
            desired_sel: dict[socket.socket, int] = {ha_wake_r: selectors.EVENT_READ}
            if tcp_sock is not None:
                desired_sel[tcp_sock] = selectors.EVENT_READ | (selectors.EVENT_WRITE if tcp_wbuf else 0)
            if udp_sock is not None:
                desired_sel[udp_sock] = selectors.EVENT_READ
            if mesh_srv is not None:
                desired_sel[mesh_srv] = selectors.EVENT_READ
            if mesh_cli is not None:
                desired_sel[mesh_cli] = selectors.EVENT_READ | (selectors.EVENT_WRITE if mesh_wbuf else 0)
            if mips_sock is not None:
                desired_sel[mips_sock] = selectors.EVENT_READ | (
                    selectors.EVENT_WRITE if mips_bridge.want_write() else 0
                )
            for s_old in [s for s in sel_masks if s not in desired_sel]:
                sel_masks.pop(s_old, None)
                try:
                    selector.unregister(s_old)
                except (OSError, ValueError, KeyError):
                    pass
            sel_err = False
            for s_cur, mask in desired_sel.items():
                prev_m = sel_masks.get(s_cur)
                try:
                    if prev_m is None:
                        selector.register(s_cur, mask)
                        sel_masks[s_cur] = mask
                    elif prev_m != mask:
                        selector.modify(s_cur, mask)
                        sel_masks[s_cur] = mask
                except (OSError, ValueError):
                    sel_masks.pop(s_cur, None)
                    sel_err = True
            if sel_err and tcp_sock is not None and tcp_sock not in sel_masks:
                _drop_tcp(time.monotonic())
                continue
            loop_now = time.monotonic()
            if tcp_sock is not None and tcp_wbuf and tcp_blocked_since is not None and (loop_now - tcp_blocked_since) >= _TX_STALL_S:
                _drop_tcp(loop_now)
                continue
            if mesh_cli is not None and mesh_wbuf and mesh_blocked_since is not None and (loop_now - mesh_blocked_since) >= _TX_STALL_S:
                _drop_mesh_client("scanner bridge write stalled", now_ts=loop_now)
                continue
            idle_cap = max(_SELECT_MIN_S, min(_CONFIG_POLL_S, last_cfg_check + _CONFIG_POLL_S - loop_now))
            if short_links and link_started is not None:
                idle_cap = max(_SELECT_MIN_S, min(idle_cap, (link_started + _LINK_STABLE_S) - loop_now))
            if tcp_sock is None and not state.offline_mode:
                idle_cap = max(_SELECT_MIN_S, min(idle_cap, next_tcp_try - loop_now))
            if tcp_sock is not None and tcp_wbuf and tcp_blocked_since is not None:
                idle_cap = max(0.01, min(idle_cap, (tcp_blocked_since + _TX_STALL_S) - loop_now))
            if mesh_cli is not None and mesh_wbuf and mesh_blocked_since is not None:
                idle_cap = max(0.01, min(idle_cap, (mesh_blocked_since + _TX_STALL_S) - loop_now))
            mips_rem = mips_bridge.tx_stall_remaining(loop_now)
            if mips_rem is not None:
                idle_cap = max(0.01, min(idle_cap, mips_rem))
            try:
                events = selector.select(
                    timeout=state.select_timeout(loop_now, max_s=idle_cap, mips_bridge=mips_bridge)
                )
            except (OSError, ValueError):
                if tcp_sock is not None:
                    _drop_tcp(time.monotonic())
                continue
            ready: set[socket.socket] = set()
            wready: set[socket.socket] = set()
            for key, mask in events:
                fo = key.fileobj
                if isinstance(fo, socket.socket):
                    if mask & selectors.EVENT_READ:
                        ready.add(fo)
                    if mask & selectors.EVENT_WRITE:
                        wready.add(fo)
            now = time.monotonic()
            wall_ts = int(time.time())
            if tcp_sock is not None and tcp_sock in wready:
                _flush_tcp_wbuf(now)
            if mesh_cli is not None and mesh_cli in wready:
                _flush_mesh_wbuf(now)
            if mips_sock is not None and mips_sock in wready:
                _guarded("MIPS writable", mips_bridge.on_writable, now)
            if tcp_sock is not None and short_links and (now - connected_at) >= _LINK_STABLE_S:
                log(f"miio_client link stable again after {short_links} short-lived connection(s)")
                short_links = 0
            out_msgs: list[dict] = []
            if ha_wake_r in ready:
                try:
                    ha_wake_r.recv(256)
                except OSError:
                    pass
                while True:
                    with ha_cmd_lock:
                        cmd_rpc = ha_cmd_q.popleft() if ha_cmd_q else None
                    if cmd_rpc is None:
                        break
                    if not _can_mesh_tx():
                        continue
                    reps = _guarded(
                        "HA mesh command",
                        state.handle_downlink,
                        {**cmd_rpc, "_local_only": True},
                        now,
                        wall_ts=wall_ts,
                    ) or ()
                    out_msgs.extend(rep for rep in reps if isinstance(rep, dict) and "method" in rep)
            if (now - last_cfg_check) >= _CONFIG_POLL_S or _RELOAD_EVT.is_set():
                reloaded = _RELOAD_EVT.is_set()
                _RELOAD_EVT.clear()
                last_cfg_check = now
                cfg = ble_config.load_config()
                ble_chg, mesh_chg = state.apply_config(cfg)
                mips_bridge.set_enabled(
                    state.gateway_mode != "parallel" and not state.offline_mode,
                    now,
                    wall_ts,
                )
                if state.offline_mode and tcp_sock is not None:
                    _drop_tcp(now)
                if not state.local_did:
                    state.local_did = _read_local_did()
                if state.local_did and not mips_bridge.local_did:
                    mips_bridge.local_did = state.local_did
                _sync_local_sockets()
                if (reloaded or mesh_chg or ble_chg) and state._preload_cache:
                    if state.offline_mode and (state.enabled or state.mesh_enabled):
                        state.preload_offline_state(now)
                    elif state.mesh_enabled:
                        state.preload_mesh_cache(now)
                _maybe_sync_mesh_unihome_link()
                if ble_chg or mesh_chg:
                    state.props_acked = False
                    last_props_sent = now
                    out_msgs.append(state.build_props_rpc())
                    _guarded("MIPS notify", mips_bridge.notify_gateway_state_change, now, wall_ts)

            if tcp_sock is not None:
                props_intvl = 1800.0 if state.props_acked else 10.0
                if (now - last_props_sent) >= props_intvl:
                    last_props_sent = now
                    out_msgs.append(state.build_props_rpc())

            if mips_sock is not None and mips_sock in ready:
                prev_en = state.enabled
                out_msgs.extend(_guarded("MIPS packet", mips_bridge.on_readable, now, wall_ts) or ())
                if state.enabled != prev_en:
                    _on_enabled_changed(now, wall_ts)

            if tcp_sock is not None and tcp_sock in ready:
                chunk: bytes | None = None
                try:
                    chunk = tcp_sock.recv(8192)
                except OSError as exc:
                    if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                        chunk = b""
                if chunk == b"":
                    _drop_tcp(now)
                elif chunk:
                    buf += chunk
                    if b"}" in chunk or b"\n" in chunk:
                        msgs, buf = _extract_objects(buf, udec=tcp_udec)
                        for msg in msgs:
                            prev_en = state.enabled
                            out_msgs.extend(
                                _guarded("miio message", state.handle_downlink, msg, now, wall_ts=wall_ts) or ()
                            )
                            if state.enabled != prev_en:
                                _on_enabled_changed(now, wall_ts)
                    if len(buf) > _MAX_TCP_LINE:
                        buf = b""
                        tcp_udec.reset()

            if udp_sock is not None and udp_sock in ready:
                eff_rssi_min = (
                    min(state.rssi_min, state.mesh_proxy_rssi_min) if state.mesh_enabled else state.rssi_min
                )
                for _ in range(32):
                    try:
                        n, _addr = udp_sock.recvfrom_into(udp_buf)
                    except OSError:
                        break
                    frame = _guarded("BLE datagram", decode_udp_datagram, udp_view[:n], rssi_min=eff_rssi_min)
                    if frame is not None:
                        out_msgs.extend(_guarded("BLE frame", state.ingest_frame, frame, now, wall_ts) or ())

            if mesh_srv is not None and mesh_srv in ready:
                try:
                    conn, _addr = mesh_srv.accept()
                    tcp_splice.tune_socket(conn, keepalive=True, nodelay=True)
                    conn.setblocking(False)
                    if mesh_cli is not None and mesh_blocked_since is None and _mesh_cli_healthy(mesh_cli):
                        tcp_splice.close_sock(conn)
                    else:
                        had_cli = mesh_cli is not None
                        _close_sel_sock(mesh_cli)
                        mesh_cli = conn
                        mesh_buf.clear()
                        mesh_wbuf.clear()
                        mesh_blocked_since = None
                        last_mesh_cfg_sent = None
                        state.mesh.proxy_connected = False
                        state.mesh._sar.reset()
                        state.mesh._segs.clear()
                        state.proxy_mtu = 23
                        state.pending_proxy_tx.clear()
                        state.pending_scanner_ops.clear()
                        if had_cli and state.prov.busy:
                            _guarded(
                                "mesh scanner message",
                                state.handle_scanner_proxy_msg,
                                {"op": "prov_disconnected", "reason": "scanner bridge replaced"},
                                now=now,
                                wall_ts=wall_ts,
                            )
                except OSError:
                    pass

            if mesh_cli is not None and mesh_cli in ready:
                mchunk: bytes | None = None
                try:
                    mchunk = mesh_cli.recv(8192)
                except OSError as exc:
                    if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                        mchunk = b""
                if mchunk == b"":
                    _drop_mesh_client("scanner bridge disconnected", clear_buf=True, now_ts=now, wall_ts=wall_ts)
                elif mchunk:
                    mesh_buf.extend(mchunk)
                    if b"\n" in mchunk:
                        mpos = 0
                        while True:
                            nl = mesh_buf.find(b"\n", mpos)
                            if nl < 0:
                                break
                            raw_line = bytes(mesh_buf[mpos:nl])
                            mpos = nl + 1
                            try:
                                mobj = mips_bt_bridge.FINITE_DECODER.decode(raw_line.decode("utf-8"))
                            except mips_bt_bridge.JSON_ERRORS:
                                continue
                            if isinstance(mobj, dict):
                                reps = _guarded(
                                    "mesh scanner message",
                                    state.handle_scanner_proxy_msg,
                                    mobj,
                                    now=now,
                                    wall_ts=wall_ts,
                                )
                                for rep in reps or ():
                                    if not _send_mesh_cli(rep):
                                        break
                        if mpos:
                            del mesh_buf[:mpos]
                    if len(mesh_buf) > _MAX_MESH_LINE:
                        mesh_buf.clear()

            only_udp = udp_sock is not None and len(ready) == 1 and udp_sock in ready
            if (ready and not only_udp) or state.pending_cloud_rpcs or state.pending_mips_replies or (now - last_tick_at) >= 0.5:
                last_tick_at = now
                out_msgs.extend(_guarded("gateway tick", state.tick, now, wall_ts) or ())
                out_msgs.extend(_guarded("MIPS tick", mips_bridge.tick, now, wall_ts) or ())
                if state.pending_mips_replies:
                    _guarded("MIPS replies", mips_bridge.flush_pending_replies)

            run_aux = (
                not only_udp
                or (now - last_aux_at) >= 0.5
                or bool(state.pending_proxy_tx)
                or bool(state.pending_scanner_ops)
            )
            if run_aux:
                last_aux_at = now
                # Push updated Mesh NetworkID / config + pending proxy TX + provisioning GATT ops
                _sync_mesh_writable()
                if mesh_cli is not None:
                    mcfg = state.build_mesh_cfg_msg()
                    if mcfg != last_mesh_cfg_sent and _send_mesh_cli(mcfg):
                        last_mesh_cfg_sent = mcfg
                    if state.pending_proxy_tx:
                        to_send = state.pending_proxy_tx[:]
                        state.pending_proxy_tx.clear()
                        for off in range(0, len(to_send), 32):
                            if not _send_mesh_cli(
                                {"op": "proxy_tx", "chunks": [c.hex() for c in to_send[off : off + 32]]}
                            ):
                                break
                    if state.pending_scanner_ops:
                        ops = state.pending_scanner_ops[:]
                        state.pending_scanner_ops.clear()
                        for sop in ops:
                            if not _send_mesh_cli(sop):
                                break
                else:
                    state.pending_proxy_tx.clear()
                    state.pending_scanner_ops.clear()

            if out_msgs:
                _guarded("MIPS forward", mips_bridge.forward_outbound_rpcs, out_msgs, now, wall_ts)
                if tcp_sock is not None:
                    wires = [
                        w
                        for w in (_guarded("miio reply", _encode, item) for item in out_msgs)
                        if w is not None
                    ]
                    if wires:
                        _queue_tcp_tx(b"".join(wires), now)

            if (now - last_cache_check) >= _STATUS_FLUSH_S:
                last_cache_check = now
                _guarded("mesh cache refresh", state._refresh_mesh_cache_if_updated, now)
                _maybe_sync_mesh_unihome_link()
                state._save_seq_watermark()
            if run_aux or (now - last_status_flush) >= _COUNTER_STATUS_FLUSH_S:
                snap = _status_snap()
                if snap != last_snap or (now - last_status_flush) >= _COUNTER_STATUS_FLUSH_S:
                    _publish_status(
                        state,
                        running=bool(state.enabled or state.mesh_enabled),
                        connected=tcp_sock is not None,
                    )
                    last_snap = snap
                    last_status_flush = now
    finally:
        state.flush_learned(time.monotonic(), force=True)
        state._save_seq_watermark(force=True)
        _close_sel_sock(tcp_sock)
        mips_bridge.shutdown()
        ha_mqtt.bridge().set_mesh_command_handler(None)
        unihome_link.server().set_mesh_command_handler(None)
        unihome_link.close()
        with _WAKE_LOCK:
            if _ACTIVE_WAKE_W is ha_wake_w:
                _ACTIVE_WAKE_W = None
        _close_sel_sock(ha_wake_r)
        tcp_splice.close_sock(ha_wake_w)
        _close_sel_sock(mesh_cli)
        _close_sel_sock(mesh_srv)
        _close_sel_sock(udp_sock)
        try:
            selector.close()
        except Exception:
            pass
        _publish_status(None, running=False, connected=False)
        flush_all()
    return 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args:
        if len(args) == 1 and args[0] in _HELP_WORDS:
            write_line(sys.stdout, USAGE + "\n")
            return 0
        write_line(sys.stderr, f"ble_gateway.py: unexpected argument '{args[0]}'\n")
        write_line(sys.stderr, USAGE + "\n")
        return 2

    def _on_signal(_signum: int, _frame) -> None:
        close()

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)
    raw_port = (os.environ.get("MIIO_CLIENT_PORT") or "").strip()
    mport = int(raw_port) if raw_port.isascii() and raw_port.isdigit() else DEFAULT_MIIO_PORT
    return serve_forever(LOOPBACK, mport)


if __name__ == "__main__":
    raise SystemExit(main())
