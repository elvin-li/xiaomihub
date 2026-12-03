#!/usr/bin/env python3
"""Xiaomi MiBeacon BLE + Experimental BLE Mesh 2.0 GATT Proxy Gateway worker.

Bridges host/BlueZ BLE (`lan/ble_scanner.py`) to `miio_client` (`127.0.0.1:54322`):

Layer 1 — Standard MiBeacon BLE Broadcast Gateway (DEFAULT ON, configurable on :18088):
  1. Receives raw 0xFE95 MiBeacon frames over local UDP (`0.0.0.0:15433`).
  2. Declares BLE gateway properties (`props`: `ble_mesh_switch`,
     `bt_gateway_version`, `bt_gateway_sdk_ver`) and answers Mi Home App
     downlink RPCs (`miIO.bt_gateway_version`, `miIO.ble_gateway_state`,
     `miIO.ble_gateway_enable`, `bt_gateway_enable`, `bt_gateway_disable`).
  3. Authorizes discovered `(mac, pdid)` devices via `_sync.ble_query_dev_list`
     (in-memory `authed_devs` + negative-cached `denied_devs`).
  4. Fetches per-product reporting rules via `_sync.ble_query_prod`.
  5. Decrypts encrypted MiBeacon v4/v5 (AES-128-CCM) and v2/v3 payloads in RAM
     using `beaconkey` (never persisted, never logged) and reports
     `_sync.ble_keep_alive`, `_sync.ble_dev_offline`, and `_async.ble_event`.

Layer 2 — Experimental BLE Mesh 1.0/2.0 GATT Proxy Control Plane (DEFAULT OFF, configurable on :18088):
  - Completely inactive when `mesh_enabled: false` (0 GATT connections, 0 Mesh
    key RPCs, `group_mesh_ability: 0`).
  - When explicitly enabled on `:18088/identity`:
    1. Fetches `_sync.ble_mesh_ctl_info` (`NetKey`, `AppKey`, `IV Index`,
       `uni_address`) into RAM only.
    2. Opens loopback TCP proxy bridge (`0.0.0.0:15434`) to `lan/ble_scanner.py`,
       sharing ONLY the public 8-byte `k3(NetKey)` Network ID (never raw keys).
    3. Sends encrypted SIG Mesh Proxy Config Blacklist filter upon connect,
       maps child devices (`did <-> pri_address + elem_idx`) via
       `_sync.ble_mesh_query_dev` and per-product MIoT/SIG spec rules via
       `_sync.ble_mesh_format_rules`.
    4. Bridges cloud/App `set_properties`, `get_properties`, and `action` into
       encrypted SIG Mesh (`0x8201`–`0x8266`) and Xiaomi `0x038F` Vendor Model
       Access PDUs over GATT Proxy `0x2ADD`, and translates decrypted `0x2ADE`
       notifications into `properties_changed` / `event_occured` plus
       `_sync.ble_mesh_keep_alive` / `_sync.ble_mesh_offline`.
    5. Purges all Mesh keys, device tables, and rules from RAM and closes
       `:15434` immediately when disabled.

Security & privacy invariants:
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
import re
import select
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ble_config  # noqa: E402
import ble_mesh_provision as bmprov  # noqa: E402
import ble_mesh_proxy as bmp  # noqa: E402
import ha_mqtt  # noqa: E402
import mips_bt_bridge  # noqa: E402
import unihome_link  # noqa: E402
from loglimit import RateLimitedLog, flush_all, write_line  # noqa: E402

USAGE = """usage: ble_gateway.py   (takes no arguments)
Xiaomi MiBeacon BLE + optional Mesh 2.0 GATT Proxy gateway worker."""
_HELP_WORDS = ("-h", "--help", "help")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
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
_CONFIG_POLL_S = 2.0
_STATUS_FLUSH_S = 30.0
_MESH_CTL_RETRY_S = 30.0
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")

_SHUTDOWN = threading.Event()


def log(msg: str) -> None:
    write_line(sys.stderr, f"[ble-gw] {msg}\n")


_evt_log = RateLimitedLog(log, burst=20, window=60.0)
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


def _offline_env() -> str | None:
    for name in _OFFLINE_ENVS:
        val = (os.environ.get(name) or "").strip().lower()
        if val in _TRUE_FLAGS:
            return name
    return None


@dataclass(frozen=True)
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


@dataclass(frozen=True)
class MiBeaconObject:
    """One decoded MiBeacon TLV object `(eid, edata)`."""

    eid: int
    edata: bytes


@dataclass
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


@dataclass
class ProdRules:
    pdid: int
    expires_at: float
    rssi_thr: int = -100
    # eid -> (intvl_s, delta)
    obj_rules: dict[int, tuple[int, int]] = field(default_factory=dict)


def parse_mibeacon(raw: bytes, rssi: int = -70, fallback_mac: str = "") -> MiBeaconFrame | None:
    """Parse raw Xiaomi 0xFE95 service data bytes into a `MiBeaconFrame`."""
    if not raw or len(raw) < 5 or len(raw) > 256:
        return None
    fctrl, pdid, frame_cnt = struct.unpack_from("<HHB", raw, 0)
    version = (fctrl >> 12) & 0x0F
    is_encrypted = bool(fctrl & 0x0008)
    has_mac = bool(fctrl & 0x0010)
    has_cap = bool(fctrl & 0x0020)
    has_obj = bool(fctrl & 0x0040)
    is_mesh = bool(fctrl & 0x0080)

    pos = 5
    mac = ""
    mac_le = b""
    if has_mac:
        if pos + 6 > len(raw):
            return None
        mac_le = raw[pos : pos + 6]
        mac = ":".join(f"{b:02X}" for b in mac_le[::-1])
        pos += 6
    elif fallback_mac and _MAC_RE.fullmatch(fallback_mac):
        mac = fallback_mac.upper()
        mac_le = bytes(int(x, 16) for x in mac.split(":"))[::-1]
    else:
        return None

    bond_ability = 0
    if has_cap:
        if pos + 1 > len(raw):
            return None
        cap = raw[pos]
        pos += 1
        bond_ability = (cap >> 3) & 0x03
        # Combo Wi-Fi+BLE (bond_ability == 3) appends 2-byte Wi-Fi MAC suffix before IO cap.
        if bond_ability == 3:
            if pos + 2 > len(raw):
                return None
            pos += 2
        # In MiBeacon v4/v5, bit 5 (0x20) indicates 2-byte IO capability follows.
        if version >= 4 and (cap & 0x20):
            if pos + 2 > len(raw):
                return None
            pos += 2

    end = len(raw)
    mesh_info = 0
    pb_type = 0
    mesh_ver = 0
    is_unprov = False
    if version == 5 and is_mesh and (end - pos) >= 2:
        # MiBeacon v5 Mesh trailing 2-byte mesh_info (verified from miio_bt 0x459d2c / 0x43483c)
        mesh_info = struct.unpack_from("<H", raw, end - 2)[0]
        end -= 2
        pb_type = mesh_info & 0x0003
        mesh_ver = (mesh_info >> 4) & 0x000F
        is_unprov = (mesh_info & 0xFFFC) == 0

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


_AESCCM_CLS = None
_AESCCM_CHECKED = False


def _get_aesccm():
    global _AESCCM_CLS, _AESCCM_CHECKED
    if not _AESCCM_CHECKED:
        _AESCCM_CHECKED = True
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESCCM  # type: ignore[import-not-found]

            _AESCCM_CLS = AESCCM
        except Exception:  # noqa: BLE001
            _AESCCM_CLS = None
    return _AESCCM_CLS


def decrypt_mibeacon(frame: MiBeaconFrame, beaconkey: bytes) -> tuple[bytes, int] | None:
    """Decrypt MiBeacon object payload. Returns `(plaintext, full_frm_cnt)` or None."""
    payload = frame.payload
    if not frame.has_object or not payload:
        return b"", frame.frame_cnt
    if not frame.is_encrypted:
        return payload, frame.frame_cnt
    if len(beaconkey) not in (12, 16):
        return None

    aesccm = _get_aesccm()
    if aesccm is None:
        return None

    if frame.version >= 4:
        # v4/v5 encrypted layout: ciphertext | ext_cnt(3 LE) | mic(4)
        if len(payload) < 10 or len(beaconkey) != 16:
            return None
        ciphertext = payload[:-7]
        ext_cnt = payload[-7:-4]
        mic = payload[-4:]
        full_cnt = frame.frame_cnt | (ext_cnt[0] << 8) | (ext_cnt[1] << 16) | (ext_cnt[2] << 24)
        nonce = frame.mac_le + struct.pack("<HB", frame.pdid, frame.frame_cnt) + ext_cnt
        try:
            plain = aesccm(beaconkey, tag_length=4).decrypt(nonce, ciphertext + mic, b"\x11")
            return plain, full_cnt
        except Exception:  # noqa: BLE001
            return None

    # Legacy v2/v3 encrypted layout: ciphertext | ext_cnt(3 LE) | mic(4)
    if len(payload) < 10:
        return None
    key16 = beaconkey[:6] + b"\x8d\x3d\x3c\x97" + beaconkey[6:12] if len(beaconkey) == 12 else beaconkey
    try:
        c4, ext4, mic4 = payload[:-7], payload[-7:-4], payload[-4:]
        n4 = struct.pack("<HHB", frame.frame_ctrl, frame.pdid, frame.frame_cnt) + ext4 + frame.mac_le[:-1]
        fc4 = frame.frame_cnt | (ext4[0] << 8) | (ext4[1] << 16) | (ext4[2] << 24)
        return aesccm(key16, tag_length=4).decrypt(n4, c4 + mic4, b"\x11"), fc4
    except Exception:  # noqa: BLE001
        return None


def parse_mibeacon_objects(plaintext: bytes) -> list[MiBeaconObject]:
    """Decode TLV objects `[eid:u16le][len:u8][data:len]` from decrypted payload."""
    out: list[MiBeaconObject] = []
    pos = 0
    n = len(plaintext)
    while pos + 3 <= n:
        eid, elen = struct.unpack_from("<HB", plaintext, pos)
        pos += 3
        if pos + elen > n:
            break
        out.append(MiBeaconObject(eid=eid, edata=plaintext[pos : pos + elen]))
        pos += elen
    return out


def _obj_delta_exceeds(old: bytes, new: bytes, delta: int) -> bool:
    if old == new:
        return False
    if delta <= 0 or len(old) != len(new) or len(old) not in (1, 2, 4):
        return True
    fmt = {1: "<B", 2: "<H", 4: "<I"}[len(old)]
    return abs(struct.unpack(fmt, new)[0] - struct.unpack(fmt, old)[0]) >= delta


def _guarded(label: str, fn, *args, **kwargs):
    """Call a per-message handler; a message it cannot digest costs only itself.

    serve_forever() used to catch OSError and nothing else, so one malformed
    message (a deeply nested line, a NaN a handler could not re-encode, a
    number past what int() takes) ended the BLE/Mesh worker for good: the
    supervisor does not restart it. Returns None when the message was dropped.
    OSError is re-raised: it is the loop's signal to reconnect. Only the
    exception's type name is logged, never its text, which can carry key or
    device material.
    """
    try:
        return fn(*args, **kwargs)
    except OSError:
        raise
    except Exception as exc:  # noqa: BLE001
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


def _extract_objects(buf: bytes) -> tuple[list[dict], bytes]:
    """Split the miio_client stream into JSON objects; return them and the unparsed tail.

    The tail is what a later call must be given in front of the next recv():

    * a UTF-8 character cut by the recv() boundary stays as raw bytes in the tail
      (an incremental decoder holds it back) instead of being turned into U+FFFD
      for good;
    * top-level non-object lines (e.g. stray `[` floods) and objects that cannot
      be parsed (or exceed `_MAX_JSON_DEPTH` across a newline) are dropped up to
      the next newline, which is how miio_client frames its messages, so one bad
      line no longer blocks every later one regardless of Python's C stack limit.
      An object that is merely unfinished is kept and waits for the rest.
    """
    objs: list[dict] = []
    dec = mips_bt_bridge.FINITE_DECODER
    udec = codecs.getincrementaldecoder("utf-8")("replace")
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

    The cloud's upRule is a JSON value: null, a string, a list or an infinite
    float used to raise out of int() and, from there, end the worker.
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
        self.offline_s: float = float(ble_config.DEFAULT_OFFLINE_S)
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
        self._pending_mesh_queries: dict[tuple[str, object], dict] = {}
        self._mesh_queries_inflight: set[tuple[str, object]] = set()
        self._mesh_denied: dict[str, float] = {}
        self._mesh_rules_fetched: set[int] = set()
        self._mesh_rules_inflight: set[int] = set()
        self._pending_mesh_rpcs: list[dict] = []
        self._pending_get_props: list[dict] = []
        self.pending_cloud_rpcs: list[dict] = []
        self.frames_rx: int = 0
        self.events_sent: int = 0
        self.keepalives_sent: int = 0
        self.last_event_ts: int = 0
        self._preload_cache: bool = False
        self._bt_rpc_db_sig: tuple[int, int] | None = None
        self.pending_proxy_tx: list[bytes] = []
        self.pending_scanner_ops: list[dict] = []

    def _clear_mesh_runtime(self) -> None:
        saved_unprov = dict(self.mesh.unprov_devs) if self.enabled else {}
        self.mesh.clear()
        if saved_unprov:
            self.mesh.unprov_devs = saved_unprov
        self.prov.clear()
        self.proxy_mtu = 23
        self.pending_proxy_tx.clear()
        self.pending_scanner_ops.clear()
        self.pending_cloud_rpcs.clear()
        self._pending_mesh_queries.clear()
        self._mesh_queries_inflight.clear()
        self._mesh_denied.clear()
        self._mesh_rules_fetched.clear()
        self._mesh_rules_inflight.clear()
        self._pending_mesh_rpcs.clear()
        self._pending_get_props.clear()
        self._bt_rpc_db_sig = None
        self._last_mesh_ctl_req = -999.0

    def apply_config(self, cfg: dict) -> tuple[bool, bool]:
        """Apply runtime config; returns `(ble_changed, mesh_changed)`."""
        prev_ble = self.enabled
        prev_mesh = self.mesh_enabled
        prev_prov = self.mesh_prov_enabled
        self.enabled = bool(cfg.get("enabled", ble_config.DEFAULT_ENABLED))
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
        except Exception:  # noqa: BLE001
            pass

    def _refresh_mesh_cache_if_updated(self, now: float) -> None:
        """Reload newly cached Mesh devices from bt_service_rpc.db when file stat changes."""
        if not self.mesh_enabled or not self._preload_cache:
            return
        path = ha_mqtt.bt_service_rpc_db_path()
        if path is None:
            return
        try:
            st = os.lstat(path)
        except OSError:
            return
        sig = (int(st.st_mtime_ns), int(st.st_size))
        if sig == self._bt_rpc_db_sig:
            return
        self._bt_rpc_db_sig = sig
        self.preload_mesh_cache(now, db_path=path)

    def preload_mesh_cache(self, now: float, *, db_path: Path | None = None) -> int:
        """Seed all cached BLE Mesh nodes & format rules from bt_service_rpc.db."""
        if not self.mesh_enabled:
            return 0
        eff_path = db_path if db_path is not None else ha_mqtt.bt_service_rpc_db_path()
        if eff_path is not None:
            try:
                st = os.lstat(eff_path)
                self._bt_rpc_db_sig = (int(st.st_mtime_ns), int(st.st_size))
            except OSError:
                pass
        mesh_devs, fmt_rules = ha_mqtt.load_bt_mesh_cache(db_path)
        for rule in fmt_rules:
            pdid = rule.get("pdid")
            loaded, total = self.mesh.load_format_rules(rule)
            if isinstance(pdid, int) and not isinstance(pdid, bool) and total > 0 and loaded >= total:
                self._mesh_rules_fetched.add(pdid)
        added = 0
        new_devs: list[bmp.MeshDevice] = []
        for doc in mesh_devs:
            did = str(doc.get("did") or "").strip()
            if not did or did in self.mesh.devices_by_did:
                continue
            dev = self.mesh.register_device(doc, now=now, rssi=-75)
            if dev is None:
                continue
            new_devs.append(dev)
            added += 1
        self._sync_mesh_unihome_link()
        if new_devs:
            try:
                srv = unihome_link.server()
                for dev in new_devs:
                    srv.publish_mesh_props(
                        did=dev.did,
                        pdid=dev.pdid,
                        rssi=dev.last_rssi,
                        props=[],
                    )
            except Exception:  # noqa: BLE001
                pass
        if added > 0:
            log(f"preloaded {added} cached BLE Mesh node(s) from bt_service_rpc.db")
        return added

    def _trim_inflight(self) -> None:
        """Keep at most _MAX_INFLIGHT unanswered requests by forgetting the oldest.

        Used to clear() everything past the cap, which also dropped the live
        props / mesh_ctl_info / query_dev_list requests: their replies were then
        ignored and the state waited for the next retry (10 s / 30 s). The dict is
        insertion-ordered, so the front is the request that has waited longest.
        """
        while len(self._inflight) > _MAX_INFLIGHT:
            _rid, (kind, meta) = next(iter(self._inflight.items()))
            del self._inflight[_rid]
            # the "in flight" markers that gate re-sending go with their request
            if kind == "mesh_query_dev" and isinstance(meta, tuple):
                self._mesh_queries_inflight.discard(meta[0])
            elif kind == "mesh_format_rules" and isinstance(meta, tuple):
                self._mesh_rules_inflight.discard(meta[0])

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
            for idx in range(0, len(ble_items), 10):
                out.append(
                    {
                        "id": self.next_id(),
                        "method": "_sync.ble_keep_alive",
                        "uptype": 1,
                        "params": ble_items[idx : idx + 10],
                    }
                )
        if self.mesh_enabled and self.mesh.devices_by_did:
            mesh_items = [
                {"did": md.did, "rssi": md.last_rssi, "hops": 0, "ts": wall_ts}
                for md in self.mesh.devices_by_did.values()
            ]
            for idx in range(0, len(mesh_items), 10):
                out.append(
                    {
                        "id": self.next_id(),
                        "method": "_sync.ble_mesh_keep_alive",
                        "uptype": 1,
                        "params": mesh_items[idx : idx + 10],
                    }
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
        if len(self._mesh_denied) >= _MAX_CACHED_DEVS * 4:
            self._mesh_denied.clear()
        self._mesh_denied[f"{key[0]}:{key[1]}"] = now + _DENIED_TTL_S

    def _flush_ready_mesh_rpcs(self, now: float, wall_ts: int, out: list[dict]) -> None:
        if not self._pending_mesh_rpcs:
            return
        still_waiting: list[dict] = []
        for entry in self._pending_mesh_rpcs:
            dids: set[str] = entry["dids"]
            if any(self._mesh_denied.get(f"did:{d}", 0.0) > now for d in dids):
                continue
            ready = True
            for d in dids:
                dev = self.mesh.devices_by_did.get(d)
                if dev is None or dev.pdid in self._mesh_rules_inflight:
                    ready = False
                    break
            if ready:
                self._execute_mesh_rpc(entry["msg"], now, wall_ts, out, allow_park=False)
            elif now >= entry["deadline"]:
                # Timed out waiting for format_rules; execute with fallback if device resolved
                if all(d in self.mesh.devices_by_did for d in dids):
                    self._execute_mesh_rpc(entry["msg"], now, wall_ts, out, allow_park=False)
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
    ) -> bool:
        """Execute or park cloud/App `set_properties`, `get_properties`, or `action` for Mesh DIDs."""
        if not self.mesh_enabled or not self.mesh.keys_ready:
            return False
        req_id = msg.get("id")
        method = msg.get("method")
        if req_id is None or method not in ("set_properties", "get_properties", "action"):
            return False

        if method in ("set_properties", "get_properties"):
            params = msg.get("params")
            if not isinstance(params, list) or not params:
                return False
            parsed_items: list[tuple[str, int, int, object]] = []
            dids: set[str] = set()
            for item in params:
                if not isinstance(item, dict):
                    return False
                did = str(item.get("did") or "").strip()
                siid = item.get("siid")
                piid = item.get("piid")
                if not did or isinstance(siid, bool) or not isinstance(siid, int):
                    return False
                if isinstance(piid, bool) or not isinstance(piid, int):
                    return False
                if method == "set_properties" and "value" not in item:
                    return False
                if method == "set_properties" and isinstance(item["value"], float) and not math.isfinite(item["value"]):
                    return False
                if self.local_did and did == self.local_did:
                    return False
                if self._mesh_denied.get(f"did:{did}", 0.0) > now:
                    return False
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
                        {"msg": msg, "dids": dids, "deadline": now + _MESH_RPC_TIMEOUT_S, "wall_ts": wall_ts}
                    )
                return True
            if missing:
                return False

            if method == "set_properties":
                res_items: list[dict] = []
                ok_cnt = 0
                for did, siid, piid, val in parsed_items:
                    chunks = self.mesh.build_set_property_tx(did, siid, piid, val, ack=True, mtu=self.proxy_mtu)
                    if chunks:
                        self.pending_proxy_tx.extend(chunks)
                        self.mesh.devices_by_did[did].last_values[(siid, piid)] = val
                        res_items.append({"did": did, "siid": siid, "piid": piid, "code": 0})
                        ok_cnt += 1
                    else:
                        res_items.append({"did": did, "siid": siid, "piid": piid, "code": -4004})
                out.append({"id": req_id, "result": res_items})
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
                self._pending_get_props.append(
                    {
                        "req_id": req_id,
                        "items": get_items,
                        "results": {},
                        "deadline": now + _MESH_GET_TIMEOUT_S,
                    }
                )
                return True
            # Proxy disconnected: answer immediately from cache if available
            out.append({"id": req_id, "result": self._finalize_get_props(get_items, {})})
            return True

        # action
        params = msg.get("params")
        if not isinstance(params, dict):
            return False
        did = str(params.get("did") or "").strip()
        siid = params.get("siid")
        aiid = params.get("aiid")
        if not did or isinstance(siid, bool) or not isinstance(siid, int):
            return False
        if isinstance(aiid, bool) or not isinstance(aiid, int):
            return False
        if self.local_did and did == self.local_did:
            return False
        if self._mesh_denied.get(f"did:{did}", 0.0) > now:
            return False
        dev = self.mesh.devices_by_did.get(did)
        if (dev is None or dev.pdid in self._mesh_rules_inflight) and allow_park:
            if dev is None:
                self._send_mesh_query_now(("did", did), {"did": did}, out)
            if len(self._pending_mesh_rpcs) < _MAX_PENDING_MESH_RPCS:
                self._pending_mesh_rpcs.append(
                    {"msg": msg, "dids": {did}, "deadline": now + _MESH_RPC_TIMEOUT_S, "wall_ts": wall_ts}
                )
            return True
        if dev is None:
            return False
        chunks = self.mesh.build_action_tx(did, siid, aiid, params.get("in"), mtu=self.proxy_mtu)
        if chunks:
            self.pending_proxy_tx.extend(chunks)
            out.append({"id": req_id, "result": {"did": did, "siid": siid, "aiid": aiid, "code": 0, "out": []}})
        else:
            out.append({"id": req_id, "result": {"did": did, "siid": siid, "aiid": aiid, "code": -4004, "out": []}})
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
            expected = {(it["did"], it["siid"], it["piid"]) for it in entry["items"]}
            for p in props:
                k = (p["did"], p["siid"], p["piid"])
                if k in expected:
                    res_map[k] = p["value"]
            if expected <= set(res_map):
                self.pending_cloud_rpcs.append(
                    {"id": entry["req_id"], "result": self._finalize_get_props(entry["items"], res_map)}
                )
            else:
                remaining.append(entry)
        self._pending_get_props = remaining

    def handle_downlink(self, msg: dict, now: float, wall_ts: int = 0) -> list[dict]:
        """Handle a JSON message from `miio_client:54322` (response or downlink RPC)."""
        out: list[dict] = []
        req_id = msg.get("id")
        method = msg.get("method")

        # 1. Response to one of our outbound _sync.* RPCs
        if method is None and isinstance(req_id, int) and req_id in self._inflight:
            kind, meta = self._inflight.pop(req_id)
            result = msg.get("result")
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
            elif kind == "query_prod" and isinstance(result, dict) and isinstance(meta, int):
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
                        key=intvl,
                        urgent=bool(flt_n),
                    )
                elif isinstance(msg.get("error"), dict):
                    for ka_log in _ka_logs:
                        ka_log.rearm()
                    err = msg["error"]
                    log(f"keepalive error code={err.get('code')} msg={err.get('message')}")
            elif kind == "mesh_ctl_info" and isinstance(result, dict):
                uni_addr = result.get("uni_address")
                if isinstance(uni_addr, int) and not isinstance(uni_addr, bool) and uni_addr > 0:
                    self.ctl_uni_address = uni_addr
                was_ctl_acked = self.ctl_info_acked
                self.ctl_info_acked = True
                if not was_ctl_acked:
                    log(f"cloud _sync.ble_mesh_ctl_info accepted (uni_address={self.ctl_uni_address})")
                if self.mesh_enabled:
                    if self.mesh.load_ctl_info(result, seq_seed=max(1, wall_ts)):
                        log("Mesh 1.0/2.0 keys loaded in RAM (NetworkID verified; GATT Proxy ready)")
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
                    self._mesh_denied.pop(f"addr:{dev.pri_address}", None)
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
                    except Exception:  # noqa: BLE001
                        pass
                    self._sync_mesh_unihome_link()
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
                    self._mesh_rules_fetched.add(pdid)
                    log(f"loaded Mesh format rules pdid={pdid} rules={loaded}")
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
                    log(f"mesh keepalive error code={err.get('code')} msg={err.get('message')}")
            elif kind == "prov_dev_auth" and self.mesh_enabled and self.mesh_prov_enabled:
                s_ops, c_rpcs = self.prov.on_cloud_auth_result(
                    result if isinstance(result, dict) else None,
                    now=now,
                    next_id_fn=self.next_id,
                )
                self.pending_scanner_ops.extend(s_ops)
                out.extend(c_rpcs)
            elif kind == "prov_dev_bind" and self.mesh_enabled and self.mesh_prov_enabled and self.mesh.keys_ready:
                s_ops, c_rpcs = self.prov.on_cloud_bind_result(
                    result if isinstance(result, dict) else None,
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
        elif method in ("set_properties", "get_properties", "action") and self.mesh_enabled and self.mesh.keys_ready:
            self._execute_mesh_rpc(msg, now, wall_ts, out, allow_park=True)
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
                    bkey = bytes.fromhex(bkey_hex) if bkey_hex else b""
                except ValueError:
                    bkey = b""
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
                    prev.beaconkey = bkey
                    prev.spec_supported = spec_sup
                    prev.expires_at = now + ttl_s
                    prev.offline_s = dev_off
                else:
                    if len(self.authed) >= _MAX_CACHED_DEVS:
                        oldest = min(self.authed, key=lambda k: self.authed[k].last_seen)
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
                if pdid not in self.prods or self.prods[pdid].expires_at <= now:
                    rid = self.next_id()
                    self._inflight[rid] = ("query_prod", pdid)
                    out.append({"id": rid, "method": "_sync.ble_query_prod", "params": {"pdid": pdid}})

        if first_ka_items:
            rid = self.next_id()
            self.keepalives_sent += len(first_ka_items)
            self._inflight[rid] = ("keep_alive", len(first_ka_items))
            out.append({"id": rid, "method": "_sync.ble_keep_alive", "uptype": 1, "params": first_ka_items})
            _evt_log(f"keepalive(first,uptype=1) count={len(first_ka_items)}")

        denied_list = result.get("denied_devs")
        if isinstance(denied_list, list):
            for entry in denied_list:
                if not isinstance(entry, dict):
                    continue
                mac = str(entry.get("mac") or "").strip().upper()
                self._pending_rssi.pop(mac, None)
                if _MAC_RE.fullmatch(mac):
                    self.authed.pop(mac, None)
                    if len(self.denied) >= _MAX_CACHED_DEVS * 4:
                        self.denied.clear()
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
        if len(self.prods) >= _MAX_CACHED_PRODS and pdid not in self.prods:
            oldest = min(self.prods, key=lambda k: self.prods[k].expires_at)
            self.prods.pop(oldest, None)
        self.prods[pdid] = ProdRules(pdid=pdid, expires_at=now + ttl_s, rssi_thr=rssi_thr, obj_rules=rules)
        log(f"loaded prod rules pdid={pdid} rules={len(rules)}")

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
                    if mdev.last_keepalive <= 0.0 and wall_ts > 0:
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
                else:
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
            # Negative-cached neighbor/unbound device
            den_exp = self.denied.get(mac)
            if den_exp is not None and den_exp > now:
                return out
            if mac not in self._pending_auth and len(self._pending_auth) < 32:
                self._pending_auth[mac] = (frame.pdid, frame.rssi, now)
            return out

        dev.last_seen = now
        dev.last_rssi = frame.rssi

        # Official miio_bt (0x420130..0x420158): clear multi-gateway demotion early
        # if RSSI shifts by >= 20 dBm relative to the last keepalive RSSI.
        if dev.filter_until > now:
            if dev.last_ka_rssi > -128 and abs(frame.rssi - dev.last_ka_rssi) >= _FILTER_RSSI_DELTA:
                dev.filter_until = 0.0

        # Non-blocking auth TTL refresh: keep updating last_seen & processing frames
        # while refreshing beaconkey/TTL in the background.
        if dev.expires_at <= now:
            if mac not in self._pending_auth and len(self._pending_auth) < 32:
                self._pending_auth[mac] = (frame.pdid, frame.rssi, now)

        # First-time keepalive (uptype=1, matches miio_bt 0x41fd70 & hardware gateways)
        if dev.last_keepalive <= 0.0:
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
        mibeacon_objs = [(o.eid, o.edata) for o in objs]
        ha_mqtt.bridge().publish_mibeacon(
            did=dev.did,
            pdid=dev.pdid,
            rssi=dev.last_rssi,
            objs=mibeacon_objs,
        )
        unihome_link.server().publish_mibeacon(
            did=dev.did,
            pdid=dev.pdid,
            rssi=dev.last_rssi,
            objs=mibeacon_objs,
        )

        # Official miio_bt (0x42111c): while demoted by multi-gateway filter, suppress
        # duplicate cloud _async.ble_event uplinks while staying bound via periodic keepalives.
        if dev.filter_until > now:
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
                if prev_val is not None and intvl_s > 0 and (now - prev_ts) < intvl_s:
                    if not _obj_delta_exceeds(prev_val, obj.edata, delta):
                        continue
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
                            if isinstance(src, int) and 1 <= src <= 0x7FFF and src != self.mesh.uni_address:
                                self._queue_mesh_query(("addr", src), {"uni_address": src}, now)
                            continue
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

    def select_timeout(self, now: float) -> float:
        """Seconds the loop may wait in select() before the next pass is due.

        _SELECT_MAX_S, or less when queued Mesh get queries are due for their
        next flush (tick() sends them once _MESH_QUERY_INTERVAL_S has passed
        since the last flush) so that the flush goes out when it is due and
        not up to one pass later. Same condition as in tick(); never below
        _SELECT_MIN_S, so a tick that keeps failing cannot spin the loop.
        """
        wait = _SELECT_MAX_S
        if self.mesh_enabled and self.mesh.keys_ready and self._pending_mesh_queries:
            wait = min(wait, self._last_mesh_query_flush + _MESH_QUERY_INTERVAL_S - now)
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
        self.mesh.prune_unprov(now)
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
                            out.append(
                                {
                                    "id": entry["req_id"],
                                    "result": self._finalize_get_props(entry["items"], entry["results"]),
                                }
                            )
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
                    elif (now - mdev.last_keepalive) >= eff_mesh_ka:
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
            elif (now - dev.last_keepalive) >= eff_ka:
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
        return out


def decode_udp_datagram(raw: bytes) -> MiBeaconFrame | None:
    """Decode one local UDP JSON datagram from `lan/ble_scanner.py`."""
    if not raw or len(raw) > _MAX_UDP_BYTES:
        return None
    try:
        obj = mips_bt_bridge.FINITE_DECODER.decode(raw.decode("utf-8"))
    except mips_bt_bridge.JSON_ERRORS:
        return None
    if not isinstance(obj, dict):
        return None
    hex_data = str(obj.get("d") or "").strip()
    if not hex_data or len(hex_data) > 512:
        return None
    try:
        svc_bytes = bytes.fromhex(hex_data)
    except ValueError:
        return None
    rssi = obj.get("r", -70)
    mac = str(obj.get("m") or "").strip()
    return parse_mibeacon(svc_bytes, rssi=rssi if isinstance(rssi, int) else -70, fallback_mac=mac)


def _udp_port() -> int:
    raw = (os.environ.get("XH_BLE_UDP_PORT") or "").strip()
    if raw.isascii() and raw.isdigit() and 1 <= int(raw) <= 65535:
        return int(raw)
    return DEFAULT_UDP_PORT


def _mesh_port() -> int:
    raw = (os.environ.get("XH_BLE_MESH_PORT") or "").strip()
    if raw.isascii() and raw.isdigit() and 1 <= int(raw) <= 65535:
        return int(raw)
    return DEFAULT_MESH_PORT


def _read_local_did() -> str:
    """Read this gateway's own DID so Mesh control never intercepts router-self RPCs."""
    try:
        from identity_store import IdentityStore, usable_root  # noqa: PLC0415

        raw = (os.environ.get("IDENTITY_DIR") or "").strip()
        root = usable_root(raw) if raw else None
        if root is None:
            root = ROOT / "identity" / "current"
        info = IdentityStore(root).dinfo()
        did = info.get("did")
        if isinstance(did, int) and not isinstance(did, bool):
            did = str(did)
        return did.strip() if isinstance(did, str) else ""
    except Exception:  # noqa: BLE001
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
    )


def _close_quiet(sock: socket.socket | None) -> None:
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass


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

    listen_port = udp_port if udp_port is not None else _udp_port()
    mesh_listen_port = _mesh_port()
    started_mono = time.monotonic()
    state = BleGatewayState(local_did=_read_local_did())
    state._preload_cache = True
    state._started_at = started_mono
    state.apply_config(ble_config.load_config())
    mips_bridge = mips_bt_bridge.MipsBtBridge(
        state,
        bt_gw_version=_BT_GW_VERSION,
        started_at=started_mono,
    )

    udp_sock: socket.socket | None = None
    mesh_srv: socket.socket | None = None
    mesh_cli: socket.socket | None = None
    mesh_buf = b""
    last_mesh_cfg_sent: dict | None = None
    ha_cmd_lock = threading.Lock()
    ha_cmd_q: collections.deque[dict] = collections.deque(maxlen=64)
    ha_wake_r, ha_wake_w = socket.socketpair()
    ha_wake_r.setblocking(False)
    ha_wake_w.setblocking(False)

    def _enqueue_ha_mesh_cmd(rpc: dict) -> bool:
        if not (
            state.mesh_enabled
            and state.mesh.keys_ready
            and state.mesh.proxy_connected
            and mesh_cli is not None
            and getattr(mips_bridge, "role", 0) != 2
        ):
            return False
        with ha_cmd_lock:
            ha_cmd_q.append(rpc)
        try:
            ha_wake_w.send(b"\x01")
        except OSError:
            pass
        return True

    def _sync_mesh_writable() -> None:
        if not state.mesh_enabled:
            unihome_link.server().set_mesh_writable(False)
            unihome_link.server().clear_mesh_devices()
            return
        can_tx = bool(
            state.mesh_enabled
            and state.mesh.keys_ready
            and state.mesh.proxy_connected
            and mesh_cli is not None
            and getattr(mips_bridge, "role", 0) != 2
        )
        unihome_link.server().set_mesh_writable(can_tx)

    ha_mqtt.bridge().set_mesh_command_handler(_enqueue_ha_mesh_cmd)
    ha_mqtt.bridge().reload_config()
    unihome_link.server().set_mesh_command_handler(_enqueue_ha_mesh_cmd)
    unihome_link.server().reload_config()
    _sync_mesh_writable()
    if state.mesh_enabled:
        state.preload_mesh_cache(started_mono)
        state._sync_mesh_unihome_link()
        _sync_mesh_writable()

    def _sync_local_sockets() -> None:
        nonlocal udp_sock, mesh_srv, mesh_cli, mesh_buf, last_mesh_cfg_sent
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
                _close_quiet(udp_sock)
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
                    mips_bt_bridge.send_all_nb(mesh_cli, _encode({"op": "mesh_cfg", "enabled": False}))
                except OSError:
                    pass
                _close_quiet(mesh_cli)
                mesh_cli = None
                mesh_buf = b""
            if mesh_srv is not None:
                _close_quiet(mesh_srv)
                mesh_srv = None
                log("Mesh 1.0/2.0 GATT Proxy bridge stopped (disabled)")
            last_mesh_cfg_sent = None

    def _send_mesh_cli(payload: dict) -> bool:
        nonlocal mesh_cli, last_mesh_cfg_sent
        if mesh_cli is None:
            return False
        try:
            mips_bt_bridge.send_all_nb(mesh_cli, _encode(payload))
            return True
        except OSError:
            _close_quiet(mesh_cli)
            mesh_cli = None
            state.mesh.proxy_connected = False
            last_mesh_cfg_sent = None
            return False

    def _status_snap() -> tuple:
        # State only. The event / keep-alive / PDU counters are in the status file
        # too but not in this tuple: they change on nearly every pass of a busy
        # loop and rewrote ble-gateway-status.json each time. They ride the
        # _STATUS_FLUSH_S flush below (its only reader, luci_shim via
        # ble_config.public_payload(), shows them and does not look at mtime).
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
        )

    short_links = 0
    try:
        while not stop.is_set():
            cfg = ble_config.load_config()
            state.apply_config(cfg)
            if not state.local_did:
                state.local_did = _read_local_did()
            _sync_local_sockets()
            _publish_status(state, running=bool(state.enabled or state.mesh_enabled), connected=False)

            tcp_sock = None
            link_started: float | None = None
            try:
                tcp_sock = socket.create_connection((miio_host, miio_port), timeout=5.0)
                tcp_sock.setblocking(False)
                _conn_log(
                    f"connected miio_client {miio_host}:{miio_port} "
                    f"(ble={int(state.enabled)} mesh={int(state.mesh_enabled)} prov={int(state.mesh_prov_enabled)})"
                )
                mips_bt_bridge.send_all_nb(tcp_sock, _encode(state.build_props_rpc()))
                connected_at = time.monotonic()
                link_started = connected_at
                state.props_acked = False
                state.ctl_info_acked = False
                state.bt_role_acked = 0
                last_cfg_check = connected_at
                last_status_flush = connected_at
                last_props_sent = connected_at
                last_snap = _status_snap()
                _publish_status(state, running=bool(state.enabled or state.mesh_enabled), connected=True)
                buf = b""
                while not stop.is_set():
                    rlist = [tcp_sock, ha_wake_r]
                    if udp_sock is not None:
                        rlist.append(udp_sock)
                    if mesh_srv is not None:
                        rlist.append(mesh_srv)
                    if mesh_cli is not None:
                        rlist.append(mesh_cli)
                    mips_sock = mips_bridge.fileno_sock()
                    if mips_sock is not None:
                        rlist.append(mips_sock)
                    try:
                        ready, _, _ = select.select(rlist, [], [], state.select_timeout(time.monotonic()))
                    except (OSError, ValueError):
                        break
                    now = time.monotonic()
                    wall_ts = int(time.time())
                    if short_links and (now - connected_at) >= _LINK_STABLE_S:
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
                            out_msgs.extend(
                                _guarded("HA mesh command", state.handle_downlink, cmd_rpc, now, wall_ts=wall_ts) or ()
                            )
                    if (now - last_cfg_check) >= _CONFIG_POLL_S:
                        last_cfg_check = now
                        cfg = ble_config.load_config()
                        ble_chg, mesh_chg = state.apply_config(cfg)
                        if not state.local_did:
                            state.local_did = _read_local_did()
                        if state.local_did and not mips_bridge.local_did:
                            mips_bridge.local_did = state.local_did
                        _sync_local_sockets()
                        if mesh_chg and state.mesh_enabled and state._preload_cache:
                            state.preload_mesh_cache(now)
                        if state.mesh_enabled and state.mesh.devices_by_did:
                            state._sync_mesh_unihome_link()
                        _sync_mesh_writable()
                        if ble_chg or mesh_chg:
                            state.props_acked = False
                            last_props_sent = now
                            out_msgs.append(state.build_props_rpc())
                            _guarded("MIPS notify", mips_bridge.notify_gateway_state_change, now, wall_ts)

                    props_intvl = 1800.0 if state.props_acked else 10.0
                    if (now - last_props_sent) >= props_intvl:
                        last_props_sent = now
                        out_msgs.append(state.build_props_rpc())

                    if mips_sock is not None and mips_sock in ready:
                        prev_en = state.enabled
                        out_msgs.extend(_guarded("MIPS packet", mips_bridge.on_readable, now, wall_ts) or ())
                        if state.enabled != prev_en:
                            try:
                                ble_config.save_config({"enabled": state.enabled})
                            except OSError:
                                pass
                            if not state.enabled:
                                state.authed.clear()
                                state.denied.clear()
                                state._pending_auth.clear()
                            _sync_local_sockets()
                            _guarded("MIPS notify", mips_bridge.notify_gateway_state_change, now, wall_ts)

                    if tcp_sock in ready:
                        chunk: bytes | None = None
                        try:
                            chunk = tcp_sock.recv(8192)
                        except OSError as exc:
                            if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                                break
                        if chunk == b"":
                            break
                        if chunk:
                            buf += chunk
                            if len(buf) > _MAX_TCP_LINE:
                                buf = b""
                            else:
                                msgs, buf = _extract_objects(buf)
                                for msg in msgs:
                                    prev_en = state.enabled
                                    out_msgs.extend(
                                        _guarded("miio message", state.handle_downlink, msg, now, wall_ts=wall_ts) or ()
                                    )
                                    if state.enabled != prev_en:
                                        try:
                                            ble_config.save_config({"enabled": state.enabled})
                                        except OSError:
                                            pass
                                        if not state.enabled:
                                            state.authed.clear()
                                            state.denied.clear()
                                            state._pending_auth.clear()
                                        _sync_local_sockets()
                                        _guarded("MIPS notify", mips_bridge.notify_gateway_state_change, now, wall_ts)

                    if udp_sock is not None and udp_sock in ready:
                        for _ in range(32):
                            try:
                                dgram, _addr = udp_sock.recvfrom(_MAX_UDP_BYTES)
                            except OSError:
                                break
                            frame = _guarded("BLE datagram", decode_udp_datagram, dgram)
                            if frame is not None:
                                out_msgs.extend(_guarded("BLE frame", state.ingest_frame, frame, now, wall_ts) or ())

                    if mesh_srv is not None and mesh_srv in ready:
                        try:
                            conn, _addr = mesh_srv.accept()
                            conn.setblocking(False)
                            _close_quiet(mesh_cli)
                            mesh_cli = conn
                            mesh_buf = b""
                            last_mesh_cfg_sent = None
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
                            _close_quiet(mesh_cli)
                            mesh_cli = None
                            mesh_buf = b""
                            state.mesh.proxy_connected = False
                            last_mesh_cfg_sent = None
                            if state.prov.busy:
                                _guarded(
                                    "mesh scanner message",
                                    state.handle_scanner_proxy_msg,
                                    {"op": "prov_disconnected", "reason": "scanner bridge disconnected"},
                                    now=now,
                                    wall_ts=wall_ts,
                                )
                        elif mchunk:
                            mesh_buf += mchunk
                            if len(mesh_buf) > _MAX_MESH_LINE:
                                mesh_buf = b""
                            else:
                                while b"\n" in mesh_buf:
                                    nl = mesh_buf.index(b"\n")
                                    raw_line = mesh_buf[:nl]
                                    mesh_buf = mesh_buf[nl + 1 :]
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

                    out_msgs.extend(_guarded("gateway tick", state.tick, now, wall_ts) or ())
                    out_msgs.extend(_guarded("MIPS tick", mips_bridge.tick, now, wall_ts) or ())

                    # Push updated Mesh NetworkID / config + pending proxy TX + provisioning GATT ops
                    _sync_mesh_writable()
                    if mesh_cli is not None:
                        mcfg = state.build_mesh_cfg_msg()
                        if mcfg != last_mesh_cfg_sent and _send_mesh_cli(mcfg):
                            last_mesh_cfg_sent = mcfg
                    if mesh_cli is not None and state.pending_proxy_tx:
                        to_send = state.pending_proxy_tx[:]
                        state.pending_proxy_tx.clear()
                        _send_mesh_cli({"op": "proxy_tx", "chunks": [c.hex() for c in to_send]})
                    if mesh_cli is not None and state.pending_scanner_ops:
                        ops = state.pending_scanner_ops[:]
                        state.pending_scanner_ops.clear()
                        for sop in ops:
                            if not _send_mesh_cli(sop):
                                break

                    if out_msgs:
                        _guarded("MIPS forward", mips_bridge.forward_outbound_rpcs, out_msgs, now, wall_ts)
                        for item in out_msgs:
                            wire = _guarded("miio reply", _encode, item)
                            if wire is not None:
                                mips_bt_bridge.send_all_nb(tcp_sock, wire)

                    snap = _status_snap()
                    if snap != last_snap or (now - last_status_flush) >= _STATUS_FLUSH_S:
                        if (now - last_status_flush) >= _STATUS_FLUSH_S:
                            _guarded("mesh cache refresh", state._refresh_mesh_cache_if_updated, now)
                            snap = _status_snap()
                        _publish_status(state, running=bool(state.enabled or state.mesh_enabled), connected=True)
                        last_snap = snap
                        last_status_flush = now
            except OSError:
                pass
            finally:
                _close_quiet(tcp_sock)
            if link_started is not None and (time.monotonic() - link_started) < _LINK_STABLE_S:
                short_links += 1
            _publish_status(state, running=bool(state.enabled or state.mesh_enabled), connected=False)
            stop.wait(_RECONNECT_SLEEP_S)
    finally:
        mips_bridge.shutdown()
        ha_mqtt.bridge().set_mesh_command_handler(None)
        unihome_link.server().set_mesh_command_handler(None)
        unihome_link.close()
        _close_quiet(ha_wake_r)
        _close_quiet(ha_wake_w)
        _close_quiet(mesh_cli)
        _close_quiet(mesh_srv)
        _close_quiet(udp_sock)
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
    raw_port = (os.environ.get("MIIO_CLIENT_PORT") or "").strip()
    mport = int(raw_port) if raw_port.isascii() and raw_port.isdigit() else DEFAULT_MIIO_PORT
    return serve_forever(LOOPBACK, mport)


if __name__ == "__main__":
    raise SystemExit(main())
