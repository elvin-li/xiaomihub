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

Layer 2 — Experimental BLE Mesh 2.0 GATT Proxy Bridge (DEFAULT OFF, configurable on :18088):
  - Completely inactive when `mesh_enabled: false` (0 GATT connections, 0 Mesh
    key RPCs, `group_mesh_ability: 0`).
  - When explicitly enabled on `:18088/identity`:
    1. Fetches `_sync.ble_mesh_ctl_info` (`NetKey`, `AppKey`, `IV Index`,
       `uni_address`) into RAM only.
    2. Opens loopback TCP proxy bridge (`0.0.0.0:15434`) to `lan/ble_scanner.py`,
       sharing ONLY the public 8-byte `k3(NetKey)` Network ID (never raw keys).
    3. Sends encrypted SIG Mesh Proxy Config Blacklist filter upon connect,
       decrypts incoming `0x2ADE` notifications, and relays outbound Mesh PDUs.
    4. Purges all Mesh keys from RAM and closes `:15434` immediately when disabled.

Security & privacy invariants:
  - Never logs or persists `beaconkey`, `NetKey`, `AppKey`, `token`, MAC, or DID.
  - Respects `XH_OFFLINE` and `XH_BLE_GATEWAY_OFFLINE`.
"""
from __future__ import annotations

import errno
import json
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
import ble_mesh_proxy as bmp  # noqa: E402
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
_BT_GW_VERSION = "4.0.11_0000"
_BT_GW_FEATURE = "BLE-CG"

_MAX_UDP_BYTES = 1024
_MAX_TCP_LINE = 128 * 1024
_MAX_MESH_LINE = 16 * 1024
_MAX_CACHED_DEVS = 256
_MAX_CACHED_PRODS = 64
_DENIED_TTL_S = 1800.0
_DEFAULT_AUTH_TTL_S = 1800.0
_DEFAULT_PROD_TTL_S = 1800.0
_QUERY_BATCH_INTERVAL_S = 2.0
_RECONNECT_SLEEP_S = 2.0
_CONFIG_POLL_S = 2.0
_STATUS_FLUSH_S = 5.0
_MESH_CTL_RETRY_S = 30.0
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")

_SHUTDOWN = threading.Event()


def log(msg: str) -> None:
    write_line(sys.stderr, f"[ble-gw] {msg}\n")


_evt_log = RateLimitedLog(log, burst=20, window=60.0)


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

    if has_cap:
        if pos + 1 > len(raw):
            return None
        cap = raw[pos]
        pos += 1
        # In MiBeacon v4/v5, bit 5 (0x20) indicates 2-byte IO capability follows.
        if version >= 4 and (cap & 0x20):
            if pos + 2 > len(raw):
                return None
            pos += 2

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
        payload=raw[pos:],
        rssi=rval,
    )


def decrypt_mibeacon(frame: MiBeaconFrame, beaconkey: bytes) -> tuple[bytes, int] | None:
    """Decrypt MiBeacon object payload. Returns `(plaintext, full_frm_cnt)` or None."""
    payload = frame.payload
    if not frame.has_object or not payload:
        return b"", frame.frame_cnt
    if not frame.is_encrypted:
        return payload, frame.frame_cnt
    if len(beaconkey) not in (12, 16):
        return None

    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001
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
            plain = AESCCM(beaconkey, tag_length=4).decrypt(nonce, ciphertext + mic, b"\x11")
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
        return AESCCM(key16, tag_length=4).decrypt(n4, c4 + mic4, b"\x11"), fc4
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


def _encode(body: dict) -> bytes:
    return (json.dumps(body, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def _extract_objects(buf: bytes) -> tuple[list[dict], bytes]:
    objs: list[dict] = []
    dec = json.JSONDecoder()
    text = buf.decode("utf-8", errors="replace")
    pos = 0
    n = len(text)
    while pos < n:
        while pos < n and text[pos] in " \t\r\n":
            pos += 1
        if pos >= n:
            return objs, b""
        try:
            obj, end = dec.raw_decode(text, pos)
        except json.JSONDecodeError:
            break
        if isinstance(obj, dict):
            objs.append(obj)
        pos = end
    return objs, text[pos:].encode("utf-8")


class BleGatewayState:
    """In-memory state machine for Layer 1 MiBeacon + optional Layer 2 Mesh 2.0."""

    def __init__(self) -> None:
        self.enabled: bool = True
        self.rssi_min: int = ble_config.DEFAULT_RSSI_MIN
        self.keepalive_s: float = float(ble_config.DEFAULT_KEEPALIVE_S)
        self.offline_s: float = float(ble_config.DEFAULT_OFFLINE_S)
        self.mesh_enabled: bool = False
        self.mesh_proxy_rssi_min: int = ble_config.DEFAULT_MESH_PROXY_RSSI_MIN
        self.mesh_proxy_filter: str = ""
        self.mesh_reconnect_s: int = ble_config.DEFAULT_MESH_RECONNECT_S
        self.mesh: bmp.BleMeshProxyState = bmp.BleMeshProxyState()
        self._last_mesh_ctl_req: float = -999.0
        self._seq: int = 96000
        self.authed: dict[str, AuthedDevice] = {}  # mac -> AuthedDevice
        self.denied: dict[str, float] = {}  # mac -> expires_at
        self.prods: dict[int, ProdRules] = {}  # pdid -> ProdRules
        self._pending_auth: dict[str, tuple[int, int, float]] = {}  # mac -> (pdid, rssi, seen_at)
        self._pending_rssi: dict[str, int] = {}  # mac -> rssi while query_dev_list is inflight
        self._inflight: dict[int, tuple[str, object]] = {}  # req_id -> (kind, meta)
        self._last_query_flush: float = 0.0
        self.frames_rx: int = 0
        self.events_sent: int = 0
        self.keepalives_sent: int = 0
        self.last_event_ts: int = 0
        self.pending_proxy_tx: list[bytes] = []

    def apply_config(self, cfg: dict) -> tuple[bool, bool]:
        """Apply runtime config; returns `(ble_changed, mesh_changed)`."""
        prev_ble = self.enabled
        prev_mesh = self.mesh_enabled
        self.enabled = bool(cfg.get("enabled", ble_config.DEFAULT_ENABLED))
        self.rssi_min = int(cfg.get("rssi_min", ble_config.DEFAULT_RSSI_MIN))
        self.keepalive_s = float(cfg.get("keepalive_s", ble_config.DEFAULT_KEEPALIVE_S))
        self.offline_s = float(cfg.get("offline_s", ble_config.DEFAULT_OFFLINE_S))
        self.mesh_enabled = bool(cfg.get("mesh_enabled", ble_config.DEFAULT_MESH_ENABLED))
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
            self.mesh.clear()
            self.pending_proxy_tx.clear()
            self._last_mesh_ctl_req = -999.0
        return self.enabled != prev_ble, self.mesh_enabled != prev_mesh

    def next_id(self) -> int:
        self._seq += 1
        if self._seq > 999999:
            self._seq = 96001
        return self._seq

    def build_props_rpc(self) -> dict:
        gw_on = self.enabled or self.mesh_enabled
        return {
            "id": self.next_id(),
            "method": "props",
            "params": {
                "ble_mesh_switch": "enable" if gw_on else "disable",
                "ota_ble_ability": 0,
                "subdev_bind_support": 0,
                "group_mesh_ability": 1 if (self.mesh_enabled and self.mesh.keys_ready) else 0,
                "bt_gateway_version": _BT_GW_VERSION,
                "bt_gateway_sdk_ver": _BT_GW_VERSION,
            },
        }

    def build_mesh_ctl_info_rpc(self) -> dict:
        rid = self.next_id()
        self._inflight[rid] = ("mesh_ctl_info", None)
        return {"id": rid, "method": "_sync.ble_mesh_ctl_info", "params": {}}

    def build_mesh_cfg_msg(self) -> dict:
        """Sanitized config message for `lan/ble_scanner.py` (NO NetKey/AppKey!)."""
        return {
            "op": "mesh_cfg",
            "enabled": bool(self.mesh_enabled and self.mesh.keys_ready),
            "network_id": self.mesh.network_id.hex() if (self.mesh_enabled and self.mesh.keys_ready) else "",
            "rssi_min": self.mesh_proxy_rssi_min,
            "filter": self.mesh_proxy_filter,
            "reconnect_s": self.mesh_reconnect_s,
        }

    def handle_downlink(self, msg: dict, now: float, wall_ts: int = 0) -> list[dict]:
        """Handle a JSON message from `miio_client:54322` (response or downlink RPC)."""
        out: list[dict] = []
        req_id = msg.get("id")
        method = msg.get("method")

        # 1. Response to one of our outbound _sync.* RPCs
        if method is None and isinstance(req_id, int) and req_id in self._inflight:
            kind, meta = self._inflight.pop(req_id)
            result = msg.get("result")
            if kind == "query_dev_list" and isinstance(result, dict):
                self._on_dev_list_result(result, now, wall_ts, out)
            elif kind == "query_prod" and isinstance(result, dict) and isinstance(meta, int):
                self._on_prod_result(meta, result, now)
            elif kind == "keep_alive":
                if isinstance(result, dict):
                    intvl = result.get("intvl")
                    _evt_log(f"keepalive ack count={meta} intvl={intvl}")
                    flt = result.get("filter")
                    if isinstance(flt, list):
                        for item in flt:
                            if not isinstance(item, dict):
                                continue
                            fmac = str(item.get("mac") or "").strip().upper()
                            fttl = item.get("ttl")
                            if _MAC_RE.fullmatch(fmac):
                                ttl_s = float(fttl) if isinstance(fttl, (int, float)) and 60 <= fttl <= 86400 else _DENIED_TTL_S
                                self.denied[fmac] = now + ttl_s
                elif isinstance(msg.get("error"), dict):
                    err = msg["error"]
                    log(f"keepalive error code={err.get('code')} msg={err.get('message')}")
            elif kind == "mesh_ctl_info" and isinstance(result, dict) and self.mesh_enabled:
                if self.mesh.load_ctl_info(result, seq_seed=max(1, wall_ts)):
                    log("Mesh 2.0 keys loaded in RAM (NetworkID verified; GATT Proxy ready)")
                    out.append(self.build_props_rpc())
                else:
                    log(f"Mesh 2.0 ctl_info load failed: {self.mesh.last_error}")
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
                        "app_sdk": _BT_GW_VERSION,
                        "build_feature": _BT_GW_FEATURE,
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
                out.append(self.build_props_rpc())
                log(f"miIO.ble_gateway_enable -> {'enable' if self.enabled else 'disable'}")
            else:
                gw_on = self.enabled or self.mesh_enabled
                out.append({"id": req_id, "result": {"state": 1 if gw_on else 0}})
        elif method == "bt_gateway_enable":
            self.enabled = True
            out.append({"id": req_id, "result": ["ok"]})
            out.append(self.build_props_rpc())
            log("bt_gateway_enable -> enable")
        elif method == "bt_gateway_disable":
            self.enabled = False
            out.append({"id": req_id, "result": ["ok"]})
            out.append(self.build_props_rpc())
            log("bt_gateway_disable -> disable")
        elif method in ("miIO.ble_bind_notified", "miIO.ble_unbind_notified"):
            self.denied.clear()
            out.append({"id": req_id, "result": ["ok"]})
        elif method == "miIO.get_subdev_list":
            items = [{"did": d.did, "rssi": d.last_rssi, "online": True} for d in self.authed.values()]
            out.append({"id": req_id, "result": {"devices": items, "next_offset": -1}})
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
                        chunks = self.mesh.build_mesh_access_tx(dst, access)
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
                ttl_s = float(ttl) if isinstance(ttl, (int, float)) and 60 <= ttl <= 86400 else _DEFAULT_AUTH_TTL_S
                spec_sup = bool(entry.get("spec_supported"))
                seen_rssi = self._pending_rssi.pop(mac, -75)
                prev = self.authed.get(mac)
                if prev is not None:
                    prev.did = did
                    prev.pdid = pdid
                    prev.beaconkey = bkey
                    prev.spec_supported = spec_sup
                    prev.expires_at = now + ttl_s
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
                        last_seen=now,
                        last_keepalive=now if wall_ts > 0 else 0.0,
                    )
                    log(f"authorized BLE child pdid={pdid} spec={int(spec_sup)} rssi={seen_rssi} total_authed={len(self.authed)}")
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
            out.append({"id": rid, "method": "_sync.ble_keep_alive", "uptype": 3, "params": first_ka_items})
            _evt_log(f"keepalive(first,uptype=3) count={len(first_ka_items)}")

        denied_list = result.get("denied_devs")
        if isinstance(denied_list, list):
            for entry in denied_list:
                if not isinstance(entry, dict):
                    continue
                mac = str(entry.get("mac") or "").strip().upper()
                self._pending_rssi.pop(mac, None)
                if _MAC_RE.fullmatch(mac):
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
                    rules[eid] = (max(0, int(intvl)), max(0, int(delta)))
        if len(self.prods) >= _MAX_CACHED_PRODS and pdid not in self.prods:
            oldest = min(self.prods, key=lambda k: self.prods[k].expires_at)
            self.prods.pop(oldest, None)
        self.prods[pdid] = ProdRules(pdid=pdid, expires_at=now + ttl_s, rssi_thr=rssi_thr, obj_rules=rules)
        log(f"loaded prod rules pdid={pdid} rules={len(rules)}")

    def ingest_frame(self, frame: MiBeaconFrame, now: float, wall_ts: int) -> list[dict]:
        """Process one scanned MiBeacon frame and return outbound cloud RPCs."""
        if not self.enabled:
            return []
        self.frames_rx += 1
        if frame.rssi < self.rssi_min:
            return []
        mac = frame.mac
        out: list[dict] = []

        # Negative-cached neighbor/unbound device
        den_exp = self.denied.get(mac)
        if den_exp is not None and den_exp > now:
            return []

        dev = self.authed.get(mac)
        if dev is None or dev.expires_at <= now:
            if mac not in self._pending_auth and len(self._pending_auth) < 32:
                self._pending_auth[mac] = (frame.pdid, frame.rssi, now)
            return []

        dev.last_seen = now
        dev.last_rssi = frame.rssi

        # First-time keepalive (uptype=3, matches miio_bt mible_gateway_first_time_keep_alive)
        if dev.last_keepalive <= 0.0:
            dev.last_keepalive = now
            self.keepalives_sent += 1
            rid = self.next_id()
            self._inflight[rid] = ("keep_alive", 1)
            out.append(
                {
                    "id": rid,
                    "method": "_sync.ble_keep_alive",
                    "uptype": 3,
                    "params": [{"did": dev.did, "rssi": dev.last_rssi, "ts": wall_ts}],
                }
            )
            _evt_log(f"keepalive(first,uptype=3) pdid={dev.pdid} rssi={dev.last_rssi}")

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

    def handle_scanner_proxy_msg(self, msg: dict) -> list[dict]:
        """Handle one JSON message from `lan/ble_scanner.py` over `:15434`."""
        op = str(msg.get("op") or "")
        replies: list[dict] = []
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
                chunks = self.mesh.build_proxy_set_filter_blacklist(mtu=eff_mtu)
                if chunks:
                    replies.append({"op": "proxy_tx", "chunks": [c.hex() for c in chunks]})
                    log(f"Mesh 2.0 GATT Proxy connected (rssi={self.mesh.proxy_rssi}, filter=blacklist)")
            elif not self.mesh.proxy_connected and was_conn:
                log("Mesh 2.0 GATT Proxy disconnected")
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
                        if kind in ("miot_status", "miot_event", "gen_onoff_status"):
                            self.mesh.events_sent += 1
                            _evt_log(f"mesh2 rx kind={kind}")
        return replies

    def tick(self, now: float, wall_ts: int) -> list[dict]:
        """Flush auth queries, keepalives, offline notices, and Mesh ctl_info fetch."""
        out: list[dict] = []

        # Layer 2: Fetch Mesh NetKey/AppKey on demand when mesh_enabled=True
        if self.mesh_enabled and not self.mesh.keys_ready:
            if (now - self._last_mesh_ctl_req) >= _MESH_CTL_RETRY_S:
                self._last_mesh_ctl_req = now
                out.append(self.build_mesh_ctl_info_rpc())

        if not self.enabled:
            if len(self._inflight) > 128:
                self._inflight.clear()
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
        ka_items: list[dict] = []
        off_items: list[dict] = []
        drop_macs: list[str] = []
        for mac, dev in self.authed.items():
            if (now - dev.last_seen) >= self.offline_s:
                off_items.append({"did": dev.did, "rssi": dev.last_rssi, "ts": wall_ts})
                drop_macs.append(mac)
            elif (now - dev.last_keepalive) >= self.keepalive_s:
                dev.last_keepalive = now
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
            _evt_log(f"keepalive(uptype=2) count={len(ka_items)}")
        if off_items:
            out.append({"id": self.next_id(), "method": "_sync.ble_dev_offline", "params": {"list": off_items}})
            log(f"offline count={len(off_items)}")

        # Bound inflight dict if cloud never replied
        if len(self._inflight) > 128:
            self._inflight.clear()
        return out


def decode_udp_datagram(raw: bytes) -> MiBeaconFrame | None:
    """Decode one local UDP JSON datagram from `lan/ble_scanner.py`."""
    if not raw or len(raw) > _MAX_UDP_BYTES:
        return None
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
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


def _publish_status(state: BleGatewayState | None, *, running: bool, connected: bool) -> None:
    m = state.mesh if state is not None else None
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
    state = BleGatewayState()
    state.apply_config(ble_config.load_config())

    udp_sock: socket.socket | None = None
    mesh_srv: socket.socket | None = None
    mesh_cli: socket.socket | None = None
    mesh_buf = b""
    last_mesh_cfg_sent: dict | None = None

    def _sync_local_sockets() -> None:
        nonlocal udp_sock, mesh_srv, mesh_cli, mesh_buf, last_mesh_cfg_sent
        if state.enabled:
            if udp_sock is None:
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    u.bind(("0.0.0.0", listen_port))
                    u.setblocking(False)
                    udp_sock = u
                    log(
                        f"standard BLE active: UDP 0.0.0.0:{listen_port} "
                        f"(rssi_min={state.rssi_min} ka={int(state.keepalive_s)}s)"
                    )
                except OSError as exc:
                    u.close()
                    log(f"UDP bind :{listen_port} failed ({exc})")
        else:
            if udp_sock is not None:
                _close_quiet(udp_sock)
                udp_sock = None
                log("standard BLE paused (listening on miio_client for App/UI re-enable)")

        if state.mesh_enabled:
            if mesh_srv is None:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    s.bind(("0.0.0.0", mesh_listen_port))
                    s.listen(2)
                    s.setblocking(False)
                    mesh_srv = s
                    log(f"Mesh 2.0 GATT Proxy bridge listening 0.0.0.0:{mesh_listen_port}")
                except OSError as exc:
                    s.close()
                    state.mesh.last_error = f"mesh bridge bind :{mesh_listen_port} failed: {exc}"
        else:
            if mesh_cli is not None:
                try:
                    mesh_cli.sendall(_encode({"op": "mesh_cfg", "enabled": False}))
                except OSError:
                    pass
                _close_quiet(mesh_cli)
                mesh_cli = None
                mesh_buf = b""
            if mesh_srv is not None:
                _close_quiet(mesh_srv)
                mesh_srv = None
                log("Mesh 2.0 GATT Proxy bridge stopped (disabled)")
            last_mesh_cfg_sent = None

    try:
        while not stop.is_set():
            cfg = ble_config.load_config()
            state.apply_config(cfg)
            _sync_local_sockets()
            _publish_status(state, running=bool(state.enabled or state.mesh_enabled), connected=False)

            tcp_sock = None
            try:
                tcp_sock = socket.create_connection((miio_host, miio_port), timeout=5.0)
                tcp_sock.setblocking(False)
                log(
                    f"connected miio_client {miio_host}:{miio_port} "
                    f"(ble={int(state.enabled)} mesh2={int(state.mesh_enabled)})"
                )
                tcp_sock.sendall(_encode(state.build_props_rpc()))
                connected_at = time.monotonic()
                last_cfg_check = connected_at
                last_status_flush = connected_at
                props_resent = False
                last_snap = (
                    state.enabled,
                    len(state.authed),
                    state.events_sent,
                    state.keepalives_sent,
                    state.mesh_enabled,
                    state.mesh.keys_ready,
                    state.mesh.proxy_connected,
                    state.mesh.rx_pdus,
                    state.mesh.tx_pdus,
                )
                _publish_status(state, running=bool(state.enabled or state.mesh_enabled), connected=True)
                buf = b""
                while not stop.is_set():
                    rlist = [tcp_sock]
                    if udp_sock is not None:
                        rlist.append(udp_sock)
                    if mesh_srv is not None:
                        rlist.append(mesh_srv)
                    if mesh_cli is not None:
                        rlist.append(mesh_cli)
                    try:
                        ready, _, _ = select.select(rlist, [], [], 1.0)
                    except (OSError, ValueError):
                        break
                    now = time.monotonic()
                    wall_ts = int(time.time())
                    out_msgs: list[dict] = []
                    if (now - last_cfg_check) >= _CONFIG_POLL_S:
                        last_cfg_check = now
                        cfg = ble_config.load_config()
                        ble_chg, mesh_chg = state.apply_config(cfg)
                        _sync_local_sockets()
                        if ble_chg or mesh_chg:
                            out_msgs.append(state.build_props_rpc())

                    if not props_resent and (now - connected_at) >= 6.0:
                        props_resent = True
                        out_msgs.append(state.build_props_rpc())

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
                                    out_msgs.extend(state.handle_downlink(msg, now, wall_ts=wall_ts))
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

                    if udp_sock is not None and udp_sock in ready:
                        for _ in range(32):
                            try:
                                dgram, _addr = udp_sock.recvfrom(_MAX_UDP_BYTES)
                            except OSError:
                                break
                            frame = decode_udp_datagram(dgram)
                            if frame is not None:
                                out_msgs.extend(state.ingest_frame(frame, now, wall_ts))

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
                                        mobj = json.loads(raw_line.decode("utf-8"))
                                    except (UnicodeDecodeError, json.JSONDecodeError):
                                        continue
                                    if isinstance(mobj, dict):
                                        for rep in state.handle_scanner_proxy_msg(mobj):
                                            try:
                                                mesh_cli.sendall(_encode(rep))
                                            except OSError:
                                                _close_quiet(mesh_cli)
                                                mesh_cli = None
                                                state.mesh.proxy_connected = False
                                                break

                    # Push updated Mesh 2.0 NetworkID / config + pending TX to scanner
                    if mesh_cli is not None:
                        mcfg = state.build_mesh_cfg_msg()
                        if mcfg != last_mesh_cfg_sent:
                            try:
                                mesh_cli.sendall(_encode(mcfg))
                                last_mesh_cfg_sent = mcfg
                            except OSError:
                                _close_quiet(mesh_cli)
                                mesh_cli = None
                                state.mesh.proxy_connected = False
                                last_mesh_cfg_sent = None
                    if mesh_cli is not None and state.pending_proxy_tx:
                        to_send = state.pending_proxy_tx[:]
                        state.pending_proxy_tx.clear()
                        try:
                            mesh_cli.sendall(
                                _encode({"op": "proxy_tx", "chunks": [c.hex() for c in to_send]})
                            )
                        except OSError:
                            _close_quiet(mesh_cli)
                            mesh_cli = None
                            state.mesh.proxy_connected = False
                            last_mesh_cfg_sent = None

                    out_msgs.extend(state.tick(now, wall_ts))
                    for item in out_msgs:
                        tcp_sock.sendall(_encode(item))

                    snap = (
                        state.enabled,
                        len(state.authed),
                        state.events_sent,
                        state.keepalives_sent,
                        state.mesh_enabled,
                        state.mesh.keys_ready,
                        state.mesh.proxy_connected,
                        state.mesh.rx_pdus,
                        state.mesh.tx_pdus,
                    )
                    if snap != last_snap or (now - last_status_flush) >= _STATUS_FLUSH_S:
                        _publish_status(state, running=bool(state.enabled or state.mesh_enabled), connected=True)
                        last_snap = snap
                        last_status_flush = now
            except OSError:
                pass
            finally:
                _close_quiet(tcp_sock)
            _publish_status(state, running=bool(state.enabled or state.mesh_enabled), connected=False)
            stop.wait(_RECONNECT_SLEEP_S)
    finally:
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
