#!/usr/bin/env python3
"""Xiaomi MiBeacon BLE Gateway worker talking to miio_client on 127.0.0.1:54322.

Implements Layer 1 Xiaomi Bluetooth Gateway (MiBeacon v2-v5 broadcast gateway):
  1. Receives raw 0xFE95 MiBeacon frames over local UDP (`0.0.0.0:15433`) from
     `lan/ble_scanner.py` (macOS CoreBluetooth or Linux BlueZ via `bleak`).
  2. Declares BLE gateway properties (`props`: `ble_mesh_switch`,
     `bt_gateway_version`, `bt_gateway_sdk_ver`) and answers Mi Home App
     downlink RPCs (`miIO.bt_gateway_version`, `miIO.ble_gateway_state`,
     `miIO.ble_gateway_enable`, `bt_gateway_enable`, `bt_gateway_disable`).
  3. Authorizes discovered `(mac, pdid)` devices via `_sync.ble_query_dev_list`
     (caching `authed_devs` in memory only and negative-caching `denied_devs`
     so neighboring unbound devices never spam Xiaomi Cloud).
  4. Fetches per-product reporting rules via `_sync.ble_query_prod` /
     `_sync.ble_spec_query_prod`.
  5. Decrypts encrypted MiBeacon v4/v5 (AES-128-CCM) and v2/v3 payloads in
     memory using the cloud-supplied `beaconkey` (never persisted, never logged).
  6. Reports `_sync.ble_keep_alive`, `_sync.ble_dev_offline`, and
     `_async.ble_event` over `miio_client:54322` to Xiaomi Cloud.

Security & privacy invariants:
  - Gated by `lan_plane.ble_mesh` (closed by default in public `hub.yaml`).
  - Never logs `beaconkey`, `token`, device `mac`, or sub-device `did`.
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

import lanplane  # noqa: E402
from loglimit import RateLimitedLog, flush_all, write_line  # noqa: E402

USAGE = """usage: ble_gateway.py   (takes no arguments)
Xiaomi MiBeacon BLE Gateway worker bridging local UDP :15433 to miio_client:54322."""
_HELP_WORDS = ("-h", "--help", "help")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_OFFLINE_ENVS = ("XH_OFFLINE", "XH_BLE_GATEWAY_OFFLINE")

LOOPBACK = "127.0.0.1"
DEFAULT_MIIO_PORT = 54322
DEFAULT_UDP_PORT = 15433
_BT_GW_VERSION = "4.0.11_0000"
_BT_GW_FEATURE = "BLE-CG"

_MAX_UDP_BYTES = 1024
_MAX_TCP_LINE = 128 * 1024
_MAX_CACHED_DEVS = 256
_MAX_CACHED_PRODS = 64
_DENIED_TTL_S = 1800.0
_DEFAULT_AUTH_TTL_S = 1800.0
_DEFAULT_PROD_TTL_S = 1800.0
_KEEPALIVE_INTERVAL_S = 60.0
_OFFLINE_TIMEOUT_S = 1200.0
_QUERY_BATCH_INTERVAL_S = 2.0
_RECONNECT_SLEEP_S = 2.0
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
        rssi=max(-127, min(0, int(rssi))),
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

    # Legacy v2/v3 encrypted layout: ciphertext | ext_cnt(3 LE) | mic(1 or 4)
    if len(payload) < 7:
        return None
    key16 = beaconkey[:6] + b"\x8d\x3d\x3c\x97" + beaconkey[6:12] if len(beaconkey) == 12 else beaconkey
    if len(payload) >= 8:
        ciphertext = payload[:-4]
        ext_cnt = payload[-4:-1]
        full_cnt = frame.frame_cnt | (ext_cnt[0] << 8) | (ext_cnt[1] << 16) | (ext_cnt[2] << 24)
        nonce = struct.pack("<HHB", frame.frame_ctrl, frame.pdid, frame.frame_cnt) + ext_cnt + frame.mac_le[:-1]
        try:
            # v2/v3 uses 1-byte or 4-byte tag depending on firmware; try 4-byte first
            if len(payload) >= 10:
                c4, ext4, mic4 = payload[:-7], payload[-7:-4], payload[-4:]
                n4 = struct.pack("<HHB", frame.frame_ctrl, frame.pdid, frame.frame_cnt) + ext4 + frame.mac_le[:-1]
                fc4 = frame.frame_cnt | (ext4[0] << 8) | (ext4[1] << 16) | (ext4[2] << 24)
                return AESCCM(key16, tag_length=4).decrypt(n4, c4 + mic4, b"\x11"), fc4
        except Exception:  # noqa: BLE001
            pass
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
    """In-memory state machine for BLE device auth, rules, keepalives, and events."""

    def __init__(self) -> None:
        self.enabled: bool = True
        self._seq: int = 96000
        self.authed: dict[str, AuthedDevice] = {}  # mac -> AuthedDevice
        self.denied: dict[str, float] = {}  # mac -> expires_at
        self.prods: dict[int, ProdRules] = {}  # pdid -> ProdRules
        self._pending_auth: dict[str, int] = {}  # mac -> pdid
        self._inflight: dict[int, tuple[str, object]] = {}  # req_id -> (kind, meta)
        self._last_query_flush: float = 0.0

    def next_id(self) -> int:
        self._seq += 1
        if self._seq > 999999:
            self._seq = 96001
        return self._seq

    def build_props_rpc(self) -> dict:
        return {
            "id": self.next_id(),
            "method": "props",
            "params": {
                "ble_mesh_switch": "enable" if self.enabled else "disable",
                "ota_ble_ability": 0,
                "subdev_bind_support": 0,
                "group_mesh_ability": 0,
                "bt_gateway_version": _BT_GW_VERSION,
                "bt_gateway_sdk_ver": _BT_GW_VERSION,
            },
        }

    def handle_downlink(self, msg: dict, now: float) -> list[dict]:
        """Handle a JSON message from `miio_client:54322` (response or downlink RPC)."""
        out: list[dict] = []
        req_id = msg.get("id")
        method = msg.get("method")

        # 1. Response to one of our outbound _sync.* RPCs
        if method is None and isinstance(req_id, int) and req_id in self._inflight:
            kind, meta = self._inflight.pop(req_id)
            result = msg.get("result")
            if kind == "query_dev_list" and isinstance(result, dict):
                self._on_dev_list_result(result, now, out)
            elif kind == "query_prod" and isinstance(result, dict) and isinstance(meta, int):
                self._on_prod_result(meta, result, now)
            return out

        # 2. Cloud/App downlink RPC directed at the BLE gateway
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
        elif method == "miIO.ble_gateway_state":
            out.append(
                {
                    "id": req_id,
                    "result": {
                        "gateway_version": _BT_GW_VERSION,
                        "gateway_status": "enable" if self.enabled else "disable",
                    },
                }
            )
        elif method == "miIO.ble_gateway_enable":
            params = msg.get("params")
            if isinstance(params, dict) and "state" in params:
                st = str(params.get("state") or "").strip().lower()
                self.enabled = st in ("enable", "1", "true", "on")
                out.append({"id": req_id, "result": ["ok"]})
                out.append(self.build_props_rpc())
            else:
                out.append({"id": req_id, "result": {"state": "enable" if self.enabled else "disable"}})
        elif method == "bt_gateway_enable":
            self.enabled = True
            out.append({"id": req_id, "result": ["ok"]})
            out.append(self.build_props_rpc())
        elif method == "bt_gateway_disable":
            self.enabled = False
            out.append({"id": req_id, "result": ["ok"]})
            out.append(self.build_props_rpc())
        elif method in ("miIO.ble_bind_notified", "miIO.ble_unbind_notified"):
            self.denied.clear()
            out.append({"id": req_id, "result": ["ok"]})
        return out

    def _on_dev_list_result(self, result: dict, now: float, out: list[dict]) -> None:
        authed_list = result.get("authed_devs")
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
                        last_seen=now,
                    )
                    log(f"authorized BLE child pdid={pdid} spec={int(spec_sup)} total_authed={len(self.authed)}")
                self.denied.pop(mac, None)
                if pdid not in self.prods or self.prods[pdid].expires_at <= now:
                    rid = self.next_id()
                    self._inflight[rid] = ("query_prod", pdid)
                    out.append({"id": rid, "method": "_sync.ble_query_prod", "params": {"pdid": pdid}})

        denied_list = result.get("denied_devs")
        if isinstance(denied_list, list):
            for entry in denied_list:
                if not isinstance(entry, dict):
                    continue
                mac = str(entry.get("mac") or "").strip().upper()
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
        mac = frame.mac
        out: list[dict] = []

        # Negative-cached neighbor/unbound device
        den_exp = self.denied.get(mac)
        if den_exp is not None and den_exp > now:
            return []

        dev = self.authed.get(mac)
        if dev is None or dev.expires_at <= now:
            if mac not in self._pending_auth and len(self._pending_auth) < 32:
                self._pending_auth[mac] = frame.pdid
            return []

        dev.last_seen = now
        dev.last_rssi = frame.rssi

        # Fast first-time keepalive so Mi Home App displays the device quickly
        if dev.last_keepalive <= 0.0:
            dev.last_keepalive = now
            out.append(
                {
                    "id": self.next_id(),
                    "method": "_sync.ble_keep_alive",
                    "uptype": 0,
                    "params": [{"did": dev.did, "rssi": dev.last_rssi, "ts": wall_ts}],
                }
            )
            _evt_log(f"keepalive(first) pdid={dev.pdid} rssi={dev.last_rssi}")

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

    def tick(self, now: float, wall_ts: int) -> list[dict]:
        """Flush batched device-auth queries, periodic keepalives, and offline notices."""
        if not self.enabled:
            return []
        out: list[dict] = []

        # 1. Batch unknown MACs into one _sync.ble_query_dev_list RPC
        if self._pending_auth and (now - self._last_query_flush) >= _QUERY_BATCH_INTERVAL_S:
            batch = [{"pdid": pdid, "mac": mac} for mac, pdid in list(self._pending_auth.items())[:16]]
            for item in batch:
                self._pending_auth.pop(item["mac"], None)
            rid = self.next_id()
            self._inflight[rid] = ("query_dev_list", len(batch))
            out.append({"id": rid, "method": "_sync.ble_query_dev_list", "params": {"devices": batch}})
            self._last_query_flush = now

        # 2. Periodic keepalives & offline eviction for authorized devices
        ka_items: list[dict] = []
        off_items: list[dict] = []
        drop_macs: list[str] = []
        for mac, dev in self.authed.items():
            if (now - dev.last_seen) >= _OFFLINE_TIMEOUT_S:
                off_items.append({"did": dev.did, "rssi": dev.last_rssi, "ts": wall_ts})
                drop_macs.append(mac)
            elif (now - dev.last_keepalive) >= _KEEPALIVE_INTERVAL_S and (now - dev.last_seen) < _KEEPALIVE_INTERVAL_S * 3:
                dev.last_keepalive = now
                ka_items.append({"did": dev.did, "rssi": dev.last_rssi, "ts": wall_ts})

        for mac in drop_macs:
            self.authed.pop(mac, None)

        if ka_items:
            out.append({"id": self.next_id(), "method": "_sync.ble_keep_alive", "uptype": 0, "params": ka_items})
            _evt_log(f"keepalive count={len(ka_items)}")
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
    if not lanplane.open_gate("ble_mesh"):
        log("lan_plane.ble_mesh gate closed; idling")
        return 0

    listen_port = udp_port if udp_port is not None else _udp_port()
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp_sock.bind(("0.0.0.0", listen_port))
    udp_sock.setblocking(False)
    log(f"listening UDP 0.0.0.0:{listen_port} -> miio_client {miio_host}:{miio_port}")

    state = BleGatewayState()
    try:
        while not stop.is_set():
            tcp_sock = None
            try:
                tcp_sock = socket.create_connection((miio_host, miio_port), timeout=5.0)
                tcp_sock.setblocking(False)
                log(f"connected miio_client {miio_host}:{miio_port}")
                tcp_sock.sendall(_encode(state.build_props_rpc()))
                connected_at = time.monotonic()
                props_resent = False
                buf = b""
                while not stop.is_set():
                    try:
                        ready, _, _ = select.select([tcp_sock, udp_sock], [], [], 1.0)
                    except (OSError, ValueError):
                        break
                    now = time.monotonic()
                    wall_ts = int(time.time())
                    out_msgs: list[dict] = []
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
                                    out_msgs.extend(state.handle_downlink(msg, now))

                    if udp_sock in ready:
                        for _ in range(32):
                            try:
                                dgram, _addr = udp_sock.recvfrom(_MAX_UDP_BYTES)
                            except OSError:
                                break
                            frame = decode_udp_datagram(dgram)
                            if frame is not None:
                                out_msgs.extend(state.ingest_frame(frame, now, wall_ts))

                    out_msgs.extend(state.tick(now, wall_ts))
                    for item in out_msgs:
                        tcp_sock.sendall(_encode(item))
            except OSError:
                pass
            finally:
                if tcp_sock is not None:
                    try:
                        tcp_sock.close()
                    except OSError:
                        pass
            stop.wait(_RECONNECT_SLEEP_S)
    finally:
        try:
            udp_sock.close()
        except OSError:
            pass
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
