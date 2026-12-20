"""Pure Xiaomi 0xFE95 MiBeacon frame parser, AES-CCM decryptor, and EID object decoder."""
from __future__ import annotations

from dataclasses import dataclass, field
import math
import re
import struct
import sys
from typing import NamedTuple

from ot.ble import mesh_provision as bmprov

from . import protocol_core as _pc

_DC_SLOTS = {"slots": True} if sys.version_info >= (3, 10) else {}
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")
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
_PLACEHOLDER_BKEY_BYTES = frozenset({b"\x00" * 12, b"\xff" * 12, b"\x00" * 16, b"\xff" * 16})
_CTR_CIPHER_MOD: tuple | None = None
_CTR_CIPHER_CHECKED = False


def is_placeholder_beaconkey(raw: str | bytes | bytearray | memoryview | None) -> bool:
    """Return True when `raw` is an all-zero or all-F Xiaomi placeholder beaconkey."""
    return _pc.is_placeholder_beaconkey(raw)


def expand_legacy_beaconkey(beaconkey: bytes) -> bytes:
    """Expand a 12-byte MiBeacon v2/v3 key to 16 bytes with fixed Xiaomi padding."""
    return _pc.expand_legacy_beaconkey(beaconkey, strict=False)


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
    registered: bool = False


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
        if cap & 0x20:
            io_len = 2 if version >= 4 else 1
            if pos + io_len > rlen:
                return None
            pos += io_len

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
        is_unprov = (not registered) and (
            (mesh_info & 0xFFFC) == 0
            or (not is_encrypted and ((mesh_info >> 2) & 0x03) == 0)
        )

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
        registered=registered,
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
        nonce = _pc.build_mibeacon_v4_nonce(frame.mac_le, frame.pdid, frame.frame_cnt, c0, c1, c2)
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
    nonce = _pc.build_mibeacon_v2_nonce(frame.frame_ctrl, frame.pdid, frame.frame_cnt, c0, c1, c2, frame.mac_le)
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
    return [
        MiBeaconObject(eid, data)
        for eid, data in _pc.parse_mibeacon_objects(plaintext, stop_on_zero_len=False)
    ]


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
