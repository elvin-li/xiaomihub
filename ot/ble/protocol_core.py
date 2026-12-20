"""Shared pure-Python Bluetooth Mesh & Xiaomi MiBeacon protocol primitives.

Zero-dependency core (stdlib + optional ``cryptography``) kept byte-identical
across UniHome, ESPHome Xiaomi Mesh, and XiaomiHub so KDF, SAR framing, MIoT
value/color codecs, and MiBeacon frame helpers stay 100% consistent.
"""
from __future__ import annotations

import colorsys
import contextlib
import functools
import hmac
import math
import struct
import threading
from typing import Any

XIAOMI_COMPANY_ID = 0x038F
XIAOMI_COMPANY_LE = b"\x8f\x03"

OP_MIOT_GET = b"\xc1" + XIAOMI_COMPANY_LE
OP_MIOT_SET = b"\xc3" + XIAOMI_COMPANY_LE
OP_MIOT_SET_UNACK = b"\xc4" + XIAOMI_COMPANY_LE
OP_MIOT_STATUS = b"\xc5" + XIAOMI_COMPANY_LE
OP_MIOT_ACTION_ACK = b"\xc6" + XIAOMI_COMPANY_LE
OP_MIOT_EVENT = b"\xc8" + XIAOMI_COMPANY_LE
OP_MIOT_ACTION = b"\xca" + XIAOMI_COMPANY_LE
OP_MIOT_EVENT_IND = b"\xcb" + XIAOMI_COMPANY_LE
OP_MIOT_INDICATION = b"\xce" + XIAOMI_COMPANY_LE
OP_MIOT_INDICATION_ACK = b"\xcf" + XIAOMI_COMPANY_LE

MIOT_TYPE_NUMBER = 0
MIOT_TYPE_BOOL = 1
MIOT_TYPE_FLOAT = 2
MIOT_TYPE_STRING = 3

OP_LIGHT_HSL_SET = b"\x82\x76"
OP_LIGHT_HSL_SET_UNACK = b"\x82\x77"

MESH_GROUP_ADDR_MIN = 0xC000
MESH_GROUP_ADDR_MAX = 0xFEFF

LEGACY_MIBEACON_KEY_PAD = b"\x8d\x3d\x3c\x97"

_PLACEHOLDER_BKEY_BYTES = frozenset({b"\x00" * 12, b"\xff" * 12, b"\x00" * 16, b"\xff" * 16})
_PLACEHOLDER_BKEY_STRS = frozenset({"0" * 24, "f" * 24, "0" * 32, "f" * 32})

_ST_I8 = struct.Struct("<b")
_ST_U8 = struct.Struct("<B")
_ST_U16_LE = struct.Struct("<H")
_ST_I16_LE = struct.Struct("<h")
_ST_U32_LE = struct.Struct("<I")
_ST_I32_LE = struct.Struct("<i")
_ST_F32_LE = struct.Struct("<f")
_ST_U32_BE = struct.Struct(">I")
_ST_3HB_LE = struct.Struct("<HHHB")
_ST_TLV_LE = struct.Struct("<HB")
_ST_NONCE_MB_V4 = struct.Struct("<6sH4B")
_ST_NONCE_MB_V2 = struct.Struct("<HHB3B5s")

_INT_SPECS: dict[str, tuple[struct.Struct, int, int]] = {
    "uint8": (_ST_U8, 0, 255),
    "int8": (_ST_I8, -128, 127),
    "uint16": (_ST_U16_LE, 0, 65535),
    "int16": (_ST_I16_LE, -32768, 32767),
    "uint32": (_ST_U32_LE, 0, 0xFFFFFFFF),
    "int32": (_ST_I32_LE, -0x80000000, 0x7FFFFFFF),
}
_TYPED_INT_SPECS: dict[str, tuple[struct.Struct, int, int]] = {
    "uint8": (_ST_U32_LE, 0, 255),
    "int8": (_ST_I32_LE, -128, 127),
    "uint16": (_ST_U32_LE, 0, 65535),
    "int16": (_ST_I32_LE, -32768, 32767),
    "uint32": (_ST_U32_LE, 0, 0xFFFFFFFF),
    "int32": (_ST_I32_LE, -0x80000000, 0x7FFFFFFF),
}
_DECODE_INT_SPECS: dict[str, struct.Struct] = {
    "uint8": _ST_U8,
    "int8": _ST_I8,
    "uint16": _ST_U16_LE,
    "int16": _ST_I16_LE,
    "uint32": _ST_U32_LE,
    "int32": _ST_I32_LE,
}

_CRYPTO_LOCK = threading.Lock()
_CRYPTO_CACHE: tuple | None = None
_CRYPTO_CHECKED = False
_ECB_TLS = threading.local()


def _crypto():
    global _CRYPTO_CACHE, _CRYPTO_CHECKED
    if not _CRYPTO_CHECKED:
        with _CRYPTO_LOCK:
            if not _CRYPTO_CHECKED:
                _CRYPTO_CHECKED = True
                try:
                    from cryptography.hazmat.primitives import cmac
                    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
                    from cryptography.hazmat.primitives.ciphers.aead import AESCCM

                    _CRYPTO_CACHE = (cmac, Cipher, algorithms, modes, AESCCM)
                except Exception:
                    _CRYPTO_CACHE = None
    return _CRYPTO_CACHE


def has_crypto() -> bool:
    """Return True if ``cryptography`` AES primitives are available."""
    return (_CRYPTO_CACHE or _crypto()) is not None


def _as_bytes(raw: bytes | bytearray | memoryview) -> bytes:
    return raw if type(raw) is bytes else bytes(raw)


def _round_half_up(x: float) -> int:
    return int(math.floor(x + 0.5))


def _ecb_encryptor(key: bytes | bytearray | memoryview):
    key_b = _as_bytes(key)
    cache: dict[bytes, Any] | None = getattr(_ECB_TLS, "cache", None)
    if cache is None:
        cache = {}
        _ECB_TLS.cache = cache
    enc = cache.get(key_b)
    if enc is None:
        mod = _CRYPTO_CACHE or _crypto()
        if mod is None:
            raise RuntimeError("cryptography unavailable")
        _cmac, cipher_cls, algorithms, modes, _aesccm = mod
        if len(cache) >= 64:
            old_enc = cache.pop(next(iter(cache)))
            with contextlib.suppress(Exception):
                old_enc.finalize()
        enc = cipher_cls(algorithms.AES(key_b), modes.ECB()).encryptor()
        cache[key_b] = enc
    return enc


def aes_ecb(
    key: bytes | bytearray | memoryview,
    block: bytes | bytearray | memoryview,
    *,
    cipher_obj: Any = None,
    encryptor_obj: Any = None,
) -> bytes:
    """Encrypt a 16-byte block (or multi-block buffer) using AES-128-ECB."""
    key_b = _as_bytes(key)
    block_b = _as_bytes(block)
    if encryptor_obj is not None and len(block_b) == 16:
        return encryptor_obj.update(block_b)
    if cipher_obj is not None:
        enc = cipher_obj.encryptor()
        return enc.update(block_b) + enc.finalize()
    if len(block_b) == 16:
        return _ecb_encryptor(key_b).update(block_b)
    mod = _CRYPTO_CACHE or _crypto()
    if mod is None:
        raise RuntimeError("cryptography unavailable")
    _cmac, cipher_cls, algorithms, modes, _aesccm = mod
    enc = cipher_cls(algorithms.AES(key_b), modes.ECB()).encryptor()
    return enc.update(block_b) + enc.finalize()


def aes_cmac(
    key: bytes | bytearray | memoryview,
    msg: bytes | bytearray | memoryview,
    *,
    _aes_alg: Any = None,
) -> bytes:
    """Compute AES-128-CMAC."""
    mod = _CRYPTO_CACHE or _crypto()
    if mod is None:
        raise RuntimeError("cryptography unavailable")
    cmac_mod, _cipher_cls, algorithms, _modes, _aesccm = mod
    alg = _aes_alg if _aes_alg is not None else algorithms.AES(_as_bytes(key))
    c = cmac_mod.CMAC(alg)
    c.update(_as_bytes(msg))
    return c.finalize()


@functools.lru_cache(maxsize=32)
def _s1_cached(m: bytes) -> bytes:
    return aes_cmac(b"\x00" * 16, m)


def s1(m: bytes | bytearray | memoryview) -> bytes:
    """SIG Mesh ``s1`` salt generation function (Section 3.8.2.4)."""
    return _s1_cached(_as_bytes(m))


def k1(
    n: bytes | bytearray | memoryview,
    salt: bytes | bytearray | memoryview,
    p: bytes | bytearray | memoryview,
) -> bytes:
    """SIG Mesh ``k1`` derivation function (Section 3.8.2.5)."""
    return aes_cmac(aes_cmac(_as_bytes(salt), _as_bytes(n)), _as_bytes(p))


def k2(
    net_key: bytes | bytearray | memoryview,
    p: bytes | bytearray | memoryview = b"\x00",
) -> tuple[int, bytes, bytes]:
    """Derive ``(NID, EncryptionKey, PrivacyKey)`` from 16-byte ``NetKey`` (Section 3.8.2.6)."""
    p_b = _as_bytes(p)
    t = aes_cmac(s1(b"smk2"), _as_bytes(net_key))
    t1 = aes_cmac(t, p_b + b"\x01")
    t2 = aes_cmac(t, t1 + p_b + b"\x02")
    t3 = aes_cmac(t, t2 + p_b + b"\x03")
    return t1[15] & 0x7F, t2, t3


def k3(net_key: bytes | bytearray | memoryview) -> bytes:
    """Derive 8-byte ``NetworkID`` from 16-byte ``NetKey`` (Section 3.8.2.7)."""
    return aes_cmac(aes_cmac(s1(b"smk3"), _as_bytes(net_key)), b"id64\x01")[-8:]


def k4(app_key: bytes | bytearray | memoryview) -> int:
    """Derive 6-bit ``AID`` from 16-byte ``AppKey`` (Section 3.8.2.8)."""
    return aes_cmac(aes_cmac(s1(b"smk4"), _as_bytes(app_key)), b"id6\x01")[15] & 0x3F


def derive_identity_key(net_key: bytes | bytearray | memoryview) -> bytes:
    """Derive 16-byte ``IdentityKey`` for Node Identity matching (Section 3.8.6.3.2)."""
    return k1(_as_bytes(net_key), s1(b"nkik"), b"id128\x01")


def derive_beacon_key(net_key: bytes | bytearray | memoryview) -> bytes:
    """Derive 16-byte ``BeaconKey`` for Secure Network Beacon authentication (Section 3.8.6.3.1)."""
    return k1(_as_bytes(net_key), s1(b"nkbk"), b"id128\x01")


@functools.lru_cache(maxsize=64)
def _verify_beacon_cached(beacon22: bytes, beacon_key: bytes) -> tuple[int, int] | None:
    calc = aes_cmac(beacon_key, beacon22[1:14])[:8]
    if not hmac.compare_digest(calc, beacon22[14:22]):
        return None
    return beacon22[1], _ST_U32_BE.unpack_from(beacon22, 10)[0]


def verify_secure_network_beacon(
    beacon: bytes | bytearray | memoryview,
    network_id: bytes | bytearray | memoryview,
    beacon_key: bytes | bytearray | memoryview,
) -> dict[str, Any] | None:
    """Verify a 22-byte Secure Network Beacon (``0x01 | flags | net_id[8] | iv_index[4] | auth[8]``)."""
    beacon_b = _as_bytes(beacon)
    net_id_b = _as_bytes(network_id)
    bkey_b = _as_bytes(beacon_key)
    if (
        len(beacon_b) < 22
        or beacon_b[0] != 0x01
        or len(bkey_b) != 16
        or len(net_id_b) != 8
        or not hmac.compare_digest(beacon_b[2:10], net_id_b)
    ):
        return None
    verified = _verify_beacon_cached(beacon_b[:22], bkey_b)
    if verified is None:
        return None
    flags, iv_index = verified
    return {
        "flags": flags,
        "key_refresh": bool(flags & 0x01),
        "iv_update": bool(flags & 0x02),
        "iv_index": iv_index,
    }


def sar_encode(
    msg_type: int,
    payload: bytes | bytearray | memoryview,
    mtu: int = 23,
) -> list[bytes]:
    """Split a Proxy PDU into GATT Proxy SAR chunks (Section 6.3.1)."""
    payload_b = _as_bytes(payload)
    body_max = max(1, int(mtu) - 4)
    mtype = msg_type & 0x3F
    total = len(payload_b)
    if total <= body_max:
        return [bytes((mtype,)) + payload_b]
    chunks: list[bytes] = []
    pos = 0
    while pos < total:
        end = min(total, pos + body_max)
        if pos == 0:
            sar = 0b01
        elif end >= total:
            sar = 0b11
        else:
            sar = 0b10
        chunks.append(bytes(((sar << 6) | mtype,)) + payload_b[pos:end])
        pos = end
    return chunks


def is_group_address(addr: int) -> bool:
    """Return True when ``addr`` is a SIG Mesh group address (``0xC000..0xFEFF``)."""
    if isinstance(addr, bool):
        return False
    try:
        val = int(addr)
    except (TypeError, ValueError):
        return False
    return MESH_GROUP_ADDR_MIN <= val <= MESH_GROUP_ADDR_MAX


def parse_mesh_address(raw: object, *, allow_group: bool = False) -> int:
    """Parse a Mesh unicast (``0x0001..0x7FFF``) or group (``0xC000..0xFEFF``) address; return ``0`` if invalid."""
    if raw is None or isinstance(raw, bool):
        return 0
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str):
        s = raw.strip().lower()
        if not s:
            return 0
        try:
            val = int(s, 16) if (s.startswith("0x") or any(ch in s for ch in "abcdef")) else int(s, 10)
        except ValueError:
            return 0
    else:
        return 0
    if 1 <= val <= 0x7FFF:
        return val
    if allow_group and is_group_address(val):
        return val
    return 0


def mesh_values_match(
    reported: object,
    target: object,
    *,
    category: str = "",
    piid: int = 0,
) -> bool:
    """Return True when a reported Mesh property state satisfies a target write."""
    if reported is None:
        return False
    if isinstance(target, bool):
        if isinstance(reported, bool):
            return reported is target
        if isinstance(reported, (int, float)) and not isinstance(reported, bool) and reported in (0, 1):
            return bool(reported) is target
        return False
    if isinstance(target, (int, float)) and not isinstance(target, bool):
        if isinstance(reported, bool) or not isinstance(reported, (int, float)):
            return False
        tf = float(target)
        rf = float(reported)
        if not (math.isfinite(tf) and math.isfinite(rf)):
            return False
        if rf == tf:
            return True
        if category in ("light", "dimmer", "cct_light", "rgb_light"):
            if piid == 2:
                return abs(rf - tf) <= max(2.0, abs(tf) * 0.02)
            if piid == 3:
                return abs(rf - tf) <= 50.0
            if piid == 4:
                ti = int(tf) & 0xFFFFFF
                ri = int(rf) & 0xFFFFFF
                return max(
                    abs(((ri >> 16) & 0xFF) - ((ti >> 16) & 0xFF)),
                    abs(((ri >> 8) & 0xFF) - ((ti >> 8) & 0xFF)),
                    abs((ri & 0xFF) - (ti & 0xFF)),
                ) <= 8
        if isinstance(target, float) or isinstance(reported, float):
            return abs(rf - tf) <= 0.1
        return False
    return reported == target


def rgb_to_hsl16(r: int, g: int, b: int) -> tuple[int, int, int]:
    """Convert 8-bit ``(r, g, b)`` into SIG Mesh ``(hue16, sat16, light16)``."""
    rr = max(0, min(255, int(r))) / 255.0
    gg = max(0, min(255, int(g))) / 255.0
    bb = max(0, min(255, int(b))) / 255.0
    h, lv, s = colorsys.rgb_to_hls(rr, gg, bb)
    return (
        _round_half_up(h * 65536.0) & 0xFFFF,
        max(0, min(65535, _round_half_up(s * 65535.0))),
        max(0, min(65535, _round_half_up(lv * 65535.0))),
    )


def hsl16_to_rgb(hue16: int, sat16: int, light16: int) -> tuple[int, int, int]:
    """Convert SIG Mesh ``(hue16, sat16, light16)`` into 8-bit ``(r, g, b)``."""
    h = (int(hue16) & 0xFFFF) / 65536.0
    s = max(0, min(65535, int(sat16))) / 65535.0
    lv = max(0, min(65535, int(light16))) / 65535.0
    r, g, b = colorsys.hls_to_rgb(h, lv, s)
    return (
        max(0, min(255, round(r * 255.0))),
        max(0, min(255, round(g * 255.0))),
        max(0, min(255, round(b * 255.0))),
    )


def rgb24_to_hsl16(rgb24: int) -> tuple[int, int, int]:
    """Convert packed 24-bit ``0xRRGGBB`` into SIG Mesh ``(hue16, sat16, light16)``."""
    v = int(rgb24) & 0xFFFFFF
    return rgb_to_hsl16((v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF)


def hsl16_to_rgb24(hue16: int, sat16: int, light16: int) -> int:
    """Convert SIG Mesh ``(hue16, sat16, light16)`` into packed 24-bit ``0xRRGGBB``."""
    r, g, b = hsl16_to_rgb(hue16, sat16, light16)
    return (r << 16) | (g << 8) | b


def encode_hsl_set(
    lightness: int,
    hue: int,
    saturation: int,
    tid: int,
    *,
    ack: bool = True,
) -> bytes:
    """Encode SIG Mesh ``Light HSL Set`` (``0x8276``) or ``Light HSL Set Unacknowledged`` (``0x8277``)."""
    op = OP_LIGHT_HSL_SET if ack else OP_LIGHT_HSL_SET_UNACK
    return op + _ST_3HB_LE.pack(
        max(0, min(65535, int(lightness))),
        int(hue) & 0xFFFF,
        max(0, min(65535, int(saturation))),
        tid & 0xFF,
    )


def encode_miot_value(fmt: str, value: Any, *, strict: bool = False) -> bytes | None:
    """Encode a MIoT property value into compact little-endian wire bytes."""
    f = (fmt or "").strip().lower()
    if strict:
        if f == "string":
            return str(value).encode("utf-8")[:64]
        if f == "bool":
            return b"\x01" if value else b"\x00"
        if f == "float":
            return _ST_F32_LE.pack(value)
        spec = _INT_SPECS.get(f)
        if spec is None:
            raise KeyError(fmt)
        return spec[0].pack(value)
    if not f:
        if isinstance(value, bool):
            f = "bool"
        elif isinstance(value, int):
            f = "uint8" if 0 <= value <= 255 else ("uint16" if 0 <= value <= 65535 else "int32")
        elif isinstance(value, float):
            f = "float"
        elif isinstance(value, str):
            f = "string"
    try:
        if f == "bool":
            return b"\x01" if bool(value) else b"\x00"
        spec = _INT_SPECS.get(f)
        if spec is not None:
            st, lo, hi = spec
            return st.pack(max(lo, min(hi, int(value))))
        if f == "float":
            fv = float(value)
            return _ST_F32_LE.pack(fv) if math.isfinite(fv) else None
        if f == "string":
            return str(value).encode("utf-8")[:64]
        if f == "hex":
            return bytes.fromhex(str(value).strip())[:64]
    except (TypeError, ValueError, OverflowError, struct.error):
        return None
    return None


def _parse_miot_bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "on", "yes")
    return bool(value)


def encode_miot_typed_value(
    fmt: str,
    value: Any,
    *,
    strict_float: bool = False,
) -> tuple[bytes, int] | None:
    """Encode a MIoT value as ``(4B+ LE bytes, miot_type)`` for ``miot_payload_t``."""
    f = (fmt or "").strip().lower()
    if not f:
        if isinstance(value, bool):
            f = "bool"
        elif isinstance(value, int):
            f = "int32" if value < 0 else "uint32"
        elif isinstance(value, float):
            f = "float"
        else:
            f = "string"
    try:
        if f == "bool":
            return (
                (b"\x01\x00\x00\x00" if _parse_miot_bool(value) else b"\x00\x00\x00\x00"),
                MIOT_TYPE_BOOL,
            )
        spec = _TYPED_INT_SPECS.get(f)
        if spec is not None:
            st, lo, hi = spec
            return st.pack(max(lo, min(hi, int(value)))), MIOT_TYPE_NUMBER
        if f == "float":
            fv = float(value)
            if not math.isfinite(fv):
                if strict_float:
                    raise ValueError(f"non-finite float value: {value!r}")
                return None
            return _ST_F32_LE.pack(fv), MIOT_TYPE_FLOAT
        if f == "hex":
            raw = (
                bytes(value)[:64]
                if isinstance(value, (bytes, bytearray, memoryview))
                else bytes.fromhex(str(value).strip())[:64]
            )
            return (raw.ljust(4, b"\x00") if len(raw) < 4 else raw), MIOT_TYPE_STRING
        raw = str(value).encode("utf-8")[:64]
        return (raw.ljust(4, b"\x00") if len(raw) < 4 else raw), MIOT_TYPE_STRING
    except (TypeError, ValueError, OverflowError, struct.error):
        if strict_float:
            raise
        return None


def decode_miot_value(
    fmt: str,
    raw: bytes | bytearray | memoryview,
    *,
    miot_type: int | None = None,
    strict_len: bool = True,
) -> Any:
    """Decode little-endian Xiaomi MIoT wire bytes into a typed Python value."""
    raw_b = _as_bytes(raw)
    if not raw_b:
        return None
    f = (fmt or "").strip().lower()
    if not f and miot_type is not None:
        if miot_type == MIOT_TYPE_BOOL:
            f = "bool"
        elif miot_type == MIOT_TYPE_FLOAT:
            f = "float"
        elif miot_type == MIOT_TYPE_STRING:
            f = "string"
        elif miot_type == MIOT_TYPE_NUMBER and len(raw_b) >= 4:
            f = "uint32"
    try:
        if f == "bool":
            return bool(raw_b[0] != 0)
        spec = _DECODE_INT_SPECS.get(f)
        if spec is not None:
            if len(raw_b) >= spec.size:
                return spec.unpack_from(raw_b, 0)[0]
            if strict_len:
                return None
        elif f == "float":
            if len(raw_b) >= 4:
                fv = _ST_F32_LE.unpack_from(raw_b, 0)[0]
                return round(fv, 4) if math.isfinite(fv) else None
            if strict_len:
                return None
        elif f == "string":
            return raw_b.decode("utf-8", "replace").rstrip("\x00")
        elif f == "hex":
            return raw_b.hex()
    except struct.error:
        return None
    n = len(raw_b)
    if n == 1:
        return raw_b[0]
    if n == 2:
        return _ST_U16_LE.unpack_from(raw_b, 0)[0]
    if n == 4:
        return _ST_U32_LE.unpack_from(raw_b, 0)[0]
    return raw_b.hex()


def encode_miot_get_property(siid: int, piid: int) -> bytes:
    """Encode Xiaomi ``0xC1038F`` MIoT Get Property payload."""
    return OP_MIOT_GET + bytes((siid & 0xFF, piid & 0xFF))


def encode_miot_set_property(
    siid: int,
    piid: int,
    value: bytes | bytearray | memoryview,
    *,
    ack: bool = True,
    tid: int | None = None,
    miot_type: int | None = MIOT_TYPE_NUMBER,
    pad_to_4: bool = True,
    omit_tail_when_no_tid: bool = True,
) -> bytes:
    """Encode Xiaomi ``0xC3038F``/``0xC4038F`` MIoT Set Property payload."""
    op = OP_MIOT_SET if ack else OP_MIOT_SET_UNACK
    raw_val = _as_bytes(value)
    if miot_type is None:
        val_b = (raw_val.ljust(4, b"\x00") if len(raw_val) < 4 else raw_val) if pad_to_4 else raw_val
        tail = bytes((tid & 0xFF,)) if tid is not None else b""
        return op + bytes((siid & 0xFF, piid & 0xFF)) + val_b + tail
    val4 = raw_val.ljust(4, b"\x00") if (pad_to_4 and len(raw_val) < 4) else raw_val
    if tid is None and len(val4) == 4 and pad_to_4 and omit_tail_when_no_tid:
        return op + bytes((siid & 0xFF, piid & 0xFF)) + val4
    t = 0 if tid is None else (tid & 0xFF)
    return op + bytes((siid & 0xFF, piid & 0xFF)) + val4 + bytes((t, miot_type & 0x03))


def encode_miot_action(
    siid: int,
    aiid: int,
    tid: int,
    in_bytes: bytes | bytearray | memoryview = b"",
    *,
    tid_after: bool = True,
) -> bytes:
    """Encode Xiaomi ``0xCA038F`` MIoT Action payload."""
    hdr = OP_MIOT_ACTION + bytes((siid & 0xFF, aiid & 0xFF))
    in_b = _as_bytes(in_bytes)
    if tid_after:
        return hdr + in_b + bytes((tid & 0xFF,))
    return hdr + bytes((tid & 0xFF,)) + in_b


def is_placeholder_beaconkey(raw: str | bytes | bytearray | memoryview | None) -> bool:
    """Return True if ``raw`` is an all-zero or all-F placeholder Xiaomi BeaconKey."""
    if raw is None:
        return False
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return len(raw) in (12, 16) and _as_bytes(raw) in _PLACEHOLDER_BKEY_BYTES
    if isinstance(raw, str):
        return raw.strip().lower() in _PLACEHOLDER_BKEY_STRS
    return False


def expand_legacy_beaconkey(
    beaconkey: bytes | bytearray | memoryview,
    *,
    strict: bool = False,
) -> bytes:
    """Expand a 12-byte MiBeacon v2/v3 token into a 16-byte AES key."""
    bk = _as_bytes(beaconkey)
    if len(bk) == 12:
        return bk[:6] + LEGACY_MIBEACON_KEY_PAD + bk[6:12]
    if strict and len(bk) != 16:
        raise ValueError("bindkey must be 16 bytes (or a 12 byte legacy token)")
    return bk


def build_mibeacon_v4_nonce(
    mac_le: bytes | bytearray | memoryview,
    pdid: int,
    frame_cnt: int,
    ext0: int,
    ext1: int,
    ext2: int,
) -> bytes:
    """Build the 13-byte AES-CCM nonce for MiBeacon v4/v5."""
    return _ST_NONCE_MB_V4.pack(_as_bytes(mac_le), pdid & 0xFFFF, frame_cnt & 0xFF, ext0 & 0xFF, ext1 & 0xFF, ext2 & 0xFF)


def build_mibeacon_v2_nonce(
    frame_ctrl: int,
    pdid: int,
    frame_cnt: int,
    ext0: int,
    ext1: int,
    ext2: int,
    mac_le: bytes | bytearray | memoryview,
) -> bytes:
    """Build the 13-byte AES-CCM CTR nonce for legacy MiBeacon v2/v3."""
    return _ST_NONCE_MB_V2.pack(
        frame_ctrl & 0xFFFF,
        pdid & 0xFFFF,
        frame_cnt & 0xFF,
        ext0 & 0xFF,
        ext1 & 0xFF,
        ext2 & 0xFF,
        _as_bytes(mac_le)[:5],
    )


def parse_mibeacon_objects(
    plaintext: bytes | bytearray | memoryview,
    *,
    stop_on_zero_len: bool = True,
) -> list[tuple[int, bytes]]:
    """Decode TLV objects ``[eid:u16le][len:u8][data:len]`` from decrypted MiBeacon plaintext."""
    pt = _as_bytes(plaintext)
    out: list[tuple[int, bytes]] = []
    pos = 0
    n = len(pt)
    unpack_tlv = _ST_TLV_LE.unpack_from
    while pos + 3 <= n:
        eid, elen = unpack_tlv(pt, pos)
        pos += 3
        end = pos + elen
        if (stop_on_zero_len and elen == 0) or end > n:
            break
        out.append((eid, pt[pos:end]))
        pos = end
    return out


__all__ = [
    "LEGACY_MIBEACON_KEY_PAD",
    "MESH_GROUP_ADDR_MAX",
    "MESH_GROUP_ADDR_MIN",
    "MIOT_TYPE_BOOL",
    "MIOT_TYPE_FLOAT",
    "MIOT_TYPE_NUMBER",
    "MIOT_TYPE_STRING",
    "OP_LIGHT_HSL_SET",
    "OP_LIGHT_HSL_SET_UNACK",
    "OP_MIOT_ACTION",
    "OP_MIOT_ACTION_ACK",
    "OP_MIOT_EVENT",
    "OP_MIOT_EVENT_IND",
    "OP_MIOT_GET",
    "OP_MIOT_INDICATION",
    "OP_MIOT_INDICATION_ACK",
    "OP_MIOT_SET",
    "OP_MIOT_SET_UNACK",
    "OP_MIOT_STATUS",
    "XIAOMI_COMPANY_ID",
    "XIAOMI_COMPANY_LE",
    "aes_cmac",
    "aes_ecb",
    "build_mibeacon_v2_nonce",
    "build_mibeacon_v4_nonce",
    "decode_miot_value",
    "derive_beacon_key",
    "derive_identity_key",
    "encode_hsl_set",
    "encode_miot_action",
    "encode_miot_get_property",
    "encode_miot_set_property",
    "encode_miot_typed_value",
    "encode_miot_value",
    "expand_legacy_beaconkey",
    "has_crypto",
    "hsl16_to_rgb",
    "hsl16_to_rgb24",
    "is_group_address",
    "is_placeholder_beaconkey",
    "k1",
    "k2",
    "k3",
    "k4",
    "mesh_values_match",
    "parse_mesh_address",
    "parse_mibeacon_objects",
    "rgb24_to_hsl16",
    "rgb_to_hsl16",
    "s1",
    "sar_encode",
    "verify_secure_network_beacon",
]
