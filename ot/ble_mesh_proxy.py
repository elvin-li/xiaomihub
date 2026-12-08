"""Experimental SIG BLE Mesh 1.0 / Xiaomi Mesh 2.0 GATT Proxy (0x1828) engine.

Implements standard Bluetooth SIG Mesh Profile v1.0.1 cryptography, GATT Proxy
framing (Section 3.5, 3.8, 6.3, 6.5), dynamic `did <-> unicast_address` device
mapping, per-product `_sync.ble_mesh_format_rules` spec tables, and full
bidirectional SIG Mesh + Xiaomi `0x038F` MIoT-Spec encoding/decoding:

  - Key derivation: `s1`, `k1`, `k2`, `k3` (Network ID), `k4` (AID).
  - Proxy advertisement verification: verifies `0x1828` service data Network ID
    against `k3(NetKey)` so the scanner NEVER connects to a neighbor's node.
  - GATT Proxy SAR framing & reassembly (`0x2ADD` Data In / `0x2ADE` Data Out).
  - Network PDU & Proxy Configuration AES-CCM + Privacy obfuscation.
  - Unsegmented & segmented Lower Transport Access PDU encryption/decryption.
  - SIG Mesh lighting/switch models: Generic OnOff (`0x8201`..`0x8204`),
    Generic Level (`0x8205`..`0x8208`), Light Lightness (`0x824B`..`0x824E`),
    Light CTL (`0x825D`..`0x8260`), Light CTL Temperature (`0x8261`..`0x8266`).
  - Xiaomi `0x038F` Vendor Model MIoT-Spec (`0xC1`/`0xC3`/`0xC4`/`0xC5`/`0xC6`/
    `0xC8`/`0xCA`/`0xCB`) with typed wire encoding (`bool`, `uint8`..`int32`,
    `float`, `string`, `hex`).

Security & privacy invariants:
  - Disabled by default (`mesh_enabled: false`); keys and Mesh device records
    are ONLY fetched when explicitly enabled via `:18088/identity`.
  - `NetKey`, `AppKey`, `EncryptionKey`, `PrivacyKey`, and Mesh device tables
    live in RAM ONLY, are never persisted to disk, never sent to the scanner
    process (only the public 8-byte `k3(NetKey)` Network ID is shared), and are
    cleared immediately when disabled.
"""
from __future__ import annotations

import hmac
import math
import re
import struct
import sys
from dataclasses import dataclass, field

_DC_SLOTS = {"slots": True} if sys.version_info >= (3, 10) else {}
_MAX_DEV_PROPS = 128

PROXY_MSG_NETWORK = 0x00
PROXY_MSG_BEACON = 0x01
PROXY_MSG_CONFIG = 0x02

PROXY_CFG_SET_FILTER_TYPE = 0x00
PROXY_CFG_FILTER_STATUS = 0x03
PROXY_FILTER_BLACKLIST = 0x01

# Xiaomi Vendor Model (Company ID 0x038F -> LE bytes 0x8F 0x03)
XIAOMI_COMPANY_LE = b"\x8f\x03"
OP_MIOT_GET = b"\xc1\x8f\x03"
OP_MIOT_SET = b"\xc3\x8f\x03"
OP_MIOT_SET_UNACK = b"\xc4\x8f\x03"
OP_MIOT_STATUS = b"\xc5\x8f\x03"
OP_MIOT_ACTION_ACK = b"\xc6\x8f\x03"
OP_MIOT_EVENT = b"\xc8\x8f\x03"
OP_MIOT_ACTION = b"\xca\x8f\x03"
OP_MIOT_EVENT_IND = b"\xcb\x8f\x03"
OP_MIOT_INDICATION = b"\xce\x8f\x03"
OP_MIOT_INDICATION_ACK = b"\xcf\x8f\x03"

# Vendor Model miot_payload_t type field (vendor_mesh_state_t.type)
MIOT_TYPE_NUMBER = 0
MIOT_TYPE_BOOL = 1
MIOT_TYPE_FLOAT = 2
MIOT_TYPE_STRING = 3

# Standard SIG Mesh 2-byte big-endian opcodes (Mesh 1.0 & Mesh 2.0)
OP_GEN_ONOFF_GET = b"\x82\x01"
OP_GEN_ONOFF_SET = b"\x82\x02"
OP_GEN_ONOFF_SET_UNACK = b"\x82\x03"
OP_GEN_ONOFF_STATUS = b"\x82\x04"

OP_GEN_LEVEL_GET = b"\x82\x05"
OP_GEN_LEVEL_SET = b"\x82\x06"
OP_GEN_LEVEL_SET_UNACK = b"\x82\x07"
OP_GEN_LEVEL_STATUS = b"\x82\x08"

OP_LIGHTNESS_GET = b"\x82\x4b"
OP_LIGHTNESS_SET = b"\x82\x4c"
OP_LIGHTNESS_SET_UNACK = b"\x82\x4d"
OP_LIGHTNESS_STATUS = b"\x82\x4e"

OP_CTL_GET = b"\x82\x5d"
OP_CTL_SET = b"\x82\x5e"
OP_CTL_SET_UNACK = b"\x82\x5f"
OP_CTL_STATUS = b"\x82\x60"

OP_CTL_TEMP_GET = b"\x82\x61"
OP_CTL_TEMP_SET = b"\x82\x64"
OP_CTL_TEMP_SET_UNACK = b"\x82\x65"
OP_CTL_TEMP_STATUS = b"\x82\x66"

_MAX_SAR_BYTES = 1024
_MAX_SEG_SESSIONS = 32
_MAX_MESH_DEVS = 256
_MAX_MESH_PRODS = 64
_MAX_RULES_PER_PROD = 256
_MAX_UNPROV_DEVS = 64
_UNPROV_TTL_S = 120.0
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")


_CRYPTO_CACHE: tuple | None = None
_CRYPTO_CHECKED = False


def _crypto():
    global _CRYPTO_CACHE, _CRYPTO_CHECKED
    if not _CRYPTO_CHECKED:
        _CRYPTO_CHECKED = True
        try:
            from cryptography.hazmat.primitives import cmac  # type: ignore[import-not-found]
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # type: ignore[import-not-found]
            from cryptography.hazmat.primitives.ciphers.aead import AESCCM  # type: ignore[import-not-found]

            _CRYPTO_CACHE = (cmac, Cipher, algorithms, modes, AESCCM)
        except Exception:  # noqa: BLE001
            _CRYPTO_CACHE = None
    return _CRYPTO_CACHE


def has_crypto() -> bool:
    return _crypto() is not None


def aes_cmac(key: bytes, msg: bytes) -> bytes:
    mod = _crypto()
    if mod is None:
        raise RuntimeError("cryptography unavailable")
    cmac_mod, _cipher, algorithms, _modes, _aesccm = mod
    c = cmac_mod.CMAC(algorithms.AES(key))
    c.update(msg)
    return c.finalize()


def aes_ecb(key: bytes, block16: bytes, *, cipher_obj=None, encryptor_obj=None) -> bytes:
    if encryptor_obj is not None and len(block16) == 16:
        return encryptor_obj.update(block16)
    if cipher_obj is None:
        mod = _crypto()
        if mod is None:
            raise RuntimeError("cryptography unavailable")
        _cmac, cipher_cls, algorithms, modes, _aesccm = mod
        cipher_obj = cipher_cls(algorithms.AES(key), modes.ECB())
    enc = cipher_obj.encryptor()
    return enc.update(block16) + enc.finalize()


def s1(m: bytes) -> bytes:
    return aes_cmac(b"\x00" * 16, m)


def k1(n: bytes, salt: bytes, p: bytes) -> bytes:
    t = aes_cmac(salt, n)
    return aes_cmac(t, p)


def k2(n: bytes, p: bytes = b"\x00") -> tuple[int, bytes, bytes]:
    """Derive `(NID, EncryptionKey, PrivacyKey)` from 16-byte `NetKey`."""
    salt = s1(b"smk2")
    t = aes_cmac(salt, n)
    t1 = aes_cmac(t, p + b"\x01")
    t2 = aes_cmac(t, t1 + p + b"\x02")
    t3 = aes_cmac(t, t2 + p + b"\x03")
    return t1[15] & 0x7F, t2, t3


def k3(n: bytes) -> bytes:
    """Derive 8-byte `NetworkID` from 16-byte `NetKey`."""
    salt = s1(b"smk3")
    t = aes_cmac(salt, n)
    return aes_cmac(t, b"id64\x01")[-8:]


def k4(n: bytes) -> int:
    """Derive 6-bit `AID` from 16-byte `AppKey`."""
    salt = s1(b"smk4")
    t = aes_cmac(salt, n)
    return aes_cmac(t, b"id6\x01")[15] & 0x3F


def match_proxy_service_data(service_data: bytes, network_id: bytes) -> bool:
    """Return True if `0x1828` GATT Proxy advertisement carries matching `NetworkID`."""
    if not service_data or len(network_id) != 8:
        return False
    if service_data[0] == 0x00 and len(service_data) >= 9:
        return service_data[1:9] == network_id
    return False


def sar_encode(msg_type: int, payload: bytes, mtu: int = 23) -> list[bytes]:
    """Encode a Proxy PDU into one or more GATT Proxy SAR chunks (Section 6.3.1)."""
    max_chunk = max(4, mtu - 3)
    body_max = max_chunk - 1
    mtype = msg_type & 0x3F
    if len(payload) <= body_max:
        return [bytes([(0b00 << 6) | mtype]) + payload]
    chunks: list[bytes] = []
    pos = 0
    total = len(payload)
    while pos < total:
        end = min(total, pos + body_max)
        if pos == 0:
            sar = 0b01
        elif end >= total:
            sar = 0b11
        else:
            sar = 0b10
        chunks.append(bytes([(sar << 6) | mtype]) + payload[pos:end])
        pos = end
    return chunks


_ST_BEACON_IV = struct.Struct(">I")
_ST_U16_BE = struct.Struct(">H")


class ProxySarAssembler:
    """Reassemble incoming `0x2ADE` GATT Proxy SAR notifications."""

    __slots__ = ("_msg_type", "_buf")

    def __init__(self) -> None:
        self._msg_type: int | None = None
        self._buf = bytearray()

    def reset(self) -> None:
        self._msg_type = None
        self._buf.clear()

    def feed(self, chunk: bytes) -> tuple[int, bytes] | None:
        if not chunk:
            return None
        sar = (chunk[0] >> 6) & 0x03
        mtype = chunk[0] & 0x3F
        body = chunk[1:]
        if sar == 0b00:
            self.reset()
            return mtype, body
        if sar == 0b01:
            self._msg_type = mtype
            self._buf.clear()
            self._buf.extend(body)
            return None
        if self._msg_type != mtype:
            self.reset()
            return None
        if len(self._buf) + len(body) > _MAX_SAR_BYTES:
            self.reset()
            return None
        self._buf.extend(body)
        if sar == 0b11:
            out = (mtype, bytes(self._buf))
            self.reset()
            return out
        return None


def _pack_u24(val: int) -> bytes:
    return bytes([(val >> 16) & 0xFF, (val >> 8) & 0xFF, val & 0xFF])


def _unpack_u24(raw: bytes) -> int:
    return (raw[0] << 16) | (raw[1] << 8) | raw[2]


def encrypt_network_pdu(
    *,
    nid: int,
    enc_key: bytes,
    priv_key: bytes,
    iv_index: int,
    ctl: bool,
    ttl: int,
    seq: int,
    src: int,
    dst: int,
    transport_pdu: bytes,
    is_proxy_config: bool = False,
    aesccm_obj=None,
    ecb_cipher=None,
    ecb_encryptor=None,
) -> bytes:
    """Encrypt & obfuscate a SIG Mesh Network PDU or Proxy Configuration PDU."""
    ctl_ttl = ((1 if ctl else 0) << 7) | (ttl & 0x7F)
    seq_b = _pack_u24(seq & 0xFFFFFF)
    src_b = struct.pack(">H", src & 0xFFFF)
    dst_b = struct.pack(">H", dst & 0xFFFF)
    iv_b = struct.pack(">I", iv_index & 0xFFFFFFFF)

    if is_proxy_config:
        nonce = b"\x03\x00" + seq_b + src_b + b"\x00\x00" + iv_b
        tag_len = 8
    else:
        nonce = bytes([0x00, ctl_ttl]) + seq_b + src_b + b"\x00\x00" + iv_b
        tag_len = 8 if ctl else 4

    if aesccm_obj is None:
        mod = _crypto()
        if mod is None:
            raise RuntimeError("cryptography unavailable")
        aesccm_obj = mod[4](enc_key, tag_length=tag_len)
    enc_payload = aesccm_obj.encrypt(nonce, dst_b + transport_pdu, b"")
    priv_rand = enc_payload[:7].ljust(7, b"\x00")
    pec = aes_ecb(
        priv_key,
        b"\x00\x00\x00\x00\x00" + iv_b + priv_rand,
        cipher_obj=ecb_cipher,
        encryptor_obj=ecb_encryptor,
    )
    hdr6 = bytes([ctl_ttl]) + seq_b + src_b
    obf6 = bytes((
        hdr6[0] ^ pec[0],
        hdr6[1] ^ pec[1],
        hdr6[2] ^ pec[2],
        hdr6[3] ^ pec[3],
        hdr6[4] ^ pec[4],
        hdr6[5] ^ pec[5],
    ))
    ivi_nid = ((iv_index & 1) << 7) | (nid & 0x7F)
    return bytes([ivi_nid]) + obf6 + enc_payload


@dataclass(frozen=True, **_DC_SLOTS)
class DecryptedNetworkPdu:
    iv_index: int
    nid: int
    ctl: bool
    ttl: int
    seq: int
    src: int
    dst: int
    transport_pdu: bytes


def decrypt_network_pdu(
    pdu: bytes,
    *,
    nid: int,
    enc_key: bytes,
    priv_key: bytes,
    iv_index: int,
    is_proxy_config: bool = False,
    skip_ctl: bool = False,
    aesccm_obj=None,
    ecb_cipher=None,
    ecb_encryptor=None,
) -> DecryptedNetworkPdu | None:
    """De-obfuscate & decrypt a SIG Mesh Network or Proxy Configuration PDU."""
    if len(pdu) < 14:
        return None
    ivi = (pdu[0] >> 7) & 0x01
    pdu_nid = pdu[0] & 0x7F
    if pdu_nid != (nid & 0x7F):
        return None

    eff_iv = iv_index if (iv_index & 1) == ivi else max(0, iv_index - 1)
    iv_b = struct.pack(">I", eff_iv & 0xFFFFFFFF)
    obf6 = pdu[1:7]
    enc_payload = pdu[7:]
    if len(enc_payload) < 7:
        return None
    if aesccm_obj is None or (ecb_cipher is None and ecb_encryptor is None):
        mod = _crypto()
        if mod is None:
            return None
        aesccm = mod[4]
    else:
        aesccm = None
    pec = aes_ecb(
        priv_key,
        b"\x00\x00\x00\x00\x00" + iv_b + enc_payload[:7],
        cipher_obj=ecb_cipher,
        encryptor_obj=ecb_encryptor,
    )
    hdr6 = bytes((
        obf6[0] ^ pec[0],
        obf6[1] ^ pec[1],
        obf6[2] ^ pec[2],
        obf6[3] ^ pec[3],
        obf6[4] ^ pec[4],
        obf6[5] ^ pec[5],
    ))
    ctl_ttl = hdr6[0]
    ctl = bool(ctl_ttl & 0x80)
    if skip_ctl and ctl and not is_proxy_config:
        return None
    ttl = ctl_ttl & 0x7F
    seq_b = hdr6[1:4]
    src_b = hdr6[4:6]
    seq = _unpack_u24(seq_b)
    src = struct.unpack(">H", src_b)[0]

    if is_proxy_config:
        nonce = b"\x03\x00" + seq_b + src_b + b"\x00\x00" + iv_b
        tag_len = 8
    else:
        nonce = bytes([0x00, ctl_ttl]) + seq_b + src_b + b"\x00\x00" + iv_b
        tag_len = 8 if ctl else 4
    if len(enc_payload) < 2 + tag_len:
        return None
    try:
        ccm = aesccm_obj
        if ccm is None or getattr(ccm, "_tag_length", tag_len) != tag_len:
            if aesccm is None:
                mod = _crypto()
                if mod is None:
                    return None
                aesccm = mod[4]
            ccm = aesccm(enc_key, tag_length=tag_len)
        plain = ccm.decrypt(nonce, enc_payload, b"")
    except Exception:  # noqa: BLE001
        return None
    dst = struct.unpack(">H", plain[:2])[0]
    return DecryptedNetworkPdu(
        iv_index=eff_iv,
        nid=pdu_nid,
        ctl=ctl,
        ttl=ttl,
        seq=seq,
        src=src,
        dst=dst,
        transport_pdu=plain[2:],
    )


def encrypt_access_payload(
    *,
    app_key: bytes,
    iv_index: int,
    seq: int,
    src: int,
    dst: int,
    access_payload: bytes,
    aszmic: int = 0,
    aesccm_obj=None,
) -> bytes:
    """Encrypt Upper Transport Access payload with `AppKey` (Section 3.8.5.2)."""
    if aesccm_obj is None:
        mod = _crypto()
        if mod is None:
            raise RuntimeError("cryptography unavailable")
        aesccm_obj = mod[4](app_key, tag_length=8 if aszmic else 4)
    nonce = (
        bytes([0x01, (aszmic & 1) << 7])
        + _pack_u24(seq & 0xFFFFFF)
        + struct.pack(">HHI", src & 0xFFFF, dst & 0xFFFF, iv_index & 0xFFFFFFFF)
    )
    return aesccm_obj.encrypt(nonce, access_payload, b"")


def decrypt_access_payload(
    *,
    app_key: bytes,
    iv_index: int,
    seq: int,
    src: int,
    dst: int,
    enc_access: bytes,
    aszmic: int = 0,
    aesccm_obj=None,
) -> bytes | None:
    """Decrypt Upper Transport Access payload with `AppKey`."""
    tag_len = 8 if aszmic else 4
    if len(enc_access) < tag_len + 1:
        return None
    if aesccm_obj is None:
        mod = _crypto()
        if mod is None:
            return None
        aesccm_obj = mod[4](app_key, tag_length=tag_len)
    nonce = (
        bytes([0x01, (aszmic & 1) << 7])
        + _pack_u24(seq & 0xFFFFFF)
        + struct.pack(">HHI", src & 0xFFFF, dst & 0xFFFF, iv_index & 0xFFFFFFFF)
    )
    try:
        return aesccm_obj.decrypt(nonce, enc_access, b"")
    except Exception:  # noqa: BLE001
        return None


@dataclass(frozen=True, **_DC_SLOTS)
class MeshSpecRule:
    """One per-product MIoT-Spec <-> Mesh opcode rule from `_sync.ble_mesh_format_rules`."""

    siid: int
    piid: int
    fmt: str  # bool, uint8, int8, uint16, int16, uint32, int32, float, string, hex
    intvl: int = 86400
    delta: int = 1
    index: int = 0  # element index offset from pri_address
    notify: str = "C5"  # uppercase hex: 8204, 824E, 8260, 8266, 8208, C5


@dataclass(**_DC_SLOTS)
class MeshDevice:
    """In-memory Mesh 1.0/2.0 child device mapping (`did <-> pri_address`)."""

    did: str
    mac: str
    pdid: int
    pri_address: int
    ele_num: int = 1
    mesh_type: int = 0  # 0 = Mesh 1.0, 1 = Mesh 2.0
    last_rssi: int = -75
    last_seen: float = 0.0
    last_keepalive: float = 0.0
    last_values: dict[tuple[int, int], object] = field(default_factory=dict)


@dataclass(**_DC_SLOTS)
class UnprovMeshDevice:
    """In-memory passively discovered unprovisioned `0xFE95` Mesh device."""

    mac: str
    pdid: int
    rssi: int
    pb_type: int = 0  # 1 = PSK ADV, 2 = Secure GATT 0xFE95
    mesh_ver: int = 0
    last_seen: float = 0.0

    @property
    def uuid_did(self) -> str:
        """Official Xiaomi unprovisioned UUID format `038f<pdid:04x>000000000000<mac>`."""
        clean_mac = self.mac.replace(":", "").lower()
        return f"038f{self.pdid & 0xFFFF:04x}000000000000{clean_mac}"


def encode_miot_value(fmt: str, value: object) -> bytes | None:
    """Encode a Python/JSON MIoT-Spec property value to Xiaomi little-endian wire bytes."""
    f = (fmt or "").strip().lower()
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
        if f == "uint8":
            return struct.pack("<B", max(0, min(255, int(value))))  # type: ignore[arg-type]
        if f == "int8":
            return struct.pack("<b", max(-128, min(127, int(value))))  # type: ignore[arg-type]
        if f == "uint16":
            return struct.pack("<H", max(0, min(65535, int(value))))  # type: ignore[arg-type]
        if f == "int16":
            return struct.pack("<h", max(-32768, min(32767, int(value))))  # type: ignore[arg-type]
        if f == "uint32":
            return struct.pack("<I", max(0, min(0xFFFFFFFF, int(value))))  # type: ignore[arg-type]
        if f == "int32":
            return struct.pack("<i", max(-0x80000000, min(0x7FFFFFFF, int(value))))  # type: ignore[arg-type]
        if f == "float":
            fv = float(value)  # type: ignore[arg-type]
            if not math.isfinite(fv):
                return None
            return struct.pack("<f", fv)
        if f == "string":
            return str(value).encode("utf-8")[:64]
        if f == "hex":
            return bytes.fromhex(str(value).strip())[:64]
    except (TypeError, ValueError, OverflowError, struct.error):
        return None
    return None


def encode_miot_typed_value(fmt: str, value: object) -> tuple[bytes, int] | None:
    """Encode a MIoT-Spec property value as `(4B+ LE wire bytes, miot_type)` for `miot_payload_t`."""
    f = (fmt or "").strip().lower()
    if not f:
        if isinstance(value, bool):
            f = "bool"
        elif isinstance(value, int):
            f = "int32" if value < 0 else "uint32"
        elif isinstance(value, float):
            f = "float"
        elif isinstance(value, str):
            f = "string"
    try:
        if f == "bool":
            return (b"\x01\x00\x00\x00" if bool(value) else b"\x00\x00\x00\x00"), MIOT_TYPE_BOOL
        if f == "uint8":
            return struct.pack("<I", max(0, min(255, int(value)))), MIOT_TYPE_NUMBER  # type: ignore[arg-type]
        if f == "int8":
            return struct.pack("<i", max(-128, min(127, int(value)))), MIOT_TYPE_NUMBER  # type: ignore[arg-type]
        if f == "uint16":
            return struct.pack("<I", max(0, min(65535, int(value)))), MIOT_TYPE_NUMBER  # type: ignore[arg-type]
        if f == "int16":
            return struct.pack("<i", max(-32768, min(32767, int(value)))), MIOT_TYPE_NUMBER  # type: ignore[arg-type]
        if f == "uint32":
            return struct.pack("<I", max(0, min(0xFFFFFFFF, int(value)))), MIOT_TYPE_NUMBER  # type: ignore[arg-type]
        if f == "int32":
            return struct.pack("<i", max(-0x80000000, min(0x7FFFFFFF, int(value)))), MIOT_TYPE_NUMBER  # type: ignore[arg-type]
        if f == "float":
            fv = float(value)  # type: ignore[arg-type]
            if not math.isfinite(fv):
                return None
            return struct.pack("<f", fv), MIOT_TYPE_FLOAT
        if f == "string":
            raw = str(value).encode("utf-8")[:64]
            return (raw.ljust(4, b"\x00") if len(raw) < 4 else raw), MIOT_TYPE_STRING
        if f == "hex":
            raw = bytes.fromhex(str(value).strip())[:64]
            return (raw.ljust(4, b"\x00") if len(raw) < 4 else raw), MIOT_TYPE_STRING
    except (TypeError, ValueError, OverflowError, struct.error):
        return None
    return None


def decode_miot_value(fmt: str, raw: bytes) -> object | None:
    """Decode little-endian Xiaomi MIoT wire bytes into a typed JSON value."""
    f = (fmt or "").strip().lower()
    if not raw:
        return None
    try:
        if f == "bool":
            return bool(raw[0] != 0)
        if f == "uint8" and len(raw) >= 1:
            return struct.unpack_from("<B", raw, 0)[0]
        if f == "int8" and len(raw) >= 1:
            return struct.unpack_from("<b", raw, 0)[0]
        if f == "uint16" and len(raw) >= 2:
            return struct.unpack_from("<H", raw, 0)[0]
        if f == "int16" and len(raw) >= 2:
            return struct.unpack_from("<h", raw, 0)[0]
        if f == "uint32" and len(raw) >= 4:
            return struct.unpack_from("<I", raw, 0)[0]
        if f == "int32" and len(raw) >= 4:
            return struct.unpack_from("<i", raw, 0)[0]
        if f == "float" and len(raw) >= 4:
            fv = struct.unpack_from("<f", raw, 0)[0]
            return round(fv, 4) if math.isfinite(fv) else None
        if f == "string":
            return raw.decode("utf-8", errors="replace").rstrip("\x00")
        if f == "hex":
            return raw.hex()
    except struct.error:
        return None
    # Generic fallback when format rule is absent
    if len(raw) == 1:
        return raw[0]
    if len(raw) == 2:
        return struct.unpack("<H", raw)[0]
    if len(raw) == 4:
        return struct.unpack("<I", raw)[0]
    return raw.hex()


def _pct_to_lightness(val: int, fmt: str) -> int:
    if fmt in ("uint8", ""):
        pct = max(0, min(100, val))
        return 0 if pct == 0 else max(1, min(65535, int(round(pct * 65535 / 100))))
    return max(0, min(65535, val))


def _lightness_to_spec(raw_u16: int, fmt: str) -> int:
    if fmt in ("uint8", ""):
        return 0 if raw_u16 == 0 else max(1, min(100, int(round(raw_u16 * 100 / 65535))))
    return raw_u16


def encode_miot_get_property(siid: int, piid: int) -> bytes:
    return OP_MIOT_GET + bytes([siid & 0xFF, piid & 0xFF])


def encode_miot_set_property(
    siid: int,
    piid: int,
    value: bytes,
    *,
    ack: bool = True,
    tid: int | None = None,
    miot_type: int = MIOT_TYPE_NUMBER,
) -> bytes:
    """Encode Xiaomi `0x038F` Vendor Model `set_property` (`[siid, piid, value[4], tid, type]`)."""
    op = OP_MIOT_SET if ack else OP_MIOT_SET_UNACK
    val4 = value.ljust(4, b"\x00") if len(value) < 4 else value
    if tid is None and len(val4) == 4:
        return op + bytes([siid & 0xFF, piid & 0xFF]) + val4
    t = 0 if tid is None else (tid & 0xFF)
    return op + bytes([siid & 0xFF, piid & 0xFF]) + val4 + bytes([t, miot_type & 0x03])


def encode_miot_action(siid: int, aiid: int, tid: int, in_bytes: bytes = b"") -> bytes:
    """Encode Xiaomi `0x038F` Vendor Model `action` (`[siid, aiid, tid, ...]`)."""
    return OP_MIOT_ACTION + bytes([siid & 0xFF, aiid & 0xFF, tid & 0xFF]) + in_bytes


def encode_property_get(rule: MeshSpecRule | None, siid: int, piid: int) -> bytes:
    """Encode a SIG Mesh or Xiaomi `0x038F` Get PDU for `(siid, piid)`."""
    notify = rule.notify.upper() if rule is not None else "C5"
    if notify == "8204":
        return OP_GEN_ONOFF_GET
    if notify == "8208":
        return OP_GEN_LEVEL_GET
    if notify == "824E":
        return OP_LIGHTNESS_GET
    if notify == "8260":
        return OP_CTL_GET
    if notify == "8266":
        return OP_CTL_TEMP_GET
    return encode_miot_get_property(siid, piid)


def encode_property_set(
    rule: MeshSpecRule | None,
    siid: int,
    piid: int,
    value: object,
    tid: int,
    *,
    ack: bool = True,
) -> bytes | None:
    """Encode a SIG Mesh or Xiaomi `0x038F` Set PDU for `(siid, piid, value)`."""
    notify = rule.notify.upper() if rule is not None else "C5"
    fmt = rule.fmt if rule is not None else ""
    t = tid & 0xFF
    try:
        if notify == "8204":
            op = OP_GEN_ONOFF_SET if ack else OP_GEN_ONOFF_SET_UNACK
            return op + bytes([1 if bool(value) else 0, t])
        if notify == "8208":
            op = OP_GEN_LEVEL_SET if ack else OP_GEN_LEVEL_SET_UNACK
            lvl = max(-32768, min(32767, int(value)))  # type: ignore[arg-type]
            return op + struct.pack("<hB", lvl, t)
        if notify == "824E":
            op = OP_LIGHTNESS_SET if ack else OP_LIGHTNESS_SET_UNACK
            u16 = _pct_to_lightness(int(value), fmt)  # type: ignore[arg-type]
            return op + struct.pack("<HB", u16, t)
        if notify == "8266":
            op = OP_CTL_TEMP_SET if ack else OP_CTL_TEMP_SET_UNACK
            kelvin = max(800, min(20000, int(value)))  # type: ignore[arg-type]
            return op + struct.pack("<HhB", kelvin, 0, t)
        if notify == "8260":
            op = OP_CTL_SET if ack else OP_CTL_SET_UNACK
            kelvin = max(800, min(20000, int(value)))  # type: ignore[arg-type]
            return op + struct.pack("<HHhB", 0xFFFF, kelvin, 0, t)
    except (TypeError, ValueError, OverflowError, struct.error):
        return None

    encoded = encode_miot_typed_value(fmt, value)
    if encoded is None:
        return None
    val_bytes, miot_type = encoded
    return encode_miot_set_property(siid, piid, val_bytes, ack=ack, tid=t, miot_type=miot_type)


def decode_access_message(src: int, dst: int, access: bytes) -> dict | None:
    """Decode Xiaomi `0x038F` MIoT Spec or standard SIG Mesh status messages."""
    if not access:
        return None
    b0 = access[0]
    # 3-byte vendor opcode: bits 7..6 == 0b11
    if (b0 & 0xC0) == 0xC0 and len(access) >= 3:
        op3 = access[:3]
        params = access[3:]
        if op3[1:3] == XIAOMI_COMPANY_LE:
            if op3 in (OP_MIOT_STATUS, OP_MIOT_INDICATION) and len(params) >= 2:
                if len(params) == 8 and params[7] in (MIOT_TYPE_NUMBER, MIOT_TYPE_BOOL, MIOT_TYPE_FLOAT):
                    raw_val = params[2:6]
                    extra_fields: dict[str, object] = {"tid": params[6], "miot_type": params[7]}
                else:
                    raw_val = params[2:]
                    extra_fields = {}
                out_msg: dict[str, object] = {
                    "kind": "miot_status",
                    "notify": "C5",
                    "src": src,
                    "dst": dst,
                    "siid": params[0],
                    "piid": params[1],
                    "data_hex": raw_val.hex(),
                }
                if extra_fields:
                    out_msg.update(extra_fields)
                if op3 == OP_MIOT_INDICATION:
                    out_msg["indication"] = True
                    out_msg["_raw_params"] = bytes(params[:8])
                return out_msg
            if op3 in (OP_MIOT_EVENT, OP_MIOT_EVENT_IND) and len(params) >= 2:
                return {
                    "kind": "miot_event",
                    "notify": f"{op3[0]:02X}",
                    "src": src,
                    "dst": dst,
                    "siid": params[0],
                    "eiid": params[1],
                    "data_hex": params[2:].hex(),
                }
            if op3 == OP_MIOT_ACTION_ACK and len(params) >= 2:
                return {
                    "kind": "miot_action_ack",
                    "notify": "C6",
                    "src": src,
                    "dst": dst,
                    "siid": params[0],
                    "aiid": params[1],
                    "data_hex": params[2:].hex(),
                }
            return {
                "kind": "miot_vendor",
                "src": src,
                "dst": dst,
                "opcode": op3.hex(),
                "data_hex": params.hex(),
            }
    # 2-byte SIG opcode: bits 7..6 == 0b10
    if (b0 & 0xC0) == 0x80 and len(access) >= 2:
        op2 = access[:2]
        params = access[2:]
        if op2 == OP_GEN_ONOFF_STATUS and len(params) >= 1:
            return {
                "kind": "gen_onoff_status",
                "notify": "8204",
                "src": src,
                "dst": dst,
                "present_onoff": int(params[0] != 0),
            }
        if op2 == OP_GEN_LEVEL_STATUS and len(params) >= 2:
            return {
                "kind": "gen_level_status",
                "notify": "8208",
                "src": src,
                "dst": dst,
                "present_level": struct.unpack_from("<h", params, 0)[0],
            }
        if op2 == OP_LIGHTNESS_STATUS and len(params) >= 2:
            return {
                "kind": "lightness_status",
                "notify": "824E",
                "src": src,
                "dst": dst,
                "present_lightness": struct.unpack_from("<H", params, 0)[0],
            }
        if op2 == OP_CTL_STATUS and len(params) >= 4:
            lightness, temp = struct.unpack_from("<HH", params, 0)
            return {
                "kind": "ctl_status",
                "notify": "8260",
                "src": src,
                "dst": dst,
                "present_lightness": lightness,
                "present_temperature": temp,
            }
        if op2 == OP_CTL_TEMP_STATUS and len(params) >= 2:
            return {
                "kind": "ctl_temp_status",
                "notify": "8266",
                "src": src,
                "dst": dst,
                "present_temperature": struct.unpack_from("<H", params, 0)[0],
            }
        return {
            "kind": "sig_2b",
            "src": src,
            "dst": dst,
            "opcode": op2.hex(),
            "data_hex": params.hex(),
        }
    return {
        "kind": "sig_1b",
        "src": src,
        "dst": dst,
        "opcode": f"{b0:02x}",
        "data_hex": access[1:].hex(),
    }


@dataclass(**_DC_SLOTS)
class _SegBuffer:
    src: int
    dst: int
    iv_index: int
    seq_auth: int
    aid: int
    szmic: int
    seg_n: int
    parts: dict[int, bytes] = field(default_factory=dict)


class BleMeshProxyState:
    """In-memory SIG BLE Mesh 1.0/2.0 GATT Proxy session, device table, and spec engine."""

    def __init__(self) -> None:
        self.clear()

    def clear(self) -> None:
        """Purge all Mesh keys, device mappings, and spec rules from RAM."""
        self.keys_ready: bool = False
        self.net_key: bytes = b""
        self.app_key: bytes = b""
        self.net_key_index: int = 0
        self.app_key_index: int = 0
        self.nid: int = 0
        self.enc_key: bytes = b""
        self.priv_key: bytes = b""
        self.beacon_key: bytes = b""
        self.network_id: bytes = b""
        self.aid: int = 0
        self.iv_index: int = 0
        self.uni_address: int = 0
        self.ctl_group_address: int = 0
        self.seq: int = 1
        self._tid: int = 1
        self.proxy_connected: bool = False
        self.proxy_count: int = 0
        self.proxy_rssi: int = 0
        self.rx_pdus: int = 0
        self.tx_pdus: int = 0
        self.events_sent: int = 0
        self.cmds_sent: int = 0
        self.last_error: str = ""
        self._sar = ProxySarAssembler()
        self._segs: dict[tuple[int, int], _SegBuffer] = {}
        # Device table: did <-> pri_address (elements indexed)
        self.devices_by_did: dict[str, MeshDevice] = {}
        self.devices_by_mac: dict[str, MeshDevice] = {}
        self.addr_to_dev: dict[int, tuple[MeshDevice, int]] = {}
        # Passively discovered unprovisioned Mesh devices (mac -> UnprovMeshDevice)
        self.unprov_devs: dict[str, UnprovMeshDevice] = {}
        # Product spec rules from _sync.ble_mesh_format_rules
        self.rules_by_pdid: dict[int, dict[tuple[int, int], MeshSpecRule]] = {}
        self.rules_by_notify: dict[tuple[int, int, str], MeshSpecRule] = {}
        self._ecb_cipher = None
        self._ecb_enc = None
        self._enc_ccm4 = None
        self._enc_ccm8 = None
        self._app_ccm4 = None
        self._app_ccm8 = None

    @staticmethod
    def record_last_value(dev: MeshDevice, siid: int, piid: int, val: object) -> None:
        key = (siid, piid)
        if key not in dev.last_values and len(dev.last_values) >= _MAX_DEV_PROPS:
            dev.last_values.pop(next(iter(dev.last_values)), None)
        dev.last_values[key] = val

    def _next_seq(self) -> int:
        val = self.seq & 0xFFFFFF
        self.seq = (val + 1) & 0xFFFFFF
        if self.seq == 0:
            self.seq = 1
        return val

    def next_tid(self) -> int:
        val = self._tid & 0xFF
        self._tid = (val + 1) & 0xFF
        if self._tid == 0:
            self._tid = 1
        return val

    def register_device(self, result: dict, *, now: float, rssi: int = -75) -> MeshDevice | None:
        """Index one Mesh device returned by `_sync.ble_mesh_query_dev`."""
        if not isinstance(result, dict):
            return None
        did = str(result.get("did") or "").strip()
        mac = str(result.get("mac") or "").strip().upper()
        pdid = result.get("pdid")
        pri = result.get("pri_address")
        if pri is None:
            pri = result.get("uni_address")
        ele_num = result.get("ele_num", 1)
        mesh_type = result.get("mesh_type", 0)
        if not did or not isinstance(pdid, int) or isinstance(pdid, bool):
            return None
        if not isinstance(pri, int) or isinstance(pri, bool) or not (1 <= pri <= 0x7FFF):
            return None
        n_ele = int(ele_num) if isinstance(ele_num, int) and 1 <= ele_num <= 16 else 1
        mtype = int(mesh_type) if isinstance(mesh_type, int) and not isinstance(mesh_type, bool) else 0
        norm_mac = mac if _MAC_RE.fullmatch(mac) else ""
        rval = int(rssi) if isinstance(rssi, int) and -127 <= rssi < 0 else -75

        prev = self.devices_by_did.get(did)
        if prev is not None:
            # Remove old element mappings if address changed
            if prev.pri_address != pri or prev.ele_num != n_ele:
                for off in range(prev.ele_num):
                    self.addr_to_dev.pop(prev.pri_address + off, None)
            if norm_mac and prev.mac and prev.mac != norm_mac:
                self.devices_by_mac.pop(prev.mac, None)
            prev.mac = norm_mac or prev.mac
            prev.pdid = pdid
            prev.pri_address = pri
            prev.ele_num = n_ele
            prev.mesh_type = mtype
            prev.last_rssi = rval
            prev.last_seen = now
            dev = prev
        else:
            if len(self.devices_by_did) >= _MAX_MESH_DEVS:
                oldest = min(self.devices_by_did, key=lambda k: self.devices_by_did[k].last_seen)
                old_dev = self.devices_by_did.pop(oldest, None)
                if old_dev is not None:
                    self.devices_by_mac.pop(old_dev.mac, None)
                    for off in range(old_dev.ele_num):
                        self.addr_to_dev.pop(old_dev.pri_address + off, None)
            dev = MeshDevice(
                did=did,
                mac=norm_mac,
                pdid=pdid,
                pri_address=pri,
                ele_num=n_ele,
                mesh_type=mtype,
                last_rssi=rval,
                last_seen=now,
            )
            self.devices_by_did[did] = dev

        if dev.mac:
            self.devices_by_mac[dev.mac] = dev
            self.unprov_devs.pop(dev.mac, None)
        for off in range(dev.ele_num):
            addr = dev.pri_address + off
            if addr <= 0x7FFF:
                self.addr_to_dev[addr] = (dev, off)
        return dev

    def remove_device(self, did: str) -> bool:
        """Remove a Mesh device by DID from all lookup indexes."""
        old = self.devices_by_did.pop(did, None)
        if old is None:
            return False
        if old.mac:
            self.devices_by_mac.pop(old.mac, None)
        for off in range(old.ele_num):
            self.addr_to_dev.pop(old.pri_address + off, None)
        return True

    def record_unprov(
        self,
        mac: str,
        pdid: int,
        rssi: int,
        *,
        pb_type: int = 0,
        mesh_ver: int = 0,
        now: float,
    ) -> UnprovMeshDevice | None:
        """Record a passively scanned unprovisioned `0xFE95` Mesh device."""
        norm = mac.strip().upper()
        if not _MAC_RE.fullmatch(norm) or not isinstance(pdid, int) or isinstance(pdid, bool):
            return None
        rval = int(rssi) if isinstance(rssi, int) and -127 <= rssi < 0 else -75
        prev = self.unprov_devs.get(norm)
        if prev is not None:
            prev.pdid = pdid
            prev.rssi = rval
            prev.pb_type = int(pb_type) & 0x03
            prev.mesh_ver = int(mesh_ver) & 0x0F
            prev.last_seen = now
            return prev
        if len(self.unprov_devs) >= _MAX_UNPROV_DEVS:
            self.prune_unprov(now)
            if len(self.unprov_devs) >= _MAX_UNPROV_DEVS:
                oldest = min(self.unprov_devs, key=lambda k: self.unprov_devs[k].last_seen)
                self.unprov_devs.pop(oldest, None)
        entry = UnprovMeshDevice(
            mac=norm,
            pdid=pdid,
            rssi=rval,
            pb_type=int(pb_type) & 0x03,
            mesh_ver=int(mesh_ver) & 0x0F,
            last_seen=now,
        )
        self.unprov_devs[norm] = entry
        return entry

    def prune_unprov(self, now: float, *, ttl_s: float = _UNPROV_TTL_S) -> None:
        cutoff = now - ttl_s
        for mac in [m for m, u in self.unprov_devs.items() if u.last_seen < cutoff]:
            self.unprov_devs.pop(mac, None)

    def list_unprov(
        self,
        *,
        now: float,
        rssi_min: int = -80,
        time_offset_s: int = 10,
        limit: int = 40,
        only_gatt_secure: bool = False,
    ) -> list[dict]:
        """Return fresh unprovisioned devices formatted for `miIO.miot_scan_device`."""
        self.prune_unprov(now)
        window = max(1, min(int(_UNPROV_TTL_S), int(time_offset_s)))
        cap = max(1, min(40, int(limit)))
        cutoff = now - window
        cands = [
            u
            for u in self.unprov_devs.values()
            if u.last_seen >= cutoff
            and u.rssi >= rssi_min
            and (not only_gatt_secure or u.pb_type in (0, 2))
        ]
        cands.sort(key=lambda u: u.rssi, reverse=True)
        return [
            {"did": u.uuid_did, "pdid": u.pdid, "mac": u.mac, "rssi": u.rssi}
            for u in cands[:cap]
        ]

    def load_format_rules(self, result: dict) -> tuple[int, int]:
        """Load per-product spec rules from `_sync.ble_mesh_format_rules`."""
        if not isinstance(result, dict):
            return 0, 0
        pdid = result.get("pdid")
        keys = result.get("key")
        rows = result.get("value")
        total = result.get("total", 0)
        if not isinstance(pdid, int) or not isinstance(keys, list) or not isinstance(rows, list):
            return 0, 0
        col = {str(k): idx for idx, k in enumerate(keys)}
        if not {"siid", "piid", "format"} <= set(col):
            return 0, 0
        if len(self.rules_by_pdid) >= _MAX_MESH_PRODS and pdid not in self.rules_by_pdid:
            first = next(iter(self.rules_by_pdid))
            self.rules_by_pdid.pop(first, None)
            self.rules_by_notify = {k: v for k, v in self.rules_by_notify.items() if k[0] != first}
        bucket = self.rules_by_pdid.setdefault(pdid, {})
        for row in rows:
            if not isinstance(row, list) or len(row) < 3:
                continue
            try:
                siid = int(row[col["siid"]])
                piid = int(row[col["piid"]])
                fmt = str(row[col["format"]]).strip().lower()
                intvl = int(row[col["intvl"]]) if "intvl" in col and col["intvl"] < len(row) else 86400
                delta = int(row[col["delta"]]) if "delta" in col and col["delta"] < len(row) else 1
                index = int(row[col["index"]]) if "index" in col and col["index"] < len(row) else 0
                notify = (
                    str(row[col["notify"]]).strip().upper()
                    if "notify" in col and col["notify"] < len(row)
                    else "C5"
                )
            except (TypeError, ValueError, IndexError):
                continue
            rule = MeshSpecRule(
                siid=siid,
                piid=piid,
                fmt=fmt,
                intvl=max(0, intvl),
                delta=max(0, delta),
                index=max(0, index),
                notify=notify or "C5",
            )
            if (siid, piid) not in bucket and len(bucket) >= _MAX_RULES_PER_PROD:
                evicted = bucket.pop(next(iter(bucket)), None)
                if evicted is not None and evicted.notify != "C5":
                    self.rules_by_notify.pop((pdid, evicted.index, evicted.notify), None)
            bucket[(siid, piid)] = rule
            if rule.notify != "C5":
                self.rules_by_notify[(pdid, rule.index, rule.notify)] = rule
        tot_n = int(total) if isinstance(total, int) else len(bucket)
        return len(bucket), tot_n

    def get_rule(self, pdid: int, siid: int, piid: int) -> MeshSpecRule | None:
        return self.rules_by_pdid.get(pdid, {}).get((siid, piid))

    def build_set_property_tx(
        self,
        did: str,
        siid: int,
        piid: int,
        value: object,
        *,
        ack: bool = True,
        mtu: int = 23,
    ) -> list[bytes]:
        """Build encrypted GATT Proxy SAR chunks to execute `set_properties` on `did`."""
        dev = self.devices_by_did.get(did)
        if dev is None or not self.keys_ready:
            return []
        rule = self.get_rule(dev.pdid, siid, piid)
        access = encode_property_set(rule, siid, piid, value, self.next_tid(), ack=ack)
        if not access:
            return []
        dst = dev.pri_address + (rule.index if rule is not None else 0)
        chunks = self.build_mesh_access_tx(dst, access, mtu=mtu)
        if chunks:
            self.cmds_sent += 1
        return chunks

    def build_get_property_tx(self, did: str, siid: int, piid: int, *, mtu: int = 23) -> list[bytes]:
        """Build encrypted GATT Proxy SAR chunks to execute `get_properties` on `did`."""
        dev = self.devices_by_did.get(did)
        if dev is None or not self.keys_ready:
            return []
        rule = self.get_rule(dev.pdid, siid, piid)
        access = encode_property_get(rule, siid, piid)
        dst = dev.pri_address + (rule.index if rule is not None else 0)
        chunks = self.build_mesh_access_tx(dst, access, mtu=mtu)
        if chunks:
            self.cmds_sent += 1
        return chunks

    def build_action_tx(
        self,
        did: str,
        siid: int,
        aiid: int,
        in_params: list | None = None,
        *,
        mtu: int = 23,
    ) -> list[bytes]:
        """Build encrypted GATT Proxy SAR chunks to execute MIoT `action` on `did`."""
        dev = self.devices_by_did.get(did)
        if dev is None or not self.keys_ready:
            return []
        in_buf = bytearray()
        if isinstance(in_params, list):
            for item in in_params[:8]:
                if isinstance(item, dict) and "piid" in item and "value" in item:
                    piid = item["piid"]
                    if isinstance(piid, int):
                        rule = self.get_rule(dev.pdid, siid, piid)
                        enc = encode_miot_value(rule.fmt if rule else "", item["value"])
                        if enc is not None:
                            in_buf.append(piid & 0xFF)
                            in_buf.extend(enc.ljust(4, b"\x00") if len(enc) < 4 else enc)
        access = encode_miot_action(siid, aiid, self.next_tid(), bytes(in_buf))
        chunks = self.build_mesh_access_tx(dev.pri_address, access, mtu=mtu)
        if chunks:
            self.cmds_sent += 1
        return chunks

    def build_indication_ack_tx(self, dst_addr: int, raw_params: bytes, *, mtu: int = 23) -> list[bytes]:
        """Build encrypted GATT Proxy SAR chunks for `OP_MIOT_INDICATION_ACK` (`0xCF 8F 03`)."""
        if not self.keys_ready or not raw_params or not (1 <= dst_addr <= 0x7FFF):
            return []
        return self.build_mesh_access_tx(dst_addr, OP_MIOT_INDICATION_ACK + bytes(raw_params[:8]), mtu=mtu)

    def resolve_decoded_event(self, evt: dict, now: float, wall_ts: int) -> tuple[MeshDevice | None, list[dict], dict | None]:
        """Map a decoded Mesh Access event into `(device, properties_changed_items, event_occured_params)`."""
        src = evt.get("src")
        if not isinstance(src, int):
            return None, [], None
        entry = self.addr_to_dev.get(src)
        if entry is None:
            return None, [], None
        dev, elem_idx = entry
        dev.last_seen = now
        kind = evt.get("kind")
        props: list[dict] = []
        ev_out: dict | None = None

        if kind == "miot_status":
            siid = evt.get("siid")
            piid = evt.get("piid")
            try:
                raw = bytes.fromhex(str(evt.get("data_hex") or ""))
            except ValueError:
                raw = b""
            if isinstance(siid, int) and isinstance(piid, int):
                rule = self.get_rule(dev.pdid, siid, piid)
                fmt = rule.fmt if rule is not None else ""
                if not fmt:
                    m_type = evt.get("miot_type")
                    if m_type == MIOT_TYPE_BOOL:
                        fmt = "bool"
                    elif m_type == MIOT_TYPE_FLOAT:
                        fmt = "float"
                    elif m_type == MIOT_TYPE_NUMBER and len(raw) == 4:
                        fmt = "int32" if (raw[3] & 0x80) and raw != b"\xff\xff\xff\xff" else "uint32"
                val = decode_miot_value(fmt, raw)
                if val is not None:
                    self.record_last_value(dev, siid, piid, val)
                    props.append({"did": dev.did, "siid": siid, "piid": piid, "value": val})
        elif kind == "gen_onoff_status":
            rule = self.rules_by_notify.get((dev.pdid, elem_idx, "8204"))
            siid = rule.siid if rule is not None else (2 + elem_idx)
            piid = rule.piid if rule is not None else 1
            val = bool(evt.get("present_onoff"))
            self.record_last_value(dev, siid, piid, val)
            props.append({"did": dev.did, "siid": siid, "piid": piid, "value": val})
        elif kind == "lightness_status":
            rule = self.rules_by_notify.get((dev.pdid, elem_idx, "824E"))
            siid = rule.siid if rule is not None else (2 + elem_idx)
            piid = rule.piid if rule is not None else 2
            raw_u16 = int(evt.get("present_lightness") or 0)
            val = _lightness_to_spec(raw_u16, rule.fmt if rule is not None else "uint8")
            self.record_last_value(dev, siid, piid, val)
            props.append({"did": dev.did, "siid": siid, "piid": piid, "value": val})
        elif kind == "ctl_temp_status":
            rule = self.rules_by_notify.get((dev.pdid, elem_idx, "8266"))
            siid = rule.siid if rule is not None else (2 + elem_idx)
            piid = rule.piid if rule is not None else 3
            val = int(evt.get("present_temperature") or 0)
            self.record_last_value(dev, siid, piid, val)
            props.append({"did": dev.did, "siid": siid, "piid": piid, "value": val})
        elif kind == "ctl_status":
            r_l = self.rules_by_notify.get((dev.pdid, elem_idx, "824E"))
            r_t = self.rules_by_notify.get((dev.pdid, elem_idx, "8266")) or self.rules_by_notify.get(
                (dev.pdid, elem_idx, "8260")
            )
            if r_l is not None:
                lv = _lightness_to_spec(int(evt.get("present_lightness") or 0), r_l.fmt)
                self.record_last_value(dev, r_l.siid, r_l.piid, lv)
                props.append({"did": dev.did, "siid": r_l.siid, "piid": r_l.piid, "value": lv})
            if r_t is not None:
                tv = int(evt.get("present_temperature") or 0)
                self.record_last_value(dev, r_t.siid, r_t.piid, tv)
                props.append({"did": dev.did, "siid": r_t.siid, "piid": r_t.piid, "value": tv})
        elif kind == "gen_level_status":
            rule = self.rules_by_notify.get((dev.pdid, elem_idx, "8208"))
            if rule is not None:
                lv = int(evt.get("present_level") or 0)
                self.record_last_value(dev, rule.siid, rule.piid, lv)
                props.append({"did": dev.did, "siid": rule.siid, "piid": rule.piid, "value": lv})
        elif kind == "miot_event":
            siid = evt.get("siid")
            eiid = evt.get("eiid")
            if isinstance(siid, int) and isinstance(eiid, int):
                ev_out = {
                    "did": dev.did,
                    "siid": siid,
                    "eiid": eiid,
                    "tid": self.next_tid(),
                    "ts": wall_ts,
                    "arguments": [],
                }
        return dev, props, ev_out

    def load_ctl_info(
        self,
        result: dict,
        *,
        seq_seed: int = 1,
        watermark: tuple[int, int] | None = None,
    ) -> bool:
        """Load NetKey, AppKey, IV Index, and unicast address from `_sync.ble_mesh_ctl_info`."""
        if not isinstance(result, dict) or not has_crypto():
            self.last_error = "cryptography package unavailable" if not has_crypto() else "invalid ctl_info"
            return False
        nk_obj = result.get("primary_netkey")
        ak_obj = result.get("ctl_appkey")
        nk_hex = str(nk_obj.get("key") or "").strip() if isinstance(nk_obj, dict) else ""
        ak_hex = str(ak_obj.get("key") or "").strip() if isinstance(ak_obj, dict) else ""
        iv_raw = result.get("iv_index")
        uni = result.get("uni_address")
        grp = result.get("ctl_group_address", 0)
        try:
            nk = bytes.fromhex(nk_hex)
            ak = bytes.fromhex(ak_hex)
            if isinstance(iv_raw, str):
                iv = int(iv_raw.strip(), 16)
            elif isinstance(iv_raw, int) and not isinstance(iv_raw, bool):
                iv = iv_raw
            else:
                return False
        except ValueError:
            self.last_error = "malformed mesh key hex"
            return False
        if len(nk) != 16 or len(ak) != 16 or not isinstance(uni, int) or not (1 <= uni <= 0x7FFF):
            self.last_error = "invalid mesh key or unicast address"
            return False

        nid, enc_k, priv_k = k2(nk, b"\x00")
        beacon_k = k1(nk, s1(b"nkbk"), b"id128\x01")
        net_id = k3(nk)
        aid = k4(ak)

        self.net_key = nk
        self.app_key = ak
        try:
            self.net_key_index = int(nk_obj.get("id", 0)) & 0x0FFF if isinstance(nk_obj, dict) else 0
        except (TypeError, ValueError):
            self.net_key_index = 0
        try:
            self.app_key_index = int(ak_obj.get("id", 0)) & 0x0FFF if isinstance(ak_obj, dict) else 0
        except (TypeError, ValueError):
            self.app_key_index = 0
        self.nid = nid
        self.enc_key = enc_k
        self.priv_key = priv_k
        self.beacon_key = beacon_k
        self.network_id = net_id
        self.aid = aid
        self.iv_index = iv & 0xFFFFFFFF
        self.uni_address = uni & 0x7FFF
        self.ctl_group_address = int(grp) & 0xFFFF if isinstance(grp, int) else 0
        seeded = max(1, int(seq_seed) & 0x7FFFFF)
        if watermark is not None and len(watermark) == 2:
            wm_iv = int(watermark[0]) & 0xFFFFFFFF
            wm_seq = int(watermark[1])
            if wm_iv == self.iv_index and 0 < wm_seq < 0xFFFF00:
                seeded = max(seeded, min(0xFFFF00, wm_seq + 64))
        if seeded > self.seq:
            self.seq = seeded
        self.keys_ready = True
        self.last_error = ""
        mod = _crypto()
        if mod is not None:
            _cmac, cipher_cls, algorithms, modes, aesccm = mod
            self._ecb_cipher = cipher_cls(algorithms.AES(self.priv_key), modes.ECB())
            self._ecb_enc = self._ecb_cipher.encryptor()
            self._enc_ccm4 = aesccm(self.enc_key, tag_length=4)
            self._enc_ccm8 = aesccm(self.enc_key, tag_length=8)
            self._app_ccm4 = aesccm(self.app_key, tag_length=4)
            self._app_ccm8 = aesccm(self.app_key, tag_length=8)
        return True

    def build_proxy_set_filter_blacklist(self, mtu: int = 23) -> list[bytes]:
        """Build GATT Proxy Config PDU setting filter type to Blacklist (receive all)."""
        if not self.keys_ready:
            return []
        cfg_pdu = bytes([PROXY_CFG_SET_FILTER_TYPE, PROXY_FILTER_BLACKLIST])
        net_pdu = encrypt_network_pdu(
            nid=self.nid,
            enc_key=self.enc_key,
            priv_key=self.priv_key,
            iv_index=self.iv_index,
            ctl=True,
            ttl=0,
            seq=self._next_seq(),
            src=self.uni_address,
            dst=0x0000,
            transport_pdu=cfg_pdu,
            is_proxy_config=True,
            aesccm_obj=self._enc_ccm8,
            ecb_cipher=self._ecb_cipher,
            ecb_encryptor=self._ecb_enc,
        )
        self.tx_pdus += 1
        return sar_encode(PROXY_MSG_CONFIG, net_pdu, mtu=mtu)

    def build_mesh_access_tx(
        self,
        dst: int,
        access_payload: bytes,
        *,
        ttl: int = 7,
        mtu: int = 23,
    ) -> list[bytes]:
        """Encrypt an Access message and split into GATT Proxy `0x2ADD` SAR chunks."""
        if not self.keys_ready or not access_payload or not (1 <= dst <= 0xFFFF):
            return []
        seq0 = self._next_seq()
        enc_access = encrypt_access_payload(
            app_key=self.app_key,
            iv_index=self.iv_index,
            seq=seq0,
            src=self.uni_address,
            dst=dst,
            access_payload=access_payload,
            aszmic=0,
            aesccm_obj=self._app_ccm4,
        )
        chunks: list[bytes] = []
        if len(enc_access) <= 15:
            lt_pdu = bytes([0x40 | (self.aid & 0x3F)]) + enc_access
            net_pdu = encrypt_network_pdu(
                nid=self.nid,
                enc_key=self.enc_key,
                priv_key=self.priv_key,
                iv_index=self.iv_index,
                ctl=False,
                ttl=ttl,
                seq=seq0,
                src=self.uni_address,
                dst=dst,
                transport_pdu=lt_pdu,
                aesccm_obj=self._enc_ccm4,
                ecb_cipher=self._ecb_cipher,
                ecb_encryptor=self._ecb_enc,
            )
            self.tx_pdus += 1
            chunks.extend(sar_encode(PROXY_MSG_NETWORK, net_pdu, mtu=mtu))
            return chunks

        segs = [enc_access[i : i + 12] for i in range(0, len(enc_access), 12)]
        if len(segs) > 32:
            return []
        seg_n = len(segs) - 1
        seq_zero = seq0 & 0x1FFF
        for seg_o, seg_body in enumerate(segs):
            seg_seq = seq0 if seg_o == 0 else self._next_seq()
            hdr24 = (0 << 23) | (seq_zero << 10) | ((seg_o & 0x1F) << 5) | (seg_n & 0x1F)
            lt_pdu = bytes([0xC0 | (self.aid & 0x3F)]) + _pack_u24(hdr24) + seg_body
            net_pdu = encrypt_network_pdu(
                nid=self.nid,
                enc_key=self.enc_key,
                priv_key=self.priv_key,
                iv_index=self.iv_index,
                ctl=False,
                ttl=ttl,
                seq=seg_seq,
                src=self.uni_address,
                dst=dst,
                transport_pdu=lt_pdu,
                aesccm_obj=self._enc_ccm4,
                ecb_cipher=self._ecb_cipher,
                ecb_encryptor=self._ecb_enc,
            )
            self.tx_pdus += 1
            chunks.extend(sar_encode(PROXY_MSG_NETWORK, net_pdu, mtu=mtu))
        return chunks

    def ingest_proxy_chunk(self, chunk: bytes) -> list[dict]:
        """Process one incoming `0x2ADE` GATT Proxy notification chunk."""
        if not self.keys_ready:
            return []
        assembled = self._sar.feed(chunk)
        if assembled is None:
            return []
        mtype, payload = assembled
        self.rx_pdus += 1

        if mtype == PROXY_MSG_BEACON:
            if (
                len(payload) >= 22
                and payload[0] == 0x01
                and payload[2:10] == self.network_id
                and len(self.beacon_key) == 16
            ):
                expected_auth = aes_cmac(self.beacon_key, payload[1:14])[:8]
                if not hmac.compare_digest(expected_auth, payload[14:22]):
                    return []
                beacon_iv = _ST_BEACON_IV.unpack_from(payload, 10)[0]
                if self.iv_index <= beacon_iv <= self.iv_index + 42:
                    self.iv_index = beacon_iv
                    return [{"kind": "mesh_beacon", "iv_index": self.iv_index}]
            return []

        if mtype == PROXY_MSG_CONFIG:
            dec = decrypt_network_pdu(
                payload,
                nid=self.nid,
                enc_key=self.enc_key,
                priv_key=self.priv_key,
                iv_index=self.iv_index,
                is_proxy_config=True,
                aesccm_obj=self._enc_ccm8,
                ecb_cipher=self._ecb_cipher,
                ecb_encryptor=self._ecb_enc,
            )
            if dec is not None and len(dec.transport_pdu) >= 4 and dec.transport_pdu[0] == PROXY_CFG_FILTER_STATUS:
                ftype = dec.transport_pdu[1]
                list_size = _ST_U16_BE.unpack_from(dec.transport_pdu, 2)[0]
                return [{"kind": "proxy_filter_status", "filter_type": ftype, "list_size": list_size}]
            return []

        if mtype != PROXY_MSG_NETWORK:
            return []
        dec = decrypt_network_pdu(
            payload,
            nid=self.nid,
            enc_key=self.enc_key,
            priv_key=self.priv_key,
            iv_index=self.iv_index,
            skip_ctl=True,
            aesccm_obj=self._enc_ccm4,
            ecb_cipher=self._ecb_cipher,
            ecb_encryptor=self._ecb_enc,
        )
        if dec is None or dec.ctl or not dec.transport_pdu:
            return []

        lt0 = dec.transport_pdu[0]
        seg = bool(lt0 & 0x80)
        akf = bool(lt0 & 0x40)
        aid = lt0 & 0x3F
        if not akf or aid != self.aid:
            return []

        if not seg:
            access = decrypt_access_payload(
                app_key=self.app_key,
                iv_index=dec.iv_index,
                seq=dec.seq,
                src=dec.src,
                dst=dec.dst,
                enc_access=dec.transport_pdu[1:],
                aszmic=0,
                aesccm_obj=self._app_ccm4,
            )
            if access is None:
                return []
            decoded = decode_access_message(dec.src, dec.dst, access)
            return [decoded] if decoded is not None else []

        if len(dec.transport_pdu) < 5:
            return []
        hdr24 = _unpack_u24(dec.transport_pdu[1:4])
        szmic = (hdr24 >> 23) & 1
        seq_zero = (hdr24 >> 10) & 0x1FFF
        seg_o = (hdr24 >> 5) & 0x1F
        seg_n = hdr24 & 0x1F
        if seg_o > seg_n:
            return []
        key = (dec.src, seq_zero)
        buf = self._segs.get(key)
        if buf is None:
            if len(self._segs) >= _MAX_SEG_SESSIONS:
                self._segs.pop(next(iter(self._segs)), None)
            seq_auth = (dec.seq & ~0x1FFF) | seq_zero
            if seq_auth > dec.seq:
                seq_auth = max(0, seq_auth - 0x2000)
            buf = _SegBuffer(
                src=dec.src,
                dst=dec.dst,
                iv_index=dec.iv_index,
                seq_auth=seq_auth,
                aid=aid,
                szmic=szmic,
                seg_n=seg_n,
            )
            self._segs[key] = buf
        elif seg_n != buf.seg_n or seg_o > buf.seg_n or szmic != buf.szmic or dec.dst != buf.dst:
            return []
        buf.parts[seg_o] = dec.transport_pdu[4:]
        if len(buf.parts) < buf.seg_n + 1:
            return []
        self._segs.pop(key, None)
        full_enc = b"".join(buf.parts[i] for i in range(buf.seg_n + 1))
        access = decrypt_access_payload(
            app_key=self.app_key,
            iv_index=buf.iv_index,
            seq=buf.seq_auth,
            src=buf.src,
            dst=buf.dst,
            enc_access=full_enc,
            aszmic=buf.szmic,
            aesccm_obj=self._app_ccm8 if buf.szmic else self._app_ccm4,
        )
        if access is None:
            return []
        decoded = decode_access_message(buf.src, buf.dst, access)
        return [decoded] if decoded is not None else []
