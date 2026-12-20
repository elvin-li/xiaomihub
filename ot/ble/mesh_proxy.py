"""Experimental SIG BLE Mesh 1.0 / Xiaomi Mesh 2.0 GATT Proxy (0x1828) engine.

Implements Bluetooth SIG Mesh Profile v1.0.1 crypto, GATT Proxy SAR framing,
`did <-> unicast_address` device mapping, `_sync.ble_mesh_format_rules` spec
tables, and bidirectional SIG Mesh + Xiaomi `0x038F` MIoT-Spec PDUs.

Security invariants:
  - Disabled by default (`mesh_enabled: false`); keys and device records are
    fetched only when enabled via `:18088/identity`.
  - `NetKey`, `AppKey`, `EncryptionKey`, `PrivacyKey`, and device tables live in
    RAM only, are never persisted or sent to the scanner (only public 8-byte
    `k3(NetKey)` Network ID is shared), and are cleared when disabled.
"""
from __future__ import annotations

import re
import struct
import sys
import time
from collections import deque
from dataclasses import dataclass, field
from functools import lru_cache

from . import protocol_core as _pc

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

OP_LIGHT_HSL_GET = b"\x82\x6d"
OP_LIGHT_HSL_SET = b"\x82\x76"
OP_LIGHT_HSL_SET_UNACK = b"\x82\x77"
OP_LIGHT_HSL_STATUS = b"\x82\x78"

_MAX_SAR_BYTES = 1024
_MAX_SEG_SESSIONS = 32
_SEG_TTL_S = 10.0
_SEG_PARTIAL_ACK_AFTER_S = 1.2
_TX_SEG_TTL_S = 10.0
_TX_SEG_CACHE_MAX = 32
_TX_SEG_MAX_RETRIES = 2
_COMPLETED_RX_ACK_TTL_S = 10.0
_COMPLETED_RX_ACK_CACHE_MAX = 32
_PENDING_TX_MAX = 64
_RPL_MAX = 512
_RAW_DEDUP_MAX = 512
_NET_DEDUP_MAX = 512
_IND_ACK_DEDUP_S = 0.8
_IND_ACK_CACHE_MAX = 32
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
        except Exception:
            _CRYPTO_CACHE = None
    return _CRYPTO_CACHE


def has_crypto() -> bool:
    return _pc.has_crypto()


def aes_cmac(key: bytes, msg: bytes) -> bytes:
    return _pc.aes_cmac(key, msg)


def aes_ecb(key: bytes, block16: bytes, *, cipher_obj=None, encryptor_obj=None) -> bytes:
    return _pc.aes_ecb(key, block16, cipher_obj=cipher_obj, encryptor_obj=encryptor_obj)


def s1(m: bytes) -> bytes:
    return _pc.s1(m)


@lru_cache(maxsize=64)
def _verify_secure_beacon_cached(beacon22: bytes, network_id: bytes, bkey: bytes) -> tuple[int, bool] | None:
    res = _pc.verify_secure_network_beacon(beacon22, network_id, bkey)
    if res is None:
        return None
    return int(res["iv_index"]), bool(res.get("iv_update"))


def k1(n: bytes, salt: bytes, p: bytes) -> bytes:
    return _pc.k1(n, salt, p)


def k2(n: bytes, p: bytes = b"\x00") -> tuple[int, bytes, bytes]:
    """Derive `(NID, EncryptionKey, PrivacyKey)` from 16-byte `NetKey`."""
    return _pc.k2(n, p)


def k3(n: bytes) -> bytes:
    """Derive 8-byte `NetworkID` from 16-byte `NetKey`."""
    return _pc.k3(n)


def k4(n: bytes) -> int:
    """Derive 6-bit `AID` from 16-byte `AppKey`."""
    return _pc.k4(n)


def match_proxy_service_data(service_data: bytes, network_id: bytes) -> bool:
    """Return True if `0x1828` GATT Proxy advertisement carries matching `NetworkID`."""
    if not service_data or len(network_id) != 8:
        return False
    if service_data[0] == 0x00 and len(service_data) >= 9:
        return service_data[1:9] == network_id
    return False


def sar_encode(msg_type: int, payload: bytes, mtu: int = 23) -> list[bytes]:
    """Encode a Proxy PDU into one or more GATT Proxy SAR chunks (Section 6.3.1)."""
    return _pc.sar_encode(msg_type, payload, mtu=mtu)


_ST_BEACON_IV = struct.Struct(">I")
_ST_U32_BE = struct.Struct(">I")
_ST_SEG_HDR = struct.Struct(">I")
_ST_SEG_ACK = struct.Struct(">xHI")
_ST_U16_BE = struct.Struct(">H")
_ST_ACC_NONCE = struct.Struct(">BBBHHHI")
_ST_U8_LE = struct.Struct("<B")
_ST_I8_LE = struct.Struct("<b")
_ST_U16_LE = struct.Struct("<H")
_ST_I16_LE = struct.Struct("<h")
_ST_U32_LE = struct.Struct("<I")
_ST_I32_LE = struct.Struct("<i")
_ST_F32_LE = struct.Struct("<f")
_ST_hB_LE = struct.Struct("<hB")
_ST_HB_LE = struct.Struct("<HB")
_ST_HhB_LE = struct.Struct("<HhB")
_ST_HHhB_LE = struct.Struct("<HHhB")
_ST_HHH_LE = struct.Struct("<HHH")
_ST_3HB_LE = struct.Struct("<HHHB")
_ST_CTL_STATUS = struct.Struct("<HH")
_FIVE_ZEROS = b"\x00" * 5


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
            if len(body) > _MAX_SAR_BYTES:
                self.reset()
                return None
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
    return bytes(((val >> 16) & 0xFF, (val >> 8) & 0xFF, val & 0xFF))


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
    ctl_ttl = (0x80 if ctl else 0) | (ttl & 0x7F)
    seq24 = seq & 0xFFFFFF
    src16 = src & 0xFFFF
    dst_b = _ST_U16_BE.pack(dst & 0xFFFF)
    iv32 = iv_index & 0xFFFFFFFF
    iv_b = _ST_BEACON_IV.pack(iv32)

    if is_proxy_config:
        nonce = _ST_ACC_NONCE.pack(0x03, 0x00, (seq24 >> 16) & 0xFF, seq24 & 0xFFFF, src16, 0, iv32)
        tag_len = 8
    else:
        nonce = _ST_ACC_NONCE.pack(0x00, ctl_ttl, (seq24 >> 16) & 0xFF, seq24 & 0xFFFF, src16, 0, iv32)
        tag_len = 8 if ctl else 4
    seq_b = _pack_u24(seq24)
    src_b = _ST_U16_BE.pack(src16)

    if aesccm_obj is None:
        mod = _crypto()
        if mod is None:
            raise RuntimeError("cryptography unavailable")
        aesccm_obj = mod[4](enc_key, tag_length=tag_len)
    enc_payload = aesccm_obj.encrypt(nonce, dst_b + transport_pdu, b"")
    priv_rand = enc_payload[:7].ljust(7, b"\x00")
    pec = aes_ecb(
        priv_key,
        _FIVE_ZEROS + iv_b + priv_rand,
        cipher_obj=ecb_cipher,
        encryptor_obj=ecb_encryptor,
    )
    hdr6 = bytes((ctl_ttl,)) + seq_b + src_b
    obf6 = bytes((
        hdr6[0] ^ pec[0],
        hdr6[1] ^ pec[1],
        hdr6[2] ^ pec[2],
        hdr6[3] ^ pec[3],
        hdr6[4] ^ pec[4],
        hdr6[5] ^ pec[5],
    ))
    ivi_nid = ((iv_index & 1) << 7) | (nid & 0x7F)
    return bytes((ivi_nid,)) + obf6 + enc_payload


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
    aesccm_obj_ctl=None,
    ecb_cipher=None,
    ecb_encryptor=None,
) -> DecryptedNetworkPdu | None:
    """De-obfuscate & decrypt a SIG Mesh Network or Proxy Configuration PDU.

    When ``skip_ctl=True``, non-zero CTL opcodes are dropped after decryption,
    while CTL opcode ``0x00`` (Lower Transport Segment ACK / BlockAck) is kept.
    """
    if len(pdu) < 14:
        return None
    ivi = (pdu[0] >> 7) & 0x01
    pdu_nid = pdu[0] & 0x7F
    if pdu_nid != (nid & 0x7F):
        return None

    eff_iv = iv_index if (iv_index & 1) == ivi else max(0, iv_index - 1)
    iv_b = _ST_BEACON_IV.pack(eff_iv & 0xFFFFFFFF)
    obf6 = pdu[1:7]
    enc_payload = pdu[7:]
    if len(enc_payload) < 7:
        return None
    if ecb_cipher is None and ecb_encryptor is None and _crypto() is None:
        return None
    pec = aes_ecb(
        priv_key,
        _FIVE_ZEROS + iv_b + enc_payload[:7],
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
    ttl = ctl_ttl & 0x7F
    seq_b = hdr6[1:4]
    src_b = hdr6[4:6]
    seq = _unpack_u24(seq_b)
    src = _ST_U16_BE.unpack(src_b)[0]

    if is_proxy_config:
        nonce = _ST_ACC_NONCE.pack(0x03, 0x00, (seq >> 16) & 0xFF, seq & 0xFFFF, src, 0, eff_iv & 0xFFFFFFFF)
        tag_len = 8
    else:
        nonce = _ST_ACC_NONCE.pack(0x00, ctl_ttl, (seq >> 16) & 0xFF, seq & 0xFFFF, src, 0, eff_iv & 0xFFFFFFFF)
        tag_len = 8 if ctl else 4
    if len(enc_payload) < 2 + tag_len:
        return None
    try:
        if tag_len == 8:
            ccm = aesccm_obj_ctl
            if ccm is None and aesccm_obj is not None and getattr(aesccm_obj, "_tag_length", None) == 8:
                ccm = aesccm_obj
        else:
            ccm = aesccm_obj
            if ccm is not None and getattr(ccm, "_tag_length", tag_len) != tag_len:
                ccm = None
        if ccm is None:
            mod = _crypto()
            if mod is None:
                return None
            ccm = mod[4](enc_key, tag_length=tag_len)
        plain = ccm.decrypt(nonce, enc_payload, b"")
    except Exception:
        return None
    transport_pdu = plain[2:]
    if skip_ctl and ctl and not is_proxy_config:
        if len(transport_pdu) < 7 or (transport_pdu[0] & 0x7F) != 0x00:
            return None
    dst = _ST_U16_BE.unpack_from(plain, 0)[0]
    return DecryptedNetworkPdu(
        iv_index=eff_iv,
        nid=pdu_nid,
        ctl=ctl,
        ttl=ttl,
        seq=seq,
        src=src,
        dst=dst,
        transport_pdu=transport_pdu,
    )


def parse_segment_ack(transport_pdu: bytes) -> tuple[bool, int, int] | None:
    """Parse CTL opcode ``0x00`` Lower Transport Segment ACK -> ``(obo, seq_zero, block_ack)`` or ``None``."""
    if len(transport_pdu) < 7 or (transport_pdu[0] & 0x7F) != 0x00:
        return None
    hdr = _ST_U16_BE.unpack_from(transport_pdu, 1)[0]
    obo = bool(hdr & 0x8000)
    seq_zero = (hdr >> 2) & 0x1FFF
    block_ack = _ST_U32_BE.unpack_from(transport_pdu, 3)[0]
    return obo, seq_zero, block_ack


def build_segment_ack_pdu(
    *,
    nid: int,
    enc_key: bytes,
    priv_key: bytes,
    iv_index: int,
    seq: int,
    src: int,
    dst: int,
    seq_zero: int,
    block_ack: int,
    obo: bool = False,
    ttl: int = 7,
    aesccm_obj=None,
    ecb_cipher=None,
    ecb_encryptor=None,
) -> bytes:
    """Build an encrypted SIG Mesh Lower Transport Segment ACK Network PDU (``CTL=1``, opcode ``0x00``)."""
    if not (1 <= src <= 0x7FFF) or not (1 <= dst <= 0x7FFF):
        return b""
    obo_seq_zero = ((1 if obo else 0) << 15) | ((seq_zero & 0x1FFF) << 2)
    lt_pdu = _ST_SEG_ACK.pack(obo_seq_zero, block_ack & 0xFFFFFFFF)
    return encrypt_network_pdu(
        nid=nid,
        enc_key=enc_key,
        priv_key=priv_key,
        iv_index=iv_index,
        ctl=True,
        ttl=ttl,
        seq=seq,
        src=src,
        dst=dst,
        transport_pdu=lt_pdu,
        is_proxy_config=False,
        aesccm_obj=aesccm_obj,
        ecb_cipher=ecb_cipher,
        ecb_encryptor=ecb_encryptor,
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
    nonce = _ST_ACC_NONCE.pack(
        0x01,
        (aszmic & 1) << 7,
        (seq >> 16) & 0xFF,
        seq & 0xFFFF,
        src & 0xFFFF,
        dst & 0xFFFF,
        iv_index & 0xFFFFFFFF,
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
    nonce = _ST_ACC_NONCE.pack(
        0x01,
        (aszmic & 1) << 7,
        (seq >> 16) & 0xFF,
        seq & 0xFFFF,
        src & 0xFFFF,
        dst & 0xFFFF,
        iv_index & 0xFFFFFFFF,
    )
    try:
        return aesccm_obj.decrypt(nonce, enc_access, b"")
    except Exception:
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
    model: str = ""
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
    was_known: bool = False

    @property
    def uuid_did(self) -> str:
        """Official Xiaomi unprovisioned UUID format `038f<pdid:04x>000000000000<mac>`."""
        clean_mac = self.mac.replace(":", "").lower()
        return f"038f{self.pdid & 0xFFFF:04x}000000000000{clean_mac}"


_INT_SPECS: dict[str, tuple[struct.Struct, int, int]] = {
    "uint8": (_ST_U8_LE, 0, 255),
    "int8": (_ST_I8_LE, -128, 127),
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
    "uint8": _ST_U8_LE,
    "int8": _ST_I8_LE,
    "uint16": _ST_U16_LE,
    "int16": _ST_I16_LE,
    "uint32": _ST_U32_LE,
    "int32": _ST_I32_LE,
}
_GET_OPCODE_BY_NOTIFY: dict[str, bytes] = {
    "8204": OP_GEN_ONOFF_GET,
    "8208": OP_GEN_LEVEL_GET,
    "824E": OP_LIGHTNESS_GET,
    "8260": OP_CTL_GET,
    "8266": OP_CTL_TEMP_GET,
    "8278": OP_LIGHT_HSL_GET,
}


def encode_miot_value(fmt: str, value: object) -> bytes | None:
    """Encode a Python/JSON MIoT-Spec property value to Xiaomi little-endian wire bytes."""
    return _pc.encode_miot_value(fmt, value, strict=False)


def encode_miot_typed_value(fmt: str, value: object) -> tuple[bytes, int] | None:
    """Encode a MIoT-Spec property value as `(4B+ LE wire bytes, miot_type)` for `miot_payload_t`."""
    return _pc.encode_miot_typed_value(fmt, value, strict_float=False)


def decode_miot_value(fmt: str, raw: bytes) -> object | None:
    """Decode little-endian Xiaomi MIoT wire bytes into a typed JSON value."""
    return _pc.decode_miot_value(fmt, raw, strict_len=False)


_SIG_LIGHTNESS_PCT_MODELS = frozenset({
    "lemesh.light.wy0c09",
    "lemesh.light.wy0c15",
    "lemesh.light.wy0d02",
    "trzn.light.wy0a01",
})


def _is_pct_sig_lightness_model(model: str) -> bool:
    """Return True for OEM BLE Mesh light models whose 0x824C/0x824E uses 0..100."""
    m = (model or "").strip().lower()
    return m in _SIG_LIGHTNESS_PCT_MODELS


def _pct_to_lightness(val: int, fmt: str, *, pct_scale: bool = False) -> int:
    if fmt in ("uint8", ""):
        pct = max(0, min(100, val))
        if pct_scale:
            return pct
        return 0 if pct == 0 else max(1, min(65535, int(round(pct * 65535 / 100))))
    return max(0, min(65535, val))


def _lightness_to_spec(raw_u16: int, fmt: str, *, pct_scale: bool = False) -> int:
    if fmt in ("uint8", ""):
        if pct_scale:
            if raw_u16 <= 100:
                return max(0, raw_u16)
            return max(1, min(100, int(round(raw_u16 * 100 / 65535))))
        return 0 if raw_u16 == 0 else max(1, min(100, int(round(raw_u16 * 100 / 65535))))
    return raw_u16


def rgb_to_hsl16(r: int, g: int, b: int) -> tuple[int, int, int]:
    """Convert 8-bit `(r, g, b)` into SIG Mesh `(hue16, sat16, light16)`."""
    return _pc.rgb_to_hsl16(r, g, b)


def hsl16_to_rgb(hue16: int, sat16: int, light16: int) -> tuple[int, int, int]:
    """Convert SIG Mesh `(hue16, sat16, light16)` into 8-bit `(r, g, b)`."""
    return _pc.hsl16_to_rgb(hue16, sat16, light16)


def rgb24_to_hsl16(rgb24: int) -> tuple[int, int, int]:
    """Convert packed 24-bit `0xRRGGBB` into SIG Mesh `(hue16, sat16, light16)`."""
    return _pc.rgb24_to_hsl16(rgb24)


def hsl16_to_rgb24(hue16: int, sat16: int, light16: int) -> int:
    """Convert SIG Mesh `(hue16, sat16, light16)` into packed 24-bit `0xRRGGBB`."""
    return _pc.hsl16_to_rgb24(hue16, sat16, light16)


def encode_miot_get_property(siid: int, piid: int) -> bytes:
    return _pc.encode_miot_get_property(siid, piid)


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
    return _pc.encode_miot_set_property(
        siid,
        piid,
        value,
        ack=ack,
        tid=tid,
        miot_type=miot_type,
        pad_to_4=True,
        omit_tail_when_no_tid=True,
    )


def encode_miot_action(siid: int, aiid: int, tid: int, in_bytes: bytes = b"") -> bytes:
    """Encode Xiaomi `0x038F` Vendor Model `action` (`[siid, aiid, inputs..., tid]`)."""
    return _pc.encode_miot_action(siid, aiid, tid, in_bytes, tid_after=True)


def encode_property_get(rule: MeshSpecRule | None, siid: int, piid: int) -> bytes:
    """Encode a SIG Mesh or Xiaomi `0x038F` Get PDU for `(siid, piid)`."""
    notify = rule.notify.upper() if rule is not None else "C5"
    return _GET_OPCODE_BY_NOTIFY.get(notify) or encode_miot_get_property(siid, piid)


def encode_property_set(
    rule: MeshSpecRule | None,
    siid: int,
    piid: int,
    value: object,
    tid: int,
    *,
    ack: bool = True,
    pct_lightness: bool = False,
) -> bytes | None:
    """Encode a SIG Mesh or Xiaomi `0x038F` Set PDU for `(siid, piid, value)`."""
    notify = rule.notify.upper() if rule is not None else "C5"
    fmt = rule.fmt if rule is not None else ""
    t = tid & 0xFF
    try:
        if notify == "8204":
            op = OP_GEN_ONOFF_SET if ack else OP_GEN_ONOFF_SET_UNACK
            return op + bytes((1 if bool(value) else 0, t))
        if notify == "8208":
            op = OP_GEN_LEVEL_SET if ack else OP_GEN_LEVEL_SET_UNACK
            lvl = max(-32768, min(32767, int(value)))  # type: ignore[arg-type]
            return op + _ST_hB_LE.pack(lvl, t)
        if notify == "824E":
            op = OP_LIGHTNESS_SET if ack else OP_LIGHTNESS_SET_UNACK
            u16 = _pct_to_lightness(int(value), fmt, pct_scale=pct_lightness)  # type: ignore[arg-type]
            return op + _ST_HB_LE.pack(u16, t)
        if notify == "8266":
            op = OP_CTL_TEMP_SET if ack else OP_CTL_TEMP_SET_UNACK
            kelvin = max(800, min(20000, int(value)))  # type: ignore[arg-type]
            return op + _ST_HhB_LE.pack(kelvin, 0, t)
        if notify == "8260":
            op = OP_CTL_SET if ack else OP_CTL_SET_UNACK
            if rule is not None and (rule.piid == 2 or rule.fmt == "uint8"):
                u16 = _pct_to_lightness(int(value), fmt, pct_scale=pct_lightness)  # type: ignore[arg-type]
                return op + _ST_HHhB_LE.pack(u16, 0xFFFF, 0, t)
            kelvin = max(800, min(20000, int(value)))  # type: ignore[arg-type]
            return op + _ST_HHhB_LE.pack(0xFFFF, kelvin, 0, t)
        if notify == "8278":
            op = OP_LIGHT_HSL_SET if ack else OP_LIGHT_HSL_SET_UNACK
            if isinstance(value, (tuple, list)) and len(value) >= 3:
                hue16, sat16, light16 = rgb_to_hsl16(int(value[0]), int(value[1]), int(value[2]))
            else:
                hue16, sat16, light16 = rgb24_to_hsl16(int(value))  # type: ignore[arg-type]
            return op + _ST_3HB_LE.pack(light16, hue16, sat16, t)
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
                typed_hdr = len(params) == 8 and params[7] in (MIOT_TYPE_NUMBER, MIOT_TYPE_BOOL, MIOT_TYPE_FLOAT)
                raw_val = bytes(params[2:6] if typed_hdr else params[2:])
                out_msg: dict[str, object] = {
                    "kind": "miot_status",
                    "notify": "C5",
                    "src": src,
                    "dst": dst,
                    "siid": params[0],
                    "piid": params[1],
                    "raw_val": raw_val,
                    "data_hex": raw_val.hex(),
                }
                if typed_hdr:
                    out_msg["tid"] = params[6]
                    out_msg["miot_type"] = params[7]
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
            present_on = int(params[0] != 0)
            out_on: dict[str, object] = {
                "kind": "gen_onoff_status",
                "notify": "8204",
                "src": src,
                "dst": dst,
                "present_onoff": present_on,
            }
            if len(params) >= 3:
                out_on["target_onoff"] = int(params[1] != 0)
                out_on["remaining_time"] = int(params[2])
            return out_on
        if op2 == OP_GEN_LEVEL_STATUS and len(params) >= 2:
            return {
                "kind": "gen_level_status",
                "notify": "8208",
                "src": src,
                "dst": dst,
                "present_level": _ST_I16_LE.unpack_from(params, 0)[0],
            }
        if op2 == OP_LIGHTNESS_STATUS and len(params) >= 2:
            out_li: dict[str, object] = {
                "kind": "lightness_status",
                "notify": "824E",
                "src": src,
                "dst": dst,
                "present_lightness": _ST_U16_LE.unpack_from(params, 0)[0],
            }
            if len(params) >= 5:
                out_li["target_lightness"] = _ST_U16_LE.unpack_from(params, 2)[0]
                out_li["remaining_time"] = int(params[4])
            return out_li
        if op2 == OP_CTL_STATUS and len(params) >= 4:
            lightness, temp = _ST_CTL_STATUS.unpack_from(params, 0)
            out_ctl: dict[str, object] = {
                "kind": "ctl_status",
                "notify": "8260",
                "src": src,
                "dst": dst,
                "present_lightness": lightness,
                "present_temperature": temp,
            }
            if len(params) >= 9:
                t_li, t_temp = _ST_CTL_STATUS.unpack_from(params, 4)
                out_ctl["target_lightness"] = t_li
                out_ctl["target_temperature"] = t_temp
                out_ctl["remaining_time"] = int(params[8])
            return out_ctl
        if op2 == OP_CTL_TEMP_STATUS and len(params) >= 2:
            out_ct: dict[str, object] = {
                "kind": "ctl_temp_status",
                "notify": "8266",
                "src": src,
                "dst": dst,
                "present_temperature": _ST_U16_LE.unpack_from(params, 0)[0],
            }
            if len(params) >= 9:
                out_ct["target_temperature"] = _ST_U16_LE.unpack_from(params, 4)[0]
                out_ct["remaining_time"] = int(params[8])
            return out_ct
        if op2 == OP_LIGHT_HSL_STATUS and len(params) >= 6:
            li, hue, sat = _ST_HHH_LE.unpack_from(params, 0)
            rgb24 = hsl16_to_rgb24(hue, sat, li if 0 < li < 65535 else 32768)
            return {
                "kind": "light_hsl_status",
                "notify": "8278",
                "src": src,
                "dst": dst,
                "present_lightness": li,
                "present_hue": hue,
                "present_saturation": sat,
                "rgb": rgb24,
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
    raw_pdus: list[bytes] = field(default_factory=list)
    created_at: float = 0.0
    partial_ack_sent: bool = False


@dataclass(**_DC_SLOTS)
class _TxSegSession:
    segments: tuple[bytes, ...]
    created_at: float
    retries: int = 0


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
        self.iv_update_in_progress: bool = False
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
        self._tx_segs: dict[tuple[int, int], _TxSegSession] = {}
        self._pending_seg_acks: deque[bytes] = deque(maxlen=_PENDING_TX_MAX)
        self._completed_rx_acks: dict[tuple[int, int, int, int], tuple[bytes, float]] = {}
        self._raw_pdu_ack_key: dict[bytes, tuple[int, int, int, int]] = {}
        self._replay: dict[int, tuple[int, int, int]] = {}
        self._raw_pdu_dedup: dict[bytes, tuple[int, int] | None] = {}
        self._net_dedup: dict[tuple[int, int, int, bytes], None] = {}
        self._recent_ind_acks: dict[tuple[int, bytes], float] = {}
        # Device table: did <-> pri_address (elements indexed)
        self.devices_by_did: dict[str, MeshDevice] = {}
        self.devices_by_mac: dict[str, MeshDevice] = {}
        self.addr_to_dev: dict[int, tuple[MeshDevice, int]] = {}
        # Passively discovered unprovisioned Mesh devices (mac -> UnprovMeshDevice)
        self.unprov_devs: dict[str, UnprovMeshDevice] = {}
        # Product spec rules from _sync.ble_mesh_format_rules
        self.rules_by_pdid: dict[int, dict[tuple[int, int], MeshSpecRule]] = {}
        self.rules_by_notify: dict[tuple[int, int, str], list[MeshSpecRule]] = {}
        self._ecb_cipher = None
        self._ecb_enc = None
        self._enc_ccm4 = None
        self._enc_ccm8 = None
        self._app_ccm4 = None
        self._app_ccm8 = None

    @property
    def tx_iv_index(self) -> int:
        """SIG Mesh transmit IV index (uses ``iv_index - 1`` while IV Update is in progress)."""
        if self.iv_update_in_progress and self.iv_index > 0:
            return self.iv_index - 1
        return self.iv_index

    def _is_fresh_candidate(self, src: int, iv: int, seq: int) -> bool:
        prev = self._replay.get(src)
        if prev is None:
            return True
        prev_iv, max_seq, mask = prev
        if iv != prev_iv:
            return iv > prev_iv
        if seq > max_seq:
            return True
        delta = max_seq - seq
        return delta < 64 and not (mask & (1 << delta))

    def _record_replay(self, src: int, iv: int, seq: int) -> bool:
        """Update per-source 64-bit sliding-window RPL after Upper Transport MIC verification."""
        prev = self._replay.get(src)
        if prev is None:
            if len(self._replay) >= _RPL_MAX:
                self._replay.pop(next(iter(self._replay)), None)
            self._replay[src] = (iv, seq, 1)
            return True
        prev_iv, max_seq, mask = prev
        if iv < prev_iv:
            return False
        if iv > prev_iv:
            del self._replay[src]
            self._replay[src] = (iv, seq, 1)
            return True
        if seq > max_seq:
            shift = seq - max_seq
            new_mask = ((mask << shift) | 1) & 0xFFFFFFFFFFFFFFFF if shift < 64 else 1
            del self._replay[src]
            self._replay[src] = (iv, seq, new_mask)
            return True
        delta = max_seq - seq
        if delta >= 64:
            return False
        bit = 1 << delta
        if mask & bit:
            return False
        del self._replay[src]
        self._replay[src] = (iv, max_seq, mask | bit)
        return True

    def _record_net_dedup(self, key: tuple[int, int, int, bytes]) -> None:
        self._net_dedup.pop(key, None)
        if len(self._net_dedup) >= _NET_DEDUP_MAX:
            self._net_dedup.pop(next(iter(self._net_dedup)), None)
        self._net_dedup[key] = None

    def _enqueue_seg_ack(self, pdu: bytes) -> None:
        if pdu and pdu not in self._pending_seg_acks:
            self._pending_seg_acks.append(pdu)

    def _get_completed_rx_ack(self, ack_key: tuple[int, int, int, int], now: float) -> bytes | None:
        entry = self._completed_rx_acks.get(ack_key)
        if entry is None:
            return None
        ack_pdu, ts = entry
        if (now - ts) >= _COMPLETED_RX_ACK_TTL_S:
            self._completed_rx_acks.pop(ack_key, None)
            return None
        return ack_pdu

    def _store_completed_rx_ack(
        self,
        ack_key: tuple[int, int, int, int],
        ack_pdu: bytes,
        raw_pdus: list[bytes],
        now: float,
    ) -> None:
        cutoff = now - _COMPLETED_RX_ACK_TTL_S
        for k in [k for k, (_, ts) in self._completed_rx_acks.items() if ts <= cutoff]:
            self._completed_rx_acks.pop(k, None)
        while len(self._completed_rx_acks) >= _COMPLETED_RX_ACK_CACHE_MAX:
            self._completed_rx_acks.pop(next(iter(self._completed_rx_acks)), None)
        self._completed_rx_acks[ack_key] = (ack_pdu, now)
        for rp in raw_pdus:
            self._raw_pdu_ack_key.pop(rp, None)
            while len(self._raw_pdu_ack_key) >= _RAW_DEDUP_MAX:
                self._raw_pdu_ack_key.pop(next(iter(self._raw_pdu_ack_key)), None)
            self._raw_pdu_ack_key[rp] = ack_key

    def _build_and_enqueue_seg_ack(
        self,
        *,
        dst: int,
        seq_zero: int,
        block_ack: int,
    ) -> bytes:
        if not self.keys_ready or not (1 <= self.uni_address <= 0x7FFF) or not (1 <= dst <= 0x7FFF):
            return b""
        ack_seq = self._next_seq()
        if ack_seq < 0:
            return b""
        ack_pdu = build_segment_ack_pdu(
            nid=self.nid,
            enc_key=self.enc_key,
            priv_key=self.priv_key,
            iv_index=self.tx_iv_index,
            seq=ack_seq,
            src=self.uni_address,
            dst=dst,
            seq_zero=seq_zero,
            block_ack=block_ack,
            aesccm_obj=self._enc_ccm8,
            ecb_cipher=self._ecb_cipher,
            ecb_encryptor=self._ecb_enc,
        )
        if ack_pdu:
            self._enqueue_seg_ack(ack_pdu)
        return ack_pdu

    def _prune_stale_segments(self, now: float) -> None:
        if not self._segs:
            return
        expired: list[tuple[int, int]] = []
        for k, seg in self._segs.items():
            age = now - seg.created_at
            if age > _SEG_TTL_S:
                expired.append(k)
            elif (
                _SEG_PARTIAL_ACK_AFTER_S <= age < _SEG_TTL_S
                and self.uni_address
                and seg.dst == self.uni_address
                and not _pc.is_group_address(seg.dst)
                and 1 <= seg.src <= 0x7FFF
                and not seg.partial_ack_sent
            ):
                seg.partial_ack_sent = True
                mask = sum(1 << i for i in seg.parts)
                self._build_and_enqueue_seg_ack(
                    dst=seg.src,
                    seq_zero=seg.seq_auth & 0x1FFF,
                    block_ack=mask,
                )
        for k in expired:
            self._segs.pop(k, None)

    def _prune_expired_tx_segs(self, now: float) -> None:
        if not self._tx_segs:
            return
        for tk in [k for k, sess in self._tx_segs.items() if (now - sess.created_at) > _TX_SEG_TTL_S]:
            self._tx_segs.pop(tk, None)

    def _handle_inbound_segment_ack(
        self,
        src: int,
        seq_zero: int,
        block_ack: int,
        *,
        now: float | None = None,
    ) -> None:
        if not self._tx_segs:
            return
        eff_now = time.monotonic() if now is None else now
        self._prune_expired_tx_segs(eff_now)
        tx_key = (src, seq_zero)
        tx_sess = self._tx_segs.get(tx_key)
        if tx_sess is None:
            return
        full_mask = (1 << len(tx_sess.segments)) - 1
        if (block_ack & full_mask) == full_mask:
            self._tx_segs.pop(tx_key, None)
            return
        if 0 <= block_ack < full_mask and tx_sess.retries < _TX_SEG_MAX_RETRIES:
            tx_sess.retries += 1
            for i, seg_pdu in enumerate(tx_sess.segments):
                if not (block_ack & (1 << i)):
                    self._enqueue_seg_ack(seg_pdu)

    def pop_pending_segment_acks(self, *, now: float | None = None) -> list[bytes]:
        """Drain queued raw encrypted Network PDUs (Segment ACKs & selective TX retransmits)."""
        if self._segs or self._tx_segs:
            eff_now = time.monotonic() if now is None else now
            if self._segs:
                self._prune_stale_segments(eff_now)
            if self._tx_segs:
                self._prune_expired_tx_segs(eff_now)
        if not self._pending_seg_acks:
            return []
        out = list(self._pending_seg_acks)
        self._pending_seg_acks.clear()
        return out

    def drain_pending_tx_frames(self, *, mtu: int = 23, now: float | None = None) -> list[bytes]:
        """Advance segment timers and drain queued BlockAcks / TX retransmits as GATT Proxy SAR chunks."""
        pdus = self.pop_pending_segment_acks(now=now)
        if not pdus:
            return []
        chunks: list[bytes] = []
        for pdu in pdus:
            self.tx_pdus += 1
            chunks.extend(sar_encode(PROXY_MSG_NETWORK, pdu, mtu=mtu))
        return chunks

    @staticmethod
    def record_last_value(dev: MeshDevice, siid: int, piid: int, val: object) -> None:
        key = (siid, piid)
        if key not in dev.last_values and len(dev.last_values) >= _MAX_DEV_PROPS:
            dev.last_values.pop(next(iter(dev.last_values)), None)
        dev.last_values[key] = val

    def _next_seq(self) -> int:
        if self.seq > 0xFFFFFF:
            self.last_error = "mesh seq exhausted; awaiting IV update"
            return -1
        val = self.seq if self.seq >= 1 else 1
        self.seq = val + 1
        return val

    def next_tid(self) -> int:
        val = self._tid & 0xFF
        self._tid = (val + 1) & 0xFF
        if self._tid == 0:
            self._tid = 1
        return val

    def is_provisioner_address(self, addr: int) -> bool:
        """Return True if `addr` belongs to the local provisioner or reserved controller range."""
        return addr == 0x0001 or (self.uni_address > 0 and addr == self.uni_address) or (0x7F00 <= addr <= 0x7FFF)

    def _max_rule_ele_num(self, pdid: int) -> int:
        bucket = self.rules_by_pdid.get(pdid)
        if not bucket:
            return 1
        return max(1, min(16, 1 + max(r.index for r in bucket.values())))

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
        model = str(result.get("model") or "").strip()
        if not did or not isinstance(pdid, int) or isinstance(pdid, bool):
            return None
        if not isinstance(pri, int) or isinstance(pri, bool) or not (1 <= pri <= 0x7FFF) or self.is_provisioner_address(pri):
            return None
        n_ele = int(ele_num) if isinstance(ele_num, int) and 1 <= ele_num <= 16 else 1
        n_ele = max(n_ele, self._max_rule_ele_num(pdid))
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
            prev.model = model or prev.model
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
                model=model,
                last_rssi=rval,
                last_seen=now,
            )
            self.devices_by_did[did] = dev

        if dev.mac:
            self.devices_by_mac[dev.mac] = dev
            self.unprov_devs.pop(dev.mac, None)
        for off in range(dev.ele_num):
            addr = dev.pri_address + off
            if addr <= 0x7FFF and not self.is_provisioner_address(addr):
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
        was_known: bool = False,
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
            if was_known:
                prev.was_known = True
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
            was_known=bool(was_known),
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
        if "siid" not in col or "piid" not in col or "format" not in col:
            return 0, 0
        siid_i = col["siid"]
        piid_i = col["piid"]
        fmt_i = col["format"]
        intvl_i = col.get("intvl")
        delta_i = col.get("delta")
        index_i = col.get("index")
        notify_i = col.get("notify")
        if len(self.rules_by_pdid) >= _MAX_MESH_PRODS and pdid not in self.rules_by_pdid:
            first = next(iter(self.rules_by_pdid))
            self.rules_by_pdid.pop(first, None)
            self.rules_by_notify = {k: v for k, v in self.rules_by_notify.items() if k[0] != first}
        bucket = self.rules_by_pdid.setdefault(pdid, {})
        for row in rows:
            if not isinstance(row, list):
                continue
            rlen = len(row)
            if rlen < 3:
                continue
            try:
                siid = int(row[siid_i])
                piid = int(row[piid_i])
                fmt = str(row[fmt_i]).strip().lower()
                intvl = int(row[intvl_i]) if intvl_i is not None and intvl_i < rlen else 86400
                delta = int(row[delta_i]) if delta_i is not None and delta_i < rlen else 1
                index = int(row[index_i]) if index_i is not None and index_i < rlen else 0
                notify = str(row[notify_i]).strip().upper() if notify_i is not None and notify_i < rlen else "C5"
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
                if evicted is not None:
                    self._drop_notify_rule(pdid, evicted)
            old_rule = bucket.get((siid, piid))
            if old_rule is not None and (old_rule.index, old_rule.notify) != (rule.index, rule.notify):
                self._drop_notify_rule(pdid, old_rule)
            bucket[(siid, piid)] = rule
            if rule.notify != "C5":
                nkey = (pdid, rule.index, rule.notify)
                lst = self.rules_by_notify.setdefault(nkey, [])
                for idx_r, existing_r in enumerate(lst):
                    if (existing_r.siid, existing_r.piid) == (siid, piid):
                        lst[idx_r] = rule
                        break
                else:
                    lst.append(rule)
        min_ele = self._max_rule_ele_num(pdid)
        if min_ele > 1:
            for dev in self.devices_by_did.values():
                if dev.pdid == pdid and dev.ele_num < min_ele:
                    old_ele = dev.ele_num
                    dev.ele_num = min_ele
                    for off in range(old_ele, min_ele):
                        addr = dev.pri_address + off
                        if addr <= 0x7FFF and not self.is_provisioner_address(addr) and addr not in self.addr_to_dev:
                            self.addr_to_dev[addr] = (dev, off)
        tot_n = int(total) if isinstance(total, int) else len(bucket)
        return len(bucket), tot_n

    def _drop_notify_rule(self, pdid: int, rule: MeshSpecRule) -> None:
        if rule.notify == "C5":
            return
        nkey = (pdid, rule.index, rule.notify)
        lst = self.rules_by_notify.get(nkey)
        if not lst:
            return
        kept = [r for r in lst if (r.siid, r.piid) != (rule.siid, rule.piid)]
        if kept:
            self.rules_by_notify[nkey] = kept
        else:
            self.rules_by_notify.pop(nkey, None)

    def _get_notify_rules(self, pdid: int, elem_idx: int, notify: str) -> list[MeshSpecRule]:
        return self.rules_by_notify.get((pdid, elem_idx, notify), [])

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
        access = encode_property_set(
            rule,
            siid,
            piid,
            value,
            self.next_tid(),
            ack=ack,
            pct_lightness=_is_pct_sig_lightness_model(dev.model),
        )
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

    def should_send_indication_ack(self, src_addr: int, raw_params: bytes, now: float) -> bool:
        """Return True if `(src_addr, raw_params[:8])` was not ACKed within `_IND_ACK_DEDUP_S`."""
        if not raw_params or not (1 <= src_addr <= 0x7FFF):
            return False
        cutoff = now - _IND_ACK_DEDUP_S
        if self._recent_ind_acks:
            expired = [k for k, ts in self._recent_ind_acks.items() if ts <= cutoff]
            for k in expired:
                self._recent_ind_acks.pop(k, None)
        key = (src_addr, bytes(raw_params[:8]))
        if key in self._recent_ind_acks:
            return False
        if len(self._recent_ind_acks) >= _IND_ACK_CACHE_MAX:
            self._recent_ind_acks.pop(next(iter(self._recent_ind_acks)), None)
        self._recent_ind_acks[key] = now
        return True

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

        def _emit(siid: int, piid: int, val: object) -> None:
            self.record_last_value(dev, siid, piid, val)
            props.append({"did": dev.did, "siid": siid, "piid": piid, "value": val})

        if kind == "miot_status":
            siid = evt.get("siid")
            piid = evt.get("piid")
            raw_obj = evt.get("raw_val")
            if isinstance(raw_obj, (bytes, bytearray)):
                raw = bytes(raw_obj)
            else:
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
                    _emit(siid, piid, val)
        elif kind == "gen_onoff_status":
            rules = self._get_notify_rules(dev.pdid, elem_idx, "8204")
            rule = rules[0] if rules else None
            rem = int(evt.get("remaining_time") or 0)
            on_val = (
                bool(evt["target_onoff"])
                if (rem & 0x3F) > 0 and "target_onoff" in evt
                else bool(evt.get("present_onoff"))
            )
            _emit(
                rule.siid if rule is not None else (2 + elem_idx),
                rule.piid if rule is not None else 1,
                on_val,
            )
        elif kind == "lightness_status":
            rules = self._get_notify_rules(dev.pdid, elem_idx, "824E")
            rule = rules[0] if rules else None
            rem = int(evt.get("remaining_time") or 0)
            raw_li = (
                int(evt["target_lightness"])
                if (rem & 0x3F) > 0 and "target_lightness" in evt
                else int(evt.get("present_lightness") or 0)
            )
            _emit(
                rule.siid if rule is not None else (2 + elem_idx),
                rule.piid if rule is not None else 2,
                _lightness_to_spec(
                    raw_li,
                    rule.fmt if rule is not None else "uint8",
                    pct_scale=_is_pct_sig_lightness_model(dev.model),
                ),
            )
        elif kind == "ctl_temp_status":
            rules = self._get_notify_rules(dev.pdid, elem_idx, "8266") or self._get_notify_rules(
                dev.pdid, elem_idx, "8260"
            )
            if not rules and elem_idx == 1:
                rules = self._get_notify_rules(dev.pdid, 0, "8266") or self._get_notify_rules(dev.pdid, 0, "8260")
            rule = next((r for r in rules if r.piid == 3 or r.fmt != "uint8"), None)
            default_siid = 2 if elem_idx == 1 else (2 + elem_idx)
            rem = int(evt.get("remaining_time") or 0)
            temp_val = (
                int(evt["target_temperature"])
                if (rem & 0x3F) > 0 and "target_temperature" in evt
                else int(evt.get("present_temperature") or 0)
            )
            _emit(
                rule.siid if rule is not None else default_siid,
                rule.piid if rule is not None else 3,
                temp_val,
            )
        elif kind == "ctl_status":
            rules_60 = self._get_notify_rules(dev.pdid, elem_idx, "8260")
            rules_l = self._get_notify_rules(dev.pdid, elem_idx, "824E")
            rules_t = self._get_notify_rules(dev.pdid, elem_idx, "8266")
            r_l = rules_l[0] if rules_l else next((r for r in rules_60 if r.piid == 2 or r.fmt == "uint8"), None)
            r_t = rules_t[0] if rules_t else next(
                (r for r in rules_60 if r is not r_l and (r.piid == 3 or r.fmt != "uint8")),
                None,
            )
            if r_t is None and elem_idx == 1:
                e0_t = self._get_notify_rules(dev.pdid, 0, "8266") or self._get_notify_rules(dev.pdid, 0, "8260")
                r_t = next((r for r in e0_t if r.piid == 3 or r.fmt != "uint8"), None)
            rem = int(evt.get("remaining_time") or 0)
            in_trans = (rem & 0x3F) > 0
            if r_l is not None:
                raw_li = (
                    int(evt["target_lightness"])
                    if in_trans and "target_lightness" in evt
                    else int(evt.get("present_lightness") or 0)
                )
                _emit(
                    r_l.siid,
                    r_l.piid,
                    _lightness_to_spec(raw_li, r_l.fmt, pct_scale=_is_pct_sig_lightness_model(dev.model)),
                )
            if r_t is not None:
                temp_val = (
                    int(evt["target_temperature"])
                    if in_trans and "target_temperature" in evt
                    else int(evt.get("present_temperature") or 0)
                )
                _emit(r_t.siid, r_t.piid, temp_val)
        elif kind == "light_hsl_status":
            rules = self._get_notify_rules(dev.pdid, elem_idx, "8278")
            if not rules and elem_idx == 1:
                rules = self._get_notify_rules(dev.pdid, 0, "8278")
            rule = next((r for r in rules if r.piid == 4), None) or (rules[0] if rules else None)
            default_siid = 2 if elem_idx == 1 else (2 + elem_idx)
            _emit(
                rule.siid if rule is not None else default_siid,
                rule.piid if rule is not None else 4,
                int(evt.get("rgb") or 0),
            )
        elif kind == "gen_level_status":
            rules = self._get_notify_rules(dev.pdid, elem_idx, "8208")
            rule = rules[0] if rules else None
            if rule is not None:
                _emit(rule.siid, rule.piid, int(evt.get("present_level") or 0))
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
            if wm_iv == self.iv_index and wm_seq > 0:
                if wm_seq > 0xFFFFFF:
                    seeded = 0x1000000
                else:
                    seeded = max(seeded, min(0xFFFFFF, wm_seq + 64))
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
        seq = self._next_seq()
        if seq < 0:
            return []
        cfg_pdu = bytes([PROXY_CFG_SET_FILTER_TYPE, PROXY_FILTER_BLACKLIST])
        net_pdu = encrypt_network_pdu(
            nid=self.nid,
            enc_key=self.enc_key,
            priv_key=self.priv_key,
            iv_index=self.tx_iv_index,
            ctl=True,
            ttl=0,
            seq=seq,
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
        aszmic: int = 0,
    ) -> list[bytes]:
        """Encrypt an Access message and split into GATT Proxy `0x2ADD` SAR chunks."""
        if not self.keys_ready or not access_payload or not (1 <= dst <= 0xFFFF):
            return []
        szmic_bit = 1 if aszmic else 0
        enc_len = len(access_payload) + (8 if szmic_bit else 4)
        is_unseg = not szmic_bit and enc_len <= 15
        n_segs = 1 if is_unseg else (enc_len + 11) // 12
        if n_segs > 32:
            return []
        if self.seq > 0xFFFFFF or (max(1, self.seq) + n_segs - 1) > 0xFFFFFF:
            self.last_error = "mesh seq exhausted; awaiting IV update"
            return []
        seq0 = self._next_seq()
        if seq0 < 0:
            return []
        tx_iv = self.tx_iv_index
        enc_access = encrypt_access_payload(
            app_key=self.app_key,
            iv_index=tx_iv,
            seq=seq0,
            src=self.uni_address,
            dst=dst,
            access_payload=access_payload,
            aszmic=szmic_bit,
            aesccm_obj=self._app_ccm8 if szmic_bit else self._app_ccm4,
        )
        chunks: list[bytes] = []
        if not szmic_bit and len(enc_access) <= 15:
            lt_pdu = bytes([0x40 | (self.aid & 0x3F)]) + enc_access
            net_pdu = encrypt_network_pdu(
                nid=self.nid,
                enc_key=self.enc_key,
                priv_key=self.priv_key,
                iv_index=tx_iv,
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
        raw_net_pdus: list[bytes] = []
        for seg_o, seg_body in enumerate(segs):
            seg_seq = seq0 if seg_o == 0 else self._next_seq()
            if seg_seq < 0:
                return []
            hdr24 = (szmic_bit << 23) | (seq_zero << 10) | ((seg_o & 0x1F) << 5) | (seg_n & 0x1F)
            lt_pdu = _ST_SEG_HDR.pack(((0xC0 | (self.aid & 0x3F)) << 24) | hdr24) + seg_body
            net_pdu = encrypt_network_pdu(
                nid=self.nid,
                enc_key=self.enc_key,
                priv_key=self.priv_key,
                iv_index=tx_iv,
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
            raw_net_pdus.append(net_pdu)
            self.tx_pdus += 1
            chunks.extend(sar_encode(PROXY_MSG_NETWORK, net_pdu, mtu=mtu))
        if len(raw_net_pdus) > 1 and 1 <= dst <= 0x7FFF:
            now_m = time.monotonic()
            if self._tx_segs:
                self._prune_expired_tx_segs(now_m)
            tx_key = (dst, seq_zero)
            self._tx_segs.pop(tx_key, None)
            while len(self._tx_segs) >= _TX_SEG_CACHE_MAX:
                self._tx_segs.pop(next(iter(self._tx_segs)), None)
            self._tx_segs[tx_key] = _TxSegSession(segments=tuple(raw_net_pdus), created_at=now_m)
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
                beacon_info = _verify_secure_beacon_cached(bytes(payload[:22]), self.network_id, self.beacon_key)
                if beacon_info is None:
                    return []
                beacon_iv, beacon_iv_update = beacon_info
                if self.iv_index <= beacon_iv <= self.iv_index + 42:
                    if beacon_iv > self.iv_index:
                        self._raw_pdu_dedup.clear()
                        self._raw_pdu_ack_key.clear()
                        self._net_dedup.clear()
                        self._segs.clear()
                        self._tx_segs.clear()
                        self._completed_rx_acks.clear()
                        if not beacon_iv_update:
                            self.seq = 1
                        self.iv_index = beacon_iv
                    elif beacon_iv == self.iv_index and self.iv_update_in_progress and not beacon_iv_update:
                        self.seq = 1
                    self.iv_update_in_progress = bool(beacon_iv_update)
                    return [
                        {
                            "kind": "mesh_beacon",
                            "iv_index": self.iv_index,
                            "iv_update": self.iv_update_in_progress,
                        }
                    ]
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
                aesccm_obj_ctl=self._enc_ccm8,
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
        if len(payload) < 14 or (payload[0] & 0x7F) != (self.nid & 0x7F):
            return []
        raw_key = bytes(payload)
        if raw_key in self._raw_pdu_dedup:
            cached = self._raw_pdu_dedup.pop(raw_key, None)
            self._raw_pdu_dedup[raw_key] = cached
            ack_key = self._raw_pdu_ack_key.get(raw_key)
            if ack_key is not None:
                cached_ack = self._get_completed_rx_ack(ack_key, time.monotonic())
                if cached_ack is not None:
                    self._enqueue_seg_ack(cached_ack)
                else:
                    self._raw_pdu_ack_key.pop(raw_key, None)
            return []
        dec = decrypt_network_pdu(
            raw_key,
            nid=self.nid,
            enc_key=self.enc_key,
            priv_key=self.priv_key,
            iv_index=self.iv_index,
            skip_ctl=True,
            aesccm_obj=self._enc_ccm4,
            aesccm_obj_ctl=self._enc_ccm8,
            ecb_cipher=self._ecb_cipher,
            ecb_encryptor=self._ecb_enc,
        )
        if dec is None:
            return []
        if len(self._raw_pdu_dedup) >= _RAW_DEDUP_MAX:
            evicted = next(iter(self._raw_pdu_dedup))
            self._raw_pdu_dedup.pop(evicted, None)
            self._raw_pdu_ack_key.pop(evicted, None)
        self._raw_pdu_dedup[raw_key] = (dec.src, dec.ttl)
        if not dec.transport_pdu or (self.uni_address and dec.src == self.uni_address):
            return []
        net_dedup_key = (dec.iv_index, dec.seq, dec.src, dec.transport_pdu)
        if dec.ctl:
            parsed_ack = parse_segment_ack(dec.transport_pdu)
            if (
                parsed_ack is not None
                and self.uni_address
                and dec.dst == self.uni_address
                and net_dedup_key not in self._net_dedup
            ):
                self._record_net_dedup(net_dedup_key)
                _obo, seq_zero, block_ack = parsed_ack
                self._handle_inbound_segment_ack(dec.src, seq_zero, block_ack)
            return []
        if net_dedup_key in self._net_dedup:
            self._net_dedup.pop(net_dedup_key, None)
            self._net_dedup[net_dedup_key] = None
            return []

        lt0 = dec.transport_pdu[0]
        seg = bool(lt0 & 0x80)
        akf = bool(lt0 & 0x40)
        aid = lt0 & 0x3F
        if not akf or aid != self.aid:
            return []

        if not seg:
            if not self._is_fresh_candidate(dec.src, dec.iv_index, dec.seq):
                return []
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
            if not self._record_replay(dec.src, dec.iv_index, dec.seq):
                return []
            self._record_net_dedup(net_dedup_key)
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
        now_m = time.monotonic()
        if self._segs:
            self._prune_stale_segments(now_m)
        buf = self._segs.get(key)
        if buf is None:
            ack_key = (dec.iv_index, dec.src, dec.dst, seq_zero)
            cached_ack = self._get_completed_rx_ack(ack_key, now_m)
            if cached_ack is not None:
                self._enqueue_seg_ack(cached_ack)
                while len(self._raw_pdu_ack_key) >= _RAW_DEDUP_MAX:
                    self._raw_pdu_ack_key.pop(next(iter(self._raw_pdu_ack_key)), None)
                self._raw_pdu_ack_key[raw_key] = ack_key
                return []
            seq_auth = (dec.seq & ~0x1FFF) | seq_zero
            if seq_auth > dec.seq:
                seq_auth -= 0x2000
            if seq_auth < 0:
                return []
            if not self._is_fresh_candidate(dec.src, dec.iv_index, seq_auth):
                return []
            if len(self._segs) >= _MAX_SEG_SESSIONS:
                oldest_k = min(self._segs, key=lambda k: self._segs[k].created_at)
                self._segs.pop(oldest_k, None)
            buf = _SegBuffer(
                src=dec.src,
                dst=dec.dst,
                iv_index=dec.iv_index,
                seq_auth=seq_auth,
                aid=aid,
                szmic=szmic,
                seg_n=seg_n,
                created_at=now_m,
            )
            self._segs[key] = buf
        elif (
            seg_n != buf.seg_n
            or seg_o > buf.seg_n
            or szmic != buf.szmic
            or dec.dst != buf.dst
            or dec.iv_index != buf.iv_index
        ):
            return []
        buf.parts[seg_o] = dec.transport_pdu[4:]
        buf.raw_pdus.append(raw_key)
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
        if not self._record_replay(buf.src, buf.iv_index, buf.seq_auth):
            return []
        self._record_net_dedup(net_dedup_key)
        if (
            self.uni_address
            and buf.dst == self.uni_address
            and not _pc.is_group_address(buf.dst)
            and 1 <= buf.src <= 0x7FFF
        ):
            full_mask = (1 << (buf.seg_n + 1)) - 1
            ack_pdu = self._build_and_enqueue_seg_ack(
                dst=buf.src,
                seq_zero=buf.seq_auth & 0x1FFF,
                block_ack=full_mask,
            )
            if ack_pdu:
                ack_key = (buf.iv_index, buf.src, buf.dst, buf.seq_auth & 0x1FFF)
                self._store_completed_rx_ack(ack_key, ack_pdu, buf.raw_pdus, now_m)
        decoded = decode_access_message(buf.src, buf.dst, access)
        return [decoded] if decoded is not None else []
