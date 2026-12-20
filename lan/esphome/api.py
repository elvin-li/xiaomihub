"""Stdlib + cryptography ESPHome Native API (:6053) Bluetooth Proxy client.

Security & privacy invariants for XiaomiHub:
  - Enforces `XH_OFFLINE` and `XH_BLE_GATEWAY_OFFLINE` before opening sockets.
  - Never logs MAC addresses, Noise PSK material, DIDs, or device keys.
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import socket
import struct
import sys
import time
import functools
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, TypeVar

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Iterator

_LIB_DIR = str(Path(__file__).resolve().parents[2] / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

import safeio
from loglimit import write_line

_T = TypeVar("_T")
_DC_SLOTS = {"slots": True} if sys.version_info >= (3, 10) else {}
_OFFLINE_ENVS = ("XH_OFFLINE", "XH_BLE_GATEWAY_OFFLINE")

MSG_HELLO_REQ = 1
MSG_HELLO_RESP = 2
MSG_CONNECT_REQ = 3
MSG_CONNECT_RESP = 4
MSG_DISCONNECT_REQ = 5
MSG_DISCONNECT_RESP = 6
MSG_PING_REQ = 7
MSG_PING_RESP = 8
MSG_DEVICE_INFO_REQ = 9
MSG_DEVICE_INFO_RESP = 10
MSG_LIST_ENTITIES_REQ = 11
MSG_LIST_ENTITIES_DONE = 19
MSG_LIST_ENTITIES_SERVICE_RESP = 41
MSG_EXECUTE_SERVICE_REQ = 42

MSG_BLE_SUB_ADV_REQ = 66
MSG_BLE_DEVICE_REQ = 68
MSG_BLE_DEVICE_CONN_RESP = 69
MSG_BLE_GATT_SERVICES_REQ = 70
MSG_BLE_GATT_SERVICES_RESP = 71
MSG_BLE_GATT_SERVICES_DONE = 72
MSG_BLE_GATT_READ_REQ = 73
MSG_BLE_GATT_READ_RESP = 74
MSG_BLE_GATT_WRITE_REQ = 75
MSG_BLE_GATT_WRITE_DESC_REQ = 77
MSG_BLE_GATT_NOTIFY_REQ = 78
MSG_BLE_GATT_NOTIFY_DATA_RESP = 79
MSG_BLE_CONN_FREE_SUB_REQ = 80
MSG_BLE_CONN_FREE_RESP = 81
MSG_BLE_GATT_ERROR_RESP = 82
MSG_BLE_GATT_WRITE_RESP = 83
MSG_BLE_GATT_NOTIFY_RESP = 84
MSG_BLE_RAW_ADV_RESP = 93
MSG_BLE_SCANNER_STATE_RESP = 126

BLE_REQ_DISCONNECT = 1
BLE_REQ_CONNECT_V3_WITH_CACHE = 4
BLE_REQ_CONNECT_V3_WITHOUT_CACHE = 5
BLE_HCI_ERR_CONN_FAIL_TO_ESTABLISH = 0x3E

BLE_PROXY_FEATURE_ACTIVE_CONNECTIONS = 1 << 1
BLE_PROXY_FEATURE_REMOTE_CACHING = 1 << 2
BLE_PROXY_FEATURE_RAW_ADVERTISEMENTS = 1 << 5
FEATURE_STATE_AND_MODE = 1 << 6
BLE_ADV_FLAG_RAW = 1

SERVICE_ARG_TYPE_BOOL = 0
SERVICE_ARG_TYPE_INT = 1
SERVICE_ARG_TYPE_FLOAT = 2
SERVICE_ARG_TYPE_STRING = 3
SERVICE_ARG_TYPE_BOOL_ARRAY = 4
SERVICE_ARG_TYPE_INT_ARRAY = 5
SERVICE_ARG_TYPE_FLOAT_ARRAY = 6
SERVICE_ARG_TYPE_STRING_ARRAY = 7

_MAX_BLE_ADDR = (1 << 48) - 1

NOISE_PROTOCOL_NAME = b"Noise_NNpsk0_25519_ChaChaPoly_SHA256"
NOISE_PROLOGUE = b"NoiseAPIInit\x00\x00"
NOISE_CLIENT_HELLO = b"\x01\x00\x00"

_PING_INTERVAL_S = 15.0
_PING_TIMEOUT_S = 8.0
_RTT_EWMA_ALPHA = 0.3
_SUB_WATCHDOG_DELAYS = (10.0, 30.0, 60.0)
_RELEVANT_SVC_UUIDS = frozenset((0xFE95, 0x1828, 0x1827))
_MESH_SVC_UUIDS = frozenset((0x1828, 0x1827))

_SINGLE_BYTE_VARINTS = tuple(bytes([i]) for i in range(128))
_ST_U16_LE = struct.Struct("<H")
_ST_U32_LE = struct.Struct("<I")
_ST_F32_LE = struct.Struct("<f")
_ST_NOISE_NONCE = struct.Struct("<IQ")
_ST_NOISE_DATA_HDR = struct.Struct(">HH")
_LARGE_BYTEARRAY_BYTES = 65536
_NOISE_MAX_PAYLOAD = 65515
_CLEANUPS: set[asyncio.Future[object]] = set()


def _shrink_drained_bytearray(buf: object) -> None:
    """Release excess backing storage on drained >64 KiB ``bytearray`` buffers."""
    if isinstance(buf, bytearray) and not buf and sys.getsizeof(buf) > _LARGE_BYTEARRAY_BYTES:
        buf.clear()


def _log(msg: str) -> None:
    write_line(sys.stderr, f"[esphome-api] {msg}\n")


def _offline_env() -> str | None:
    return safeio.first_env_flag(_OFFLINE_ENVS)


def _retrieve_cleanup(fut: asyncio.Future[object]) -> None:
    _CLEANUPS.discard(fut)
    if not fut.cancelled():
        with contextlib.suppress(BaseException):
            fut.exception()


async def finish_cleanup(aw: Awaitable[_T], *, grace: float = 5.0) -> _T:
    """Await a cleanup coroutine shielded against a first cancellation."""
    fut: asyncio.Future[_T] = asyncio.ensure_future(aw)
    if not fut.done():
        _CLEANUPS.add(fut)  # type: ignore[arg-type]
    fut.add_done_callback(_retrieve_cleanup)  # type: ignore[arg-type]
    try:
        return await asyncio.shield(fut)
    except asyncio.CancelledError:
        if not fut.done():
            await asyncio.wait({fut}, timeout=grace)
        raise


def _configure_tcp_socket(writer: asyncio.StreamWriter) -> None:
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    with contextlib.suppress(OSError, AttributeError):
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    with contextlib.suppress(OSError, AttributeError):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for opt, val in (("TCP_KEEPIDLE", 30), ("TCP_KEEPALIVE", 30), ("TCP_KEEPINTVL", 10), ("TCP_KEEPCNT", 3)):
        code = getattr(socket, opt, None)
        if code is not None:
            with contextlib.suppress(OSError, AttributeError):
                sock.setsockopt(socket.IPPROTO_TCP, code, val)


def _is_valid_ble_addr(address: int) -> bool:
    return isinstance(address, int) and not isinstance(address, bool) and 0 <= address <= _MAX_BLE_ADDR


def _to_i32(val: int) -> int:
    v = int(val) & 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


@functools.lru_cache(maxsize=256)
def mac_int_to_str(address: int) -> str:
    if not _is_valid_ble_addr(address):
        raise ValueError(f"BLE address out of range: {address!r}")
    return int(address).to_bytes(6, "big").hex(":").upper()


def mac_str_to_int(mac: str) -> int:
    clean = mac.strip().replace(":", "").replace("-", "")
    if len(clean) != 12:
        raise ValueError("invalid MAC address")
    return int(clean, 16)


@dataclass(frozen=True, **_DC_SLOTS)
class ParsedBleAdv:
    """Extracted Xiaomi (`0xFE95`) & SIG Mesh (`0x1828`) advertisement fields."""

    mac: str
    rssi: int
    address_type: int = 0
    local_name: str = ""
    service_data_16: dict[int, bytes] = field(default_factory=dict)
    service_uuids_16: tuple[int, ...] = ()

    @property
    def mibeacon_raw(self) -> bytes | None:
        return self.service_data_16.get(0xFE95)

    @property
    def mesh_proxy_data(self) -> bytes | None:
        return self.service_data_16.get(0x1828)

    def match_network_id(self, network_id: bytes) -> bool:
        d = self.service_data_16.get(0x1828)
        return bool(d and len(network_id) == 8 and len(d) >= 9 and d[0] == 0x00 and d[1:9] == network_id)


_CHACHA_CLS = None


def _get_chacha_cls():
    global _CHACHA_CLS
    if _CHACHA_CLS is None:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

        _CHACHA_CLS = ChaCha20Poly1305
    return _CHACHA_CLS


def _has_relevant_ble_ad(buf: bytes | memoryview, start: int = 0, end: int | None = None) -> bool:
    pos = start
    n = len(buf) if end is None else end
    if pos + 3 <= n and buf[pos] == 0x02 and buf[pos + 1] == 0x01:
        pos += 3
    while pos < n:
        length = buf[pos]
        pos += 1
        if length == 0 or pos + length > n:
            break
        ad_type = buf[pos]
        val_len = length - 1
        val_start = pos + 1
        pos += length
        if ad_type == 0x16 and val_len >= 2:
            if _ST_U16_LE.unpack_from(buf, val_start)[0] in _RELEVANT_SVC_UUIDS:
                return True
        elif ad_type in (0x02, 0x03) and val_len >= 2:
            for off in range(0, val_len - 1, 2):
                if _ST_U16_LE.unpack_from(buf, val_start + off)[0] in _MESH_SVC_UUIDS:
                    return True
    return False


def _parse_relevant_ad_structures(
    buf: bytes | memoryview,
    start: int = 0,
    end: int | None = None,
) -> tuple[dict[int, bytes], list[int], str] | None:
    """Walk BLE LTV AD structures once, returning None unless 0xFE95/0x1828/0x1827 is present."""
    svc16: dict[int, bytes] = {}
    uuids16: list[int] = []
    relevant = False
    name_start = -1
    name_end = 0
    pos = start
    n = len(buf) if end is None else end
    if pos + 3 <= n and buf[pos] == 0x02 and buf[pos + 1] == 0x01:
        pos += 3
    mv = buf if isinstance(buf, memoryview) else memoryview(buf)
    unpack_u16 = _ST_U16_LE.unpack_from
    while pos < n:
        length = buf[pos]
        pos += 1
        if length == 0 or pos + length > n:
            break
        ad_type = buf[pos]
        val_start = pos + 1
        val_len = length - 1
        val_end = pos + length
        pos = val_end
        if ad_type == 0x16 and val_len >= 2:
            u16 = unpack_u16(buf, val_start)[0]
            if u16 in _RELEVANT_SVC_UUIDS:
                relevant = True
            svc16[u16] = bytes(mv[val_start + 2 : val_end])
        elif ad_type in (0x02, 0x03) and val_len >= 2:
            for off in range(0, val_len - 1, 2):
                u16 = unpack_u16(buf, val_start + off)[0]
                if u16 in _MESH_SVC_UUIDS:
                    relevant = True
                if u16 not in uuids16:
                    uuids16.append(u16)
        elif ad_type in (0x08, 0x09) and name_start < 0 and val_len > 0:
            name_start = val_start
            name_end = val_end
    if not relevant:
        return None
    local_name = bytes(mv[name_start:name_end]).decode("utf-8", errors="replace").strip("\x00 ") if name_start >= 0 else ""
    return svc16, uuids16, local_name


def parse_raw_ble_adv_fast(
    address: int,
    rssi: int,
    raw_ad: bytes | memoryview,
    *,
    address_type: int = 0,
    start: int = 0,
    end: int | None = None,
) -> ParsedBleAdv | None:
    """Fast-reject unrelated BLE ads before formatting MAC strings."""
    if not _is_valid_ble_addr(address):
        return None
    n = len(raw_ad) if end is None else end
    if n <= start:
        return None
    parsed = _parse_relevant_ad_structures(raw_ad, start, n)
    if parsed is None:
        return None
    svc16, uuids16, local_name = parsed
    return ParsedBleAdv(
        mac=mac_int_to_str(address),
        rssi=int(rssi),
        address_type=int(address_type),
        local_name=local_name,
        service_data_16=svc16,
        service_uuids_16=tuple(uuids16),
    )


# ---------------------------------------------------------------------------
# Minimal Protobuf Wire Codec
# ---------------------------------------------------------------------------

def pb_encode_varint(val: int) -> bytes:
    if 0 <= val < 128:
        return _SINGLE_BYTE_VARINTS[val]
    if 128 <= val < 16384:
        return bytes(((val & 0x7F) | 0x80, val >> 7))
    if val < 0:
        val &= 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def pb_decode_varint(buf: bytes | memoryview, pos: int) -> tuple[int, int]:
    n = len(buf)
    if pos >= n:
        raise ValueError("truncated protobuf varint")
    b = buf[pos]
    pos += 1
    if b < 0x80:
        return b, pos
    if pos >= n:
        raise ValueError("truncated protobuf varint")
    b2 = buf[pos]
    pos += 1
    if b2 < 0x80:
        return (b & 0x7F) | (b2 << 7), pos
    result = (b & 0x7F) | ((b2 & 0x7F) << 7)
    shift = 14
    while pos < n:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if b < 0x80:
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("protobuf varint overflow")
    raise ValueError("truncated protobuf varint")


def pb_tag(field_num: int, wire_type: int) -> bytes:
    return pb_encode_varint((field_num << 3) | wire_type)


def pb_field_varint(field_num: int, val: int, *, force: bool = False) -> bytes:
    if not val and not force:
        return b""
    return pb_tag(field_num, 0) + pb_encode_varint(val)


def pb_field_fixed32(field_num: int, val: int, *, force: bool = False) -> bytes:
    if not val and not force:
        return b""
    return pb_tag(field_num, 5) + _ST_U32_LE.pack(val & 0xFFFFFFFF)


def pb_field_bytes(field_num: int, data: bytes, *, force: bool = False) -> bytes:
    if not data and not force:
        return b""
    return pb_tag(field_num, 2) + pb_encode_varint(len(data)) + data


def pb_field_str(field_num: int, text: str, *, force: bool = False) -> bytes:
    return pb_field_bytes(field_num, text.encode("utf-8"), force=force)


def pb_field_sint32(field_num: int, val: int, *, force: bool = False) -> bytes:
    if not val and not force:
        return b""
    i32 = _to_i32(val)
    zz = ((i32 << 1) ^ (i32 >> 31)) & 0xFFFFFFFF
    return pb_tag(field_num, 0) + pb_encode_varint(zz)


def pb_field_float32(field_num: int, val: float, *, force: bool = False) -> bytes:
    fval = float(val)
    if fval == 0.0 and not force:
        return b""
    return pb_tag(field_num, 5) + _ST_F32_LE.pack(fval)


def _pb_iter_views(data: bytes | memoryview) -> Iterator[tuple[int, int, int | memoryview]]:
    mv = data if isinstance(data, memoryview) else memoryview(data)
    pos = 0
    n = len(mv)
    while pos < n:
        b = mv[pos]
        if b < 0x80:
            tag = b
            pos += 1
        else:
            tag, pos = pb_decode_varint(mv, pos)
        fnum = tag >> 3
        wtype = tag & 0x07
        if wtype == 0:
            if pos >= n:
                raise ValueError("truncated protobuf varint")
            b = mv[pos]
            if b < 0x80:
                val = b
                pos += 1
            else:
                val, pos = pb_decode_varint(mv, pos)
            yield fnum, wtype, val
        elif wtype == 1:
            if pos + 8 > n:
                break
            yield fnum, wtype, mv[pos : pos + 8]
            pos += 8
        elif wtype == 2:
            if pos >= n:
                raise ValueError("truncated protobuf varint")
            b = mv[pos]
            if b < 0x80:
                length = b
                pos += 1
            else:
                length, pos = pb_decode_varint(mv, pos)
            if pos + length > n:
                break
            yield fnum, wtype, mv[pos : pos + length]
            pos += length
        elif wtype == 5:
            if pos + 4 > n:
                break
            yield fnum, wtype, mv[pos : pos + 4]
            pos += 4
        else:
            break


# ---------------------------------------------------------------------------
# Pure-Python Noise_NNpsk0_25519_ChaChaPoly_SHA256
# ---------------------------------------------------------------------------

def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _noise_hkdf2(ck: bytes, ikm: bytes) -> tuple[bytes, bytes]:
    tk = _hmac_sha256(ck, ikm)
    o1 = _hmac_sha256(tk, b"\x01")
    o2 = _hmac_sha256(tk, o1 + b"\x02")
    return o1, o2


def _noise_hkdf3(ck: bytes, ikm: bytes) -> tuple[bytes, bytes, bytes]:
    tk = _hmac_sha256(ck, ikm)
    o1 = _hmac_sha256(tk, b"\x01")
    o2 = _hmac_sha256(tk, o1 + b"\x02")
    o3 = _hmac_sha256(tk, o2 + b"\x03")
    return o1, o2, o3


def decode_noise_psk(psk_b64: str) -> bytes:
    raw = base64.b64decode(psk_b64.strip())
    if len(raw) != 32:
        raise ValueError(f"ESPHome Noise PSK must decode to 32 bytes (got {len(raw)})")
    return raw


class NoiseCipherState:
    """Noise ChaChaPoly CipherState with 64-bit little-endian nonce."""

    __slots__ = ("_cls", "_aead", "n")
    _MAX_NONCE = (1 << 64) - 1

    def __init__(self, key: bytes | None = None) -> None:
        cls = _get_chacha_cls()
        self._cls = cls
        self._aead = cls(key) if key is not None else None
        self.n: int = 0

    def initialize_key(self, key: bytes) -> None:
        self._aead = self._cls(key)
        self.n = 0

    def _nonce(self) -> bytes:
        if self.n >= self._MAX_NONCE:
            raise ValueError("Noise cipher nonce exhausted; reconnect required")
        return _ST_NOISE_NONCE.pack(0, self.n)

    def encrypt_with_ad(self, ad: bytes, plaintext: bytes) -> bytes:
        if self._aead is None:
            return plaintext
        ct = self._aead.encrypt(self._nonce(), plaintext, ad)
        self.n += 1
        return ct

    def decrypt_with_ad(self, ad: bytes, ciphertext: bytes) -> bytes:
        if self._aead is None:
            return ciphertext
        pt = self._aead.decrypt(self._nonce(), ciphertext, ad)
        self.n += 1
        return pt


class NoiseHandshake:
    """Noise_NNpsk0_25519_ChaChaPoly_SHA256 handshake state."""

    __slots__ = ("_ck", "_cs", "_e_priv", "_h", "_re_pub", "initiator", "psk")

    def __init__(self, psk: bytes, *, initiator: bool = True) -> None:
        if len(psk) != 32:
            raise ValueError("PSK must be 32 bytes")
        self.psk = psk
        self.initiator = initiator
        h0 = _sha256(NOISE_PROTOCOL_NAME)
        self._ck = h0
        self._h = _sha256(h0 + NOISE_PROLOGUE)
        self._cs = NoiseCipherState()
        self._e_priv = None
        self._mix_psk(psk)

    def _mix_hash(self, data: bytes) -> None:
        self._h = _sha256(self._h + data)

    def _mix_key(self, ikm: bytes) -> None:
        self._ck, temp_k = _noise_hkdf2(self._ck, ikm)
        self._cs.initialize_key(temp_k)

    def _mix_psk(self, psk: bytes) -> None:
        self._ck, temp_h, temp_k = _noise_hkdf3(self._ck, psk)
        self._mix_hash(temp_h)
        self._cs.initialize_key(temp_k)

    def _encrypt_and_hash(self, pt: bytes) -> bytes:
        ct = self._cs.encrypt_with_ad(self._h, pt)
        self._mix_hash(ct)
        return ct

    def _decrypt_and_hash(self, ct: bytes) -> bytes:
        pt = self._cs.decrypt_with_ad(self._h, ct)
        self._mix_hash(ct)
        return pt

    def _split(self) -> tuple[NoiseCipherState, NoiseCipherState]:
        k1, k2 = _noise_hkdf2(self._ck, b"")
        c1, c2 = NoiseCipherState(k1), NoiseCipherState(k2)
        return (c1, c2) if self.initiator else (c2, c1)

    def write_message_1(self, payload: bytes = b"") -> bytes:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        self._e_priv = X25519PrivateKey.generate()
        e_pub = self._e_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self._mix_hash(e_pub)
        self._mix_key(e_pub)
        return e_pub + self._encrypt_and_hash(payload)

    def read_message_1(self, message: bytes) -> bytes:
        if len(message) < 32:
            raise ValueError("truncated Noise message 1")
        e_pub = message[:32]
        self._re_pub = e_pub
        self._mix_hash(e_pub)
        self._mix_key(e_pub)
        return self._decrypt_and_hash(message[32:])

    def write_message_2(self, payload: bytes = b"") -> tuple[bytes, NoiseCipherState, NoiseCipherState]:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        r_priv = X25519PrivateKey.generate()
        r_pub = r_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self._mix_hash(r_pub)
        self._mix_key(r_pub)
        dh_out = r_priv.exchange(X25519PublicKey.from_public_bytes(self._re_pub))
        self._mix_key(dh_out)
        msg = r_pub + self._encrypt_and_hash(payload)
        enc_cs, dec_cs = self._split()
        return msg, enc_cs, dec_cs

    def read_message_2(self, message: bytes) -> tuple[bytes, NoiseCipherState, NoiseCipherState]:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

        if len(message) < 32 or self._e_priv is None:
            raise ValueError("invalid Noise message 2")
        re_pub_bytes = message[:32]
        re_pub = X25519PublicKey.from_public_bytes(re_pub_bytes)
        self._mix_hash(re_pub_bytes)
        self._mix_key(re_pub_bytes)
        dh_out = self._e_priv.exchange(re_pub)
        self._mix_key(dh_out)
        pt = self._decrypt_and_hash(message[32:])
        enc_cs, dec_cs = self._split()
        return pt, enc_cs, dec_cs


# ---------------------------------------------------------------------------
# GATT Structures
# ---------------------------------------------------------------------------

def _decode_esphome_uuid(parts: list[int], short_uuid: int) -> str:
    if short_uuid:
        return f"{short_uuid:08x}-0000-1000-8000-00805f9b34fb"
    if len(parts) == 2:
        h = f"{parts[0]:016x}{parts[1]:016x}"
        return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"
    if len(parts) == 1:
        return f"{parts[0]:08x}-0000-1000-8000-00805f9b34fb"
    return ""


@dataclass(frozen=True, **_DC_SLOTS)
class GattDescriptor:
    uuid: str
    handle: int


@dataclass(frozen=True, **_DC_SLOTS)
class GattCharacteristic:
    uuid: str
    handle: int
    properties: int = 0
    descriptors: list[GattDescriptor] = field(default_factory=list)

    @property
    def cccd_handle(self) -> int:
        for d in self.descriptors:
            u = d.uuid.lower()
            if u.startswith("00002902-") or u in ("2902", "0x2902"):
                return d.handle
        return 0


@dataclass(frozen=True, **_DC_SLOTS)
class GattService:
    uuid: str
    handle: int
    characteristics: list[GattCharacteristic] = field(default_factory=list)


@dataclass(frozen=True, **_DC_SLOTS)
class EspHomeDeviceInfo:
    name: str = ""
    mac_address: str = ""
    esphome_version: str = ""
    bluetooth_proxy_feature_flags: int = 0
    bluetooth_mac_address: str = ""
    api_version_major: int = 1
    api_version_minor: int = 10


@dataclass(frozen=True, **_DC_SLOTS)
class EspHomeServiceArgDef:
    name: str
    arg_type: int = SERVICE_ARG_TYPE_STRING
    optional: bool = False


@dataclass(frozen=True, **_DC_SLOTS)
class EspHomeServiceDef:
    name: str
    key: int
    args: tuple[EspHomeServiceArgDef, ...] = ()


def _parse_service_arg_def(raw: bytes | memoryview) -> EspHomeServiceArgDef | None:
    name = ""
    arg_type = SERVICE_ARG_TYPE_STRING
    optional = False
    for fnum, wtype, val in _pb_iter_views(raw):
        if fnum == 1 and wtype == 2:
            name = bytes(val).decode("utf-8", errors="replace")  # type: ignore[arg-type]
        elif fnum == 2 and wtype == 0:
            arg_type = int(val)  # type: ignore[arg-type]
        elif fnum == 5 and wtype == 0:
            optional = bool(val)
    if not name:
        return None
    return EspHomeServiceArgDef(name=name, arg_type=arg_type, optional=optional)


def _append_pb_uuids(uuids: list[int], wtype: int, val: int | memoryview) -> None:
    if wtype == 0:
        uuids.append(int(val))  # type: ignore[arg-type]
    elif wtype == 2:
        sub = val  # type: ignore[assignment]
        p = 0
        while p < len(sub):
            v, p = pb_decode_varint(sub, p)
            uuids.append(v)


def _parse_gatt_descriptor(raw: bytes | memoryview) -> GattDescriptor:
    uuids: list[int] = []
    handle = short_uuid = 0
    for fnum, wtype, val in _pb_iter_views(raw):
        if fnum == 1:
            _append_pb_uuids(uuids, wtype, val)
        elif fnum == 2 and wtype == 0:
            handle = int(val)  # type: ignore[arg-type]
        elif fnum == 3 and wtype == 0:
            short_uuid = int(val)  # type: ignore[arg-type]
    return GattDescriptor(uuid=_decode_esphome_uuid(uuids, short_uuid), handle=handle)


def _parse_gatt_characteristic(raw: bytes | memoryview) -> GattCharacteristic:
    uuids: list[int] = []
    handle = props = short_uuid = 0
    descs: list[GattDescriptor] = []
    for fnum, wtype, val in _pb_iter_views(raw):
        if fnum == 1:
            _append_pb_uuids(uuids, wtype, val)
        elif fnum == 2 and wtype == 0:
            handle = int(val)  # type: ignore[arg-type]
        elif fnum == 3 and wtype == 0:
            props = int(val)  # type: ignore[arg-type]
        elif fnum == 4 and wtype == 2:
            descs.append(_parse_gatt_descriptor(val))  # type: ignore[arg-type]
        elif fnum == 5 and wtype == 0:
            short_uuid = int(val)  # type: ignore[arg-type]
    return GattCharacteristic(
        uuid=_decode_esphome_uuid(uuids, short_uuid),
        handle=handle,
        properties=props,
        descriptors=descs,
    )


def _parse_gatt_service(raw: bytes | memoryview) -> GattService:
    uuids: list[int] = []
    handle = short_uuid = 0
    chars: list[GattCharacteristic] = []
    for fnum, wtype, val in _pb_iter_views(raw):
        if fnum == 1:
            _append_pb_uuids(uuids, wtype, val)
        elif fnum == 2 and wtype == 0:
            handle = int(val)  # type: ignore[arg-type]
        elif fnum == 3 and wtype == 2:
            chars.append(_parse_gatt_characteristic(val))  # type: ignore[arg-type]
        elif fnum == 4 and wtype == 0:
            short_uuid = int(val)  # type: ignore[arg-type]
    return GattService(uuid=_decode_esphome_uuid(uuids, short_uuid), handle=handle, characteristics=chars)


def _parse_single_raw_adv(
    buf: bytes | memoryview,
    start: int = 0,
    end: int | None = None,
) -> tuple[bool, ParsedBleAdv | None]:
    """Parse one ``BluetoothLERawAdvertisement`` message with inlined varint decode & fast-reject."""
    addr = 0
    rssi = -75
    addr_type = 0
    data_start = -1
    data_end = 0
    pos = start
    n = len(buf) if end is None else end
    while pos < n:
        b = buf[pos]
        if b < 0x80:
            tag = b
            pos += 1
        else:
            tag, pos = pb_decode_varint(buf, pos)
        fnum = tag >> 3
        wtype = tag & 0x07
        if wtype == 0:
            if pos >= n:
                break
            b = buf[pos]
            if b < 0x80:
                val = b
                pos += 1
            else:
                val, pos = pb_decode_varint(buf, pos)
            if fnum == 1:
                addr = val
            elif fnum == 2:
                rssi = (val >> 1) ^ -(val & 1)
            elif fnum == 3:
                addr_type = val
        elif wtype == 1:
            if pos + 8 > n:
                break
            pos += 8
        elif wtype == 2:
            if pos >= n:
                break
            b = buf[pos]
            if b < 0x80:
                length = b
                pos += 1
            else:
                length, pos = pb_decode_varint(buf, pos)
            if pos + length > n:
                break
            if fnum == 4:
                data_start = pos
                data_end = pos + length
            pos += length
        elif wtype == 5:
            if pos + 4 > n:
                break
            pos += 4
        else:
            break
    if addr == 0:
        return False, None
    if not _is_valid_ble_addr(addr):
        raise ValueError(f"BLE address out of range: {addr}")
    if data_start < 0:
        return True, None
    parsed = _parse_relevant_ad_structures(buf, data_start, data_end)
    if parsed is None:
        return True, None
    svc16, uuids16, local_name = parsed
    return True, ParsedBleAdv(
        mac=mac_int_to_str(addr),
        rssi=int(rssi),
        address_type=int(addr_type),
        local_name=local_name,
        service_data_16=svc16,
        service_uuids_16=tuple(uuids16),
    )


class EspHomeApiError(Exception):
    """Raised on ESPHome API connection, handshake, or GATT errors."""

    def __init__(self, message: str, *, error_code: int = 0) -> None:
        super().__init__(message)
        self.error_code = int(error_code)


class EspHomeProxyClient:
    """Async client for one ESPHome Bluetooth Proxy (`:6053`)."""

    def __init__(
        self,
        host: str,
        port: int = 6053,
        *,
        noise_psk: str = "",
        name: str = "",
        client_info: str = "xiaomihub",
        on_raw_adv: Callable[[str, ParsedBleAdv], None] | None = None,
        on_gatt_notify: Callable[[str, int, int, bytes], None] | None = None,
        on_disconnect: Callable[[str, str], None] | None = None,
        on_scanner_state: Callable[[str, int, int, int], None] | None = None,
        on_ble_disconnect: Callable[[str, int, int], None] | None = None,
    ) -> None:
        self.host = host.strip()
        self.port = int(port)
        self.noise_psk = noise_psk.strip()
        self.name = name.strip() or f"{self.host}:{self.port}"
        self.client_info = client_info
        self._on_raw_adv = on_raw_adv
        self._on_gatt_notify = on_gatt_notify
        self._on_disconnect = on_disconnect
        self._on_scanner_state = on_scanner_state
        self._on_ble_disconnect = on_ble_disconnect

        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._enc_cs: NoiseCipherState | None = None
        self._dec_cs: NoiseCipherState | None = None
        self._rx_task: asyncio.Task | None = None
        self._ping_task: asyncio.Task | None = None
        self._sub_watchdog_task: asyncio.Task | None = None
        self._sub_retry_delays: tuple[float, ...] = _SUB_WATCHDOG_DELAYS
        self._bg_tasks: set[asyncio.Task] = set()
        self._write_lock = asyncio.Lock()
        self._connected = False
        self._closing = False
        self._peer_disconnecting = False
        self._disconnect_fired = False
        self._ble_connected_addrs: set[int] = set()

        self.device_info = EspHomeDeviceInfo(name=self.name)
        self.services: dict[str, EspHomeServiceDef] = {}
        self.connections_free: int = 0
        self.connections_limit: int = 0
        self.connections_reported: bool = False
        self.server_keepalive_interval: int = 0
        self.scanner_state: int | None = None
        self.scanner_mode: int | None = None
        self.scanner_configured_mode: int | None = None
        self.subscription_confirmed: bool = False
        self.subscription_conflict: bool = False
        self._sub_max_retries: int = 3
        self.last_ble_error: int = 0
        self.rtt_ms: float | None = None
        self.adv_count: int = 0
        self.malformed_frames: int = 0
        self.last_error: str = ""

        self._pending_one: dict[int, asyncio.Future] = {}
        self._pending_conn: dict[int, asyncio.Future] = {}
        self._pending_services: dict[int, tuple[list[GattService], asyncio.Future]] = {}
        self._pending_read: dict[tuple[int, int], asyncio.Future] = {}
        self._pending_write: dict[tuple[int, int], asyncio.Future] = {}
        self._pending_notify: dict[tuple[int, int], asyncio.Future] = {}
        self._pending_list_services: asyncio.Future | None = None

    @property
    def connected(self) -> bool:
        return self._connected

    @property
    def supports_active_ble(self) -> bool:
        return bool(self.device_info.bluetooth_proxy_feature_flags & BLE_PROXY_FEATURE_ACTIVE_CONNECTIONS)

    @property
    def supports_remote_caching(self) -> bool:
        return bool(self.device_info.bluetooth_proxy_feature_flags & BLE_PROXY_FEATURE_REMOTE_CACHING)

    @property
    def supports_raw_advertisements(self) -> bool:
        return bool(self.device_info.bluetooth_proxy_feature_flags & BLE_PROXY_FEATURE_RAW_ADVERTISEMENTS)

    @property
    def supports_scanner_state(self) -> bool:
        return bool(self.device_info.bluetooth_proxy_feature_flags & FEATURE_STATE_AND_MODE)

    @property
    def supports_adv_tx(self) -> bool:
        return "send_mesh_pdu" in self.services

    @property
    def supports_ble_proxy(self) -> bool:
        return bool(self.device_info.bluetooth_proxy_feature_flags) or self.supports_adv_tx

    @property
    def ble_connected_addrs(self) -> frozenset[int]:
        return frozenset(self._ble_connected_addrs)

    def _record_rtt(self, rtt_ms: float) -> None:
        sample = max(0.0, float(rtt_ms))
        self.rtt_ms = sample if self.rtt_ms is None else ((1.0 - _RTT_EWMA_ALPHA) * self.rtt_ms + _RTT_EWMA_ALPHA * sample)

    def _fire_disconnect(self, reason: str) -> None:
        if self._disconnect_fired or self._closing:
            return
        self._disconnect_fired = True
        if self._on_disconnect is not None:
            with contextlib.suppress(Exception):
                self._on_disconnect(self.name, reason)

    def _spawn_bg(self, coro: Awaitable[object], *, name: str = "") -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            if asyncio.iscoroutine(coro):
                coro.close()
            return
        task = loop.create_task(coro, name=name or None)
        self._bg_tasks.add(task)

        def _done(t: asyncio.Task) -> None:
            self._bg_tasks.discard(t)
            if not t.cancelled():
                with contextlib.suppress(BaseException):
                    t.exception()

        task.add_done_callback(_done)

    async def _send_control_reply(self, msg_type: int, payload: bytes, *, close_after: bool = False) -> None:
        with contextlib.suppress(Exception):
            await self._write_and_drain([(msg_type, payload)], timeout=3.0, allow_closing=close_after)
        if close_after:
            self._connected = False
            self._fire_disconnect("peer requested disconnect")
            await self.close()

    async def connect(self, timeout: float = 10.0) -> EspHomeDeviceInfo:
        offline = _offline_env()
        if offline:
            raise EspHomeApiError(f"offline mode ({offline})")
        self._closing = False
        self._peer_disconnecting = False
        self._disconnect_fired = False
        self._ble_connected_addrs.clear()
        self.connections_free = 0
        self.connections_limit = 0
        self.connections_reported = False
        self.server_keepalive_interval = 0
        self.scanner_state = None
        self.scanner_mode = None
        self.scanner_configured_mode = None
        self.subscription_confirmed = False
        self.subscription_conflict = False
        self.last_ble_error = 0
        succeeded = False
        try:
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=timeout,
            )
            _configure_tcp_socket(self._writer)
            if self.noise_psk:
                await asyncio.wait_for(self._noise_handshake(), timeout=timeout)
            else:
                self._enc_cs = None
                self._dec_cs = None

            self._connected = True
            self._rx_task = asyncio.create_task(self._rx_loop(), name=f"esphome-rx-{self.name}")

            hello_pb = pb_field_str(1, self.client_info) + pb_field_varint(2, 1) + pb_field_varint(3, 10)
            t0 = time.monotonic()
            hello_resp = await self._request_one(MSG_HELLO_REQ, hello_pb, MSG_HELLO_RESP, timeout=timeout)
            self._record_rtt((time.monotonic() - t0) * 1000.0)
            api_maj, api_min, server_name = 1, 10, self.name
            for fnum, wtype, val in _pb_iter_views(hello_resp):
                if fnum == 1 and wtype == 0:
                    api_maj = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 0:
                    api_min = int(val)  # type: ignore[arg-type]
                elif fnum == 4 and wtype == 2:
                    server_name = bytes(val).decode("utf-8", errors="replace") or server_name  # type: ignore[arg-type]
                elif fnum == 5 and wtype == 0:
                    self.server_keepalive_interval = int(val)  # type: ignore[arg-type]

            if (api_maj, api_min) < (1, 10):
                with contextlib.suppress(TimeoutError):
                    await self._request_one(MSG_CONNECT_REQ, b"", MSG_CONNECT_RESP, timeout=3.0)

            info_raw = await self._request_one(MSG_DEVICE_INFO_REQ, b"", MSG_DEVICE_INFO_RESP, timeout=timeout)
            name, mac, ver, bt_flags, bt_mac = server_name, "", "", 0, ""
            for fnum, wtype, val in _pb_iter_views(info_raw):
                if fnum == 2 and wtype == 2:
                    name = bytes(val).decode("utf-8", errors="replace") or name  # type: ignore[arg-type]
                elif fnum == 3 and wtype == 2:
                    mac = bytes(val).decode("utf-8", errors="replace")  # type: ignore[arg-type]
                elif fnum == 4 and wtype == 2:
                    ver = bytes(val).decode("utf-8", errors="replace")  # type: ignore[arg-type]
                elif fnum == 15 and wtype == 0:
                    bt_flags = int(val)  # type: ignore[arg-type]
                elif fnum == 18 and wtype == 2:
                    bt_mac = bytes(val).decode("utf-8", errors="replace")  # type: ignore[arg-type]

            self.name = name or self.name
            self.device_info = EspHomeDeviceInfo(
                name=self.name,
                mac_address=mac,
                esphome_version=ver,
                bluetooth_proxy_feature_flags=bt_flags,
                bluetooth_mac_address=bt_mac,
                api_version_major=api_maj,
                api_version_minor=api_min,
            )

            await self._discover_services(timeout=min(timeout, 5.0))
            self._ping_task = asyncio.create_task(self._ping_loop(), name=f"esphome-ping-{self.name}")
            self.last_error = ""
            succeeded = True
            return self.device_info
        except asyncio.CancelledError:
            self.last_error = "CancelledError"
            raise
        except Exception as exc:
            self.last_error = type(exc).__name__
            raise EspHomeApiError(f"{self.name}: {exc}") from exc
        finally:
            if not succeeded:
                await finish_cleanup(self.close())

    async def _noise_handshake(self) -> None:
        assert self._reader is not None and self._writer is not None
        psk = decode_noise_psk(self.noise_psk)
        hs = NoiseHandshake(psk, initiator=True)
        msg1 = hs.write_message_1(b"")
        frame1_len = len(msg1) + 1
        frame1_hdr = bytes((0x01, (frame1_len >> 8) & 0xFF, frame1_len & 0xFF))
        self._writer.write(NOISE_CLIENT_HELLO + frame1_hdr + b"\x00" + msg1)
        await self._writer.drain()

        srv_hello = await self._read_noise_raw_frame()
        if not srv_hello or srv_hello[0] != 0x01:
            raise EspHomeApiError("invalid Noise ServerHello")

        srv_hs = await self._read_noise_raw_frame()
        if not srv_hs:
            raise EspHomeApiError("empty Noise handshake response")
        if srv_hs[0] != 0x00:
            raise EspHomeApiError("Noise handshake rejected")
        _, self._enc_cs, self._dec_cs = hs.read_message_2(srv_hs[1:])

    async def _read_noise_raw_frame(self) -> bytes:
        assert self._reader is not None
        hdr = await self._reader.readexactly(3)
        if hdr[0] == 0x00:
            raise EspHomeApiError("device uses plaintext API; clear noise_psk")
        if hdr[0] != 0x01:
            raise EspHomeApiError(f"unexpected Noise indicator: 0x{hdr[0]:02x}")
        length = (hdr[1] << 8) | hdr[2]
        return await self._reader.readexactly(length)

    async def _finish_varint_stream(self, first_byte: int, second_byte: int | None = None) -> tuple[int, bool]:
        assert self._reader is not None
        result = first_byte & 0x7F
        shift = 7
        consumed_second = False
        if (first_byte & 0x80) == 0:
            return result, False
        if second_byte is not None:
            consumed_second = True
            result |= (second_byte & 0x7F) << shift
            if (second_byte & 0x80) == 0:
                return result, True
            shift += 7
        while shift <= 21:
            b = (await self._reader.readexactly(1))[0]
            result |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return result, consumed_second
            shift += 7
        raise EspHomeApiError("plaintext varint overflow")

    async def _read_frame(self) -> tuple[int, bytes | memoryview]:
        assert self._reader is not None
        if self._dec_cs is not None:
            ct = await self._read_noise_raw_frame()
            pt = self._dec_cs.decrypt_with_ad(b"", ct)
            _shrink_drained_bytearray(getattr(self._reader, "_buffer", None))
            if len(pt) < 4:
                raise EspHomeApiError("truncated Noise message header")
            msg_type, msg_len = _ST_NOISE_DATA_HDR.unpack_from(pt, 0)
            if 4 + msg_len > len(pt):
                raise EspHomeApiError(f"truncated Noise payload ({len(pt) - 4} < {msg_len})")
            return msg_type, memoryview(pt)[4 : 4 + msg_len]
        hdr = await self._reader.readexactly(3)
        if hdr[0] == 0x01:
            raise EspHomeApiError("device requires Noise PSK")
        if hdr[0] != 0x00:
            raise EspHomeApiError(f"invalid API frame indicator: 0x{hdr[0]:02x}")
        if (hdr[1] & 0x80) == 0:
            msg_len = hdr[1]
            if (hdr[2] & 0x80) == 0:
                msg_type = hdr[2]
            else:
                msg_type, _ = await self._finish_varint_stream(hdr[2])
        else:
            msg_len, consumed_third = await self._finish_varint_stream(hdr[1], hdr[2])
            if consumed_third:
                b0 = (await self._reader.readexactly(1))[0]
                msg_type, _ = await self._finish_varint_stream(b0)
            else:
                msg_type, _ = await self._finish_varint_stream(hdr[2])
        if msg_len > 65535:
            raise EspHomeApiError(f"oversized API frame ({msg_len} bytes)")
        payload = await self._reader.readexactly(msg_len) if msg_len else b""
        _shrink_drained_bytearray(getattr(self._reader, "_buffer", None))
        return msg_type, payload

    def _encode_frame_bytes(self, msg_type: int, payload: bytes) -> bytes:
        if self._enc_cs is not None:
            if len(payload) > _NOISE_MAX_PAYLOAD:
                raise EspHomeApiError(f"Noise payload too large ({len(payload)} > {_NOISE_MAX_PAYLOAD})")
            pt = _ST_NOISE_DATA_HDR.pack(msg_type, len(payload)) + payload
            ct = self._enc_cs.encrypt_with_ad(b"", pt)
            return bytes((0x01, (len(ct) >> 8) & 0xFF, len(ct) & 0xFF)) + ct
        return b"\x00" + pb_encode_varint(len(payload)) + pb_encode_varint(msg_type) + payload

    @staticmethod
    def _writer_needs_drain(writer: asyncio.StreamWriter) -> bool:
        transport = getattr(writer, "transport", None)
        if transport is None or not hasattr(transport, "get_write_buffer_size"):
            return True
        if writer.is_closing():
            return True
        try:
            high = transport.get_write_buffer_limits()[1]
            return int(transport.get_write_buffer_size()) > high
        except Exception:
            return True

    async def _write_locked(self, messages: list[tuple[int, bytes]], *, allow_closing: bool) -> None:
        async with self._write_lock:
            if self._writer is None or (self._closing and not allow_closing):
                raise EspHomeApiError("not connected")
            if len(messages) == 1:
                self._writer.write(self._encode_frame_bytes(messages[0][0], messages[0][1]))
            else:
                self._writer.write(b"".join(self._encode_frame_bytes(t, p) for t, p in messages))
            if self._writer_needs_drain(self._writer):
                await self._writer.drain()

    async def _write_and_drain(
        self,
        messages: list[tuple[int, bytes]],
        *,
        timeout: float = 8.0,
        allow_closing: bool = False,
    ) -> None:
        if not messages:
            return
        await asyncio.wait_for(self._write_locked(messages, allow_closing=allow_closing), timeout=timeout)

    async def _send_msg(self, msg_type: int, payload: bytes = b"") -> None:
        await self._write_and_drain([(msg_type, payload)])

    async def _request_one(self, req_type: int, req_pb: bytes, resp_type: int, timeout: float = 8.0) -> bytes:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bytes] = loop.create_future()
        self._pending_one[resp_type] = fut
        try:
            await self._send_msg(req_type, req_pb)
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            if self._pending_one.get(resp_type) is fut:
                self._pending_one.pop(resp_type, None)

    async def _discover_services(self, timeout: float = 5.0) -> None:
        self.services.clear()
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bool] = loop.create_future()
        self._pending_list_services = fut
        try:
            await self._send_msg(MSG_LIST_ENTITIES_REQ, b"")
            await asyncio.wait_for(fut, timeout=timeout)
        except TimeoutError:
            pass
        finally:
            if self._pending_list_services is fut:
                self._pending_list_services = None

    async def _rx_loop(self) -> None:
        reason = "EOF"
        try:
            while not self._closing and not self._peer_disconnecting:
                msg_type, payload = await self._read_frame()
                self._dispatch_message(msg_type, payload)
        except asyncio.CancelledError:
            reason = "cancelled"
        except Exception as exc:
            if not self._peer_disconnecting:
                reason = f"{type(exc).__name__}: {exc}"
                self.last_error = type(exc).__name__
        finally:
            self._connected = False
            if self._peer_disconnecting:
                reason = "peer requested disconnect"
            self._fail_pending(EspHomeApiError(f"{self.name} disconnected ({reason})"))
            if not self._peer_disconnecting:
                self._fire_disconnect(reason)

    def _ping_interval(self) -> float:
        ka = int(self.server_keepalive_interval or 0)
        if ka > 0:
            return min(max(ka / 3.0, 2.0), _PING_INTERVAL_S)
        return _PING_INTERVAL_S

    async def _ping_loop(self) -> None:
        try:
            while self._connected and not self._closing:
                await asyncio.sleep(self._ping_interval())
                if not self._connected or self._closing:
                    break
                t0 = time.monotonic()
                try:
                    await self._request_one(MSG_PING_REQ, b"", MSG_PING_RESP, timeout=_PING_TIMEOUT_S)
                    self._record_rtt((time.monotonic() - t0) * 1000.0)
                except Exception:
                    self._connected = False
                    self._fire_disconnect("ping timeout")
                    await self.close()
                    break
        except asyncio.CancelledError:
            pass

    def _fail_pending(self, exc: Exception) -> None:
        for d in (self._pending_one, self._pending_conn, self._pending_read, self._pending_write, self._pending_notify):
            for fut in list(d.values()):
                if not fut.done():
                    fut.set_exception(exc)
            d.clear()
        for _svcs, fut in list(self._pending_services.values()):
            if not fut.done():
                fut.set_exception(exc)
        self._pending_services.clear()
        if self._pending_list_services is not None and not self._pending_list_services.done():
            self._pending_list_services.set_exception(exc)
        self._pending_list_services = None

    def _dispatch_message(self, msg_type: int, payload: bytes | memoryview) -> None:
        try:
            self._dispatch_message_inner(msg_type, payload)
        except (ValueError, OverflowError, struct.error):
            self.malformed_frames += 1

    def _dispatch_message_inner(self, msg_type: int, payload: bytes | memoryview) -> None:
        if msg_type == MSG_BLE_RAW_ADV_RESP:
            cb = self._on_raw_adv
            mv = payload if isinstance(payload, memoryview) else memoryview(payload)
            pos = 0
            n = len(mv)
            while pos < n:
                b0 = mv[pos]
                if b0 < 0x80:
                    tag = b0
                    pos += 1
                else:
                    tag, pos = pb_decode_varint(mv, pos)
                fnum = tag >> 3
                wtype = tag & 0x07
                if wtype == 2:
                    if pos >= n:
                        break
                    if mv[pos] < 0x80:
                        length = mv[pos]
                        pos += 1
                    else:
                        length, pos = pb_decode_varint(mv, pos)
                    if pos + length > n:
                        break
                    if fnum == 1:
                        try:
                            has_addr, adv = _parse_single_raw_adv(mv, pos, pos + length)
                        except (ValueError, OverflowError, struct.error):
                            self.malformed_frames += 1
                            pos += length
                            continue
                        if has_addr:
                            self.adv_count += 1
                            if adv is not None and cb is not None:
                                with contextlib.suppress(Exception):
                                    cb(self.name, adv)
                    pos += length
                elif wtype == 0:
                    while pos < n and (mv[pos] & 0x80):
                        pos += 1
                    if pos < n:
                        pos += 1
                elif wtype == 1:
                    if pos + 8 > n:
                        break
                    pos += 8
                elif wtype == 5:
                    if pos + 4 > n:
                        break
                    pos += 4
                else:
                    break
            return

        if msg_type == MSG_BLE_GATT_NOTIFY_DATA_RESP:
            if self._on_gatt_notify is None:
                return
            addr = handle = 0
            data = b""
            for fnum, wtype, val in _pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    addr = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 0:
                    handle = int(val)  # type: ignore[arg-type]
                elif fnum == 3 and wtype == 2:
                    data = bytes(val)  # type: ignore[arg-type]
            if not _is_valid_ble_addr(addr):
                self.malformed_frames += 1
                return
            with contextlib.suppress(Exception):
                self._on_gatt_notify(self.name, addr, handle, data)
            return

        if msg_type == MSG_PING_REQ:
            self._spawn_bg(self._send_control_reply(MSG_PING_RESP, b""), name=f"esphome-pong-{self.name}")
            return
        if msg_type == MSG_DISCONNECT_REQ:
            self._peer_disconnecting = True
            self._spawn_bg(
                self._send_control_reply(MSG_DISCONNECT_RESP, b"", close_after=True),
                name=f"esphome-disc-{self.name}",
            )
            return

        if msg_type in self._pending_one:
            fut = self._pending_one.pop(msg_type)
            if not fut.done():
                fut.set_result(bytes(payload))
            return

        if msg_type == MSG_BLE_SCANNER_STATE_RESP:
            state = mode = cfg_mode = 0
            for fnum, wtype, val in _pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    state = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 0:
                    mode = int(val)  # type: ignore[arg-type]
                elif fnum == 3 and wtype == 0:
                    cfg_mode = int(val)  # type: ignore[arg-type]
            self.scanner_state = state
            self.scanner_mode = mode
            self.scanner_configured_mode = cfg_mode
            self.subscription_confirmed = True
            self.subscription_conflict = False
            if self._sub_watchdog_task is not None:
                self._sub_watchdog_task.cancel()
                self._sub_watchdog_task = None
            if self._on_scanner_state is not None:
                with contextlib.suppress(Exception):
                    self._on_scanner_state(self.name, state, mode, cfg_mode)
            return

        if msg_type == MSG_BLE_CONN_FREE_RESP:
            free_n = limit_n = 0
            for fnum, wtype, val in _pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    free_n = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 0:
                    limit_n = int(val)  # type: ignore[arg-type]
            self.connections_free = free_n
            self.connections_limit = limit_n
            self.connections_reported = True
            return

        if msg_type == MSG_LIST_ENTITIES_SERVICE_RESP:
            sname, skey = "", 0
            sargs: list[EspHomeServiceArgDef] = []
            for fnum, wtype, val in _pb_iter_views(payload):
                if fnum == 1 and wtype == 2:
                    sname = bytes(val).decode("utf-8", errors="replace")  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 5:
                    skey = _ST_U32_LE.unpack_from(val, 0)[0]  # type: ignore[arg-type]
                elif fnum == 3 and wtype == 2:
                    parsed_arg = _parse_service_arg_def(val)  # type: ignore[arg-type]
                    if parsed_arg is not None:
                        sargs.append(parsed_arg)
            if sname and (sname == "send_mesh_pdu" or sname in self.services or len(self.services) < 32):
                self.services[sname] = EspHomeServiceDef(name=sname, key=skey, args=tuple(sargs))
            return

        if msg_type == MSG_LIST_ENTITIES_DONE:
            if self._pending_list_services is not None and not self._pending_list_services.done():
                self._pending_list_services.set_result(True)
            return

        if msg_type == MSG_BLE_DEVICE_CONN_RESP:
            addr = connected = mtu = err = 0
            for fnum, wtype, val in _pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    addr = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 0:
                    connected = int(val)  # type: ignore[arg-type]
                elif fnum == 3 and wtype == 0:
                    mtu = int(val)  # type: ignore[arg-type]
                elif fnum == 4 and wtype == 0:
                    err = _to_i32(int(val))  # type: ignore[arg-type]
            if not _is_valid_ble_addr(addr):
                self.malformed_frames += 1
                return
            if err:
                self.last_ble_error = err
            if connected:
                self._ble_connected_addrs.add(addr)
            else:
                self._ble_connected_addrs.discard(addr)
            fut = self._pending_conn.pop(addr, None)
            if fut is not None and not fut.done():
                fut.set_result((bool(connected), mtu, err))
            elif not connected:
                exc = EspHomeApiError(f"BLE device 0x{addr:012x} disconnected (err={err})", error_code=err)
                svcs_entry = self._pending_services.pop(addr, None)
                if svcs_entry is not None and not svcs_entry[1].done():
                    svcs_entry[1].set_exception(exc)
                for pmap in (self._pending_read, self._pending_write, self._pending_notify):
                    for key in [k for k in pmap if k[0] == addr]:
                        f = pmap.pop(key, None)
                        if f is not None and not f.done():
                            f.set_exception(exc)
                if self._on_ble_disconnect is not None:
                    with contextlib.suppress(Exception):
                        self._on_ble_disconnect(self.name, addr, err)
            return

        if msg_type == MSG_BLE_GATT_SERVICES_RESP:
            addr = 0
            svcs: list[GattService] = []
            for fnum, wtype, val in _pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    addr = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 2:
                    svcs.append(_parse_gatt_service(val))  # type: ignore[arg-type]
            if not _is_valid_ble_addr(addr):
                self.malformed_frames += 1
                return
            entry = self._pending_services.get(addr)
            if entry is not None:
                entry[0].extend(svcs)
            return

        if msg_type == MSG_BLE_GATT_SERVICES_DONE:
            addr = 0
            for fnum, wtype, val in _pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    addr = int(val)  # type: ignore[arg-type]
            if not _is_valid_ble_addr(addr):
                self.malformed_frames += 1
                return
            entry = self._pending_services.pop(addr, None)
            if entry is not None and not entry[1].done():
                entry[1].set_result(entry[0])
            return

        if msg_type == MSG_BLE_GATT_READ_RESP:
            addr = handle = 0
            data = b""
            for fnum, wtype, val in _pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    addr = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 0:
                    handle = int(val)  # type: ignore[arg-type]
                elif fnum == 3 and wtype == 2:
                    data = bytes(val)  # type: ignore[arg-type]
            if not _is_valid_ble_addr(addr):
                self.malformed_frames += 1
                return
            fut = self._pending_read.pop((addr, handle), None)
            if fut is not None and not fut.done():
                fut.set_result(data)
            return

        if msg_type == MSG_BLE_GATT_WRITE_RESP:
            addr = handle = 0
            for fnum, wtype, val in _pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    addr = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 0:
                    handle = int(val)  # type: ignore[arg-type]
            if not _is_valid_ble_addr(addr):
                self.malformed_frames += 1
                return
            fut = self._pending_write.pop((addr, handle), None)
            if fut is not None and not fut.done():
                fut.set_result(True)
            return

        if msg_type == MSG_BLE_GATT_NOTIFY_RESP:
            addr = handle = 0
            for fnum, wtype, val in _pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    addr = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 0:
                    handle = int(val)  # type: ignore[arg-type]
            if not _is_valid_ble_addr(addr):
                self.malformed_frames += 1
                return
            fut = self._pending_notify.pop((addr, handle), None)
            if fut is not None and not fut.done():
                fut.set_result(True)
            return

        if msg_type == MSG_BLE_GATT_ERROR_RESP:
            addr = handle = err = 0
            for fnum, wtype, val in _pb_iter_views(payload):
                if fnum == 1 and wtype == 0:
                    addr = int(val)  # type: ignore[arg-type]
                elif fnum == 2 and wtype == 0:
                    handle = int(val)  # type: ignore[arg-type]
                elif fnum == 3 and wtype == 0:
                    err = _to_i32(int(val))  # type: ignore[arg-type]
            if not _is_valid_ble_addr(addr):
                self.malformed_frames += 1
                return
            exc = EspHomeApiError(f"GATT error {err} handle=0x{handle:x}", error_code=err)
            for pmap in (self._pending_read, self._pending_write, self._pending_notify):
                f = pmap.pop((addr, handle), None)
                if f is not None and not f.done():
                    f.set_exception(exc)
            svc_entry = self._pending_services.pop(addr, None)
            if svc_entry is not None and not svc_entry[1].done():
                svc_entry[1].set_exception(exc)
            return

    async def subscribe_ble_advertisements(self, *, raw: bool = True) -> None:
        self.subscription_confirmed = False
        self.subscription_conflict = False
        if self._sub_watchdog_task is not None:
            self._sub_watchdog_task.cancel()
            self._sub_watchdog_task = None
        use_raw = bool(raw and self.supports_raw_advertisements)
        msgs: list[tuple[int, bytes]] = [(MSG_BLE_SUB_ADV_REQ, pb_field_varint(1, BLE_ADV_FLAG_RAW if use_raw else 0))]
        if self.supports_active_ble:
            msgs.append((MSG_BLE_CONN_FREE_SUB_REQ, b""))
        await self._write_and_drain(msgs)
        if self.supports_scanner_state:
            self._sub_watchdog_task = asyncio.create_task(
                self._subscription_watchdog(raw=use_raw),
                name=f"esphome-sub-wd-{self.name}",
            )

    async def _subscription_watchdog(self, *, raw: bool) -> None:
        attempt = 0
        delays = self._sub_retry_delays or _SUB_WATCHDOG_DELAYS
        max_retries = max(1, int(getattr(self, "_sub_max_retries", 3) or 3))
        try:
            while (
                self._connected
                and not self._closing
                and not self.subscription_confirmed
                and attempt < max_retries
            ):
                delay = delays[min(attempt, len(delays) - 1)]
                await asyncio.sleep(delay)
                if not self._connected or self._closing or self.subscription_confirmed:
                    return
                if not self.subscription_conflict:
                    self.subscription_conflict = True
                    _log(f"BLE adv subscription slot conflict on proxy {self.name}; retrying")
                try:
                    await self._send_msg(MSG_BLE_SUB_ADV_REQ, pb_field_varint(1, BLE_ADV_FLAG_RAW if raw else 0))
                except Exception:
                    return
                attempt += 1
            if self._connected and not self._closing and not self.subscription_confirmed:
                self.subscription_conflict = True
                _log(
                    f"{self.name}: stopping BLE advertisement resubscribe after {attempt} attempt(s) "
                    "to avoid interrupting another active client"
                )
        except asyncio.CancelledError:
            pass

    async def gatt_connect(
        self,
        address: int,
        address_type: int = 0,
        *,
        has_cache: bool = False,
        timeout: float = 15.0,
    ) -> int:
        req_type = BLE_REQ_CONNECT_V3_WITH_CACHE if has_cache else BLE_REQ_CONNECT_V3_WITHOUT_CACHE
        pb = (
            pb_field_varint(1, address)
            + pb_field_varint(2, req_type)
            + pb_field_varint(3, 1, force=True)
            + pb_field_varint(4, address_type, force=True)
        )
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[tuple[bool, int, int]] = loop.create_future()
        self._pending_conn[address] = fut
        sent_req = False
        try:
            await self._send_msg(MSG_BLE_DEVICE_REQ, pb)
            sent_req = True
            connected, mtu, err = await asyncio.wait_for(fut, timeout=timeout)
            if not connected or err != 0:
                self.last_ble_error = err
                raise EspHomeApiError(
                    f"BLE GATT connect failed (connected={connected}, error={err})",
                    error_code=err,
                )
            self.last_ble_error = 0
            return mtu or 23
        except (TimeoutError, asyncio.TimeoutError, asyncio.CancelledError):
            if sent_req:
                await finish_cleanup(self.gatt_disconnect(address))
            raise
        finally:
            if self._pending_conn.get(address) is fut:
                self._pending_conn.pop(address, None)

    async def gatt_disconnect(self, address: int) -> None:
        if not self._connected:
            return
        with contextlib.suppress(Exception):
            pb = pb_field_varint(1, address) + pb_field_varint(2, BLE_REQ_DISCONNECT)
            await self._send_msg(MSG_BLE_DEVICE_REQ, pb)

    async def gatt_get_services(self, address: int, timeout: float = 10.0) -> list[GattService]:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[list[GattService]] = loop.create_future()
        self._pending_services[address] = ([], fut)
        try:
            await self._send_msg(MSG_BLE_GATT_SERVICES_REQ, pb_field_varint(1, address))
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            entry = self._pending_services.get(address)
            if entry is not None and entry[1] is fut:
                self._pending_services.pop(address, None)

    async def gatt_read_characteristic(self, address: int, handle: int, timeout: float = 6.0) -> bytes:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bytes] = loop.create_future()
        self._pending_read[(address, handle)] = fut
        try:
            await self._send_msg(MSG_BLE_GATT_READ_REQ, pb_field_varint(1, address) + pb_field_varint(2, handle))
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            if self._pending_read.get((address, handle)) is fut:
                self._pending_read.pop((address, handle), None)

    async def gatt_write_characteristic(
        self,
        address: int,
        handle: int,
        data: bytes,
        *,
        response: bool = False,
        timeout: float = 6.0,
    ) -> None:
        pb = (
            pb_field_varint(1, address)
            + pb_field_varint(2, handle)
            + pb_field_varint(3, 1 if response else 0)
            + pb_field_bytes(4, data, force=True)
        )
        if not response:
            await self._send_msg(MSG_BLE_GATT_WRITE_REQ, pb)
            return
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bool] = loop.create_future()
        self._pending_write[(address, handle)] = fut
        try:
            await self._send_msg(MSG_BLE_GATT_WRITE_REQ, pb)
            await asyncio.wait_for(fut, timeout=timeout)
        finally:
            if self._pending_write.get((address, handle)) is fut:
                self._pending_write.pop((address, handle), None)

    async def gatt_write_descriptor(
        self,
        address: int,
        handle: int,
        data: bytes,
        *,
        timeout: float = 6.0,
    ) -> None:
        pb = pb_field_varint(1, address) + pb_field_varint(2, handle) + pb_field_bytes(3, data, force=True)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bool] = loop.create_future()
        self._pending_write[(address, handle)] = fut
        try:
            await self._send_msg(MSG_BLE_GATT_WRITE_DESC_REQ, pb)
            await asyncio.wait_for(fut, timeout=timeout)
        finally:
            if self._pending_write.get((address, handle)) is fut:
                self._pending_write.pop((address, handle), None)

    async def gatt_start_notify(
        self,
        address: int,
        handle: int,
        *,
        cccd_handle: int = 0,
        timeout: float = 8.0,
    ) -> None:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bool] = loop.create_future()
        self._pending_notify[(address, handle)] = fut
        notify_enabled = False
        try:
            pb = pb_field_varint(1, address) + pb_field_varint(2, handle) + pb_field_varint(3, 1)
            await self._send_msg(MSG_BLE_GATT_NOTIFY_REQ, pb)
            await asyncio.wait_for(fut, timeout=timeout)
            notify_enabled = True
            if cccd_handle:
                await self.gatt_write_descriptor(address, cccd_handle, b"\x01\x00", timeout=timeout)
        except BaseException:
            if notify_enabled and self._connected:
                rollback_pb = pb_field_varint(1, address) + pb_field_varint(2, handle) + pb_field_varint(3, 0)
                with contextlib.suppress(Exception):
                    await finish_cleanup(self._send_msg(MSG_BLE_GATT_NOTIFY_REQ, rollback_pb), grace=2.0)
            raise
        finally:
            if self._pending_notify.get((address, handle)) is fut:
                self._pending_notify.pop((address, handle), None)

    async def gatt_stop_notify(self, address: int, handle: int, *, cccd_handle: int = 0) -> None:
        if not self._connected:
            return
        with contextlib.suppress(Exception):
            if cccd_handle:
                await self.gatt_write_descriptor(address, cccd_handle, b"\x00\x00")
            pb = pb_field_varint(1, address) + pb_field_varint(2, handle) + pb_field_varint(3, 0)
            await self._send_msg(MSG_BLE_GATT_NOTIFY_REQ, pb)

    def _encode_service_arg_pb(self, arg_def: EspHomeServiceArgDef, value: object) -> bytes | None:
        at = arg_def.arg_type
        if at == SERVICE_ARG_TYPE_STRING:
            return pb_field_str(4, str(value), force=True)
        if at == SERVICE_ARG_TYPE_INT:
            if isinstance(value, bool):
                return None
            try:
                ival = int(value)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                return None
            if (self.device_info.api_version_major, self.device_info.api_version_minor) >= (1, 3):
                return pb_field_sint32(5, ival, force=True)
            return pb_field_varint(2, _to_i32(ival), force=True)
        if at == SERVICE_ARG_TYPE_BOOL:
            return pb_field_varint(1, 1 if value else 0, force=True)
        if at == SERVICE_ARG_TYPE_FLOAT:
            try:
                fval = float(value)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                return None
            return pb_field_float32(3, fval, force=True)
        return None

    async def send_mesh_adv_pdus(
        self,
        net_pdus: list[bytes],
        *,
        repeat: int = 3,
        duration_ms: int = 120,
    ) -> int:
        svc = self.services.get("send_mesh_pdu")
        if svc is None or not self._connected or not net_pdus:
            return 0
        declared_args = svc.args
        if not declared_args:
            return 0
        pdu_arg = next((a for a in declared_args if a.name == "pdu_hex"), None)
        if pdu_arg is None or pdu_arg.arg_type != SERVICE_ARG_TYPE_STRING:
            return 0
        allowed_types = {
            "pdu_hex": SERVICE_ARG_TYPE_STRING,
            "repeat": SERVICE_ARG_TYPE_INT,
            "duration_ms": SERVICE_ARG_TYPE_INT,
        }
        for arg_def in declared_args:
            expected_type = allowed_types.get(arg_def.name)
            if expected_type is None or arg_def.arg_type != expected_type:
                return 0
        key_prefix = pb_field_fixed32(1, svc.key, force=True)
        msgs: list[tuple[int, bytes]] = []
        for pdu in net_pdus:
            values: dict[str, object] = {
                "pdu_hex": pdu.hex(),
                "repeat": int(repeat),
                "duration_ms": int(duration_ms),
            }
            encoded_parts = [key_prefix]
            valid = True
            for arg_def in declared_args:
                enc = self._encode_service_arg_pb(arg_def, values[arg_def.name])
                if enc is None:
                    valid = False
                    break
                encoded_parts.append(pb_field_bytes(2, enc))
            if not valid:
                return 0
            msgs.append((MSG_EXECUTE_SERVICE_REQ, b"".join(encoded_parts)))
        await self._write_and_drain(msgs)
        return len(msgs)

    async def send_mesh_adv_pdu(
        self,
        net_pdu: bytes,
        *,
        repeat: int = 3,
        duration_ms: int = 120,
    ) -> bool:
        return bool(await self.send_mesh_adv_pdus([net_pdu], repeat=repeat, duration_ms=duration_ms))

    async def close(self) -> None:
        if self._closing:
            return
        self._closing = True
        self._connected = False
        self._ble_connected_addrs.clear()
        cur_task = asyncio.current_task()
        tasks = (self._ping_task, self._sub_watchdog_task, self._rx_task, *tuple(self._bg_tasks))
        self._ping_task = None
        self._sub_watchdog_task = None
        self._rx_task = None
        self._bg_tasks.clear()
        for t in tasks:
            if t is not None and t is not cur_task:
                t.cancel()
        self._fail_pending(EspHomeApiError(f"{self.name} closed"))
        w = self._writer
        self._writer = None
        self._reader = None
        if w is not None:
            with contextlib.suppress(Exception):
                w.close()
                await asyncio.wait_for(w.wait_closed(), timeout=1.5)
