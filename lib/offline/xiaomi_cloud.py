"""One-shot Xiaomi Cloud QR login + BLE/Mesh offline key extractor.

Stdlib-only implementation matching Xiaomi's ``ENCRYPT-RC4`` (RC4-drop1024)
protocol across ``account.xiaomi.com``, ``sts.api.io.mi.com``, and
``api.io.mi.com/app``:
  1. Requests a Xiaomi login QR PNG from ``account.xiaomi.com`` and decodes it
     in pure stdlib PNG -> bitmatrix rows for local ``<canvas>`` rendering.
  2. Polls login status once per UI request and completes the ephemeral STS
     exchange without ever persisting cloud ``ssecurity`` / ``serviceToken`` to
     disk (all temporary credentials are cleared immediately in ``finally``).
  3. Pulls ``beaconkey`` (``/v2/device/blt_get_beaconkey``), Mesh control keys
     & format rules (``/v2/blemesh/ctl_info``, ``/v2/blemesh/query_dev``,
     ``/v2/blemesh/query_model``, ``/v2/blemesh/format_rules``), and multi-home
     device/room names into ``<data_dir>/local/offline-keys.json``.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
from http.cookies import CookieError, SimpleCookie
import http.cookiejar
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import string
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections import Counter
from pathlib import Path

_LIB = Path(__file__).resolve().parents[1]
if str(_LIB) not in sys.path:
    sys.path.insert(0, str(_LIB))

from offline import store
import safeio

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4 as _ARC4  # type: ignore[import-not-found]
    from cryptography.hazmat.primitives.ciphers import Cipher as _Cipher  # type: ignore[import-not-found]
except ImportError:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher as _Cipher  # type: ignore[import-not-found]
        from cryptography.hazmat.primitives.ciphers.algorithms import ARC4 as _ARC4  # type: ignore[import-not-found]
    except ImportError:
        _ARC4 = None
        _Cipher = None

_DROP_ZEROS = b"\x00" * 1024

_REGION_PREFIX = {
    "cn": "",
    "de": "de.",
    "us": "us.",
    "ru": "ru.",
    "sg": "sg.",
    "in": "i2.",
    "tw": "tw.",
    "i2": "i2.",
}
_ALLOWED_CLOUD_HOSTS = frozenset(
    {
        "account.xiaomi.com",
        "lp.account.xiaomi.com",
        "c.id.mi.com",
        "sts.api.io.mi.com",
        "api.io.mi.com",
        "de.api.io.mi.com",
        "us.api.io.mi.com",
        "ru.api.io.mi.com",
        "sg.api.io.mi.com",
        "tw.api.io.mi.com",
        "i2.api.io.mi.com",
    }
)
_ALLOWED_CLOUD_SUFFIXES = (
    "account.xiaomi.com",
    "id.mi.com",
    "api.io.mi.com",
    "fds.api.xiaomi.com",
)
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_MAX_PNG_BYTES = 1024 * 1024
_MAX_HTTP_BYTES = 4 * 1024 * 1024
_MAX_RAW_IMAGE_BYTES = 4 * 1024 * 1024
_MAX_QR_DIM = 1024
_MAX_SESSIONS = 8
_SESSION_TTL_S = 180.0
_MAX_DEVICES_QUERY = 200
_GRAY8_TRANS = b"1" * 128 + b"0" * 128
_DID_CLEAN_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SPLIT_DID_RE = re.compile(r"^(.+)\.s(\d+)$")
_HEX24_OR_32_RE = re.compile(r"^(?:[0-9a-f]{24}|[0-9a-f]{32})$")
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_SET_COOKIE_TOKEN_RE = re.compile(r"(?:^|[,;\s])(serviceToken|yetAnotherServiceToken)=([^;,\s]+)")
_INVALID_TOKEN_VALUES = frozenset({"", "expired", "deleted", "null", "none"})
_TERMINAL_QR_EXPIRED_CODES = frozenset({70016, 87001, 10002, 20003, 21327})
_RETRYABLE_LP_HTTP_STATUSES = frozenset({408, 429, 500, 502, 503, 504})
_EXPIRED_LP_HTTP_STATUSES = frozenset({401, 404, 410})
_MAX_LP_TRANSIENT_ERRORS = 8
_UA_LOWER = string.ascii_lowercase
_UA_UPPER = string.ascii_uppercase

_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(b: int) -> int:
    return ((b << 1) ^ 0x1B) & 0xFF if (b & 0x80) else ((b << 1) & 0xFF)


def _aes128_ecb_block(key: bytes, block: bytes) -> bytes:
    """Encrypt one 16-byte block with AES-128 in pure Python (no external deps)."""
    rk = list(key)
    for r in range(10):
        t = [rk[-4], rk[-3], rk[-2], rk[-1]]
        t = [_AES_SBOX[t[1]] ^ _AES_RCON[r], _AES_SBOX[t[2]], _AES_SBOX[t[3]], _AES_SBOX[t[0]]]
        for _i in range(4):
            prev_i = len(rk) - 16
            for j in range(4):
                rk.append(rk[prev_i + j] ^ t[j])
            t = rk[-4:]
    s = [block[i] ^ rk[i] for i in range(16)]
    for rnd in range(1, 11):
        s = [_AES_SBOX[b] for b in s]
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if rnd < 10:
            ns = [0] * 16
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                ns[c] = a0 ^ t ^ _xtime(a0 ^ a1)
                ns[c + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
                ns[c + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
                ns[c + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
            s = ns
        off = rnd * 16
        s = [s[i] ^ rk[off + i] for i in range(16)]
    return bytes(s)


def _cmac_subkeys(key: bytes) -> tuple[bytes, bytes]:
    def _dbl(block: bytes) -> bytes:
        val = (int.from_bytes(block, "big") << 1) & ((1 << 128) - 1)
        if block[0] & 0x80:
            val ^= 0x87
        return val.to_bytes(16, "big")

    zero_enc = _aes128_ecb_block(key, b"\x00" * 16)
    k1 = _dbl(zero_enc)
    k2 = _dbl(k1)
    return k1, k2


def _aes_cmac(key: bytes, msg: bytes) -> bytes:
    """Compute RFC 4493 AES-128-CMAC using stdlib-only AES."""
    k1, k2 = _cmac_subkeys(key)
    n = max(1, (len(msg) + 15) // 16)
    complete = len(msg) > 0 and (len(msg) % 16 == 0)
    last_start = (n - 1) * 16
    raw_last = msg[last_start:]
    if complete:
        m_last = bytes(raw_last[i] ^ k1[i] for i in range(16))
    else:
        padded = raw_last + b"\x80" + b"\x00" * (15 - len(raw_last))
        m_last = bytes(padded[i] ^ k2[i] for i in range(16))
    state = b"\x00" * 16
    for idx in range(n - 1):
        blk = msg[idx * 16 : (idx + 1) * 16]
        state = _aes128_ecb_block(key, bytes(state[i] ^ blk[i] for i in range(16)))
    return _aes128_ecb_block(key, bytes(state[i] ^ m_last[i] for i in range(16)))


def _mesh_k3(net_key: bytes) -> bytes:
    """Bluetooth Mesh Profile k3(N) derivation yielding the 8-byte Network ID."""
    salt = _aes_cmac(b"\x00" * 16, b"smk3")
    t = _aes_cmac(salt, net_key)
    return _aes_cmac(t, b"id64\x01")[8:]


def _parse_hex_key(raw: object, pat: re.Pattern[str]) -> str:
    s = str(raw or "").strip().lower()
    return s if pat.fullmatch(s) else ""


def _is_placeholder_hex_key(raw: object) -> bool:
    s = str(raw or "").strip().lower()
    return bool(s) and _HEX24_OR_32_RE.fullmatch(s) is not None and s[0] in ("0", "f") and all(ch == s[0] for ch in s)


def _extract_row_pdid(row: dict) -> int:
    extra = row.get("extra")
    for cand in (row.get("pdid"), extra.get("pdid") if isinstance(extra, dict) else None):
        if isinstance(cand, int) and not isinstance(cand, bool) and cand > 0:
            return cand
        if isinstance(cand, str) and cand.strip().isdigit():
            val = int(cand.strip())
            if val > 0:
                return val
    return 0


def _norm_key_id(raw: object) -> str:
    return str(raw or "").strip().lower()


def _collect_key_map(
    items: object,
    *,
    primary_obj: object = None,
    id_field: str = "id",
    bind_field: str = "",
) -> dict[str, tuple[str, str]]:
    """Index validated 32-hex Mesh keys as ``{id_str: (key_hex, bind_id_str)}``."""
    out: dict[str, tuple[str, str]] = {}

    def _add(obj: object, *, fallback_id: str = "") -> None:
        if not isinstance(obj, dict):
            return
        khex = _parse_hex_key(obj.get("key"), _HEX32_RE)
        if not khex:
            return
        kid = _norm_key_id(obj.get(id_field)) or fallback_id
        bind_val = _norm_key_id(obj.get(bind_field)) if bind_field else ""
        if kid and kid not in out:
            out[kid] = (khex, bind_val)

    _add(primary_obj, fallback_id="primary")
    if isinstance(items, list):
        for idx, item in enumerate(items):
            if isinstance(item, dict):
                _add(item, fallback_id=f"#{idx}")
            else:
                khex = _parse_hex_key(item, _HEX32_RE)
                if khex:
                    out.setdefault(f"#{idx}", (khex, ""))
    return out


def _parse_hex_int(s: str) -> int | None:
    try:
        return int(s, 16)
    except ValueError:
        return None


def _lookup_mapped_key(key_map: dict[str, tuple[str, str]], target_id: str) -> tuple[str, str] | None:
    if not key_map or not target_id:
        return None
    norm = _norm_key_id(target_id)
    if norm in key_map:
        return key_map[norm]
    target_num = _parse_hex_int(norm)
    if target_num is None:
        return None
    for kid, pair in key_map.items():
        if _parse_hex_int(kid) == target_num:
            return pair
    return None

_SESSION_LOCK = threading.Lock()
_QR_SESSIONS: dict[str, dict[str, object]] = {}
_SHARED_TLS_CTX: ssl.SSLContext | None = None


def _shared_tls_context() -> ssl.SSLContext:
    global _SHARED_TLS_CTX
    ctx = _SHARED_TLS_CTX
    if ctx is None:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        _SHARED_TLS_CTX = ctx
    return ctx


def _is_env_offline() -> bool:
    return safeio.is_offline_env()


def _epoch_minutes() -> int:
    # Wall-clock minute count required by Xiaomi Cloud MIoT API nonce generation.
    return int(time.time() // 60)


def normalize_region(region: object) -> str:
    reg = str(region or "cn").strip().lower()
    if reg not in _REGION_PREFIX:
        raise ValueError(f"unsupported region: {reg}")
    return reg


def _is_allowed_cloud_host(host: str) -> bool:
    """Validate DNS label syntax and match trusted Xiaomi auth/cloud host suffixes."""
    if not host or len(host) > 253 or host.startswith(".") or host.endswith("."):
        return False
    labels = host.split(".")
    if any(not _DNS_LABEL_RE.fullmatch(lbl) for lbl in labels):
        return False
    return host in _ALLOWED_CLOUD_HOSTS or any(
        host == sfx or host.endswith(f".{sfx}") for sfx in _ALLOWED_CLOUD_SUFFIXES
    )


def validate_cloud_url(raw_url: str) -> str:
    """Enforce HTTPS and strict Xiaomi Cloud host allowlist before opening sockets."""
    if not isinstance(raw_url, str) or len(raw_url) > 2048:
        raise ValueError("invalid cloud URL")
    parsed = urllib.parse.urlsplit(raw_url.strip())
    if parsed.scheme.lower() != "https":
        raise ValueError(f"blocked non-HTTPS cloud scheme: {parsed.scheme}")
    if parsed.username or parsed.password:
        raise ValueError("blocked credentials in cloud URL")
    host = (parsed.hostname or "").strip().lower()
    if not host or not _is_allowed_cloud_host(host):
        raise ValueError(f"blocked untrusted cloud host: {host or '<empty>'}")
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    else:
        raise ValueError("blocked raw IP cloud host")
    if parsed.port not in (None, 443):
        raise ValueError(f"blocked non-443 cloud port: {parsed.port}")
    return urllib.parse.urlunsplit(("https", host, parsed.path or "/", parsed.query, ""))


class RC4:
    """Stateful RC4 stream cipher compatible with Xiaomi MIoT ``ENCRYPT-RC4``."""

    __slots__ = ("_s", "_i", "_j")

    def __init__(self, key: bytes) -> None:
        if not key:
            raise ValueError("empty RC4 key")
        s = bytearray(range(256))
        j = 0
        klen = len(key)
        k = key if klen >= 256 else key * (256 // klen + 1)
        for i in range(256):
            si = s[i]
            j = (j + si + k[i]) & 0xFF
            s[i] = s[j]
            s[j] = si
        self._s = s
        self._i = 0
        self._j = 0

    def clone(self) -> "RC4":
        r = RC4.__new__(RC4)
        r._s = self._s.copy()
        r._i = self._i
        r._j = self._j
        return r

    def drop(self, n: int = 1024) -> None:
        s = self._s
        i = self._i
        j = self._j
        for _ in range(n):
            i = (i + 1) & 0xFF
            si = s[i]
            j = (j + si) & 0xFF
            s[i] = s[j]
            s[j] = si
        self._i = i
        self._j = j

    def crypt(self, data: bytes) -> bytes:
        if not data:
            return b""
        s = self._s
        i = self._i
        j = self._j
        out = bytearray(len(data))
        for idx, b in enumerate(data):
            i = (i + 1) & 0xFF
            si = s[i]
            j = (j + si) & 0xFF
            sj = s[j]
            s[i] = sj
            s[j] = si
            out[idx] = b ^ s[(si + sj) & 0xFF]
        self._i = i
        self._j = j
        return bytes(out)


def rc4(key: bytes, data: bytes) -> bytes:
    """Pure-Python standard RC4 one-shot cipher."""
    return RC4(key).crypt(data)


def _rc4_stream(signed_nonce_b64: str) -> RC4:
    """Instantiate Xiaomi MIoT RC4-drop1024 stream from base64 signed_nonce."""
    r = RC4(base64.b64decode(signed_nonce_b64))
    r.drop(1024)
    return r


def _rc4_drop1024_crypt(key: bytes, data: bytes) -> bytes:
    """Encrypt or decrypt ``data`` with RC4-drop1024 using C acceleration when available."""
    if not key:
        raise ValueError("empty RC4 key")
    if not data:
        return b""
    if _ARC4 is not None and _Cipher is not None and (len(key) * 8) in _ARC4.key_sizes:
        try:
            enc = _Cipher(_ARC4(key), mode=None).encryptor()
            enc.update(_DROP_ZEROS)
            return enc.update(data)
        except Exception:
            pass
    r = RC4(key)
    r.drop(1024)
    return r.crypt(data)


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def decode_png_to_qr_rows(png_bytes: bytes, max_dim: int = 80) -> list[str]:
    """Decode a PNG QR image via stdlib zlib into compact ``'0'/'1'`` rows for canvas."""
    if not isinstance(png_bytes, (bytes, bytearray)) or len(png_bytes) < 33 or len(png_bytes) > _MAX_PNG_BYTES:
        raise ValueError("invalid PNG length")
    data = bytes(png_bytes)
    if data[:8] != _PNG_SIG:
        raise ValueError("invalid PNG signature")

    pos = 8
    width = 0
    height = 0
    bit_depth = 0
    color_type = -1
    palette: bytes = b""
    idat_parts: list[memoryview] = []
    idat_total = 0
    mv = memoryview(data)

    while pos + 12 <= len(data):
        clen, ctype = struct.unpack_from("!I4s", mv, pos)
        pos += 8
        if clen > _MAX_PNG_BYTES or pos + clen + 4 > len(data):
            raise ValueError("truncated PNG chunk")
        if ctype == b"IHDR":
            if clen != 13:
                raise ValueError("invalid IHDR")
            width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack_from("!IIBBBBB", mv, pos)
            if not (1 <= width <= _MAX_QR_DIM and 1 <= height <= _MAX_QR_DIM):
                raise ValueError("PNG dimensions out of range")
            if comp != 0 or filt != 0 or interlace != 0:
                raise ValueError("unsupported PNG compression/interlace")
            if bit_depth not in (1, 8) or color_type not in (0, 2, 3, 4, 6):
                raise ValueError(f"unsupported PNG format depth={bit_depth} type={color_type}")
            if bit_depth == 1 and color_type not in (0, 3):
                raise ValueError("1-bit PNG requires color_type 0 or 3")
        elif ctype == b"PLTE":
            palette = data[pos : pos + clen]
        elif ctype == b"IDAT":
            idat_total += clen
            if idat_total > _MAX_PNG_BYTES:
                raise ValueError("IDAT exceeds limit")
            idat_parts.append(mv[pos : pos + clen])
        elif ctype == b"IEND":
            break
        pos += clen + 4

    if width <= 0 or height <= 0 or not idat_parts:
        raise ValueError("missing PNG image data")

    bpp_bits = {0: bit_depth, 2: 3 * bit_depth, 3: bit_depth, 4: 2 * bit_depth, 6: 4 * bit_depth}[color_type]
    stride = (width * bpp_bits + 7) // 8
    filter_bpp = max(1, (bpp_bits + 7) // 8)
    expected = height * (stride + 1)
    if expected > _MAX_RAW_IMAGE_BYTES:
        raise ValueError("decoded PNG exceeds memory limit")

    dec = zlib.decompressobj()
    raw = dec.decompress(b"".join(idat_parts), _MAX_RAW_IMAGE_BYTES + 1)
    if len(raw) <= _MAX_RAW_IMAGE_BYTES and not dec.eof:
        rem = (_MAX_RAW_IMAGE_BYTES + 1) - len(raw)
        if dec.unconsumed_tail and rem > 0:
            raw += dec.decompress(dec.unconsumed_tail, rem)
            rem = (_MAX_RAW_IMAGE_BYTES + 1) - len(raw)
        if rem > 0:
            tail = dec.flush(rem)
            if tail:
                raw += tail
    if len(raw) < expected or len(raw) > _MAX_RAW_IMAGE_BYTES:
        raise ValueError("unexpected PNG scanline size")

    if bit_depth == 1:
        if color_type == 3:
            c0 = "1" if (len(palette) < 3 or 77 * palette[0] + 150 * palette[1] + 29 * palette[2] < 32768) else "0"
            c1 = "1" if (len(palette) >= 6 and 77 * palette[3] + 150 * palette[4] + 29 * palette[5] < 32768) else "0"
        else:
            c0, c1 = "1", "0"
        bit1_lut = ["".join(c1 if (b >> sh) & 1 else c0 for sh in range(7, -1, -1)) for b in range(256)]
    elif color_type == 3:
        plen = len(palette)
        pal_trans = bytes(
            49
            if (
                (i * 3 + 3 <= plen and 77 * palette[i * 3] + 150 * palette[i * 3 + 1] + 29 * palette[i * 3 + 2] < 32768)
                or (i * 3 + 3 > plen and i == 0)
            )
            else 48
            for i in range(256)
        )

    grid: list[str] = []
    prev_row: bytes | bytearray = bytearray(stride)
    off = 0
    w2 = width * 2
    w3 = width * 3
    w4 = width * 4
    for _y in range(height):
        ftype = raw[off]
        off += 1
        if ftype == 0:
            row: bytes | bytearray = raw[off : off + stride]
        else:
            row = bytearray(raw[off : off + stride])
            if ftype == 1:
                for i in range(filter_bpp, stride):
                    row[i] = (row[i] + row[i - filter_bpp]) & 0xFF
            elif ftype == 2:
                for i in range(stride):
                    row[i] = (row[i] + prev_row[i]) & 0xFF
            elif ftype == 3:
                for i in range(stride):
                    a = row[i - filter_bpp] if i >= filter_bpp else 0
                    row[i] = (row[i] + ((a + prev_row[i]) >> 1)) & 0xFF
            elif ftype == 4:
                for i in range(stride):
                    a = row[i - filter_bpp] if i >= filter_bpp else 0
                    b = prev_row[i]
                    c = prev_row[i - filter_bpp] if i >= filter_bpp else 0
                    row[i] = (row[i] + _paeth(a, b, c)) & 0xFF
            else:
                raise ValueError(f"unsupported PNG filter type {ftype}")
        off += stride
        prev_row = row

        if bit_depth == 1:
            line = "".join(bit1_lut[b] for b in row)[:width]
        elif color_type == 0:
            line = row.translate(_GRAY8_TRANS).decode("ascii")
        elif color_type == 3:
            line = row.translate(pal_trans).decode("ascii")
        elif color_type == 2:
            line = "".join(
                "1" if 77 * row[p] + 150 * row[p + 1] + 29 * row[p + 2] < 32768 else "0"
                for p in range(0, w3, 3)
            )
        elif color_type == 4:
            line = "".join(
                "1" if row[p + 1] >= 64 and row[p] < 128 else "0"
                for p in range(0, w2, 2)
            )
        else:
            line = "".join(
                "1" if row[p + 3] >= 64 and 77 * row[p] + 150 * row[p + 1] + 29 * row[p + 2] < 32768 else "0"
                for p in range(0, w4, 4)
            )
        grid.append(line)

    y0 = -1
    y1 = -1
    x0 = width
    x1 = -1
    for y, line in enumerate(grid):
        first = line.find("1")
        if first != -1:
            if y0 < 0:
                y0 = y
            y1 = y
            if first < x0:
                x0 = first
            last = line.rfind("1")
            if last > x1:
                x1 = last
    if y0 < 0:
        raise ValueError("empty QR image")
    cropped = [line[x0 : x1 + 1] for line in grid[y0 : y1 + 1]]
    cw = len(cropped[0])
    ch = len(cropped)
    if cw <= max_dim and ch <= max_dim:
        return cropped

    first_row = cropped[0]
    run = 0
    while run < cw and first_row[run] == "1":
        run += 1
    pitch = (run / 7.0) if run >= 7 else 1.0
    dim = max(21, min(max_dim, round(cw / pitch)))
    xs = [min(cw - 1, int((mx + 0.5) * cw / dim)) for mx in range(dim)]
    out_rows: list[str] = []
    for my in range(dim):
        src = cropped[min(ch - 1, int((my + 0.5) * ch / dim))]
        out_rows.append("".join(src[sx] for sx in xs))
    return out_rows


def _is_valid_token_val(val: object) -> bool:
    v = str(val or "").strip().strip('"')
    return len(v) >= 4 and v.lower() not in _INVALID_TOKEN_VALUES


def _host_matches_suffix(host: str, suffixes: tuple[str, ...]) -> bool:
    h = host.strip().lstrip(".").rstrip(".").lower()
    return bool(h) and any(h == sfx or h.endswith(f".{sfx}") for sfx in suffixes if sfx)


def _preferred_api_hosts(region: str) -> tuple[str, ...]:
    prefix = _REGION_PREFIX[normalize_region(region)]
    api_host = f"{prefix}api.io.mi.com"
    if api_host != "api.io.mi.com":
        return (api_host, "api.io.mi.com")
    return ("api.io.mi.com",)


def _score_token_tier(eff_host: str, cname: str, preferred_hosts: tuple[str, ...]) -> int:
    pref = _host_matches_suffix(eff_host, preferred_hosts)
    is_st = cname == "serviceToken"
    return 4 if (pref and is_st) else 3 if pref else 2 if is_st else 1


def _extract_sts_cookies_from_headers(
    hdrs,
    current_host: str,
    preferred_hosts: tuple[str, ...],
) -> tuple[list[tuple[int, str]], str, str]:
    """Collect candidate tokens and user/cUser IDs from Set-Cookie headers."""
    raw_items: list[str] = []
    if hasattr(hdrs, "get_all"):
        raw_items.extend(str(v) for v in (hdrs.get_all("Set-Cookie") or ()) if v)
    elif hasattr(hdrs, "getall"):
        raw_items.extend(str(v) for v in (hdrs.getall("Set-Cookie", ()) or ()) if v)
    if not raw_items and isinstance(hdrs, dict):
        v = hdrs.get("set-cookie") or hdrs.get("Set-Cookie")
        if isinstance(v, (list, tuple)):
            raw_items.extend(str(x) for x in v if x)
        elif v:
            raw_items.append(str(v))

    candidates: list[tuple[int, str]] = []
    cookie_uid = ""
    cookie_c_uid = ""
    for hdr in raw_items:
        jar: SimpleCookie[str] = SimpleCookie()
        try:
            jar.load(str(hdr))
        except CookieError:
            continue
        for cname, morsel in jar.items():
            clean = str(morsel.value or "").strip().strip('"')
            if not clean or clean.lower() in _INVALID_TOKEN_VALUES:
                continue
            if cname == "userId":
                cookie_uid = clean
            elif cname == "cUserId":
                cookie_c_uid = clean
            elif cname in ("serviceToken", "yetAnotherServiceToken") and _is_valid_token_val(clean):
                eff_host = (str(morsel.get("domain") or "") or current_host).strip().lstrip(".").rstrip(".").lower()
                candidates.append((_score_token_tier(eff_host, cname, preferred_hosts), clean))
    return candidates, cookie_uid, cookie_c_uid


def _extract_sts_cookies_from_dict(
    cookies: dict[str, str],
    current_host: str,
    preferred_hosts: tuple[str, ...],
) -> tuple[list[tuple[int, str]], str, str]:
    candidates: list[tuple[int, str]] = []
    cookie_uid = ""
    cookie_c_uid = ""
    if not isinstance(cookies, dict):
        return candidates, cookie_uid, cookie_c_uid
    for cname, val in cookies.items():
        clean = str(val or "").strip().strip('"')
        if not clean or clean.lower() in _INVALID_TOKEN_VALUES:
            continue
        if cname == "userId":
            cookie_uid = clean
        elif cname == "cUserId":
            cookie_c_uid = clean
        elif cname in ("serviceToken", "yetAnotherServiceToken") and _is_valid_token_val(clean):
            candidates.append((_score_token_tier(current_host, str(cname), preferred_hosts), clean))
    return candidates, cookie_uid, cookie_c_uid


def _merge_best_token(
    best: tuple[int, int, str] | None,
    seq: int,
    cands: list[tuple[int, str]],
) -> tuple[tuple[int, int, str] | None, int]:
    for tier, val in cands:
        seq += 1
        cand = (tier, seq, val)
        if best is None or (cand[0], cand[1]) > (best[0], best[1]):
            best = cand
    return best, seq


def _header_get_ci(hdrs, name: str) -> str:
    if hdrs is None:
        return ""
    if hasattr(hdrs, "get") and not isinstance(hdrs, dict):
        val = hdrs.get(name)
        return str(val or "").strip()
    if isinstance(hdrs, dict):
        target = name.lower()
        for k, v in hdrs.items():
            if str(k).lower() == target:
                return str(v or "").strip()
    return ""


def _extract_set_cookie_token(hdrs) -> str:
    cands, _, _ = _extract_sts_cookies_from_headers(hdrs, "", ("api.io.mi.com",))
    if cands:
        return max(cands, key=lambda x: x[0])[1]
    raw_items: list[str] = []
    if hasattr(hdrs, "get_all"):
        raw_items.extend(hdrs.get_all("Set-Cookie") or [])
    if not raw_items and isinstance(hdrs, dict):
        v = hdrs.get("set-cookie") or hdrs.get("Set-Cookie")
        if isinstance(v, (list, tuple)):
            raw_items.extend(str(x) for x in v if x)
        elif v:
            raw_items.append(str(v))
    for hdr in raw_items:
        for m in _SET_COOKIE_TOKEN_RE.finditer(hdr):
            val = m.group(2).strip().strip('"')
            if _is_valid_token_val(val):
                return val
    return ""


class _CloudOpener:
    """Stdlib HTTPS opener capturing redirect cookies while validating every Xiaomi hop."""

    def __init__(self) -> None:
        self._jar = http.cookiejar.CookieJar()
        self._captured_tokens: list[str] = []
        ctx = _shared_tls_context()
        captured = self._captured_tokens

        class _SafeRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                tok = _extract_set_cookie_token(headers)
                if tok:
                    captured.append(tok)
                abs_url = urllib.parse.urljoin(req.full_url, newurl)
                validate_cloud_url(abs_url)
                return super().redirect_request(req, fp, code, msg, headers, abs_url)

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPCookieProcessor(self._jar),
            _SafeRedirect(),
        )
        self._no_redirect_opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ctx),
            _NoRedirect(),
        )

    def clear(self) -> None:
        self._jar.clear()
        self._captured_tokens.clear()

    def fetch_raw_hop(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        timeout: float = 12.0,
    ) -> tuple[int, object, bytes]:
        safe_url = validate_cloud_url(url)
        req = urllib.request.Request(safe_url, headers=dict(headers or {}))
        try:
            with self._no_redirect_opener.open(req, timeout=timeout) as resp:
                body = resp.read(_MAX_HTTP_BYTES + 1)
                if len(body) > _MAX_HTTP_BYTES:
                    raise ValueError("HTTP response exceeds 4 MiB limit")
                return int(resp.status), resp.headers, body
        except urllib.error.HTTPError as exc:
            try:
                if 300 <= exc.code < 400:
                    return int(exc.code), exc.headers, b""
                raise
            finally:
                with contextlib.suppress(Exception):
                    exc.close()

    def fetch(
        self,
        url: str,
        *,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> tuple[int, dict[str, str], bytes, dict[str, str]]:
        safe_url = validate_cloud_url(url)
        req = urllib.request.Request(safe_url, data=data, headers=dict(headers or {}))
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                body = resp.read(_MAX_HTTP_BYTES + 1)
                if len(body) > _MAX_HTTP_BYTES:
                    raise ValueError("HTTP response exceeds 4 MiB limit")
                tok = _extract_set_cookie_token(resp.headers)
                if tok:
                    self._captured_tokens.append(tok)
                resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
                cookies = {c.name: c.value for c in self._jar if _is_valid_token_val(c.value) or c.name in ("userId", "cUserId")}
                if "serviceToken" not in cookies and self._captured_tokens:
                    cookies["serviceToken"] = self._captured_tokens[-1]
                return int(resp.status), resp_hdrs, body, cookies
        except urllib.error.HTTPError as exc:
            try:
                tok = _extract_set_cookie_token(exc.headers)
                if tok:
                    self._captured_tokens.append(tok)
                if exc.code in (301, 302, 303, 307, 308) and self._captured_tokens:
                    return int(exc.code), {}, b"", {"serviceToken": self._captured_tokens[-1]}
                raise
            finally:
                with contextlib.suppress(Exception):
                    exc.close()


def _exchange_sts_tokens(
    cli,
    location: str,
    *,
    region: str,
    headers: dict[str, str],
    timeout: float = 12.0,
) -> tuple[str, str, str]:
    """Follow validated STS hops manually, prioritizing .api.io.mi.com tokens."""
    cur_url = validate_cloud_url(location)
    preferred_hosts = _preferred_api_hosts(region)
    best_token: tuple[int, int, str] | None = None
    seq = 0
    cookie_uid = ""
    cookie_c_uid = ""
    followed_skip = False
    use_raw_hop = callable(getattr(cli, "fetch_raw_hop", None))

    for _ in range(8):
        safe_url = validate_cloud_url(cur_url)
        cur_host = (urllib.parse.urlsplit(safe_url).hostname or "").strip().lower()
        if use_raw_hop:
            status, resp_hdrs, _body = cli.fetch_raw_hop(safe_url, headers=headers, timeout=timeout)
            resp_cookies: dict[str, str] = {}
        else:
            status, resp_hdrs, _body, resp_cookies = cli.fetch(safe_url, headers=headers, timeout=timeout)

        cands, uid_ck, cuid_ck = _extract_sts_cookies_from_headers(resp_hdrs, cur_host, preferred_hosts)
        if uid_ck:
            cookie_uid = uid_ck
        if cuid_ck:
            cookie_c_uid = cuid_ck
        best_token, seq = _merge_best_token(best_token, seq, cands)

        if isinstance(resp_cookies, dict) and resp_cookies:
            dcands, duid, dcuid = _extract_sts_cookies_from_dict(resp_cookies, cur_host, preferred_hosts)
            if duid and not cookie_uid:
                cookie_uid = duid
            if dcuid and not cookie_c_uid:
                cookie_c_uid = dcuid
            best_token, seq = _merge_best_token(best_token, seq, dcands)

        if best_token is not None and best_token[0] >= 3:
            break

        loc = _header_get_ci(resp_hdrs, "Location")
        if 300 <= status < 400 and loc:
            cur_url = validate_cloud_url(urllib.parse.urljoin(safe_url, loc))
            continue

        if not followed_skip:
            skip_vals = urllib.parse.parse_qs(urllib.parse.urlsplit(safe_url).query).get("skipUrl")
            if skip_vals and skip_vals[0]:
                followed_skip = True
                cur_url = validate_cloud_url(urllib.parse.urljoin(safe_url, skip_vals[0]))
                continue
        break

    service_token = best_token[2] if best_token is not None else ""
    return service_token, cookie_uid, cookie_c_uid


def _mihome_ua() -> str:
    rand_text = "".join(_UA_LOWER[b % 26] for b in secrets.token_bytes(12))
    agent_id = "".join(_UA_UPPER[b % 5] for b in secrets.token_bytes(13))
    return f"{rand_text}-{agent_id} APP/com.xiaomi.mihome APPV/10.5.201"


def _strip_xssi(body: bytes) -> dict:
    text = body.decode("utf-8", "replace").strip()
    if text.startswith("&&&START&&&"):
        text = text[len("&&&START&&&") :].strip()
    doc = json.loads(text)
    if not isinstance(doc, dict):
        raise ValueError("unexpected Xiaomi account JSON")
    return doc


def _clear_session_secrets(sess: object) -> None:
    if not isinstance(sess, dict):
        return
    sess["qr_data_uri"] = ""
    op = sess.pop("opener", None)
    if op is not None:
        clr = getattr(op, "clear", None)
        if callable(clr):
            clr()
        jar = getattr(op, "_jar", None)
        if jar is not None and callable(getattr(jar, "clear", None)):
            jar.clear()


def _prune_sessions_locked(now: float) -> None:
    expired = [k for k, v in _QR_SESSIONS.items() if now - float(v["created_mono"]) > _SESSION_TTL_S]
    for k in expired:
        _clear_session_secrets(_QR_SESSIONS.pop(k, None))
    while len(_QR_SESSIONS) >= _MAX_SESSIONS:
        oldest = min(_QR_SESSIONS, key=lambda k: float(_QR_SESSIONS[k]["created_mono"]))
        _clear_session_secrets(_QR_SESSIONS.pop(oldest, None))


def start_qr_login(region: str = "cn", *, opener=None) -> dict:
    """Start Xiaomi Cloud QR login session and return decoded QR bitmatrix rows."""
    if _is_env_offline():
        raise ValueError("当前环境已开启 XH_OFFLINE 断网保护，请在有网设备上扫码后粘贴密钥导入")
    reg = normalize_region(region)
    cli = opener if opener is not None else _CloudOpener()
    ua = _mihome_ua()
    dc = int(time.monotonic() * 1000) & 0xFFFFFFFF
    query = urllib.parse.urlencode(
        {
            "_qrsize": "240",
            "qs": "%3Fsid%3Dxiaomiio%26_json%3Dtrue",
            "callback": "https://sts.api.io.mi.com/sts",
            "_hasLogo": "false",
            "sid": "xiaomiio",
            "serviceParam": "",
            "_locale": "zh_CN",
            "_dc": str(dc),
        }
    )
    login_url = f"https://account.xiaomi.com/longPolling/loginUrl?{query}"
    _status, _hdrs, raw, _cookies = cli.fetch(login_url, headers={"User-Agent": ua}, timeout=12.0)
    info = _strip_xssi(raw)
    qr_url = str(info.get("qr") or "").strip()
    lp_url = str(info.get("lp") or "").strip()
    if not qr_url or not lp_url:
        raise ValueError(f"xiaomi loginUrl missing qr/lp: code={info.get('code')}")
    validate_cloud_url(qr_url)
    validate_cloud_url(lp_url)

    _qstat, _qhdrs, png_bytes, _qcookies = cli.fetch(qr_url, headers={"User-Agent": ua}, timeout=10.0)
    if len(png_bytes) > _MAX_PNG_BYTES:
        raise ValueError("PNG size exceeds 1 MiB limit")
    rows = decode_png_to_qr_rows(png_bytes)

    sid = os.urandom(16).hex()
    now = time.monotonic()
    with _SESSION_LOCK:
        _prune_sessions_locked(now)
        _QR_SESSIONS[sid] = {
            "lp_url": lp_url,
            "region": reg,
            "created_mono": now,
            "ua": ua,
            "opener": cli,
            "in_flight": False,
            "transient_errors": 0,
            "qr_data_uri": "",
        }
    return {
        "code": 0,
        "session_id": sid,
        "qr_rows": rows,
        "expires_in": int(_SESSION_TTL_S),
    }


def _signed_nonce(ssecurity: str, nonce_b64: str) -> str:
    h = hashlib.sha256()
    h.update(base64.b64decode(ssecurity))
    h.update(base64.b64decode(nonce_b64))
    return base64.b64encode(h.digest()).decode("ascii")


def _gen_nonce_b64() -> str:
    raw = os.urandom(8) + struct.pack(">Q", _epoch_minutes())[-4:]
    return base64.b64encode(raw).decode("ascii")


def _rc4_params_signature(method: str, uri: str, params: dict[str, str], signed_nonce: str) -> str:
    h = hashlib.sha1()
    h.update(method.upper().encode("utf-8"))
    h.update(b"&")
    h.update(uri.encode("utf-8"))
    for k, v in params.items():
        h.update(b"&")
        h.update(k.encode("utf-8"))
        h.update(b"=")
        h.update(v.encode("utf-8"))
    h.update(b"&")
    h.update(signed_nonce.encode("utf-8"))
    return base64.b64encode(h.digest()).decode("ascii")


def _rc4_signed_post(
    cli,
    *,
    region: str,
    uri: str,
    payload_obj: dict,
    user_id: str,
    ssecurity: str,
    service_token: str,
    ua: str = "XiaomiHub-OfflineExtractor/1.0",
    c_user_id: str = "",
) -> dict:
    prefix = _REGION_PREFIX[normalize_region(region)]
    url = f"https://{prefix}api.io.mi.com/app{uri}"
    nonce = _gen_nonce_b64()
    snonce = _signed_nonce(ssecurity, nonce)

    data_json = json.dumps(payload_obj, separators=(",", ":"), ensure_ascii=False)
    params = {"data": data_json}
    params["rc4_hash__"] = _rc4_params_signature("POST", uri, params, snonce)
    snonce_raw = base64.b64decode(snonce)
    enc_params: dict[str, str] = {
        k: base64.b64encode(_rc4_drop1024_crypt(snonce_raw, v.encode("utf-8"))).decode("ascii")
        for k, v in params.items()
    }
    enc_params["signature"] = _rc4_params_signature("POST", uri, enc_params, snonce)
    enc_params["ssecurity"] = ssecurity
    enc_params["_nonce"] = nonce

    body = urllib.parse.urlencode(enc_params).encode("utf-8")
    cookie_parts: list[str] = []
    if user_id or not c_user_id:
        cookie_parts.append(f"userId={user_id}")
    if c_user_id:
        cookie_parts.append(f"cUserId={c_user_id}")
    cookie_parts.extend(
        (
            f"yetAnotherServiceToken={service_token}",
            f"serviceToken={service_token}",
            "locale=zh_CN",
            "timezone=GMT+08:00",
            "channel=MI_APP_STORE",
        )
    )
    cookie_hdr = "; ".join(cookie_parts)
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept-Encoding": "identity",
        "User-Agent": ua,
        "x-xiaomi-protocal-flag-cli": "PROTOCAL-HTTP2",
        "MIOT-ENCRYPT-ALGORITHM": "ENCRYPT-RC4",
        "Cookie": cookie_hdr,
    }
    _st, _hdrs, resp_bytes, _cookies = cli.fetch(url, data=body, headers=headers, timeout=12.0)
    resp_text = resp_bytes.decode("utf-8", "replace").strip()
    if resp_text.startswith("&&&START&&&"):
        resp_text = resp_text[len("&&&START&&&") :].strip()
    if resp_text.startswith("{"):
        return json.loads(resp_text)
    return _strip_xssi(_rc4_drop1024_crypt(snonce_raw, base64.b64decode(resp_text)))


def sync_account_keys(
    user_id: str,
    ssecurity: str,
    service_token: str,
    region: str = "cn",
    *,
    opener=None,
    bundle_path: Path | None = None,
    user_agent: str | None = None,
    c_user_id: str = "",
) -> dict:
    """Pull BLE beaconkeys, Mesh CTL keys/unicast addrs/format rules & multi-home rooms."""
    if _is_env_offline():
        raise ValueError("当前环境已开启 XH_OFFLINE 断网保护，拒绝云端请求")
    reg = normalize_region(region)
    cli = opener if opener is not None else _CloudOpener()
    ua = user_agent or _mihome_ua()

    def _call(uri: str, params: dict) -> dict:
        return _rc4_signed_post(
            cli,
            region=reg,
            uri=uri,
            payload_obj=params,
            user_id=user_id,
            ssecurity=ssecurity,
            service_token=service_token,
            ua=ua,
            c_user_id=c_user_id,
        )

    raw_rows: list[dict] = []
    seen_dids: set[str] = set()
    owned_home_dids: set[str] = set()
    shared_home_dids: dict[str, str] = {}
    dev_list_shared_dids: set[str] = set()
    uid_norm = str(user_id or "").strip()

    def _append_rows(
        items: object,
        *,
        home_is_shared: bool | None = None,
        home_name: str = "",
    ) -> None:
        if not isinstance(items, list):
            return
        for row in items:
            if not isinstance(row, dict):
                continue
            d = str(row.get("did") or "").strip()
            if d:
                item_uid = str(row.get("uid") or "").strip()
                item_shared = bool(row.get("isShared") or row.get("share_flag"))
                if home_is_shared is True:
                    shared_home_dids.setdefault(d, home_name)
                elif home_is_shared is False:
                    if item_shared:
                        shared_home_dids.setdefault(d, home_name)
                    else:
                        owned_home_dids.add(d)
                elif item_shared or (uid_norm and item_uid and item_uid != uid_norm):
                    dev_list_shared_dids.add(d)
            if d and d in seen_dids:
                continue
            if d:
                seen_dids.add(d)
            raw_rows.append(row)

    room_by_did: dict[str, str] = {}
    try:
        homes = _call(
            "/v2/homeroom/gethome",
            {"fg": True, "fetch_share": True, "fetch_share_dev": True, "limit": 300, "app_ver": 7},
        )
        home_list = (homes.get("result") or {}).get("homelist") or []
        for home in home_list[:12]:
            if not isinstance(home, dict):
                continue
            for room in home.get("roomlist") or []:
                rname = str(room.get("name") or "").strip()
                for did in room.get("dids") or []:
                    if isinstance(did, str) and did and rname:
                        room_by_did[did] = rname
            hid = home.get("id")
            owner = home.get("uid")
            if hid and owner:
                hm_name = str(home.get("name") or "").strip()
                is_shared_hm = bool(uid_norm and str(owner).strip() != uid_norm)
                try:
                    hdevs = _call(
                        "/v2/home/home_device_list",
                        {
                            "home_owner": int(owner),
                            "home_id": int(hid),
                            "limit": 200,
                            "get_split_device": True,
                            "support_smart_home": True,
                        },
                    )
                    _append_rows(
                        (hdevs.get("result") or {}).get("list"),
                        home_is_shared=is_shared_hm,
                        home_name=hm_name,
                    )
                except Exception:
                    pass
    except Exception:
        pass

    dev_resp = _call(
        "/home/device_list",
        {"getVirtualModel": True, "getHuamiDevices": 1, "get_split_device": True, "support_smart_home": True},
    )
    if isinstance(dev_resp, dict) and dev_resp.get("code") not in (0, None) and not raw_rows:
        raise ValueError(f"xiaomi device_list rejected: code={dev_resp.get('code')}")
    _append_rows((dev_resp.get("result") or {}).get("list"))

    split_nums: dict[str, set[int]] = {}
    real_rows: list[dict] = []
    for item in raw_rows:
        did = str(item.get("did") or "").strip()
        if not did or did.startswith("miwifi."):
            continue
        m_split = _SPLIT_DID_RE.fullmatch(did)
        if m_split:
            split_nums.setdefault(m_split.group(1), set()).add(int(m_split.group(2)))
            continue
        real_rows.append(item)

    def _did_is_shared(did_s: str) -> bool:
        return (did_s in shared_home_dids or did_s in dev_list_shared_dids) and did_s not in owned_home_dids

    mesh_ctl: dict = {}
    primary_net_id = ""
    primary_app_id = ""
    netkey_map: dict[str, tuple[str, str]] = {}
    appkey_map: dict[str, tuple[str, str]] = {}
    net_key = ""
    app_key = ""
    ctl_err = ""
    try:
        ctl_resp = _call("/v2/blemesh/ctl_info", {})
        res = ctl_resp.get("result")
        if isinstance(res, dict):
            mesh_ctl = dict(res)
            pn_obj = res.get("primary_netkey")
            ca_obj = res.get("ctl_appkey")
            if isinstance(pn_obj, dict):
                primary_net_id = _norm_key_id(pn_obj.get("id"))
                net_key = _parse_hex_key(pn_obj.get("key"), _HEX32_RE)
            if isinstance(ca_obj, dict):
                primary_app_id = _norm_key_id(ca_obj.get("id"))
                app_key = _parse_hex_key(ca_obj.get("key"), _HEX32_RE)
            netkey_map = _collect_key_map(
                res.get("net_keys") or res.get("netkey_list"),
                primary_obj=pn_obj,
            )
            appkey_map = _collect_key_map(
                res.get("app_keys") or res.get("appkey_list"),
                primary_obj=ca_obj,
                bind_field="bind_id",
            )
            if not net_key and netkey_map:
                net_key = next(iter(netkey_map.values()))[0]
            if not app_key and appkey_map:
                app_key = next(iter(appkey_map.values()))[0]
        else:
            ctl_err = str(ctl_resp.get("message") or ctl_resp.get("desc") or "").strip()
    except Exception as exc:
        ctl_err = str(exc)

    imported_devs: list[dict] = []
    mesh_rules: list[dict] = []
    seen_pdids: set[int] = set()
    queried = 0
    placeholder_bkey_labels: list[str] = []
    mesh_dids: list[str] = []
    mesh_appkey_pairs: dict[str, list[tuple[str, str]]] = {}

    for item in real_rows:
        did = str(item.get("did") or "").strip()
        if not _DID_CLEAN_RE.fullmatch(did):
            continue
        mac = str(item.get("mac") or "").strip()
        raw_pdid = item.get("pdid")
        pdid = int(raw_pdid) if isinstance(raw_pdid, int) and not isinstance(raw_pdid, bool) else 0
        pid = item.get("pid")
        model = str(item.get("model") or "").strip()
        name = str(item.get("name") or "").strip()
        entry: dict[str, object] = {
            "did": did,
            "mac": mac,
            "pdid": pdid,
            "name": name,
            "room": room_by_did.get(did, ""),
            "model": model,
        }
        extra = item.get("extra")
        if isinstance(extra, dict):
            if "pri_address" in extra:
                entry["pri_address"] = extra["pri_address"]
            if "ele_num" in extra:
                entry["ele_num"] = extra["ele_num"]
            if "pdid" in extra and not entry["pdid"]:
                entry["pdid"] = extra["pdid"]
        if did in split_nums and not entry.get("ele_num"):
            entry["ele_num"] = max(split_nums[did])

        row_bkey_placeholder = False
        raw_row_bk = _parse_hex_key(
            item.get("beaconkey")
            or item.get("bindkey")
            or (extra.get("beaconkey") if isinstance(extra, dict) else None)
            or (extra.get("bindkey") if isinstance(extra, dict) else None),
            _HEX24_OR_32_RE,
        )
        if _is_placeholder_hex_key(raw_row_bk):
            row_bkey_placeholder = True
        elif raw_row_bk:
            entry["beaconkey"] = raw_row_bk

        is_mesh = pid in (16, 21, "16", "21") or "mesh" in model.lower()
        is_ble = did.startswith("blt.") or pid in (6, 16, 21, "6", "16", "21") or bool(mac)
        if is_ble and queried < _MAX_DEVICES_QUERY:
            queried += 1
            if not entry.get("beaconkey"):
                try:
                    bk_resp = _call("/v2/device/blt_get_beaconkey", {"did": did, "pdid": 1})
                    bk_res = bk_resp.get("result") or {}
                    bkey = _parse_hex_key(bk_res.get("beaconkey"), _HEX24_OR_32_RE)
                    if _is_placeholder_hex_key(bkey):
                        row_bkey_placeholder = True
                    elif bkey:
                        entry["beaconkey"] = bkey
                        row_bkey_placeholder = False
                except Exception:
                    pass
                if not entry.get("beaconkey"):
                    row_pdid = _extract_row_pdid(item)
                    if row_pdid > 1:
                        try:
                            bk_retry = _call("/v2/device/blt_get_beaconkey", {"did": did, "pdid": row_pdid})
                            bk_res2 = bk_retry.get("result") or {}
                            bkey2 = _parse_hex_key(bk_res2.get("beaconkey"), _HEX24_OR_32_RE)
                            if _is_placeholder_hex_key(bkey2):
                                row_bkey_placeholder = True
                            elif bkey2:
                                entry["beaconkey"] = bkey2
                                row_bkey_placeholder = False
                        except Exception:
                            pass
            if is_mesh:
                mesh_dids.append(did)
                try:
                    m_resp = _call("/v2/blemesh/query_dev", {"did": did})
                    m_res = m_resp.get("result")
                    if isinstance(m_res, dict):
                        for mk in ("pri_address", "ele_num", "mesh_type", "pdid", "mac"):
                            if mk in m_res and m_res[mk]:
                                entry[mk] = m_res[mk]
                        ak_list = m_res.get("appkey_id_list")
                        if isinstance(ak_list, list):
                            pairs: list[tuple[str, str]] = []
                            for ak_entry in ak_list:
                                if not isinstance(ak_entry, dict):
                                    continue
                                nid_s = _norm_key_id(ak_entry.get("net_id") or ak_entry.get("netkey_id"))
                                aid_s = _norm_key_id(ak_entry.get("app_id") or ak_entry.get("appkey_id"))
                                if nid_s or aid_s:
                                    pairs.append((nid_s, aid_s))
                            if pairs:
                                mesh_appkey_pairs[did] = pairs
                        q_bk = _parse_hex_key(m_res.get("beaconkey"), _HEX24_OR_32_RE)
                        if _is_placeholder_hex_key(q_bk):
                            row_bkey_placeholder = True
                        elif q_bk and not entry.get("beaconkey"):
                            entry["beaconkey"] = q_bk
                            row_bkey_placeholder = False
                except Exception:
                    pass
                eff_pdid = entry.get("pdid")
                if isinstance(eff_pdid, int) and eff_pdid > 0 and eff_pdid not in seen_pdids and len(seen_pdids) < 64:
                    seen_pdids.add(eff_pdid)
                    if not entry.get("ele_num"):
                        try:
                            qm = _call("/v2/blemesh/query_model", {"pdid": eff_pdid})
                            elems = (qm.get("result") or {}).get("elements")
                            if isinstance(elems, list) and 1 <= len(elems) <= 8:
                                entry["ele_num"] = len(elems)
                        except Exception:
                            pass
                    try:
                        rf = _call("/v2/blemesh/format_rules", {"pdid": eff_pdid})
                        r_res = rf.get("result")
                        if isinstance(r_res, dict):
                            mesh_rules.append({"pdid": eff_pdid, **r_res})
                    except Exception:
                        pass
        if not entry.get("beaconkey") and row_bkey_placeholder and (did.startswith("blt.") or mac):
            label = name or mac or did
            if model:
                label = f"{label} ({model})"
            placeholder_bkey_labels.append(label)
        imported_devs.append(entry)

    # Reconcile secondary NetKey / AppKey references from query_dev (appkey_id_list)
    pair_counts: Counter[tuple[str, str]] = Counter()
    own_mesh_dids = [d for d in mesh_dids if not _did_is_shared(d)]
    for did in own_mesh_dids or mesh_dids:
        for pair in mesh_appkey_pairs.get(did, ()):
            pair_counts[pair] += 1
    target_net_id, target_app_id = pair_counts.most_common(1)[0][0] if pair_counts else ("", "")
    differs_from_primary = bool(
        (target_net_id and primary_net_id and target_net_id != primary_net_id)
        or (target_app_id and primary_app_id and target_app_id != primary_app_id)
    )
    if mesh_dids and (not (net_key and app_key) or differs_from_primary):
        need_net_rpc = (not net_key) or (bool(target_net_id) and _lookup_mapped_key(netkey_map, target_net_id) is None)
        need_app_rpc = (not app_key) or (bool(target_app_id) and _lookup_mapped_key(appkey_map, target_app_id) is None)
        if need_net_rpc:
            try:
                n_resp = _call("/v2/blemesh/ctl_netkey_get", {"offset": 0, "limit": 20})
                n_res = n_resp.get("result")
                if isinstance(n_res, dict):
                    netkey_map.update(_collect_key_map(n_res.get("netkey_list") or n_res.get("net_keys")))
            except Exception:
                pass
        if need_app_rpc:
            try:
                a_resp = _call("/v2/blemesh/ctl_appkey_get", {"offset": 0, "limit": 20})
                a_res = a_resp.get("result")
                if isinstance(a_res, dict):
                    appkey_map.update(
                        _collect_key_map(a_res.get("appkey_list") or a_res.get("app_keys"), bind_field="bind_id")
                    )
            except Exception:
                pass

        cand_nk = ""
        cand_ak = ""
        if target_net_id:
            nk_pair = _lookup_mapped_key(netkey_map, target_net_id)
            if nk_pair is not None:
                cand_nk = nk_pair[0]
        elif netkey_map:
            cand_nk = next(iter(netkey_map.values()))[0]
        elif net_key:
            cand_nk = net_key

        if target_app_id:
            ak_pair = _lookup_mapped_key(appkey_map, target_app_id)
            if ak_pair is not None:
                cand_ak = ak_pair[0]
        if not cand_ak and target_net_id:
            for ak_hex, bind_id in appkey_map.values():
                if bind_id == target_net_id:
                    cand_ak = ak_hex
                    break
        if not cand_ak and not target_app_id:
            if appkey_map:
                cand_ak = next(iter(appkey_map.values()))[0]
            elif app_key:
                cand_ak = app_key

        if cand_nk and cand_ak:
            net_key = cand_nk
            app_key = cand_ak
            mesh_ctl = {
                **mesh_ctl,
                "primary_netkey": {"id": target_net_id or primary_net_id or "0", "key": net_key},
                "ctl_appkey": {"id": target_app_id or primary_app_id or "0", "key": app_key},
            }

    mesh_own_cnt = sum(1 for d in mesh_dids if not _did_is_shared(d))
    mesh_shared_cnt = len(mesh_dids) - mesh_own_cnt
    network_id_hex = _mesh_k3(bytes.fromhex(net_key)).hex() if _HEX32_RE.fullmatch(net_key) else ""

    payload: dict[str, object] = {"devices": imported_devs}
    if mesh_ctl and net_key and app_key:
        if not isinstance(mesh_ctl.get("primary_netkey"), dict) or not _HEX32_RE.fullmatch(
            str((mesh_ctl.get("primary_netkey") or {}).get("key") or "").lower()
        ):
            mesh_ctl["primary_netkey"] = {"id": primary_net_id or "0", "key": net_key}
        if not isinstance(mesh_ctl.get("ctl_appkey"), dict) or not _HEX32_RE.fullmatch(
            str((mesh_ctl.get("ctl_appkey") or {}).get("key") or "").lower()
        ):
            mesh_ctl["ctl_appkey"] = {"id": primary_app_id or "0", "key": app_key}
        payload["mesh_ctl"] = mesh_ctl
    if mesh_rules:
        payload["mesh_rules"] = mesh_rules
    stats = store.import_key_payload(payload, path=bundle_path, merge=True)
    result: dict[str, object] = {
        "code": 0,
        "status": "synced",
        **stats,
        "network_id": network_id_hex,
        "own_mesh_devices": mesh_own_cnt,
        "shared_mesh_devices": mesh_shared_cnt,
    }
    if not (net_key and app_key) and mesh_dids:
        if mesh_shared_cnt > 0 and mesh_own_cnt == 0:
            result["warning"] = (
                f"已提取 {mesh_shared_cnt} 台他人共享家庭的 Mesh 设备，但米家云端仅向家庭创建者（房主）账号返回 NetKey/AppKey；"
                "请改用家庭创建者账号扫码提取，或从原家庭导出导入真实 NetKey/AppKey"
            )
        else:
            result["warning"] = (
                f"已提取 {len(mesh_dids)} 台 Mesh 设备，但云端未返回 NetKey/AppKey"
                + (f"（{ctl_err}）" if ctl_err else "")
                + "；请在设备配置中导入家庭 NetKey/AppKey"
            )
    elif mesh_shared_cnt > 0 and mesh_own_cnt == 0:
        result["warning"] = (
            f"检测到的 {mesh_shared_cnt} 台 Mesh 设备来自他人共享家庭；米家云端仅向家庭创建者（房主）账号返回该家庭真实的 NetKey/AppKey，"
            f"当前账号提取的密钥（NetworkID: {network_id_hex or '--'}）可能与实际开关不匹配，请使用家庭创建者账号扫码提取"
        )
    elif mesh_shared_cnt > 0 and mesh_own_cnt > 0:
        result["warning"] = (
            f"其中 {mesh_shared_cnt} 台 Mesh 设备来自他人共享家庭（仅家庭创建者账号可提取该共享家庭的 NetKey/AppKey），"
            f"本账号自身 {mesh_own_cnt} 台设备不受影响"
        )
    if placeholder_bkey_labels:
        result["placeholder_beaconkey_devices"] = placeholder_bkey_labels
        preview = "、".join(placeholder_bkey_labels[:4])
        if len(placeholder_bkey_labels) > 4:
            preview += f" 等 {len(placeholder_bkey_labels)} 台"
        mb_warn = (
            f"云端对 {preview} 返回了全 f 占位符 BeaconKey（常见于部分高安全蓝牙门锁或共享设备），已自动置空；"
            "请从已绑定的多模网关本地缓存、抓包工具或房主账号获取真实 32 位 Hex 密钥后，在 MiBeacon 设备配置中手动填入"
        )
        result["warning"] = f"{result['warning']}；{mb_warn}" if result.get("warning") else mb_warn
    return result


def poll_qr_and_sync(
    session_id: str,
    *,
    opener=None,
    bundle_path: Path | None = None,
) -> dict:
    """Poll long-polling login status once; on scan confirm, extract & persist keys."""
    if _is_env_offline():
        return {"code": 403, "status": "error", "error": "当前环境已开启 XH_OFFLINE 断网保护"}
    sid = str(session_id or "").strip()
    now = time.monotonic()
    with _SESSION_LOCK:
        _prune_sessions_locked(now)
        sess = _QR_SESSIONS.get(sid)
        if sess is None:
            return {"code": 404, "status": "expired", "error": "二维码会话不存在或已过期，请重新生成"}
        if sess.get("in_flight"):
            return {"code": 0, "status": "waiting"}
        sess["in_flight"] = True

    cli = opener if opener is not None else sess.get("opener") or _CloudOpener()
    lp_url = str(sess["lp_url"])
    region = str(sess["region"])
    ua = str(sess.get("ua") or _mihome_ua())
    terminal = False
    try:
        try:
            _st, _hdrs, raw, _cookies = cli.fetch(lp_url, headers={"User-Agent": ua}, timeout=8.0)
        except ValueError as exc:
            terminal = True
            return {"code": 400, "status": "error", "error": str(exc)}
        except urllib.error.HTTPError as exc:
            code_http = int(exc.code)
            with contextlib.suppress(Exception):
                exc.close()
            if code_http in _RETRYABLE_LP_HTTP_STATUSES:
                return {"code": 0, "status": "waiting"}
            terminal = True
            if code_http in _EXPIRED_LP_HTTP_STATUSES:
                return {"code": 404, "status": "expired", "error": "二维码已过期，请重新生成"}
            if 400 <= code_http < 500:
                return {"code": 400, "status": "error", "error": f"二维码登录被拒绝 (HTTP {code_http})"}
            return {"code": 502, "status": "error", "error": f"轮询扫码状态失败 (HTTP {code_http})"}
        except (TimeoutError, socket.timeout):
            return {"code": 0, "status": "waiting"}
        except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError) as exc:
            with _SESSION_LOCK:
                cur = _QR_SESSIONS.get(sid)
                cnt = int(cur.get("transient_errors", 0)) + 1 if cur is sess else _MAX_LP_TRANSIENT_ERRORS + 1
                if cur is sess:
                    cur["transient_errors"] = cnt
            if cnt <= _MAX_LP_TRANSIENT_ERRORS:
                return {"code": 0, "status": "waiting"}
            terminal = True
            return {"code": 502, "status": "error", "error": f"轮询扫码连接中断: {type(exc).__name__}"}
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, (TimeoutError, socket.timeout)):
                return {"code": 0, "status": "waiting"}
            if isinstance(reason, (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError)):
                with _SESSION_LOCK:
                    cur = _QR_SESSIONS.get(sid)
                    cnt = int(cur.get("transient_errors", 0)) + 1 if cur is sess else _MAX_LP_TRANSIENT_ERRORS + 1
                    if cur is sess:
                        cur["transient_errors"] = cnt
                if cnt <= _MAX_LP_TRANSIENT_ERRORS:
                    return {"code": 0, "status": "waiting"}
                terminal = True
                return {"code": 502, "status": "error", "error": f"轮询扫码连接中断: {type(reason).__name__}"}
            return {"code": 502, "status": "error", "error": f"轮询扫码状态失败: {type(exc).__name__}"}
        except OSError as exc:
            return {"code": 502, "status": "error", "error": f"网络异常: {type(exc).__name__}"}

        with _SESSION_LOCK:
            cur = _QR_SESSIONS.get(sid)
            if cur is sess:
                cur["transient_errors"] = 0

        try:
            doc = _strip_xssi(raw)
        except ValueError:
            return {"code": 502, "status": "error", "error": "小米账号返回格式异常"}

        notif = str(doc.get("notificationUrl") or "").strip()
        if notif:
            terminal = True
            notif_abs = urllib.parse.urljoin("https://account.xiaomi.com", notif)
            try:
                safe_notif = validate_cloud_url(notif_abs)
            except ValueError:
                safe_notif = ""
            err_msg = (
                f"小米账号触发安全验证，请先完成验证后重试: {safe_notif}"
                if safe_notif
                else "小米账号触发安全验证，请先确认账号风控状态后重试"
            )
            return {"code": 403, "status": "error", "error": err_msg}

        code = doc.get("code")
        desc = str(doc.get("desc") or doc.get("description") or "").strip()
        low_desc = desc.lower()
        if code in _TERMINAL_QR_EXPIRED_CODES or "expired" in low_desc or "timeout" in low_desc:
            terminal = True
            return {"code": 404, "status": "expired", "error": "二维码已过期，请重新生成"}
        if code not in (0, 1, None):
            terminal = True
            return {"code": 400, "status": "error", "error": f"小米扫码登录失败 (code={code})"}

        ssecurity = str(doc.get("ssecurity") or "").strip()
        location = str(doc.get("location") or "").strip()
        user_id = str(doc.get("userId") or "").strip()
        c_user_id = str(doc.get("cUserId") or "").strip()
        if not ssecurity or not location:
            return {"code": 0, "status": "waiting"}

        terminal = True
        with _SESSION_LOCK:
            _clear_session_secrets(_QR_SESSIONS.pop(sid, None))

        service_token = ""
        try:
            service_token, cookie_uid, cookie_c_uid = _exchange_sts_tokens(
                cli,
                location,
                region=region,
                headers={"User-Agent": ua},
                timeout=12.0,
            )
            user_id = user_id or cookie_uid
            c_user_id = c_user_id or cookie_c_uid
            if not service_token:
                return {"code": 502, "status": "error", "error": "未能获取有效 serviceToken"}
            if not user_id and not c_user_id:
                return {"code": 502, "status": "error", "error": "未能获取账号身份标识 (userId/cUserId)"}
            return sync_account_keys(
                user_id,
                ssecurity,
                service_token,
                region,
                opener=cli,
                bundle_path=bundle_path,
                user_agent=ua,
                c_user_id=c_user_id,
            )
        except Exception as exc:
            return {"code": 502, "status": "error", "error": f"拉取设备密钥失败: {exc}"}
        finally:
            ssecurity = ""
            service_token = ""
            user_id = ""
            c_user_id = ""
    finally:
        with _SESSION_LOCK:
            if terminal:
                _clear_session_secrets(_QR_SESSIONS.pop(sid, None))
            else:
                cur = _QR_SESSIONS.get(sid)
                if cur is sess:
                    cur["in_flight"] = False
        if terminal:
            clr = getattr(cli, "clear", None)
            if callable(clr):
                clr()
            jar = getattr(cli, "_jar", None)
            if jar is not None and callable(getattr(jar, "clear", None)):
                jar.clear()
