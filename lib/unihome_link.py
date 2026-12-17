"""Zero-dependency native UniHome fast-link server (docs/link-protocol.md v1).

Exposes local BLE / BLE Mesh state pushes and sub-millisecond control over a
persistent binary-framed stream (Unix domain socket and/or TCP 18089) so
UniHome talks directly to xiaomihub without an MQTT broker hop.

Invariants:
  - Pure Python 3 stdlib; plaintext LAN/loopback stream with optional HMAC-SHA256 auth.
  - Zero idle threads or listening sockets when `enabled: false`.
  - Bounded `O_NOFOLLOW` config reads, atomic `0600` config writes, key redacted.
  - Honors `XH_OFFLINE` and `XH_UNIHOME_LINK_OFFLINE`.
"""
from __future__ import annotations

import collections
import hashlib
import hmac
import ipaddress
import math
import os
import re
import secrets
import selectors
import socket
import stat
import struct
import sys
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

_FILE_ROOT = Path(__file__).resolve().parents[1]
_LIB = Path(__file__).resolve().parent
for _p in (_FILE_ROOT, _LIB):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ha_mqtt
import ble_config
from loglimit import RateLimitedLog, flush_all, write_line
from offline import store as offline_store
import safeio
from net import tcp_splice, wake_loop

# ---- Protocol constants (docs/link-protocol.md v1) -------------------------
VERSION = 1
MAX_FRAME = 4 << 20
MAX_ITEMS = 262144
MAX_DEPTH = 16
_SUB_PROPS_CHUNK = 8192
_SUB_FRAME_MAX_BYTES = 512 * 1024
_PRE_AUTH_MAX_FRAME = 4096
_DEVICES_COALESCE_S = 0.015
NONCE_LEN = 16
_CTX_SERVER = b"xhl1-server"
_CTX_CLIENT = b"xhl1-client"

SENSOR_SIID = 90
SENSOR_PIIDS: dict[str, int] = {
    "temperature": 1,
    "humidity": 2,
    "battery": 3,
    "illuminance": 4,
    "opening": 5,
    "occupancy": 6,
    "no_motion_seconds": 7,
    "moisture": 8,
    "smoke": 9,
    "action": 10,
    "rssi": 11,
}
_BOOL_SENSOR_KEYS = frozenset({"opening", "occupancy", "moisture", "smoke"})

T_NONE, T_FALSE, T_TRUE, T_INT, T_FLOAT, T_STR, T_BYTES, T_LIST, T_MAP = range(9)
T_FIXINT = 0x40
_FIXINT_MAX = 63

HELLO, WELCOME, AUTH, READY, PING, PONG, BYE = 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x08
SUB, PROPS, EVENT, AVAIL, DEVICES, BRIDGE = 0x10, 0x12, 0x13, 0x14, 0x15, 0x16
GET, SET, ACTION = 0x20, 0x21, 0x22
RESULT, ERROR = 0x7E, 0x7F

E_PROTOCOL, E_AUTH, E_VERSION, E_UNKNOWN_TYPE, E_BAD_REQUEST, E_BUSY, E_INTERNAL = 1, 2, 3, 4, 5, 6, 7
ERR_NOT_FOUND = -4004
ERR_READONLY = -4003
ERR_UNREADABLE = -4001

_F64 = struct.Struct(">d")
_EMPTY = object()

DEFAULT_ENABLED = False
DEFAULT_HOST = "127.0.0.1"
DEFAULT_TCP_PORT = 18089
DEFAULT_SOCKET_PATH = "/tmp/xiaomihub/link.sock"

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_HOST_RE = re.compile(r"^(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9._-]{1,253})$")
_MAX_FILE_BYTES = 16 * 1024
_MAX_CLIENTS = 16
_MAX_DEVICES = 1024
_MAX_PROPS_PER_DEV = 128
_MAX_WRITE_BUF = 8 << 20
_HANDSHAKE_TIMEOUT_S = 10.0
_DEVINFO_SYNC_S = 15.0


def log(msg: str) -> None:
    write_line(sys.stderr, f"[unihome-link] {msg}\n")


_link_log = RateLimitedLog(log, burst=12, window=60.0)


def _is_offline() -> bool:
    return safeio.is_offline_env("XH_UNIHOME_LINK_OFFLINE")


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


_MISSING = object()
_ACTION_KEY = (SENSOR_SIID, SENSOR_PIIDS["action"])
_RSSI_KEY = (SENSOR_SIID, SENSOR_PIIDS["rssi"])


# ---- Wire codec (pure stdlib, byte-identical to unihome.transports.xiaomihub.link.codec)
class CodecError(ValueError):
    """Malformed or oversized link frame."""


def enc_uvarint(n: int) -> bytes:
    if n < 0:
        raise CodecError("negative uvarint")
    if n <= 0x7F:
        return bytes((n,))
    out = bytearray()
    while n > 0x7F:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def _enc_uvarint_into(n: int, out: bytearray) -> None:
    if n < 0:
        raise CodecError("negative uvarint")
    while n > 0x7F:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)


def dec_uvarint(
    buf: bytes | bytearray | memoryview,
    pos: int,
    limit: int | None = None,
) -> tuple[int, int]:
    end = len(buf) if limit is None else limit
    n = shift = 0
    while True:
        if pos >= end:
            raise CodecError("truncated varint")
        b = buf[pos]
        pos += 1
        if shift == 63 and b > 1:
            raise CodecError("varint overflow")
        n |= (b & 0x7F) << shift
        if not b & 0x80:
            return n, pos
        shift += 7
        if shift > 63:
            raise CodecError("varint too long")


def _zz(n: int) -> int:
    return (n << 1) if n >= 0 else ((-n) << 1) - 1


def _unzz(n: int) -> int:
    return (n >> 1) if not n & 1 else -((n + 1) >> 1)


def encode_value(v: Any) -> bytes:
    out = bytearray()
    _enc(v, out, 0)
    return bytes(out)


def _enc(v: Any, out: bytearray, depth: int) -> None:
    if depth > MAX_DEPTH:
        raise CodecError("value nested too deep")
    append = out.append
    t = type(v)
    if t is int:
        if 0 <= v <= _FIXINT_MAX:
            append(T_FIXINT | v)
            return
        if not -(1 << 63) <= v < (1 << 63):
            raise CodecError("int out of 64-bit range")
        append(T_INT)
        _enc_uvarint_into(_zz(v), out)
        return
    if t is str:
        raw = v.encode("utf-8")
        append(T_STR)
        n = len(raw)
        if n <= 0x7F:
            append(n)
        else:
            _enc_uvarint_into(n, out)
        out += raw
        return
    if v is True:
        append(T_TRUE)
        return
    if v is False:
        append(T_FALSE)
        return
    if t is float:
        append(T_FLOAT)
        out += _F64.pack(v)
        return
    if t is list or t is tuple:
        n = len(v)
        if n > MAX_ITEMS:
            raise CodecError("list too long")
        append(T_LIST)
        if n <= 0x7F:
            append(n)
        else:
            _enc_uvarint_into(n, out)
        next_depth = depth + 1
        for x in v:
            _enc(x, out, next_depth)
        return
    if t is dict:
        n = len(v)
        if n > MAX_ITEMS:
            raise CodecError("map too long")
        append(T_MAP)
        if n <= 0x7F:
            append(n)
        else:
            _enc_uvarint_into(n, out)
        next_depth = depth + 1
        for k, x in v.items():
            if type(k) is not str and not isinstance(k, str):
                raise CodecError("map keys must be str")
            _enc(k, out, next_depth)
            _enc(x, out, next_depth)
        return
    if v is None:
        append(T_NONE)
        return
    if t is bytes:
        append(T_BYTES)
        n = len(v)
        if n <= 0x7F:
            append(n)
        else:
            _enc_uvarint_into(n, out)
        out += v
        return
    # Subclass and buffer fallbacks (`bool` before `int`).
    if isinstance(v, bool):
        append(T_TRUE if v else T_FALSE)
    elif isinstance(v, int):
        _enc(int(v), out, depth)
    elif isinstance(v, str):
        _enc(str(v), out, depth)
    elif isinstance(v, float):
        _enc(float(v), out, depth)
    elif isinstance(v, (bytes, bytearray, memoryview)):
        append(T_BYTES)
        n = len(v)
        if n <= 0x7F:
            append(n)
        else:
            _enc_uvarint_into(n, out)
        out += v
    elif isinstance(v, (list, tuple)):
        if len(v) > MAX_ITEMS:
            raise CodecError("list too long")
        _enc(list(v), out, depth)
    elif isinstance(v, dict):
        if len(v) > MAX_ITEMS:
            raise CodecError("map too long")
        _enc(dict(v), out, depth)
    else:
        raise CodecError(f"cannot encode {t.__name__}")


def decode_value(buf: bytes | bytearray | memoryview) -> Any:
    v, pos = _dec(buf, 0, 0)
    if pos != len(buf):
        raise CodecError("trailing bytes after value")
    return v


def _dec(
    buf: bytes | bytearray | memoryview,
    pos: int,
    depth: int,
    limit: int | None = None,
) -> tuple[Any, int]:
    if depth > MAX_DEPTH:
        raise CodecError("value nested too deep")
    blen = len(buf) if limit is None else limit
    if pos >= blen:
        raise CodecError("truncated value")
    tag = buf[pos]
    pos += 1
    if tag & 0xC0 == T_FIXINT:
        return tag & 0x3F, pos
    if tag == T_NONE:
        return None, pos
    if tag == T_FALSE:
        return False, pos
    if tag == T_TRUE:
        return True, pos
    if tag == T_INT:
        if pos < blen:
            b0 = buf[pos]
            if b0 < 0x80:
                return _unzz(b0), pos + 1
        n, pos = dec_uvarint(buf, pos, blen)
        v = _unzz(n)
        if not (-(1 << 63) <= v < (1 << 63)):
            raise CodecError("int out of 64-bit range")
        return v, pos
    if tag == T_FLOAT:
        if pos + 8 > blen:
            raise CodecError("truncated float")
        return _F64.unpack_from(buf, pos)[0], pos + 8
    if tag in (T_STR, T_BYTES):
        if pos < blen and buf[pos] < 0x80:
            n = buf[pos]
            pos += 1
        else:
            n, pos = dec_uvarint(buf, pos, blen)
        if pos + n > blen:
            raise CodecError("truncated string")
        end_str = pos + n
        if tag == T_BYTES:
            return (buf[pos:end_str] if type(buf) is bytes else bytes(buf[pos:end_str])), end_str
        try:
            if isinstance(buf, (bytes, bytearray)):
                return buf[pos:end_str].decode("utf-8"), end_str
            return bytes(buf[pos:end_str]).decode("utf-8"), end_str
        except UnicodeDecodeError as exc:
            raise CodecError("invalid utf-8") from exc
    if tag == T_LIST:
        if pos < blen and buf[pos] < 0x80:
            n = buf[pos]
            pos += 1
        else:
            n, pos = dec_uvarint(buf, pos, blen)
        if n > MAX_ITEMS or n > blen - pos:
            raise CodecError("list count too large")
        items = [None] * n
        for idx in range(n):
            items[idx], pos = _dec(buf, pos, depth + 1, blen)
        return items, pos
    if tag == T_MAP:
        if pos < blen and buf[pos] < 0x80:
            n = buf[pos]
            pos += 1
        else:
            n, pos = dec_uvarint(buf, pos, blen)
        if n > MAX_ITEMS or 2 * n > blen - pos:
            raise CodecError("map count too large")
        d: dict[str, Any] = {}
        for _ in range(n):
            k, pos = _dec(buf, pos, depth + 1, blen)
            if not isinstance(k, str):
                raise CodecError("map key not str")
            d[k], pos = _dec(buf, pos, depth + 1, blen)
        return d, pos
    raise CodecError(f"unknown tag 0x{tag:02x}")


def _wrap_frame_buf(buf: bytearray) -> bytes:
    """Finalize frame buffer carrying a 4-byte reserved length prefix."""
    n = len(buf) - 4
    if n > MAX_FRAME:
        raise CodecError("frame too large")
    if n <= 0x7F:
        buf[3] = n
        return bytes(memoryview(buf)[3:])
    hdr = enc_uvarint(n)
    hlen = len(hdr)
    if hlen <= 4:
        start = 4 - hlen
        buf[start:4] = hdr
        return bytes(memoryview(buf)[start:])
    return hdr + bytes(memoryview(buf)[4:])


def encode_frame(ftype: int, seq: int = 0, body: Any = _EMPTY) -> bytes:
    if not 0 < ftype < 0x80:
        raise CodecError("bad frame type")
    buf = bytearray(4)
    buf.append(ftype)
    if seq < 0:
        raise CodecError("negative uvarint")
    if seq <= 0x7F:
        buf.append(seq)
    else:
        _enc_uvarint_into(seq, buf)
    if body is not _EMPTY:
        _enc(body, buf, 0)
    return _wrap_frame_buf(buf)


def _encode_frame_preencoded(ftype: int, seq: int, encoded_body: bytes) -> bytes:
    if not 0 < ftype < 0x80:
        raise CodecError("bad frame type")
    seq_b = bytes((seq,)) if 0 <= seq <= 0x7F else enc_uvarint(seq)
    n = 1 + len(seq_b) + len(encoded_body)
    if n > MAX_FRAME:
        raise CodecError("frame too large")
    return b"".join((enc_uvarint(n), bytes((ftype,)), seq_b, encoded_body))


def _encode_device_records_frame(records: list[bytes]) -> bytes:
    n_devs = len(records)
    if n_devs > MAX_ITEMS:
        raise CodecError("list too long")
    cnt_b = bytes((n_devs,)) if n_devs <= 0x7F else enc_uvarint(n_devs)
    body_len = 3 + len(cnt_b) + sum(len(r) for r in records)
    if body_len > MAX_FRAME:
        raise CodecError("frame too large")
    return b"".join((enc_uvarint(body_len), bytes((DEVICES, 0, T_LIST)), cnt_b, *records))


def _encode_devices_frame(devs: Iterable[LinkDevice]) -> bytes:
    return _encode_device_records_frame([d.encoded_record() for d in devs])


def _encode_sub_snapshot(
    bridge_on: bool,
    devs: list[list[Any]],
    props: list[list[Any]],
) -> tuple[bytes, bytes]:
    """Encode initial SUB snapshot, keeping every emitted frame <= 512 KiB."""
    max_body = _SUB_FRAME_MAX_BYTES - 16
    if len(props) <= _SUB_PROPS_CHUNK:
        head_body = encode_value({"bridge_online": bridge_on, "devices": devs, "props": props})
        if len(head_body) <= max_body:
            return head_body, b""

    enc_props = [encode_value(item) for item in props]
    base_body = encode_value({"bridge_online": bridge_on, "devices": devs, "props": []})
    budget = max(0, max_body - len(base_body) - 4)
    head_count = 0
    used = 0
    limit = min(len(props), _SUB_PROPS_CHUNK)
    while head_count < limit:
        sz = len(enc_props[head_count])
        if used + sz > budget:
            break
        used += sz
        head_count += 1
    head_body = encode_value({"bridge_online": bridge_on, "devices": devs, "props": props[:head_count]})
    if head_count >= len(props):
        return head_body, b""

    chunks: list[bytes] = []
    idx = head_count
    total = len(props)
    while idx < total:
        end = idx
        chunk_bytes = 0
        chunk_limit = min(total, idx + _SUB_PROPS_CHUNK)
        while end < chunk_limit:
            sz = len(enc_props[end])
            if end > idx and chunk_bytes + sz > max_body:
                break
            chunk_bytes += sz
            end += 1
        n_items = end - idx
        cnt_b = bytes((n_items,)) if n_items <= 0x7F else enc_uvarint(n_items)
        body_len = 3 + len(cnt_b) + chunk_bytes
        chunks.append(b"".join((enc_uvarint(body_len), bytes((PROPS, 0, T_LIST)), cnt_b, *enc_props[idx:end])))
        idx = end
    return head_body, b"".join(chunks)


def decode_frame_inner(
    inner: bytes | bytearray | memoryview,
    pos: int = 0,
    limit: int | None = None,
) -> tuple[int, int, Any]:
    end = len(inner) if limit is None else limit
    if pos >= end:
        raise CodecError("empty frame")
    ftype = inner[pos]
    pos += 1
    if pos < end and inner[pos] < 0x80:
        seq = inner[pos]
        pos += 1
    else:
        seq, pos = dec_uvarint(inner, pos, end)
    if pos == end:
        body = None
    else:
        body, end_pos = _dec(inner, pos, 0, end)
        if end_pos != end:
            raise CodecError("trailing bytes after value")
    return ftype, seq, body


class FrameDecoder:
    __slots__ = ("_buf", "_max")

    def __init__(self, max_frame: int = MAX_FRAME) -> None:
        self._buf = bytearray()
        self._max = max_frame

    def feed(self, data: bytes) -> list[tuple[int, int, Any]]:
        if not data:
            return []
        out: list[tuple[int, int, Any]] = []
        buf = self._buf
        had_buf = bool(buf)
        if had_buf:
            buf += data
            src: bytes | bytearray = buf
        else:
            src = data
        off = 0
        end = len(src)
        while off < end:
            b0 = src[off]
            if b0 < 0x80:
                n = b0
                pos = off + 1
            else:
                try:
                    n, pos = dec_uvarint(src, off)
                except CodecError as exc:
                    if exc.args == ("truncated varint",) and end - off < 10:
                        break
                    raise
            if n == 0 or n > self._max:
                raise CodecError("bad frame length")
            if end - pos < n:
                break
            out.append(decode_frame_inner(src, pos, pos + n))
            off = pos + n
        if had_buf:
            if off:
                del buf[:off]
                if not buf and (end > 4096 or buf.__sizeof__() > 4096):
                    self._buf = bytearray()
        elif off < end:
            self._buf += data[off:]
        return out


def server_proof(key: bytes, cnonce: bytes, snonce: bytes) -> bytes:
    return hmac.new(key, _CTX_SERVER + cnonce + snonce, hashlib.sha256).digest()


def client_proof(key: bytes, cnonce: bytes, snonce: bytes) -> bytes:
    return hmac.new(key, _CTX_CLIENT + snonce + cnonce, hashlib.sha256).digest()


# ---- Config persistence ----------------------------------------------------
def repo_root() -> Path:
    return safeio.repo_root(_FILE_ROOT)


def config_path() -> Path:
    return safeio.local_config_path("XH_UNIHOME_LINK_CONFIG_PATH", "unihome-link.json", repo_root())


def default_config() -> dict[str, Any]:
    return {
        "enabled": DEFAULT_ENABLED,
        "host": DEFAULT_HOST,
        "tcp_port": DEFAULT_TCP_PORT,
        "socket_path": DEFAULT_SOCKET_PATH,
        "key": "",
        "require_auth_on_unix": False,
        "server_name": "xiaomihub",
    }


_clean_text = safeio.clean_text


def _valid_socket_path(sp: str) -> bool:
    if not sp:
        return True
    if not sp.startswith("/") or sp.rstrip("/") == "":
        return False
    return ".." not in Path(sp).parts


def _is_loopback_host(host: str) -> bool:
    """Return True if *host* resolves syntactically to a local loopback address."""
    h = host.strip().strip("[]").lower()
    if h == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return ip.is_loopback or (
        isinstance(ip, ipaddress.IPv6Address)
        and ip.ipv4_mapped is not None
        and ip.ipv4_mapped.is_loopback
    )


_RAW_CFG_LOCK = threading.Lock()
_RAW_CFG_CACHE: tuple[str, tuple[int, int, int] | None, str, dict[str, Any]] | None = None


def _cfg_lstat_sig(path: Path) -> tuple[int, int, int] | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return (-1, st.st_mode, 0)
    return (st.st_ino, st.st_mtime_ns, st.st_size)


def load_raw_config() -> dict[str, Any]:
    global _RAW_CFG_CACHE
    cpath = config_path()
    ckey = str(cpath)
    sig = _cfg_lstat_sig(cpath)
    env_raw = os.environ.get("XH_UNIHOME_LINK_ENABLE") or ""
    with _RAW_CFG_LOCK:
        cached = _RAW_CFG_CACHE
        if cached is not None and cached[0] == ckey and cached[1] == sig and cached[2] == env_raw:
            return dict(cached[3])
    out = default_config()
    raw = safeio.read_json_capped(cpath, max_bytes=_MAX_FILE_BYTES)
    if raw:
        en = safeio.parse_bool(raw.get("enabled"))
        if en is not None:
            out["enabled"] = en
        host = _clean_text(raw.get("host", DEFAULT_HOST), 253)
        if not host or _HOST_RE.fullmatch(host):
            out["host"] = host
        port = raw.get("tcp_port")
        if _is_int(port) and 0 <= port <= 65535:
            out["tcp_port"] = port
        sp = _clean_text(raw.get("socket_path", DEFAULT_SOCKET_PATH), 103)
        out["socket_path"] = sp if _valid_socket_path(sp) else ""
        if isinstance(raw.get("key"), str):
            out["key"] = _CTRL_RE.sub("", raw["key"])[:256]
        rau = safeio.parse_bool(raw.get("require_auth_on_unix"))
        if rau is not None:
            out["require_auth_on_unix"] = rau
        sn = _clean_text(raw.get("server_name", "xiaomihub"), 64)
        if sn:
            out["server_name"] = sn
    env_en = safeio.parse_bool(env_raw)
    if env_en is not None:
        out["enabled"] = env_en
    if _cfg_lstat_sig(cpath) == sig:
        with _RAW_CFG_LOCK:
            _RAW_CFG_CACHE = (ckey, sig, env_raw, out)
    return dict(out)


# ---- In-memory device table & link client state ----------------------------
_DC_SLOTS = {"slots": True} if sys.version_info >= (3, 10) else {}


@dataclass(**_DC_SLOTS)
class LinkDevice:
    ref: int
    did: str
    model: str
    name: str
    protocol: str
    online: bool = True
    writable: bool = False
    props: dict[tuple[int, int], Any] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)
    _rec_cache: tuple[tuple[Any, ...], list[Any], bytes | None] | None = field(
        default=None, init=False, repr=False, compare=False
    )

    def to_record(self) -> list[Any]:
        key = (self.model, self.name, self.protocol, self.online, self.writable, tuple(self.extra.items()))
        cached = self._rec_cache
        if cached is not None and cached[0] == key:
            return cached[1]
        rec = [
            self.ref,
            self.did,
            self.model,
            self.name,
            self.protocol,
            self.online,
            {**self.extra, "writable": self.writable},
        ]
        self._rec_cache = (key, rec, None)
        return rec

    def encoded_record(self) -> bytes:
        rec = self.to_record()
        key, _, raw = self._rec_cache  # type: ignore[misc]
        if raw is None:
            raw = encode_value(rec)
            self._rec_cache = (key, rec, raw)
        return raw


class _ClientConn:
    __slots__ = (
        "sock",
        "unix",
        "dec",
        "wbuf",
        "state",
        "subscribed",
        "cnonce",
        "snonce",
        "need_auth",
        "accepted_at",
        "want_write",
    )

    def __init__(self, sock: socket.socket, *, unix: bool) -> None:
        self.sock = sock
        self.unix = unix
        self.dec = FrameDecoder(max_frame=_PRE_AUTH_MAX_FRAME)
        self.wbuf = bytearray()
        self.state = "hello"      # "hello" -> "auth" -> "ready"
        self.subscribed = False
        self.cnonce = b""
        self.snonce = b""
        self.need_auth = False
        self.accepted_at = time.monotonic()
        self.want_write = False


class UniHomeLinkServer:
    """Non-blocking selector server speaking docs/link-protocol.md v1."""

    def __init__(self, cfg: dict[str, Any] | None = None) -> None:
        self._lock = threading.Lock()
        self._reload_lock = threading.Lock()
        self._rpc_seq = 100000
        self._cfg: dict[str, Any] = dict(cfg) if cfg is not None else load_raw_config()
        self._fast_enabled = bool(self._cfg["enabled"])
        self._devinfo_override: str | Path | None = (
            self._cfg["devinfo_db"] if "devinfo_db" in self._cfg else None
        )
        self._devinfo_stat: tuple | None = None
        self._devinfo_catalog: dict[str, dict[str, Any]] = {}
        self._devinfo_last_check: float = 0.0
        self._devinfo_bg_busy: bool = False
        self._devices: dict[str, LinkDevice] = {}
        self._by_ref: dict[int, LinkDevice] = {}
        self._next_ref = 0
        self._bridge_online = True
        self._mesh_writable = True
        self._mesh_cmd_handler: Callable[[dict[str, Any]], bool] | None = None
        self._thread: threading.Thread | None = None
        self._stop: threading.Event | None = None
        self._wake_pipe: wake_loop.WakePipe | None = None
        self._outbox: collections.deque[bytes] = collections.deque(maxlen=2048)
        self._devices_dirty: bool = False
        self._devices_dirty_since: float = 0.0
        self._state_rev: int = 0
        self._sub_cache: tuple[int, bytes, bytes] | None = None
        self._tcp_port_bound = 0
        self._unix_path_bound = ""
        self._clients_count = 0
        self._subscribed_count = 0
        self._start_gen = 0
        self._rx_cmds = 0
        self._tx_frames = 0
        self._started_ev = threading.Event()
        self._last_error = ""

    @property
    def start_generation(self) -> int:
        return self._start_gen

    @property
    def bound_tcp_port(self) -> int:
        with self._lock:
            return self._tcp_port_bound

    @property
    def bound_unix_path(self) -> str:
        with self._lock:
            return self._unix_path_bound

    def set_mesh_command_handler(self, handler: Callable[[dict[str, Any]], bool] | None) -> None:
        with self._lock:
            self._mesh_cmd_handler = handler

    def is_active(self) -> bool:
        """Return True while the selector server thread is running."""
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def _on_ble_config_changed(self) -> None:
        with self._lock:
            self._devinfo_last_check = 0.0
        self._wake()

    def set_mesh_writable(self, writable: bool) -> None:
        want = bool(writable)
        wake = False
        with self._lock:
            if want == self._mesh_writable:
                return
            self._mesh_writable = want
            changed = False
            for d in self._devices.values():
                if d.protocol == "mesh" and d.writable != want:
                    d.writable = want
                    changed = True
            if changed:
                self._state_rev += 1
                if self._cfg["enabled"]:
                    wake = self._broadcast_devices_locked()
        if wake:
            self._wake()

    def clear_mesh_devices(self) -> int:
        wake = False
        removed = 0
        with self._lock:
            mesh_dids = [did for did, d in self._devices.items() if d.protocol == "mesh"]
            if not mesh_dids:
                return 0
            for did in mesh_dids:
                old = self._devices.pop(did, None)
                if old is not None:
                    self._by_ref.pop(old.ref, None)
                    removed += 1
            if removed:
                self._state_rev += 1
                if self._cfg["enabled"]:
                    wake = self._broadcast_devices_locked()
        if wake:
            self._wake()
        return removed

    def start(self, *, wait_s: float = 2.0) -> bool:
        with self._lock:
            cfg = dict(self._cfg)
            if not cfg["enabled"] or _is_offline():
                return False
            if self._thread is not None and self._thread.is_alive():
                return True
            stop = threading.Event()
            wake = wake_loop.WakePipe()
            self._stop = stop
            self._wake_pipe = wake
            self._subscribed_count = 0
            self._start_gen += 1
            self._started_ev.clear()
            ble_config.add_change_listener(self._on_ble_config_changed)
            t = threading.Thread(
                target=self._serve_loop,
                args=(cfg, stop, wake),
                name="unihome-link-srv",
                daemon=True,
            )
            self._thread = t
            t.start()
        if wait_s > 0:
            self._started_ev.wait(timeout=wait_s)
        return True

    def stop(self) -> None:
        ble_config.remove_change_listener(self._on_ble_config_changed)
        with self._lock:
            stop, self._stop = self._stop, None
            t, self._thread = self._thread, None
            wake, self._wake_pipe = self._wake_pipe, None
            self._outbox.clear()
        if stop is not None:
            stop.set()
        if wake is not None:
            wake.poke()
        if t is not None and t is not threading.current_thread():
            t.join(timeout=2.5)
        with self._lock:
            self._tcp_port_bound = 0
            self._unix_path_bound = ""
            self._clients_count = 0
            self._subscribed_count = 0
            self._sub_cache = None

    def reload_config(self) -> dict[str, Any]:
        with self._reload_lock:
            cfg = load_raw_config()
            with self._lock:
                prev = self._cfg
                self._cfg = cfg
                self._fast_enabled = bool(cfg["enabled"])
                want = bool(cfg["enabled"] and not _is_offline())
                running = self._thread is not None and self._thread.is_alive()
                changed = (
                    cfg["host"] != prev["host"]
                    or cfg["tcp_port"] != prev["tcp_port"]
                    or cfg["socket_path"] != prev["socket_path"]
                    or cfg["key"] != prev["key"]
                    or cfg["require_auth_on_unix"] != prev["require_auth_on_unix"]
                    or cfg["server_name"] != prev["server_name"]
                )
            if not want and running:
                self.stop()
            elif want and running and changed:
                self.stop()
                self.start()
            elif want and not running:
                self.start()
            return self.public_state()

    def _wake(self) -> None:
        if threading.current_thread() is self._thread:
            return
        with self._lock:
            wake = self._wake_pipe
        if wake is not None:
            wake.poke()

    def _broadcast_locked(self, ftype: int, body: Any) -> bool:
        if self._thread is None or not self._thread.is_alive():
            return False
        if self._subscribed_count <= 0:
            return False
        try:
            frame = encode_frame(ftype, 0, body)
        except CodecError:
            _link_log("broadcast encode skipped (CodecError)")
            return False
        self._outbox.append(frame)
        self._tx_frames += 1
        return True

    def _broadcast_devices_locked(self) -> bool:
        self._devices_dirty = False
        self._state_rev += 1
        if self._thread is None or not self._thread.is_alive() or self._subscribed_count <= 0:
            return False
        try:
            frame = _encode_devices_frame(self._devices.values())
        except CodecError:
            _link_log("broadcast encode skipped (CodecError)")
            return False
        self._outbox.append(frame)
        self._tx_frames += 1
        return True

    def _mark_devices_dirty_locked(self) -> bool:
        """Coalesce burst device-list updates onto the selector loop instead of O(N^2) re-encoding."""
        self._state_rev += 1
        if self._thread is None or not self._thread.is_alive() or self._subscribed_count <= 0:
            return False
        if not self._devices_dirty:
            self._devices_dirty = True
            self._devices_dirty_since = time.monotonic()
            return True
        return False

    @staticmethod
    def _set_prop_locked(dev: LinkDevice, key: tuple[int, int], val: Any) -> bool:
        prev = dev.props.get(key, _MISSING)
        if prev is not _MISSING and type(prev) is type(val) and prev == val:
            return False
        if key not in dev.props and len(dev.props) >= _MAX_PROPS_PER_DEV:
            oldest = next(iter(dev.props))
            dev.props.pop(oldest, None)
        dev.props[key] = val
        return True

    @staticmethod
    def _is_placeholder_model(model: str) -> bool:
        m = (model or "").strip().lower()
        return not m or m in ("miot.ble", "miot.mesh", "xiaomi.unknown") or m.startswith(("miot.ble.", "miot.mesh."))

    @staticmethod
    def _is_placeholder_name(name: str) -> bool:
        s = (name or "").strip()
        if not s:
            return True
        head, _, tail = s.partition(" ")
        return head in ("BLE", "Mesh") and (tail.isdigit() or tail == "Device")

    def _apply_catalog_entry_locked(self, dev: LinkDevice, entry: dict[str, Any]) -> bool:
        changed = False
        cname = str(entry.get("name") or "")
        if cname and dev.name != cname and not (self._is_placeholder_name(cname) and not self._is_placeholder_name(dev.name)):
            dev.name = cname
            changed = True
        cmodel = str(entry.get("model") or "")
        if cmodel and dev.model != cmodel and not (self._is_placeholder_model(cmodel) and not self._is_placeholder_model(dev.model)):
            dev.model = cmodel
            changed = True
        croom = str(entry.get("room") or "")
        if croom and dev.extra.get("room") != croom:
            dev.extra["room"] = croom
            changed = True
        curn = str(entry.get("urn") or "")
        if curn and dev.extra.get("urn") != curn:
            dev.extra["urn"] = curn
            changed = True
        cpdid = int(entry.get("pdid") or 0)
        if cpdid and not dev.extra.get("pdid"):
            dev.extra["pdid"] = cpdid
            changed = True
        return changed

    @staticmethod
    def _lstat_sig(path: Path | None) -> tuple[int, int, int] | None:
        if path is None:
            return None
        try:
            st = os.lstat(path)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None
        return (int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))

    @classmethod
    def _catalog_sig(cls, db_path: Path | None) -> tuple | None:
        db_sig = cls._lstat_sig(db_path)
        wal_sig = cls._lstat_sig(Path(f"{db_path}-wal")) if db_path is not None else None
        off_sig = offline_store.bundle_stat_sig()
        if db_sig is None and wal_sig is None and off_sig is None:
            return None
        return (db_sig, wal_sig, off_sig)

    def _sync_devinfo(self, *, force: bool = False, sqlite_timeout: float = 0.5) -> bool:
        now = time.monotonic()
        with self._lock:
            if not force and (now - self._devinfo_last_check) < _DEVINFO_SYNC_S:
                return False
            self._devinfo_last_check = now
            override = self._devinfo_override
            prev_stat = self._devinfo_stat
        db_path = ha_mqtt.devinfo_db_path(override)
        cur_sig = self._catalog_sig(db_path)
        if cur_sig is None:
            return False
        if not force and cur_sig == prev_stat:
            return False
        catalog: dict[str, dict[str, Any]] = {}
        if db_path is not None and cur_sig[0] is not None:
            st, db_cat = ha_mqtt._load_devinfo_catalog_ref(
                db_path, use_stat_ttl=False, sqlite_timeout=sqlite_timeout
            )
            if st is None:
                with self._lock:
                    # Allow quick retry if SQLite was busy/locked rather than waiting full _DEVINFO_SYNC_S
                    self._devinfo_last_check = max(0.0, now - (_DEVINFO_SYNC_S - 2.0))
                return False
            catalog.update(db_cat)
        if cur_sig[2] is not None:
            bundle = offline_store.load_offline_bundle()
            for did, meta in (bundle.get("catalog") or {}).items():
                if not isinstance(did, str) or not did or not isinstance(meta, dict):
                    continue
                if did not in catalog:
                    catalog[did] = {
                        "did": did,
                        "name": str(meta.get("name") or ""),
                        "room": str(meta.get("room") or ""),
                        "model": str(meta.get("model") or ""),
                        "pdid": int(meta.get("pdid") or 0) if _is_int(meta.get("pdid")) else 0,
                        "urn": "",
                        "connect_type": 6 if did.startswith("blt.") else -1,
                        "online": True,
                    }
            for bdev in bundle.get("ble_devices") or ():
                if not isinstance(bdev, dict):
                    continue
                mac = str(bdev.get("mac") or "").strip()
                bdid = str(bdev.get("did") or "").strip()
                if not bdid and mac:
                    bdid = f"ble_{mac.replace(':', '').lower()}"
                if not bdid:
                    continue
                if bdid not in catalog:
                    catalog[bdid] = {
                        "did": bdid,
                        "name": str(bdev.get("name") or ""),
                        "room": str(bdev.get("room") or ""),
                        "model": str(bdev.get("model") or ""),
                        "pdid": int(bdev.get("pdid") or 0) if _is_int(bdev.get("pdid")) else 0,
                        "urn": "",
                        "connect_type": 6,
                        "online": True,
                    }
            for mdev in bundle.get("mesh_devices") or ():
                if not isinstance(mdev, dict):
                    continue
                mdid = str(mdev.get("did") or "").strip()
                if not mdid or mdid in catalog:
                    continue
                catalog[mdid] = {
                    "did": mdid,
                    "name": str(mdev.get("name") or ""),
                    "room": str(mdev.get("room") or ""),
                    "model": str(mdev.get("model") or ""),
                    "pdid": int(mdev.get("pdid") or 0) if _is_int(mdev.get("pdid")) else 0,
                    "urn": "",
                    "connect_type": 16,
                    "online": True,
                }
        with self._lock:
            self._devinfo_catalog = dict(catalog)
            if not force and cur_sig == self._devinfo_stat:
                return False
            self._devinfo_stat = cur_sig
            changed = False
            for dev in self._devices.values():
                entry = catalog.get(dev.did)
                if entry is not None:
                    changed |= self._apply_catalog_entry_locked(dev, entry)
            # Pre-seed standard BLE devices (connect_type == 6) so passive MiBeacon
            # devices are immediately visible locally with real names/models/rooms/URNs.
            # Unmapped BLE Mesh nodes (connect_type == 16) wait for ble_gateway unicast mapping.
            for did, entry in catalog.items():
                if entry.get("connect_type") != 6 or did in self._devices:
                    continue
                if len(self._devices) >= _MAX_DEVICES:
                    break
                pdid = int(entry.get("pdid") or 0)
                model = str(entry.get("model") or "") or (f"miot.ble.{pdid}" if pdid else "miot.ble")
                name = str(entry.get("name") or "") or (f"BLE {pdid}" if pdid else "BLE Device")
                extra: dict[str, Any] = {}
                if pdid:
                    extra["pdid"] = pdid
                if entry.get("room"):
                    extra["room"] = str(entry["room"])
                if entry.get("urn"):
                    extra["urn"] = str(entry["urn"])
                ref = self._next_ref
                self._next_ref += 1
                dev = LinkDevice(
                    ref=ref,
                    did=did,
                    model=model,
                    name=name,
                    protocol="ble",
                    online=entry.get("online") is not False,
                    writable=False,
                    extra=extra,
                )
                self._devices[did] = dev
                self._by_ref[ref] = dev
                changed = True
            if changed:
                self._state_rev += 1
            return changed

    def _schedule_bg_devinfo_sync(self, *, force: bool = False) -> None:
        """Coalesced off-thread devInfo.db refresh so control/selector threads never stall on SQLite."""
        now = time.monotonic()
        if not force and (
            not self._fast_enabled
            or self._devinfo_bg_busy
            or (self._devinfo_last_check != 0.0 and (now - self._devinfo_last_check) < _DEVINFO_SYNC_S)
        ):
            return
        with self._lock:
            if not self._cfg["enabled"] or self._devinfo_bg_busy:
                return
            if not force and self._devinfo_last_check != 0.0 and (now - self._devinfo_last_check) < _DEVINFO_SYNC_S:
                return
            stop = self._stop
            if stop is not None and stop.is_set():
                return
            self._devinfo_bg_busy = True

        def _worker() -> None:
            wake = False
            try:
                if self._sync_devinfo(force=force, sqlite_timeout=0.05):
                    with self._lock:
                        wake = self._mark_devices_dirty_locked()
            except Exception:
                pass
            finally:
                with self._lock:
                    self._devinfo_bg_busy = False
            if wake:
                self._wake()

        threading.Thread(target=_worker, daemon=True, name="unihome-devinfo").start()

    def _ensure_devinfo_loaded(self) -> None:
        if self._devinfo_last_check != 0.0:
            return
        with self._lock:
            if not self._cfg["enabled"] or self._devinfo_last_check != 0.0:
                return
            running = self._thread is not None and self._thread.is_alive()
        if running:
            self._schedule_bg_devinfo_sync(force=True)

    def _ensure_device_locked(
        self,
        *,
        did: str,
        model: str,
        name: str,
        protocol: str,
        writable: bool,
        pdid: int = 0,
        rssi: int | None = None,
    ) -> tuple[LinkDevice, bool]:
        dev = self._devices.get(did)
        entry: dict[str, Any] | None = None
        if dev is None or self._is_placeholder_name(dev.name) or self._is_placeholder_model(dev.model):
            entry = self._devinfo_catalog.get(did)
            if entry is None and self._devinfo_override is None:
                with ha_mqtt._DEVINFO_CACHE_LOCK:
                    entry = ha_mqtt._DEVINFO_CACHE_DATA.get(did)
        if dev is not None:
            meta_changed = False
            if writable and not dev.writable:
                dev.writable = True
                meta_changed = True
            if protocol == "mesh" and dev.protocol != "mesh":
                dev.protocol = "mesh"
                meta_changed = True
            if entry is not None:
                if entry.get("name") and not (
                    self._is_placeholder_name(str(entry["name"])) and not self._is_placeholder_name(name)
                ):
                    name = str(entry["name"])
                if entry.get("model") and not (
                    self._is_placeholder_model(str(entry["model"])) and not self._is_placeholder_model(model)
                ):
                    model = str(entry["model"])
                meta_changed |= self._apply_catalog_entry_locked(dev, entry)
            if name and self._is_placeholder_name(dev.name) and not self._is_placeholder_name(name):
                dev.name = name
                meta_changed = True
            if model and self._is_placeholder_model(dev.model) and not self._is_placeholder_model(model):
                dev.model = model
                meta_changed = True
            if pdid and not dev.extra.get("pdid"):
                dev.extra["pdid"] = pdid
            if rssi is not None and dev.extra.get("rssi") != rssi:
                dev.extra["rssi"] = rssi
            if meta_changed:
                self._state_rev += 1
            return dev, meta_changed
        eff_extra: dict[str, Any] = {}
        if pdid:
            eff_extra["pdid"] = pdid
        if rssi is not None:
            eff_extra["rssi"] = rssi
        if entry is not None:
            if entry.get("name"):
                name = str(entry["name"])
            if entry.get("model"):
                model = str(entry["model"])
            if entry.get("room"):
                eff_extra["room"] = str(entry["room"])
            if entry.get("urn"):
                eff_extra["urn"] = str(entry["urn"])
            if entry.get("pdid") and not eff_extra.get("pdid"):
                eff_extra["pdid"] = int(entry["pdid"])
        if len(self._devices) >= _MAX_DEVICES:
            oldest = next(iter(self._devices))
            old = self._devices.pop(oldest)
            self._by_ref.pop(old.ref, None)
        ref = self._next_ref
        self._next_ref += 1
        dev = LinkDevice(
            ref=ref,
            did=did,
            model=model,
            name=name,
            protocol=protocol,
            online=True,
            writable=writable,
            extra=eff_extra,
        )
        self._devices[did] = dev
        self._by_ref[ref] = dev
        self._state_rev += 1
        return dev, True

    # ---- Feed hooks (called by ot/ble_gateway.py alongside ha_mqtt) --------
    def register_ble_device(self, *, did: str, pdid: int, rssi: int = -128) -> None:
        if not self._fast_enabled or not did or _is_offline():
            return
        self._ensure_devinfo_loaded()
        wake = False
        pdid_i = int(pdid)
        with self._lock:
            if not self._cfg["enabled"]:
                return
            dev, is_new = self._ensure_device_locked(
                did=did,
                model=f"miot.ble.{pdid_i}" if pdid_i else "miot.ble",
                name=f"BLE {pdid_i}" if pdid_i else "BLE Device",
                protocol="ble",
                writable=False,
                pdid=pdid_i,
                rssi=int(rssi),
            )
            was_offline = not dev.online
            dev.online = True
            if was_offline:
                self._state_rev += 1
            if is_new:
                wake = self._mark_devices_dirty_locked()
            elif was_offline:
                wake = self._broadcast_locked(AVAIL, [[dev.ref, True]])
        if wake:
            self._wake()

    def register_mesh_device(self, *, did: str, pdid: int = 0, rssi: int = -128) -> None:
        if not self._fast_enabled or _is_offline():
            return
        did_s = did.strip() if isinstance(did, str) else (str(did) if _is_int(did) else "")
        if not did_s:
            return
        pdid_i = int(pdid) if _is_int(pdid) and pdid > 0 else 0
        rssi_i = int(rssi) if _is_int(rssi) else -128
        self._ensure_devinfo_loaded()
        wake = False
        with self._lock:
            if not self._cfg["enabled"]:
                return
            dev, is_new = self._ensure_device_locked(
                did=did_s,
                model=f"miot.mesh.{pdid_i}" if pdid_i else "miot.mesh",
                name=f"Mesh {pdid_i}" if pdid_i else "Mesh Device",
                protocol="mesh",
                writable=self._mesh_writable,
                pdid=pdid_i,
                rssi=rssi_i,
            )
            if dev.writable != self._mesh_writable:
                dev.writable = self._mesh_writable
                self._state_rev += 1
            was_offline = not dev.online
            dev.online = True
            if was_offline:
                self._state_rev += 1
            if is_new:
                wake = self._mark_devices_dirty_locked()
            elif was_offline:
                wake = self._broadcast_locked(AVAIL, [[dev.ref, True]])
        if wake:
            self._wake()

    def register_mesh_devices(self, entries: Iterable[tuple[str, int]]) -> int:
        if not self._fast_enabled or _is_offline():
            return 0
        self._ensure_devinfo_loaded()
        count = 0
        wake = False
        with self._lock:
            if not self._cfg["enabled"]:
                return 0
            devices_changed = False
            avail_updates: list[list[Any]] = []
            seen_avail: set[int] = set()
            for item in entries:
                if not isinstance(item, (tuple, list)) or len(item) < 2:
                    continue
                raw_did, raw_pdid = item[0], item[1]
                if isinstance(raw_did, str):
                    did_s = raw_did.strip()
                elif _is_int(raw_did):
                    did_s = str(raw_did)
                else:
                    continue
                if not did_s:
                    continue
                if did_s not in self._devices and len(self._devices) >= _MAX_DEVICES:
                    break
                pdid_i = int(raw_pdid) if _is_int(raw_pdid) and raw_pdid > 0 else 0
                dev, is_new = self._ensure_device_locked(
                    did=did_s,
                    model=f"miot.mesh.{pdid_i}" if pdid_i else "miot.mesh",
                    name=f"Mesh {pdid_i}" if pdid_i else "Mesh Device",
                    protocol="mesh",
                    writable=self._mesh_writable,
                    pdid=pdid_i,
                )
                if dev.writable != self._mesh_writable:
                    dev.writable = self._mesh_writable
                    devices_changed = True
                was_offline = not dev.online
                dev.online = True
                if was_offline:
                    self._state_rev += 1
                if is_new:
                    devices_changed = True
                    count += 1
                elif was_offline:
                    if dev.ref not in seen_avail:
                        seen_avail.add(dev.ref)
                        avail_updates.append([dev.ref, True])
                    count += 1
            if devices_changed:
                wake |= self._broadcast_devices_locked()
            if avail_updates:
                wake |= self._broadcast_locked(AVAIL, avail_updates)
        if wake:
            self._wake()
        return count

    def publish_mibeacon(
        self,
        *,
        did: str,
        pdid: int,
        rssi: int,
        objs: list[tuple[int, bytes]],
    ) -> None:
        if not self._fast_enabled or not did or not objs or _is_offline():
            return
        self._ensure_devinfo_loaded()
        wake = False
        pdid_i = int(pdid)
        rssi_i = int(rssi)
        with self._lock:
            if not self._cfg["enabled"]:
                return
            has_clients = bool(
                self._thread is not None and self._thread.is_alive() and self._subscribed_count > 0
            )
            dev, is_new = self._ensure_device_locked(
                did=did,
                model=f"miot.ble.{pdid_i}" if pdid_i else "miot.ble",
                name=f"BLE {pdid_i}" if pdid_i else "BLE Device",
                protocol="ble",
                writable=False,
                pdid=pdid_i,
                rssi=rssi_i,
            )
            was_offline = not dev.online
            dev.online = True
            if was_offline:
                self._state_rev += 1
            if is_new and has_clients:
                wake |= self._mark_devices_dirty_locked()
            elif is_new:
                self._state_rev += 1
            elif was_offline and has_clients:
                wake |= self._broadcast_locked(AVAIL, [[dev.ref, True]])
            updates: list[list[Any]] = []
            state_changed = False
            for eid, edata in objs:
                decoded = ha_mqtt.decode_mibeacon_eid(int(eid), edata)
                if decoded:
                    for key, raw_val, _comp, _meta in decoded:
                        piid = SENSOR_PIIDS.get(key)
                        if piid is None:
                            continue
                        if key in _BOOL_SENSOR_KEYS and isinstance(raw_val, str):
                            val: Any = raw_val.upper() == "ON"
                        else:
                            val = raw_val
                        prop_key = (SENSOR_SIID, piid)
                        changed = self._set_prop_locked(dev, prop_key, val)
                        if changed:
                            state_changed = True
                        if has_clients and (changed or prop_key == _ACTION_KEY):
                            updates.append([dev.ref, SENSOR_SIID, piid, val])
                else:
                    # Stateless siid=0 MiBeacon EIDs are live-only passthroughs; never persist in dev.props.
                    if has_clients:
                        updates.append([dev.ref, 0, int(eid), edata.hex()])
            if _is_int(rssi):
                if self._set_prop_locked(dev, _RSSI_KEY, rssi):
                    state_changed = True
                    if has_clients:
                        updates.append([dev.ref, SENSOR_SIID, SENSOR_PIIDS["rssi"], rssi])
            if state_changed:
                self._state_rev += 1
            if updates:
                wake |= self._broadcast_locked(PROPS, updates)
        if wake:
            self._wake()

    def _emit_dev_updates_locked(
        self,
        dev: LinkDevice,
        *,
        props: Iterable[dict[str, Any]] | None,
        events: Iterable[dict[str, Any]] | None,
        rssi: int | None = None,
        is_new: bool = False,
        was_offline: bool = False,
    ) -> bool:
        has_clients = bool(
            self._thread is not None and self._thread.is_alive() and self._subscribed_count > 0
        )
        updates: list[list[Any]] = []
        state_changed = False
        for p in props or ():
            if not isinstance(p, dict):
                continue
            siid, piid = p.get("siid"), p.get("piid")
            if _is_int(siid) and _is_int(piid):
                val = p.get("value")
                prop_key = (siid, piid)
                changed = self._set_prop_locked(dev, prop_key, val)
                if changed:
                    state_changed = True
                if has_clients and (changed or prop_key == _ACTION_KEY):
                    updates.append([dev.ref, siid, piid, val])
        if (props or events) and rssi is not None and _is_int(rssi):
            if self._set_prop_locked(dev, _RSSI_KEY, rssi):
                state_changed = True
                if has_clients:
                    updates.append([dev.ref, SENSOR_SIID, SENSOR_PIIDS["rssi"], rssi])
        if state_changed:
            self._state_rev += 1
        wake = False
        if is_new and has_clients:
            wake |= self._mark_devices_dirty_locked()
        elif was_offline and has_clients:
            wake |= self._broadcast_locked(AVAIL, [[dev.ref, True]])
        if updates:
            wake |= self._broadcast_locked(PROPS, updates)
        if has_clients:
            for ev in events or ():
                if not isinstance(ev, dict):
                    continue
                siid, eiid = ev.get("siid"), ev.get("eiid")
                if _is_int(siid) and _is_int(eiid):
                    args = ev.get("arguments")
                    wake |= self._broadcast_locked(
                        EVENT,
                        [dev.ref, siid, eiid, list(args) if isinstance(args, list) else []],
                    )
        return wake

    def publish_mesh_props(
        self,
        *,
        did: str,
        pdid: int,
        rssi: int,
        props: list[dict[str, Any]],
        events: list[dict[str, Any]] | None = None,
    ) -> None:
        if not self._fast_enabled or not did or _is_offline():
            return
        self._ensure_devinfo_loaded()
        wake = False
        pdid_i = int(pdid)
        rssi_i = int(rssi)
        with self._lock:
            if not self._cfg["enabled"]:
                return
            dev, is_new = self._ensure_device_locked(
                did=did,
                model=f"miot.mesh.{pdid_i}" if pdid_i else "miot.mesh",
                name=f"Mesh {pdid_i}" if pdid_i else "Mesh Device",
                protocol="mesh",
                writable=self._mesh_writable,
                pdid=pdid_i,
                rssi=rssi_i,
            )
            if dev.writable != self._mesh_writable:
                dev.writable = self._mesh_writable
            was_offline = not dev.online
            dev.online = True
            if was_offline:
                self._state_rev += 1
            wake = self._emit_dev_updates_locked(
                dev,
                props=props,
                events=events,
                rssi=rssi_i,
                is_new=is_new,
                was_offline=was_offline,
            )
        if wake:
            self._wake()

    def publish_mips_props(
        self,
        *,
        did: str,
        props: list[dict[str, Any]],
        events: list[dict[str, Any]] | None = None,
        protocol: str = "",
    ) -> None:
        """Forward local MIPS property/event pushes to subscribed UniHome link clients."""
        if not self._fast_enabled or not did or (not props and not events) or _is_offline():
            return
        self._ensure_devinfo_loaded()
        wake = False
        with self._lock:
            if not self._cfg["enabled"]:
                return
            existing = self._devices.get(did)
            if existing is not None:
                dev = existing
                is_new = False
            else:
                dev, is_new = self._ensure_device_locked(
                    did=did,
                    model="miot.mesh" if protocol == "mesh" else "xiaomi.unknown",
                    name=f"Device {did}",
                    protocol=protocol or "mips",
                    writable=self._mesh_writable if protocol == "mesh" else False,
                )
            was_offline = not dev.online
            dev.online = True
            if was_offline:
                self._state_rev += 1
            wake = self._emit_dev_updates_locked(
                dev,
                props=props,
                events=events,
                is_new=is_new,
                was_offline=was_offline,
            )
        if wake:
            self._wake()

    def set_bridge_online(self, online: bool) -> None:
        with self._lock:
            want = bool(online)
            if want != self._bridge_online:
                self._state_rev += 1
            self._bridge_online = want
            wake = self._broadcast_locked(BRIDGE, [self._bridge_online])
        if wake:
            self._wake()

    # ---- Selector I/O server loop ------------------------------------------
    def _open_listeners(
        self, cfg: dict[str, Any], sel: selectors.BaseSelector
    ) -> tuple[list[socket.socket], str]:
        listeners: list[socket.socket] = []
        unix_bound = ""
        sp = str(cfg.get("socket_path") or "").strip()
        if sp and _valid_socket_path(sp):
            us: socket.socket | None = None
            try:
                p = Path(sp)
                parent_existed = p.parent.exists()
                p.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
                p_parent_lstat = os.lstat(p.parent)
                if stat.S_ISLNK(p_parent_lstat.st_mode) or not stat.S_ISDIR(p_parent_lstat.st_mode):
                    raise OSError("unix parent is not a directory")
                if not parent_existed and str(p.parent) not in ("/tmp", "/private/tmp"):
                    try:
                        os.chmod(p.parent, 0o750)
                    except OSError:
                        pass
                try:
                    p_lstat = os.lstat(sp)
                except FileNotFoundError:
                    p_lstat = None
                if p_lstat is not None:
                    if stat.S_ISLNK(p_lstat.st_mode):
                        raise OSError("refusing symlink socket_path")
                    if stat.S_ISSOCK(p_lstat.st_mode):
                        p.unlink()
                    else:
                        raise OSError("socket_path exists and is not a socket")
                us = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                us.bind(sp)
                os.chmod(sp, 0o660)
                us.listen(8)
                us.setblocking(False)
                sel.register(us, selectors.EVENT_READ, data=("accept", True))
                listeners.append(us)
                us = None
                unix_bound = sp
                with self._lock:
                    self._unix_path_bound = sp
            except OSError as exc:
                if us is not None:
                    try:
                        us.close()
                    except OSError:
                        pass
                err = f"unix listener failed ({type(exc).__name__})"
                with self._lock:
                    self._last_error = err
                _link_log(err)
        port = int(cfg.get("tcp_port") or 0)
        host = str(cfg.get("host") or "").strip()
        has_key = bool(str(cfg.get("key") or ""))
        if host and (port > 0 or cfg.get("_allow_ephemeral_port")):
            if not _is_loopback_host(host) and not has_key:
                err = "refusing non-loopback tcp listener without key"
                with self._lock:
                    self._last_error = err
                _link_log(err)
            else:
                ts: socket.socket | None = None
                try:
                    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
                    ts = socket.socket(fam, socket.SOCK_STREAM)
                    ts.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    ts.bind((host.strip("[]"), port))
                    ts.listen(8)
                    ts.setblocking(False)
                    sel.register(ts, selectors.EVENT_READ, data=("accept", False))
                    listeners.append(ts)
                    with self._lock:
                        self._tcp_port_bound = ts.getsockname()[1]
                    ts = None
                except (OSError, UnicodeError) as exc:
                    if ts is not None:
                        try:
                            ts.close()
                        except OSError:
                            pass
                    err = f"tcp listener failed ({type(exc).__name__})"
                    with self._lock:
                        self._last_error = err
                    _link_log(err)
        if not listeners:
            with self._lock:
                if not self._last_error:
                    self._last_error = "no listener configured"
        return listeners, unix_bound

    def _drain_outbound(
        self, now: float, *, allow_wait: bool
    ) -> tuple[list[bytes], float, float]:
        """Collect coalesced DEVICES and outbox frames without holding lock during joins."""
        frames: list[bytes] = []
        coalesce_rem = 0.0
        records_snap: list[bytes] | None = None
        with self._lock:
            if self._devices_dirty:
                rem_d = _DEVICES_COALESCE_S - (now - self._devices_dirty_since)
                if rem_d > (0.001 if allow_wait else 0.0):
                    coalesce_rem = rem_d
                else:
                    self._devices_dirty = False
                    if self._subscribed_count > 0:
                        records_snap = [d.encoded_record() for d in self._devices.values()]
            if coalesce_rem <= 0.0 and self._outbox:
                frames.extend(self._outbox)
                self._outbox.clear()
            next_devinfo_wait = max(0.5, _DEVINFO_SYNC_S - (now - self._devinfo_last_check))
        if records_snap is not None:
            try:
                dev_frame = _encode_device_records_frame(records_snap)
            except CodecError:
                _link_log("broadcast encode skipped (CodecError)")
            else:
                frames.insert(0, dev_frame)
                with self._lock:
                    self._tx_frames += 1
        return frames, coalesce_rem, next_devinfo_wait

    def _flush_to_clients(
        self,
        sel: selectors.BaseSelector,
        clients: dict[socket.socket, _ClientConn],
        frames: list[bytes],
    ) -> None:
        if not frames:
            return
        joined = frames[0] if len(frames) == 1 else b"".join(frames)
        for cli in list(clients.values()):
            if cli.state == "ready" and cli.subscribed:
                self._queue_write(sel, cli, joined, clients)

    def _serve_loop(self, cfg: dict[str, Any], stop: threading.Event, wake: wake_loop.WakePipe) -> None:
        sel = selectors.DefaultSelector()
        listeners: list[socket.socket] = []
        unix_bound = ""
        clients: dict[socket.socket, _ClientConn] = {}
        with self._lock:
            self._last_error = ""
        try:
            if wake.r is not None:
                sel.register(wake.r, selectors.EVENT_READ, data=("wake", False))
            self._sync_devinfo(force=True, sqlite_timeout=0.15)
            listeners, unix_bound = self._open_listeners(cfg, sel)
            key_bytes = str(cfg.get("key") or "").encode("utf-8")
            self._started_ev.set()
            while not stop.is_set():
                now = time.monotonic()
                if clients:
                    self._schedule_bg_devinfo_sync(force=False)
                    for cs, cli in list(clients.items()):
                        if cli.state != "ready" and (now - cli.accepted_at) >= _HANDSHAKE_TIMEOUT_S:
                            self._drop_client(sel, cs, clients)
                frames, coalesce_rem, next_devinfo_wait = self._drain_outbound(now, allow_wait=True)
                self._flush_to_clients(sel, clients, frames)

                if coalesce_rem > 0.0:
                    wait_s: float | None = coalesce_rem
                elif clients:
                    wait_s = min(_DEVINFO_SYNC_S, next_devinfo_wait)
                    for cli in clients.values():
                        if cli.state != "ready":
                            rem = (cli.accepted_at + _HANDSHAKE_TIMEOUT_S) - now
                            wait_s = min(wait_s, max(0.05, rem))
                else:
                    wait_s = None
                events = sel.select(timeout=wait_s)
                for key, mask in events:
                    kind, is_unix = key.data
                    if kind == "wake":
                        wake.drain()
                    elif kind == "accept":
                        self._accept_one(key.fileobj, bool(is_unix), sel, clients)
                    elif kind == "client":
                        cli = clients.get(key.fileobj)
                        if cli is None:
                            continue
                        if mask & selectors.EVENT_READ:
                            self._on_client_read(sel, cli, cfg, clients, key_bytes=key_bytes)
                        if cli.sock in clients and (mask & selectors.EVENT_WRITE):
                            self._on_client_write(sel, cli, clients)
                post_frames, _, _ = self._drain_outbound(time.monotonic(), allow_wait=False)
                self._flush_to_clients(sel, clients, post_frames)
        except Exception as exc:
            with self._lock:
                self._last_error = f"{type(exc).__name__}"
            _link_log(f"server loop error ({type(exc).__name__})")
        finally:
            self._started_ev.set()
            bye = encode_frame(BYE, 0)
            for s, cli in list(clients.items()):
                if cli.state == "ready" and not cli.wbuf:
                    self._send_best_effort(cli, bye)
                self._drop_client(sel, s, clients)
            with self._lock:
                self._subscribed_count = 0
            for ls in listeners:
                try:
                    sel.unregister(ls)
                except Exception:
                    pass
                try:
                    ls.close()
                except OSError:
                    pass
            if unix_bound:
                with self._lock:
                    still_mine = self._unix_path_bound == unix_bound
                    if still_mine:
                        self._unix_path_bound = ""
                if still_mine:
                    try:
                        st = os.lstat(unix_bound)
                        if stat.S_ISSOCK(st.st_mode):
                            os.unlink(unix_bound)
                    except OSError:
                        pass
            try:
                sel.close()
            except Exception:
                pass
            try:
                wake.close()
            except Exception:
                pass
            flush_all()

    def _accept_one(
        self,
        srv: socket.socket,
        is_unix: bool,
        sel: selectors.BaseSelector,
        clients: dict[socket.socket, _ClientConn],
    ) -> None:
        try:
            cs, _ = srv.accept()
        except OSError:
            return
        if len(clients) >= _MAX_CLIENTS:
            now = time.monotonic()
            for old_s, old_cli in list(clients.items()):
                if old_cli.state != "ready" and (now - old_cli.accepted_at) >= _HANDSHAKE_TIMEOUT_S:
                    self._drop_client(sel, old_s, clients)
        if len(clients) >= _MAX_CLIENTS:
            cs.close()
            return
        if not is_unix and sum(1 for c in clients.values() if c.state != "ready") >= (_MAX_CLIENTS // 2):
            cs.close()
            return
        cs.setblocking(False)
        if not is_unix:
            tcp_splice.tune_socket(cs, keepalive=True, nodelay=True)
        cli = _ClientConn(cs, unix=is_unix)
        try:
            sel.register(cs, selectors.EVENT_READ, data=("client", is_unix))
        except Exception:
            try:
                cs.close()
            except OSError:
                pass
            return
        clients[cs] = cli
        with self._lock:
            self._clients_count = len(clients)

    def _drop_client(
        self,
        sel: selectors.BaseSelector,
        sock: socket.socket,
        clients: dict[socket.socket, _ClientConn],
    ) -> None:
        cli = clients.pop(sock, None)
        try:
            sel.unregister(sock)
        except Exception:
            pass
        try:
            sock.close()
        except OSError:
            pass
        with self._lock:
            if cli is not None and cli.subscribed and self._subscribed_count > 0:
                self._subscribed_count -= 1
            self._clients_count = len(clients)

    def _queue_write(
        self,
        sel: selectors.BaseSelector,
        cli: _ClientConn,
        data: bytes,
        clients: dict[socket.socket, _ClientConn],
    ) -> None:
        if not data:
            return
        if not cli.wbuf:
            try:
                sent = cli.sock.send(data)
            except BlockingIOError:
                sent = 0
            except OSError:
                self._drop_client(sel, cli.sock, clients)
                return
            if sent >= len(data):
                return
            data = data[sent:]
        if len(cli.wbuf) + len(data) > _MAX_WRITE_BUF:
            self._drop_client(sel, cli.sock, clients)
            return
        cli.wbuf.extend(data)
        if not cli.want_write:
            try:
                sel.modify(cli.sock, selectors.EVENT_READ | selectors.EVENT_WRITE, data=("client", cli.unix))
                cli.want_write = True
            except Exception:
                self._drop_client(sel, cli.sock, clients)

    def _on_client_write(
        self,
        sel: selectors.BaseSelector,
        cli: _ClientConn,
        clients: dict[socket.socket, _ClientConn],
    ) -> None:
        if not cli.wbuf:
            if cli.want_write:
                try:
                    sel.modify(cli.sock, selectors.EVENT_READ, data=("client", cli.unix))
                    cli.want_write = False
                except Exception:
                    self._drop_client(sel, cli.sock, clients)
            return
        try:
            n = cli.sock.send(cli.wbuf)
        except BlockingIOError:
            return
        except OSError:
            self._drop_client(sel, cli.sock, clients)
            return
        had_large_wbuf = len(cli.wbuf) > 65536
        if n > 0:
            del cli.wbuf[:n]
            if not cli.wbuf and had_large_wbuf:
                cli.wbuf = bytearray()
        if not cli.wbuf and cli.want_write:
            try:
                sel.modify(cli.sock, selectors.EVENT_READ, data=("client", cli.unix))
                cli.want_write = False
            except Exception:
                self._drop_client(sel, cli.sock, clients)

    def _on_client_read(
        self,
        sel: selectors.BaseSelector,
        cli: _ClientConn,
        cfg: dict[str, Any],
        clients: dict[socket.socket, _ClientConn],
        *,
        key_bytes: bytes | None = None,
    ) -> None:
        try:
            chunk = cli.sock.recv(16384)
        except BlockingIOError:
            return
        except OSError:
            self._drop_client(sel, cli.sock, clients)
            return
        if not chunk:
            self._drop_client(sel, cli.sock, clients)
            return
        try:
            frames = cli.dec.feed(chunk)
        except CodecError:
            self._send_best_effort(cli, encode_frame(ERROR, 0, [E_PROTOCOL, "malformed frame"]))
            self._drop_client(sel, cli.sock, clients)
            return
        for ftype, seq, body in frames:
            if cli.sock not in clients:
                return
            try:
                keep = self._handle_frame(sel, cli, cfg, ftype, seq, body, clients, key_bytes=key_bytes)
            except CodecError:
                self._send_best_effort(cli, encode_frame(ERROR, seq, [E_BAD_REQUEST, "encoding error"]))
                self._drop_client(sel, cli.sock, clients)
                return
            if not keep:
                if cli.sock in clients:
                    if cli.wbuf:
                        self._send_best_effort(cli, bytes(cli.wbuf))
                        cli.wbuf.clear()
                    self._drop_client(sel, cli.sock, clients)
                return

    @staticmethod
    def _send_best_effort(cli: _ClientConn, data: bytes) -> None:
        try:
            cli.sock.send(data)
        except OSError:
            pass

    def _handle_frame(
        self,
        sel: selectors.BaseSelector,
        cli: _ClientConn,
        cfg: dict[str, Any],
        ftype: int,
        seq: int,
        body: Any,
        clients: dict[socket.socket, _ClientConn],
        *,
        key_bytes: bytes | None = None,
    ) -> bool:
        if key_bytes is None:
            key_bytes = str(cfg.get("key") or "").encode("utf-8")
        if cli.state == "hello":
            if ftype != HELLO or not isinstance(body, list) or len(body) < 3 or body[0] != VERSION:
                self._queue_write(sel, cli, encode_frame(ERROR, 0, [E_VERSION, "need HELLO v1"]), clients)
                return False
            cnonce = body[2]
            if not isinstance(cnonce, bytes) or len(cnonce) != NONCE_LEN:
                self._queue_write(sel, cli, encode_frame(ERROR, 0, [E_PROTOCOL, "bad nonce"]), clients)
                return False
            cli.cnonce = cnonce
            cli.snonce = secrets.token_bytes(NONCE_LEN)
            cli.need_auth = bool(key_bytes) and (not cli.unix or bool(cfg.get("require_auth_on_unix")))
            sproof = server_proof(key_bytes, cli.cnonce, cli.snonce) if key_bytes else None
            cli.state = "auth"
            self._queue_write(
                sel,
                cli,
                encode_frame(WELCOME, 0, [VERSION, cfg["server_name"], cli.snonce, cli.need_auth, sproof]),
                clients,
            )
            return True

        if cli.state == "auth":
            proof = body[0] if ftype == AUTH and isinstance(body, list) and body else None
            ok = True
            if cli.need_auth:
                ok = isinstance(proof, bytes) and hmac.compare_digest(
                    proof, client_proof(key_bytes, cli.cnonce, cli.snonce)
                )
            if ftype != AUTH or not ok:
                self._queue_write(sel, cli, encode_frame(ERROR, 0, [E_AUTH, "auth failed"]), clients)
                return False
            cli.state = "ready"
            cli.dec._max = MAX_FRAME
            self._queue_write(sel, cli, encode_frame(READY, 0, [0]), clients)
            return True

        if ftype == BYE:
            return False
        if ftype == PING:
            self._queue_write(sel, cli, encode_frame(PONG, seq), clients)
            return True
        if ftype == PONG:
            return True
        if ftype == SUB:
            was_sub = cli.subscribed
            cli.subscribed = True
            cached_wire: tuple[bytes, bytes] | None = None
            with self._lock:
                if not was_sub:
                    self._subscribed_count += 1
                rev = self._state_rev
                snap_cached = self._sub_cache
                if snap_cached is not None and snap_cached[0] == rev:
                    cached_wire = (snap_cached[1], snap_cached[2])
                else:
                    devs = [d.to_record() for d in self._devices.values()]
                    props = [
                        [d.ref, s, p, v]
                        for d in self._devices.values()
                        for (s, p), v in d.props.items()
                        if s != 0
                    ]
                    bridge_on = self._bridge_online
            if cached_wire is not None:
                head_body, tail_bytes = cached_wire
            else:
                head_body, tail_bytes = _encode_sub_snapshot(bridge_on, devs, props)
                with self._lock:
                    if self._state_rev == rev:
                        self._sub_cache = (rev, head_body, tail_bytes)
            wire = _encode_frame_preencoded(RESULT, seq, head_body)
            if tail_bytes:
                wire += tail_bytes
            self._queue_write(sel, cli, wire, clients)
            return True
        if ftype == GET and isinstance(body, list):
            out = []
            with self._lock:
                for rec in body:
                    d = self._resolve_dev_locked(rec[0]) if isinstance(rec, list) and len(rec) >= 3 else None
                    if d is None:
                        out.append([None, ERR_NOT_FOUND])
                    elif _is_int(rec[1]) and _is_int(rec[2]) and (rec[1], rec[2]) in d.props:
                        out.append([d.props[(rec[1], rec[2])], 0])
                    else:
                        out.append([None, ERR_UNREADABLE])
            self._queue_write(sel, cli, encode_frame(RESULT, seq, out), clients)
            return True
        if ftype == SET and isinstance(body, list):
            codes = self._handle_set(body)
            self._queue_write(sel, cli, encode_frame(RESULT, seq, codes), clients)
            return True
        if ftype == ACTION and isinstance(body, list) and len(body) >= 4:
            ok, reply = self._handle_action(body)
            if ok:
                self._queue_write(sel, cli, encode_frame(RESULT, seq, reply), clients)
            else:
                self._queue_write(sel, cli, encode_frame(ERROR, seq, [E_BAD_REQUEST, str(reply)]), clients)
            return True
        self._queue_write(sel, cli, encode_frame(ERROR, seq, [E_UNKNOWN_TYPE, f"type {ftype}"]), clients)
        return True

    def _resolve_dev_locked(self, ref: Any) -> LinkDevice | None:
        if _is_int(ref):
            return self._by_ref.get(ref)
        if isinstance(ref, str):
            return self._devices.get(ref)
        return None

    def _handle_set(self, records: list[Any]) -> list[int]:
        codes: list[int] = [ERR_NOT_FOUND] * len(records)
        pending: list[tuple[int, str, int, int, int, Any]] = []
        with self._lock:
            handler = self._mesh_cmd_handler
            for idx, rec in enumerate(records):
                if not isinstance(rec, list) or len(rec) < 4:
                    codes[idx] = ERR_NOT_FOUND
                    continue
                d = self._resolve_dev_locked(rec[0])
                siid, piid, val = rec[1], rec[2], rec[3]
                if d is None:
                    codes[idx] = ERR_NOT_FOUND
                elif not d.writable or (d.protocol == "mesh" and not self._mesh_writable):
                    codes[idx] = ERR_READONLY
                elif (
                    not _is_int(siid)
                    or not _is_int(piid)
                    or (isinstance(val, float) and not math.isfinite(val))
                ):
                    codes[idx] = ERR_UNREADABLE
                elif handler is None:
                    codes[idx] = ERR_READONLY
                else:
                    pending.append((idx, d.did, d.ref, siid, piid, val))
        if not pending or handler is None:
            return codes
        # Group contiguous records for the same DID into a single set_properties RPC
        groups: list[tuple[str, list[tuple[int, int, int, int, Any]]]] = []
        for idx, did, ref, siid, piid, val in pending:
            if groups and groups[-1][0] == did:
                groups[-1][1].append((idx, ref, siid, piid, val))
            else:
                groups.append((did, [(idx, ref, siid, piid, val)]))
        with self._lock:
            base_seq = self._rpc_seq
            self._rpc_seq += len(groups)
        updates: list[list[Any]] = []
        for g_off, (did, g_items) in enumerate(groups):
            rpc = {
                "id": base_seq + g_off + 1,
                "method": "set_properties",
                "params": [
                    {"did": did, "siid": siid, "piid": piid, "value": val}
                    for _idx, _ref, siid, piid, val in g_items
                ],
            }
            try:
                accepted = bool(handler(rpc))
            except Exception as exc:  # isolate handler errors from fast-link server
                _link_log(f"set_properties handler failed ({type(exc).__name__})")
                accepted = False
            if accepted:
                for idx, ref, siid, piid, val in g_items:
                    codes[idx] = 0
                    updates.append([ref, siid, piid, val])
            else:
                for idx, _ref, _siid, _piid, _val in g_items:
                    codes[idx] = -1
        if updates:
            wake = False
            with self._lock:
                rev_bump = False
                for ref, siid, piid, val in updates:
                    d = self._by_ref.get(ref)
                    if d is not None and self._set_prop_locked(d, (siid, piid), val):
                        rev_bump = True
                if rev_bump:
                    self._state_rev += 1
                self._rx_cmds += len(updates)
                wake = self._broadcast_locked(PROPS, updates)
            if wake:
                self._wake()
        return codes

    def _handle_action(self, body: list[Any]) -> tuple[bool, Any]:
        with self._lock:
            handler = self._mesh_cmd_handler
            d = self._resolve_dev_locked(body[0])
            if d is None:
                return False, "unknown device"
            if not d.writable or (d.protocol == "mesh" and not self._mesh_writable):
                return False, "device is read-only"
            siid, aiid, args = body[1], body[2], body[3]
            if not _is_int(siid) or not _is_int(aiid) or not isinstance(args, list):
                return False, "invalid action params"
            if handler is None:
                return False, "mesh command handler inactive"
            did = d.did
            self._rpc_seq += 1
            rpc_id = self._rpc_seq
        rpc = {
            "id": rpc_id,
            "method": "action",
            "params": {"did": did, "siid": siid, "aiid": aiid, "in": args[:16]},
        }
        try:
            accepted = bool(handler(rpc))
        except Exception as exc:
            _link_log(f"action handler failed ({type(exc).__name__})")
            return False, "mesh command failed"
        if not accepted:
            return False, "mesh command rejected"
        with self._lock:
            self._rx_cmds += 1
        return True, {"code": 0, "out": []}

    def public_state(self) -> dict[str, Any]:
        with self._lock:
            cfg = dict(self._cfg)
            return {
                "enabled": cfg["enabled"],
                "host": cfg["host"],
                "tcp_port": self._tcp_port_bound or cfg["tcp_port"],
                "socket_path": self._unix_path_bound or cfg["socket_path"],
                "has_key": bool(cfg["key"]),
                "require_auth_on_unix": bool(cfg["require_auth_on_unix"]),
                "status": {
                    "running": bool(self._thread is not None and self._thread.is_alive()),
                    "clients": self._clients_count,
                    "devices": len(self._devices),
                    "commands_rx": self._rx_cmds,
                    "frames_tx": self._tx_frames,
                    "error": self._last_error,
                },
            }


_SRV_LOCK = threading.Lock()
_GLOBAL_SERVER: UniHomeLinkServer | None = None


def server() -> UniHomeLinkServer:
    global _GLOBAL_SERVER
    srv = _GLOBAL_SERVER
    if srv is not None:
        return srv
    with _SRV_LOCK:
        if _GLOBAL_SERVER is None:
            _GLOBAL_SERVER = UniHomeLinkServer()
        return _GLOBAL_SERVER


def save_config(body: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(body, dict):
        raise ValueError("invalid payload: expected JSON object")
    cur = load_raw_config()
    if "enabled" in body:
        en = safeio.parse_bool(body["enabled"])
        if en is None:
            raise ValueError("invalid enabled")
        cur["enabled"] = en
    if "host" in body:
        if body["host"] is not None and not isinstance(body["host"], str):
            raise ValueError("invalid host")
        h = _clean_text(body["host"], 253)
        if h and (h.startswith("-") or not _HOST_RE.fullmatch(h)):
            raise ValueError("invalid host")
        cur["host"] = h
    if "tcp_port" in body:
        p = body["tcp_port"]
        if not _is_int(p) or not 0 <= p <= 65535:
            raise ValueError("invalid tcp_port")
        cur["tcp_port"] = p
    if "socket_path" in body:
        if body["socket_path"] is not None and not isinstance(body["socket_path"], str):
            raise ValueError("invalid socket_path")
        sp = _clean_text(body["socket_path"], 103)
        if not _valid_socket_path(sp):
            raise ValueError("invalid socket_path")
        cur["socket_path"] = sp
    clear_key = False
    if "clear_key" in body:
        ck = safeio.parse_bool(body["clear_key"])
        if ck is None:
            raise ValueError("invalid clear_key")
        clear_key = ck
    if clear_key:
        cur["key"] = ""
    elif "key" in body and isinstance(body["key"], str) and body["key"]:
        cleaned_key = _CTRL_RE.sub("", body["key"])[:256]
        if cleaned_key:
            cur["key"] = cleaned_key
    if "require_auth_on_unix" in body:
        rau = safeio.parse_bool(body["require_auth_on_unix"])
        if rau is None:
            raise ValueError("invalid require_auth_on_unix")
        cur["require_auth_on_unix"] = rau
    if cur["enabled"] and not ((cur["host"] and cur["tcp_port"] > 0) or cur["socket_path"]):
        raise ValueError("enabled link requires TCP host+port or socket_path")
    if (
        cur["enabled"]
        and cur["host"]
        and cur["tcp_port"] > 0
        and not _is_loopback_host(cur["host"])
        and not cur["key"]
    ):
        raise ValueError("non-loopback TCP listener requires a non-empty key")
    safeio.atomic_write_json(config_path(), cur, mode=0o600, sync=True)
    return server().reload_config()


def public_payload() -> dict[str, Any]:
    return server().public_state()


def is_active() -> bool:
    """Return True if the global UniHome link server is active."""
    with _SRV_LOCK:
        srv = _GLOBAL_SERVER
    return srv.is_active() if srv is not None else False


def close() -> None:
    with _SRV_LOCK:
        srv = _GLOBAL_SERVER
    if srv is not None:
        srv.stop()
