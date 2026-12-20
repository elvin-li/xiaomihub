"""ubus-over-TCP framing used by Xiaomi `tbus` on tcp/784.

Captured 2026-08-27 on CAP ↔ RP03:784. Message header fields are
little-endian; blob_attr `id<<24|len` is big-endian and `len` includes the
4-byte header. Each attr is padded to 4 bytes on the wire.

stdlib only. No HMAC seeds, tokens, or SYNC_REQ bodies live here.
"""
from __future__ import annotations

import functools
import struct
import time
from dataclasses import dataclass

MSG_HELLO = 0
MSG_STATUS = 1
MSG_DATA = 2
MSG_LOOKUP = 4
MSG_INVOKE = 5

UBUS_ATTR_UNSPEC = 0
UBUS_ATTR_STATUS = 1
UBUS_ATTR_OBJPATH = 2
UBUS_ATTR_OBJID = 3
UBUS_ATTR_METHOD = 4
UBUS_ATTR_OBJTYPE = 5
UBUS_ATTR_SIGNATURE = 6
UBUS_ATTR_DATA = 7

UBUS_STATUS_OK = 0
UBUS_STATUS_INVALID_ARGUMENT = 2
UBUS_STATUS_METHOD_NOT_FOUND = 3
UBUS_STATUS_NOT_FOUND = 4

ALLOWED_UBUS_VERSIONS = frozenset({0})

BLOBMSG_TYPE_TABLE = 2
BLOBMSG_TYPE_STRING = 3
BLOBMSG_TYPE_INT32 = 5
BLOBMSG_NAMED = 0x80

HDR_LEN = 8
BLOB_HDR_LEN = 4
BLOB_ALIGN = 4
MAX_BLOB = 64 * 1024

NETAPI_PATH = "netapi"
NETAPI_METHOD_INIT = "init"

_HDR_STRUCT = struct.Struct("<BBHI")
_U32_STRUCT = struct.Struct(">I")
_U16_STRUCT = struct.Struct(">H")
_PAD_BYTES = (b"", b"\x00\x00\x00", b"\x00\x00", b"\x00")


def _pad4(length: int) -> int:
    return (BLOB_ALIGN - (length & 3)) & 3


def padded_len(length: int) -> int:
    return length + _pad4(length)


def encode_blob_attr(attr_id: int, payload: bytes = b"") -> bytes:
    """One blob_attr, length-prefixed, padded to 4.

    `len` in the header is 4 + len(payload) and does not include padding;
    the returned bytes include the pad so siblings concatenate cleanly.
    """
    payload = bytes(payload)
    length = BLOB_HDR_LEN + len(payload)
    if length > 0xFFFFFF:
        raise ValueError("blob attr too large")
    header = _U32_STRUCT.pack(((attr_id & 0xFF) << 24) | (length & 0xFFFFFF))
    return header + payload + _PAD_BYTES[length & 3]


def iter_blob_attrs(data: bytes | memoryview):
    """Yield `(id, payload)` for each attr in `data`. Stops on truncation."""
    off = 0
    n = len(data)
    unpack_u32 = _U32_STRUCT.unpack_from
    while off + BLOB_HDR_LEN <= n:
        id_len = unpack_u32(data, off)[0]
        attr_id = (id_len >> 24) & 0xFF
        length = id_len & 0xFFFFFF
        if length < BLOB_HDR_LEN:
            break
        end = off + length
        if end > n:
            # Truncated last attr: still yield so a named table header can be read.
            if off + BLOB_HDR_LEN < n:
                yield attr_id, bytes(data[off + BLOB_HDR_LEN : n])
            break
        yield attr_id, bytes(data[off + BLOB_HDR_LEN : end])
        step = length + ((BLOB_ALIGN - (length & 3)) & 3)
        if step <= 0:
            break
        off += step


def encode_blob_string(attr_id: int, value: str) -> bytes:
    return encode_blob_attr(attr_id, value.encode("utf-8") + b"\x00")


def encode_blob_u32(attr_id: int, value: int) -> bytes:
    return encode_blob_attr(attr_id, _U32_STRUCT.pack(value & 0xFFFFFFFF))


def decode_blob_u32(payload: bytes) -> int:
    if len(payload) < 4:
        raise ValueError("short u32 attr")
    return _U32_STRUCT.unpack_from(payload, 0)[0]


def c_string(payload: bytes) -> str:
    return payload.split(b"\x00", 1)[0].decode("utf-8", "replace")


@functools.lru_cache(maxsize=64)
def _blobmsg_name_hdr(name: str) -> bytes:
    """blobmsg name header: u16 namelen + name + NUL, padded to BLOB_ALIGN=4.

    Xiaomi `tbus` uses `blob_pad_len(2+namelen+1)`. Names of length 4 pad to 8
    either at 2 or 4; names of length 6 (`wanmac`) pad to 12, not 10.
    """
    raw = name.encode("utf-8")
    hdr = _U16_STRUCT.pack(len(raw)) + raw + b"\x00"
    return hdr + _PAD_BYTES[len(hdr) & 3]


def split_blobmsg_name(payload: bytes) -> tuple[str, bytes]:
    """`(name, rest)` after the 4-aligned blobmsg name header."""
    if len(payload) < 2:
        return "", payload
    namelen = _U16_STRUCT.unpack_from(payload, 0)[0]
    name_end = 2 + namelen
    if name_end > len(payload):
        return "", payload
    name = payload[2:name_end].split(b"\x00", 1)[0].decode("utf-8", "replace")
    hdr_len = padded_len(2 + namelen + 1)
    if hdr_len > len(payload):
        return name, b""
    return name, payload[hdr_len:]


def encode_blobmsg_string(name: str, value: str) -> bytes:
    payload = _blobmsg_name_hdr(name) + value.encode("utf-8") + b"\x00"
    return encode_blob_attr(BLOBMSG_NAMED | BLOBMSG_TYPE_STRING, payload)


def encode_blobmsg_u32(name: str, value: int) -> bytes:
    payload = _blobmsg_name_hdr(name) + _U32_STRUCT.pack(value & 0xFFFFFFFF)
    return encode_blob_attr(BLOBMSG_NAMED | BLOBMSG_TYPE_INT32, payload)


def encode_blobmsg_table(name: str, inner: bytes) -> bytes:
    payload = _blobmsg_name_hdr(name) + inner
    return encode_blob_attr(BLOBMSG_NAMED | BLOBMSG_TYPE_TABLE, payload)


def named_blobmsg_strings(attrs) -> dict[str, str]:
    """Map of named blobmsg STRING attrs. Ignores other types."""
    out: dict[str, str] = {}
    for attr_id, payload in attrs:
        if (attr_id & BLOBMSG_NAMED) == 0:
            continue
        if (attr_id & 0x7F) != BLOBMSG_TYPE_STRING:
            continue
        name, rest = split_blobmsg_name(payload)
        if name:
            out[name] = c_string(rest)
    return out


def signature_methods(payload: bytes) -> list[str]:
    """Method names from a UBUS_ATTR_SIGNATURE payload (named tables)."""
    names: list[str] = []
    for attr_id, data in iter_blob_attrs(payload):
        if (attr_id & 0x7F) != BLOBMSG_TYPE_TABLE:
            continue
        if (attr_id & BLOBMSG_NAMED) == 0:
            continue
        name, _rest = split_blobmsg_name(data)
        if name:
            names.append(name)
    return names


@dataclass(frozen=True)
class UbusMessage:
    version: int
    type: int
    seq: int
    peer: int
    attrs: tuple[tuple[int, bytes], ...]

    def attr(self, attr_id: int) -> bytes | None:
        for aid, payload in self.attrs:
            if aid == attr_id:
                return payload
        return None

    def path(self) -> str:
        raw = self.attr(UBUS_ATTR_OBJPATH)
        return c_string(raw) if raw is not None else ""

    def obj_id(self) -> int:
        raw = self.attr(UBUS_ATTR_OBJID)
        if raw is None or len(raw) < 4:
            return 0
        return _U32_STRUCT.unpack_from(raw, 0)[0]

    def method(self) -> str:
        raw = self.attr(UBUS_ATTR_METHOD)
        return c_string(raw) if raw is not None else ""

    def status(self) -> int | None:
        raw = self.attr(UBUS_ATTR_STATUS)
        if raw is None or len(raw) < 4:
            return None
        return _U32_STRUCT.unpack_from(raw, 0)[0]

    def methods(self) -> list[str]:
        raw = self.attr(UBUS_ATTR_SIGNATURE)
        return signature_methods(raw) if raw is not None else []

    def invoke_data(self) -> str:
        """INVOKE named blobmsg string `data`, or ''."""
        raw = self.attr(UBUS_ATTR_DATA)
        if raw is None:
            return ""
        out = ""
        for attr_id, payload in iter_blob_attrs(raw):
            if (attr_id & BLOBMSG_NAMED) == 0 or (attr_id & 0x7F) != BLOBMSG_TYPE_STRING:
                continue
            name, rest = split_blobmsg_name(payload)
            if name == "data":
                out = c_string(rest)
        return out

    def data_table(self) -> dict[str, str]:
        """Named blobmsg strings in ATTR_DATA, else at the message root."""
        raw = self.attr(UBUS_ATTR_DATA)
        if raw is not None:
            table = named_blobmsg_strings(iter_blob_attrs(raw))
            if table:
                return table
        return named_blobmsg_strings(self.attrs)


def encode_msg(msg_type: int, seq: int, peer: int, inner: bytes = b"") -> bytes:
    """ubus_msghdr + id-0 blob wrapping `inner` (already padded attrs)."""
    if not 0 <= msg_type <= 0xFF:
        raise ValueError("msg_type out of range")
    blob = encode_blob_attr(UBUS_ATTR_UNSPEC, inner)
    return _HDR_STRUCT.pack(0, msg_type, seq & 0xFFFF, peer & 0xFFFFFFFF) + blob


def encode_msg_with_blob(msg_type: int, seq: int, peer: int, blob: bytes) -> bytes:
    """Pack ubus_msghdr in front of a precomputed UBUS_ATTR_UNSPEC blob."""
    return _HDR_STRUCT.pack(0, msg_type, seq & 0xFFFF, peer & 0xFFFFFFFF) + blob


def encode_blobmsg_strings(fields) -> bytes:
    """Encode a mapping or `(name, value)` iterable as named blobmsg strings."""
    if not fields:
        return b""
    items = fields.items() if isinstance(fields, dict) else fields
    return b"".join(encode_blobmsg_string(name, value) for name, value in items)


_STATUS_OK_BLOB = encode_blob_attr(
    UBUS_ATTR_UNSPEC, encode_blob_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK)
)
_STATUS_NOT_FOUND_BLOB = encode_blob_attr(
    UBUS_ATTR_UNSPEC, encode_blob_u32(UBUS_ATTR_STATUS, UBUS_STATUS_NOT_FOUND)
)
_EMPTY_DATA_ATTR = encode_blob_attr(UBUS_ATTR_DATA, b"")


def encode_status_blob(status: int = UBUS_STATUS_OK, obj_id: int | None = None) -> bytes:
    """Precompute outer blob wrapper for a STATUS message."""
    if obj_id is None:
        if status == UBUS_STATUS_OK:
            return _STATUS_OK_BLOB
        if status == UBUS_STATUS_NOT_FOUND:
            return _STATUS_NOT_FOUND_BLOB
    inner = encode_blob_u32(UBUS_ATTR_STATUS, status)
    if obj_id is not None:
        inner += encode_blob_u32(UBUS_ATTR_OBJID, obj_id)
    return encode_blob_attr(UBUS_ATTR_UNSPEC, inner)


def encode_lookup_reply_blob(
    path: str,
    obj_id: int,
    methods: dict[str, dict[str, int]],
    objtype: int | None = None,
) -> bytes:
    """Precompute outer blob wrapper for a LOOKUP result message."""
    sig = b"".join(
        encode_blobmsg_table(
            name,
            b"".join(encode_blobmsg_u32(key, typ) for key, typ in policy.items()),
        )
        for name, policy in methods.items()
    )
    if objtype is None:
        objtype = 0
        for b in sig:
            objtype = (objtype * 33 + b) & 0xFFFFFFFF
    inner = (
        encode_blob_string(UBUS_ATTR_OBJPATH, path)
        + encode_blob_u32(UBUS_ATTR_OBJID, obj_id)
        + encode_blob_u32(UBUS_ATTR_OBJTYPE, objtype)
        + encode_blob_attr(UBUS_ATTR_SIGNATURE, sig)
    )
    return encode_blob_attr(UBUS_ATTR_UNSPEC, inner)


def encode_invoke_data_blob(obj_id: int, fields_blob: bytes = b"") -> bytes:
    """Precompute outer blob wrapper for an INVOKE DATA reply."""
    data_attr = (
        encode_blob_attr(UBUS_ATTR_DATA, fields_blob)
        if fields_blob
        else _EMPTY_DATA_ATTR
    )
    return encode_blob_attr(
        UBUS_ATTR_UNSPEC, encode_blob_u32(UBUS_ATTR_OBJID, obj_id) + data_attr
    )


def decode_msg(data: bytes) -> UbusMessage:
    if len(data) < HDR_LEN + BLOB_HDR_LEN:
        raise ValueError("short ubus message")
    ver, msg_type, seq, peer = _HDR_STRUCT.unpack_from(data, 0)
    if ver not in ALLOWED_UBUS_VERSIONS:
        raise ValueError(f"unsupported ubus version: {ver}")
    mv = memoryview(data)[HDR_LEN:]
    id_len = _U32_STRUCT.unpack_from(mv, 0)[0]
    wrap_id = (id_len >> 24) & 0xFF
    length = id_len & 0xFFFFFF
    if wrap_id != UBUS_ATTR_UNSPEC:
        raise ValueError(f"unsupported ubus outer wrapper: {wrap_id}")
    if length < BLOB_HDR_LEN or length > len(mv):
        raise ValueError("invalid ubus outer blob length")
    attrs = tuple(iter_blob_attrs(mv[BLOB_HDR_LEN:length]))
    return UbusMessage(
        version=ver,
        type=msg_type,
        seq=seq,
        peer=peer,
        attrs=attrs,
    )


def encode_hello(peer: int) -> bytes:
    return encode_msg(MSG_HELLO, 0, peer, b"")


def encode_status(
    seq: int,
    status: int = UBUS_STATUS_OK,
    obj_id: int | None = None,
    peer: int = 0,
) -> bytes:
    """STATUS. LOOKUP keeps peer=0; INVOKE replies use the object id."""
    return encode_msg_with_blob(MSG_STATUS, seq, peer, encode_status_blob(status, obj_id))


def encode_lookup_request(path: str = NETAPI_PATH, seq: int = 1, peer: int = 0) -> bytes:
    inner = encode_blob_string(UBUS_ATTR_OBJPATH, path) if path else b""
    return encode_msg(MSG_LOOKUP, seq, peer, inner)


def encode_lookup_reply(
    seq: int,
    path: str,
    obj_id: int,
    methods: dict[str, dict[str, int]],
    objtype: int | None = None,
) -> bytes:
    return encode_msg_with_blob(
        MSG_DATA, seq, 0, encode_lookup_reply_blob(path, obj_id, methods, objtype)
    )


def encode_invoke_request(
    obj_id: int,
    method: str,
    data: str,
    seq: int = 2,
) -> bytes:
    inner = (
        encode_blob_u32(UBUS_ATTR_OBJID, obj_id)
        + encode_blob_string(UBUS_ATTR_METHOD, method)
        + encode_blob_attr(UBUS_ATTR_DATA, encode_blobmsg_string("data", data))
    )
    return encode_msg(MSG_INVOKE, seq, obj_id, inner)


def encode_invoke_data(
    seq: int,
    obj_id: int,
    fields: dict[str, str] | None = None,
    peer: int | None = None,
) -> bytes:
    """INVOKE DATA reply. `peer` defaults to `obj_id` (CAP keys pending on it).

    Empty `fields` still emits OBJID and empty UBUS_ATTR_DATA (`07 00 00 04`).
    Non-empty `fields` are named blobmsg strings inside ATTR_DATA, no TABLE wrap.
    """
    if peer is None:
        peer = obj_id
    blob = encode_invoke_data_blob(obj_id, encode_blobmsg_strings(fields))
    return encode_msg_with_blob(MSG_DATA, seq, peer, blob)


def recvn(sock, n: int, *, deadline: float | None = None, budget: float | None = None) -> bytes:
    if n <= 0:
        return b""
    buf: bytearray | None = None
    cur_deadline = deadline
    set_to = getattr(sock, "settimeout", None)
    while True:
        if cur_deadline is not None:
            rem = cur_deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("ubus message deadline exceeded")
            if callable(set_to):
                try:
                    set_to(rem)
                except OSError:
                    pass
        rem_bytes = n if buf is None else (n - len(buf))
        chunk = sock.recv(rem_bytes)
        if not chunk:
            return b"" if buf is None else bytes(buf)
        if buf is None:
            if len(chunk) == n:
                return bytes(chunk)
            buf = bytearray(chunk)
        else:
            buf += chunk
            if len(buf) >= n:
                return bytes(buf)
        if cur_deadline is None and budget is not None and budget > 0:
            cur_deadline = time.monotonic() + budget


def read_message(sock, max_blob: int = MAX_BLOB, *, timeout: float | None = None) -> UbusMessage | None:
    """Read one framed message. None on clean EOF. ValueError on a bad peer."""
    eff_t = timeout
    orig_t = None
    get_to = getattr(sock, "gettimeout", None)
    if callable(get_to):
        try:
            orig_t = get_to()
        except OSError:
            orig_t = None
    if eff_t is None:
        eff_t = orig_t
    budget = eff_t if (eff_t is not None and eff_t > 0) else None
    deadline = (time.monotonic() + budget) if budget is not None else None
    set_to = getattr(sock, "settimeout", None)
    try:
        head = recvn(sock, HDR_LEN + BLOB_HDR_LEN, deadline=deadline)
        if not head:
            return None
        if len(head) < HDR_LEN:
            raise ValueError("short ubus header")
        if len(head) < HDR_LEN + BLOB_HDR_LEN:
            raise ValueError("short blob header")
        ver, msg_type, seq, peer = _HDR_STRUCT.unpack_from(head, 0)
        if ver not in ALLOWED_UBUS_VERSIONS:
            raise ValueError(f"unsupported ubus version: {ver}")
        id_len = _U32_STRUCT.unpack_from(head, HDR_LEN)[0]
        wrap_id = (id_len >> 24) & 0xFF
        length = id_len & 0xFFFFFF
        if wrap_id != UBUS_ATTR_UNSPEC:
            raise ValueError(f"unsupported ubus outer wrapper: {wrap_id}")
        if length < BLOB_HDR_LEN or length > max_blob:
            raise ValueError("invalid blob length")
        need = length - BLOB_HDR_LEN
        pad = _pad4(length)
        body_len = need + pad
        raw_rest = recvn(sock, body_len, deadline=deadline) if body_len else b""
        if len(raw_rest) < need:
            raise ValueError("truncated blob")
        if len(raw_rest) < body_len:
            raise ValueError("truncated blob padding")
        payload_mv = memoryview(raw_rest)[:need]
        attrs = tuple(iter_blob_attrs(payload_mv))
        return UbusMessage(version=ver, type=msg_type, seq=seq, peer=peer, attrs=attrs)
    finally:
        if budget is not None and callable(set_to):
            try:
                set_to(orig_t)
            except OSError:
                pass
