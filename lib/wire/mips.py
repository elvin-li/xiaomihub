"""Binary TLV framing helpers for Xiaomi `libmipssdk.so.1` MIPS messages.

Stdlib-only so `ot/mips_bt_bridge.py` and PID 1 never pull `http.client` or
`concurrent.futures` from `ot/mips_http_service.py` at import time.
"""
from __future__ import annotations

import dataclasses
import functools
import json
import re
import struct
import sys

_DC_SLOTS = {"slots": True} if sys.version_info >= (3, 10) else {}
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_JSON_DECODER = json.JSONDecoder()
_PACKET_LIMIT_BYTES = 2 * 1024 * 1024
_MAX_RET_TOPIC_LEN = 512
_ST_TLV_HDR = struct.Struct("<IB")
_ST_U32_LE = struct.Struct("<I")
_ST_MSG_ID = struct.Struct("<IBI")


@dataclasses.dataclass(frozen=True, **_DC_SLOTS)
class MipsMessage:
    msg_id: int
    version: str = "local"
    reply_topic: str | None = None
    payload: bytes = b""


@functools.lru_cache(maxsize=64)
def _version_tlv(version: str) -> bytes:
    vb = version.encode("utf-8")
    return _ST_TLV_HDR.pack(len(vb) + 1, 3) + vb + b"\x00"


@functools.lru_cache(maxsize=64)
def _reply_topic_tlv(reply_topic: str) -> bytes:
    rb = reply_topic.encode("utf-8")
    return _ST_TLV_HDR.pack(len(rb) + 1, 1) + rb + b"\x00"


def pack_mips_message(
    msg_id: int,
    payload: bytes | str = b"",
    reply_topic: str | None = None,
    version: str = "local",
) -> bytes:
    """Pack a `libmipssdk.so.1` binary TLV payload (`mips_message_pack`)."""
    body = payload.encode("utf-8") if isinstance(payload, str) else (
        payload if isinstance(payload, (bytes, bytearray)) else bytes(payload)
    )
    parts: list[bytes | bytearray] = [_ST_MSG_ID.pack(4, 0, msg_id & 0xFFFFFFFF)]
    if version:
        parts.append(_version_tlv(version))
    if reply_topic:
        parts.append(_reply_topic_tlv(reply_topic))
    if body:
        parts.extend((_ST_TLV_HDR.pack(len(body), 2), body))
    return b"".join(parts)


def unpack_mips_payload(buf: bytes | bytearray | memoryview) -> tuple[int, bytes] | None:
    """Extract ``(msg_id, payload)`` from a binary TLV packet without decoding strings."""
    end = len(buf)
    if not end or end > _PACKET_LIMIT_BYTES:
        return None
    is_bytes = isinstance(buf, bytes)
    pos = 0
    msg_id = 0
    has_id = False
    payload = b""
    unpack_hdr = _ST_TLV_HDR.unpack_from
    while pos < end:
        if pos + 5 > end:
            return None
        val_len, tag = unpack_hdr(buf, pos)
        val_start = pos + 5
        pos = val_start + val_len
        if pos > end:
            return None
        if tag == 0:
            if val_len != 4:
                return None
            msg_id = _ST_U32_LE.unpack_from(buf, val_start)[0]
            has_id = True
        elif tag == 1 and val_len > _MAX_RET_TOPIC_LEN:
            if buf[val_start + _MAX_RET_TOPIC_LEN] != 0:
                return None
            end_rt = pos
            while end_rt > val_start and buf[end_rt - 1] == 0:
                end_rt -= 1
            if end_rt - val_start > _MAX_RET_TOPIC_LEN:
                return None
        elif tag == 2:
            payload = buf[val_start:pos] if is_bytes else bytes(buf[val_start:pos])
    if not has_id:
        return None
    return msg_id, payload


def unpack_mips_message(buf: bytes | bytearray | memoryview) -> MipsMessage | None:
    """Unpack a `libmipssdk.so.1` binary TLV payload (`mips_message_unpack`)."""
    end = len(buf)
    if not end or end > _PACKET_LIMIT_BYTES:
        return None
    is_bytes = isinstance(buf, bytes)
    pos = 0
    msg_id = 0
    has_id = False
    version = ""
    reply_topic: str | None = None
    payload = b""
    unpack_hdr = _ST_TLV_HDR.unpack_from
    while pos < end:
        if pos + 5 > end:
            return None
        val_len, tag = unpack_hdr(buf, pos)
        val_start = pos + 5
        pos = val_start + val_len
        if pos > end:
            return None
        if tag == 0:
            if val_len != 4:
                return None
            msg_id = _ST_U32_LE.unpack_from(buf, val_start)[0]
            has_id = True
        elif tag == 1:
            if val_len > _MAX_RET_TOPIC_LEN and buf[val_start + _MAX_RET_TOPIC_LEN] != 0:
                return None
            end_rt = pos
            while end_rt > val_start and buf[end_rt - 1] == 0:
                end_rt -= 1
            if end_rt - val_start > _MAX_RET_TOPIC_LEN:
                return None
            raw_rt = buf[val_start:end_rt] if is_bytes else bytes(buf[val_start:end_rt])
            rt = raw_rt.decode("utf-8", "replace")
            if rt and "#" not in rt and "+" not in rt and "\x00" not in rt:
                reply_topic = rt
            else:
                reply_topic = ""
        elif tag == 2:
            payload = buf[val_start:pos] if is_bytes else bytes(buf[val_start:pos])
        elif tag == 3:
            raw_b = buf[val_start:pos] if is_bytes else bytes(buf[val_start:pos])
            version = raw_b.rstrip(b"\x00").decode("utf-8", "replace")
    if not has_id:
        return None
    return MipsMessage(msg_id=msg_id, version=version, reply_topic=reply_topic, payload=payload)


def format_mips_error(code: int, message: str) -> bytes:
    clean_msg = _CTRL_RE.sub(" ", message or "Unknown server error")
    return json.dumps(
        {"error": {"code": int(code), "message": clean_msg}},
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def _decode_utf8_prefix(buf: bytes) -> tuple[str, bytes]:
    """Decode valid UTF-8 prefix, keeping up to 3 split trailing bytes intact."""
    for trim in range(min(4, len(buf) + 1)):
        head = buf[: len(buf) - trim] if trim else buf
        try:
            return head.decode("utf-8", errors="strict"), (buf[len(buf) - trim :] if trim else b"")
        except UnicodeDecodeError:
            continue
    return buf.decode("utf-8", errors="replace"), b""


MAX_BUFFER_BYTES = 64 * 1024
MAX_OBJECTS_PER_BATCH = 64
MAX_PARAMS_ITEMS = 64


def extract_json_objects(
    buf: bytes,
    *,
    max_buf_bytes: int = MAX_BUFFER_BYTES,
    max_objects: int = MAX_OBJECTS_PER_BATCH,
    max_params: int = MAX_PARAMS_ITEMS,
) -> tuple[list[dict], bytes]:
    """Extract complete newline-delimited or concatenated JSON dicts from ``buf``.

    Enforces ``max_buf_bytes`` BEFORE decoding/parsing so oversized single JSON
    objects cannot bypass unread-buffer limits, and caps decoded objects and
    ``params`` entry counts.
    """
    if len(buf) > max_buf_bytes:
        raise ValueError(f"buffer exceeds {max_buf_bytes} bytes")
    objs: list[dict] = []
    dec = _JSON_DECODER
    text, utf8_tail = _decode_utf8_prefix(buf)
    pos = 0
    n = len(text)
    while pos < n:
        while pos < n and text[pos] in " \t\r\n":
            pos += 1
        if pos >= n:
            return objs, utf8_tail
        try:
            obj, end = dec.raw_decode(text, pos)
        except json.JSONDecodeError:
            nl = text.find("\n", pos)
            if nl >= 0:
                pos = nl + 1
                continue
            break
        except (ValueError, RecursionError):
            nl = text.find("\n", pos)
            if nl < 0:
                return objs, b""
            pos = nl + 1
            continue
        if isinstance(obj, dict):
            params = obj.get("params")
            if isinstance(params, (list, dict)) and len(params) > max_params:
                raise ValueError(f"params exceeds {max_params} entries")
            if len(objs) >= max_objects:
                raise ValueError(f"batch exceeds {max_objects} objects")
            objs.append(obj)
        pos = end
    return objs, text[pos:].encode("utf-8") + utf8_tail
