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
            raw_b = buf[val_start:pos] if is_bytes else bytes(buf[val_start:pos])
            raw_rt = raw_b.rstrip(b"\x00")
            if len(raw_rt) > _MAX_RET_TOPIC_LEN:
                return None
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
