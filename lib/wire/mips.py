"""Binary TLV framing helpers for Xiaomi `libmipssdk.so.1` MIPS messages.

Stdlib-only so `ot/mips_bt_bridge.py` and PID 1 never pull `http.client` or
`concurrent.futures` from `ot/mips_http_service.py` at import time.
"""
from __future__ import annotations

import dataclasses
import json
import re
import struct
import sys

_DC_SLOTS = {"slots": True} if sys.version_info >= (3, 10) else {}
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_PACKET_LIMIT_BYTES = 2 * 1024 * 1024
_ST_TLV_HDR = struct.Struct("<IB")
_ST_U32_LE = struct.Struct("<I")


@dataclasses.dataclass(frozen=True, **_DC_SLOTS)
class MipsMessage:
    msg_id: int
    version: str = "local"
    reply_topic: str | None = None
    payload: bytes = b""


def pack_mips_message(
    msg_id: int,
    payload: bytes | str = b"",
    reply_topic: str | None = None,
    version: str = "local",
) -> bytes:
    """Pack a `libmipssdk.so.1` binary TLV payload (`mips_message_pack`)."""
    body = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    parts = [struct.pack("<IBI", 4, 0, msg_id & 0xFFFFFFFF)]
    if version:
        vb = version.encode("utf-8") + b"\x00"
        parts.append(struct.pack("<IB", len(vb), 3) + vb)
    if reply_topic:
        rb = reply_topic.encode("utf-8") + b"\x00"
        parts.append(struct.pack("<IB", len(rb), 1) + rb)
    if body:
        parts.append(struct.pack("<IB", len(body), 2) + body)
    return b"".join(parts)


def unpack_mips_message(buf: bytes | memoryview) -> MipsMessage | None:
    """Unpack a `libmipssdk.so.1` binary TLV payload (`mips_message_unpack`)."""
    if not buf or len(buf) > _PACKET_LIMIT_BYTES:
        return None
    mv = buf if isinstance(buf, memoryview) else memoryview(buf)
    pos = 0
    end = len(mv)
    msg_id = 0
    has_id = False
    version = ""
    reply_topic: str | None = None
    payload = b""
    while pos < end:
        if pos + 5 > end:
            return None
        val_len, tag = _ST_TLV_HDR.unpack_from(mv, pos)
        pos += 5
        if pos + val_len > end:
            return None
        raw = mv[pos : pos + val_len]
        pos += val_len
        if tag == 0:
            if val_len != 4:
                return None
            msg_id = _ST_U32_LE.unpack_from(raw, 0)[0]
            has_id = True
        elif tag == 1:
            rt = bytes(raw).rstrip(b"\x00").decode("utf-8", "replace")
            if 0 < len(rt) <= 512 and "#" not in rt and "+" not in rt and "\x00" not in rt:
                reply_topic = rt
            else:
                reply_topic = ""
        elif tag == 2:
            payload = bytes(raw)
        elif tag == 3:
            version = bytes(raw).rstrip(b"\x00").decode("utf-8", "replace")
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
