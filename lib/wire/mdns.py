"""Shared DNS/mDNS wire-name encoding and compression-safe decoding."""
from __future__ import annotations

import struct

MAX_LABEL = 63
MAX_NAME = 255
MAX_NAME_JUMPS = 16
MAX_NAME_LABELS = 128


def clamp_utf8(text: object, limit: int = MAX_LABEL) -> bytes:
    """Encode ``text`` to at most ``limit`` bytes of valid UTF-8."""
    s = text if isinstance(text, str) else str(text)
    if s.isascii():
        return s[:limit].encode("ascii")
    raw = s.encode("utf-8", "replace")[:limit]
    return raw.decode("utf-8", "ignore").encode("utf-8")


def encode_name(
    name: str,
    *,
    max_label: int = MAX_LABEL,
    max_name: int = MAX_NAME,
) -> bytes:
    """Encode a dotted DNS name with UTF-8-safe label and total-length clamps."""
    out = bytearray()
    for label in str(name).strip(".").split("."):
        raw = clamp_utf8(label, max_label)
        if not raw:
            continue
        if len(out) + 1 + len(raw) + 1 > max_name:
            break
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def decode_name(
    data: bytes,
    off: int,
    *,
    max_jumps: int = MAX_NAME_JUMPS,
    max_labels: int = MAX_NAME_LABELS,
    max_name: int = MAX_NAME,
    strict: bool = False,
) -> tuple[str, int]:
    """Decode a DNS wire name with pointer-loop, count, and length bounds."""
    labels: list[str] = []
    size = 0
    text_len = 0
    jumped = False
    terminated = False
    jumps = 0
    end = off
    data_len = len(data)
    while len(labels) < max_labels and size <= max_name:
        if off >= data_len:
            if strict:
                raise ValueError("pointer out of bounds" if jumped else "unterminated name")
            break
        n = data[off]
        if n == 0:
            off += 1
            if not jumped:
                end = off
            terminated = True
            break
        if (n & 0xC0) == 0xC0:
            if off + 2 > data_len:
                if strict:
                    raise ValueError("truncated pointer")
                break
            jumps += 1
            if jumps > max_jumps:
                if strict:
                    raise ValueError("pointer loop")
                break
            ptr = struct.unpack(">H", data[off : off + 2])[0] & 0x3FFF
            if strict and ptr >= data_len:
                raise ValueError("pointer out of bounds")
            if not jumped:
                end = off + 2
            off = ptr
            jumped = True
            continue
        if (n & 0xC0) != 0 and strict:
            raise ValueError("unsupported label type")
        if off + 1 + n > data_len:
            if strict:
                raise ValueError("truncated label")
            break
        lbl = data[off + 1 : off + 1 + n].decode("utf-8", "replace")
        text_len += len(lbl) + (1 if labels else 0)
        if strict and text_len > max_name:
            raise ValueError("DNS name too long")
        labels.append(lbl)
        size += 1 + n
        off += 1 + n
        if not jumped:
            end = off
    if strict and not terminated and not jumped:
        raise ValueError("unterminated name")
    return ".".join(labels), end
