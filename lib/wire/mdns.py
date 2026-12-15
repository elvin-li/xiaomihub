"""Shared DNS/mDNS wire-name encoding and compression-safe decoding."""
from __future__ import annotations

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
        if not label:
            continue
        raw = clamp_utf8(label, max_label)
        n = len(raw)
        if not n:
            continue
        if len(out) + n + 2 > max_name:
            break
        out.append(n)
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
    nlabels = 0
    size = 0
    text_len = 0
    jumped = False
    terminated = False
    jumps = 0
    end = off
    data_len = len(data)
    while nlabels < max_labels and size <= max_name:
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
            ptr = ((n & 0x3F) << 8) | data[off + 1]
            if strict and ptr >= data_len:
                raise ValueError("pointer out of bounds")
            if not jumped:
                end = off + 2
            off = ptr
            jumped = True
            continue
        if (n & 0xC0) in (0x40, 0x80):
            if strict:
                raise ValueError("unsupported label type")
            break
        next_off = off + 1 + n
        if next_off > data_len:
            if strict:
                raise ValueError("truncated label")
            break
        lbl = data[off + 1 : next_off].decode("utf-8", "replace")
        if strict:
            text_len += len(lbl) + (1 if nlabels else 0)
            if text_len > max_name:
                raise ValueError("DNS name too long")
        labels.append(lbl)
        nlabels += 1
        size += 1 + n
        off = next_off
        if not jumped:
            end = off
    if strict and not terminated and not jumped:
        raise ValueError("unterminated name")
    return ".".join(labels), end


def by_name(records) -> dict[str, list]:
    """Index DNS records by lowercased owner name (trailing dot stripped) for O(1) lookup."""
    index: dict[str, list] = {}
    for rec in records:
        if isinstance(rec, dict):
            raw = rec.get("name", "")
        elif isinstance(rec, tuple) and rec:
            raw = rec[0]
        else:
            raw = getattr(rec, "name", "")
        key = str(raw or "").strip().rstrip(".").lower()
        if key:
            index.setdefault(key, []).append(rec)
    return index
