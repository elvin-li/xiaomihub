"""python-miio hello wire format (UDP 54321). Hello-only; no encrypted methods."""

from __future__ import annotations

MAGIC = b"\x21\x31"
HEADER = 32
HELLO = MAGIC + b"\x00\x20" + b"\xff" * 28
FF16 = b"\xff" * 16
_ZERO16 = b"\x00" * 16


def parse_hello_reply(data: bytes) -> dict | None:
    """Return {did, stamp, unknown, length, token_present} or None.

    token_present is True iff checksum is not ff*16 and not 00*16.
    Do not return the checksum bytes.
    """
    if not isinstance(data, (bytes, bytearray)) or len(data) < HEADER:
        return None
    if data[:2] != MAGIC:
        return None
    length = int.from_bytes(data[2:4], "big")
    # Declared length must cover the header and fit in the datagram we got;
    # anything else is a malformed/truncated frame, not a hello reply.
    if length < HEADER or length > len(data):
        return None
    unknown = int.from_bytes(data[4:8], "big")
    did = int.from_bytes(data[8:12], "big")
    stamp = int.from_bytes(data[12:16], "big")
    checksum = bytes(data[16:32])
    token_present = checksum not in (FF16, _ZERO16)
    return {
        "did": did,
        "stamp": stamp,
        "unknown": unknown,
        "length": length,
        "token_present": token_present,
    }


def is_hello(data: bytes) -> bool:
    """True for the 32-byte hello probe (HELLO or unknown-field all 0xff)."""
    if not isinstance(data, (bytes, bytearray)) or len(data) != HEADER:
        return False
    raw = bytes(data)
    if raw[:2] != MAGIC:
        return False
    return raw == HELLO or raw[4:HEADER] == b"\xff" * 28
