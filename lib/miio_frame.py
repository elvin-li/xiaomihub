"""python-miio hello wire format (UDP 54321). Hello-only; no encrypted methods."""

from __future__ import annotations

import struct

MAGIC = b"\x21\x31"
HEADER = 32
_FF28 = b"\xff" * 28
HELLO = MAGIC + b"\x00\x20" + _FF28
FF16 = b"\xff" * 16
_ZERO16 = b"\x00" * 16
_BODY_STRUCT = struct.Struct(">HIII16s")


def parse_hello_reply(data: bytes) -> dict | None:
    """Return ``{did, stamp, unknown, length, token_present}`` or ``None``.

    ``token_present`` is True iff checksum is neither ``ff*16`` nor ``00*16``.
    Checksum bytes are never returned.
    """
    if not isinstance(data, (bytes, bytearray)) or len(data) < HEADER:
        return None
    if data[0] != 0x21 or data[1] != 0x31:
        return None
    length, unknown, did, stamp, checksum = _BODY_STRUCT.unpack_from(data, 2)
    if length < HEADER or length > len(data):
        return None
    return {
        "did": did,
        "stamp": stamp,
        "unknown": unknown,
        "length": length,
        "token_present": checksum not in (FF16, _ZERO16),
    }


def is_hello(data: bytes) -> bool:
    """Return True for a 32-byte hello probe (HELLO or unknown-field all ``0xff``)."""
    if not isinstance(data, (bytes, bytearray)) or len(data) != HEADER:
        return False
    if data[0] != 0x21 or data[1] != 0x31:
        return False
    return data == HELLO or memoryview(data)[4:] == _FF28
