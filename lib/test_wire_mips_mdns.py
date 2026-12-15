#!/usr/bin/env python3
"""Unit tests for wire.mips and wire.mdns bounds, zero-wrap indexing, and lookup helpers."""
from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

LIB_DIR = Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

from wire import mdns, mips  # noqa: E402


class WireMipsTests(unittest.TestCase):
    def test_pack_unpack_and_ret_topic_512b_cap(self) -> None:
        pkt = mips.pack_mips_message(42, b'{"ok":true}', reply_topic="local/1/rpcReply")
        for view in (pkt, bytearray(pkt), memoryview(pkt)):
            msg = mips.unpack_mips_message(view)
            self.assertIsNotNone(msg)
            self.assertEqual(msg.msg_id, 42)
            self.assertEqual(msg.reply_topic, "local/1/rpcReply")
            self.assertEqual(msg.payload, b'{"ok":true}')

        exact_512 = "a" * 512
        pkt_ok = mips.pack_mips_message(7, b"x", reply_topic=exact_512)
        msg_ok = mips.unpack_mips_message(pkt_ok)
        self.assertIsNotNone(msg_ok)
        self.assertEqual(msg_ok.reply_topic, exact_512)

        over_512 = "a" * 513
        pkt_bad = mips.pack_mips_message(8, b"x", reply_topic=over_512)
        self.assertIsNone(mips.unpack_mips_message(pkt_bad))

        # Multi-byte UTF-8 > 512 raw bytes even if char count < 512
        utf8_over = "中" * 171  # 513 UTF-8 bytes
        self.assertIsNone(mips.unpack_mips_message(mips.pack_mips_message(9, b"x", reply_topic=utf8_over)))

        # Huge reply_topic TLV rejected without allocating slice copy
        huge_rt = struct.pack("<IBI", 4, 0, 11) + struct.pack("<IB", 65536, 1) + (b"a" * 65536)
        self.assertIsNone(mips.unpack_mips_message(huge_rt))
        self.assertIsNone(mips.unpack_mips_payload(huge_rt))

    def test_2mib_frame_cap(self) -> None:
        oversized = b"\x00" * ((2 * 1024 * 1024) + 1)
        self.assertIsNone(mips.unpack_mips_message(oversized))
        self.assertIsNone(mips.unpack_mips_payload(oversized))

    def test_unpack_mips_payload_matches_unpack_mips_message(self) -> None:
        cases = [
            mips.pack_mips_message(42, b'{"ok":true}', reply_topic="local/1/rpcReply", version="1.2"),
            mips.pack_mips_message(0, b"", reply_topic=None, version=""),
            mips.pack_mips_message(7, b"x", reply_topic="a" * 512),
            mips.pack_mips_message(8, b"x", reply_topic="a" * 513),  # > 512B reply topic
            b"",  # empty
            b"\x01\x00\x00\x00",  # truncated TLV header
            b"\x04\x00\x00\x00\x00\x01\x02",  # truncated TLV value
            b"\x02\x00\x00\x00\x00\x01\x02",  # bad tag=0 length (2 != 4)
            b"\x01\x00\x00\x00\x02a",  # missing tag=0 msg_id
            b"\x00" * ((2 * 1024 * 1024) + 1),  # > 2 MiB
        ]
        for raw in cases:
            for view in (raw, bytearray(raw), memoryview(raw)):
                full = mips.unpack_mips_message(view)
                fast = mips.unpack_mips_payload(view)
                if full is None:
                    self.assertIsNone(fast)
                else:
                    self.assertEqual(fast, (full.msg_id, full.payload))
                    self.assertIs(type(fast[1]), bytes)


class WireMdnsTests(unittest.TestCase):
    def test_rejects_reserved_label_prefixes_0x40_and_0x80(self) -> None:
        # 0x41 = reserved 01 prefix (EDNS extended label); 0x81 = reserved 10 prefix
        for prefix in (0x41, 0x81):
            wire = b"\x03foo" + bytes((prefix,)) + b"bar\x00"
            with self.assertRaises(ValueError):
                mdns.decode_name(wire, 0, strict=True)
            name, end = mdns.decode_name(wire, 0, strict=False)
            self.assertEqual(name, "foo")
            self.assertEqual(end, 4)

    def test_by_name_o1_lowercase_lookup(self) -> None:
        class _Rec:
            def __init__(self, name: str, val: str) -> None:
                self.name = name
                self.val = val

        r1 = _Rec("Hub._miot-central._tcp.local.", "a")
        r2 = {"name": "HUB._MIOT-CENTRAL._TCP.LOCAL", "val": "b"}
        idx = mdns.by_name([r1, r2, ("Other.Local.", 1)])
        self.assertEqual(len(idx["hub._miot-central._tcp.local"]), 2)
        self.assertEqual(idx["other.local"], [("Other.Local.", 1)])
        self.assertEqual(idx.get("missing", []), [])


if __name__ == "__main__":
    unittest.main()
