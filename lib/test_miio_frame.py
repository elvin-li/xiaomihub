import unittest

from miio_frame import FF16, HELLO, MAGIC, parse_hello_reply, is_hello


def _frame(did: int, stamp: int = 0, unknown: int = 0, checksum: bytes = FF16) -> bytes:
    return (
        MAGIC
        + (32).to_bytes(2, "big")
        + unknown.to_bytes(4, "big")
        + did.to_bytes(4, "big")
        + stamp.to_bytes(4, "big")
        + checksum
    )


class FrameTests(unittest.TestCase):
    def test_parse_withheld_token(self):
        data = _frame(1990000423)
        parsed = parse_hello_reply(data)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["did"], 1990000423)
        self.assertEqual(parsed["stamp"], 0)
        self.assertEqual(parsed["unknown"], 0)
        self.assertEqual(parsed["length"], 32)
        self.assertFalse(parsed["token_present"])

    def test_parse_token_present_does_not_leak_checksum(self):
        checksum = bytes(range(1, 17))
        parsed = parse_hello_reply(_frame(1990000423, checksum=checksum))
        self.assertIsNotNone(parsed)
        self.assertTrue(parsed["token_present"])
        self.assertNotIn(checksum, parsed.values())
        self.assertNotIn("checksum", parsed)
        dumped = repr(parsed)
        self.assertNotIn(checksum.hex(), dumped)

    def test_garbage_and_short(self):
        self.assertIsNone(parse_hello_reply(b""))
        self.assertIsNone(parse_hello_reply(b"hello"))
        self.assertIsNone(parse_hello_reply(MAGIC + b"\x00" * 10))
        self.assertIsNone(parse_hello_reply(b"\x00" * 32))

    def test_declared_length_must_fit_datagram(self):
        # length shorter than the 32-byte header
        short = MAGIC + (16).to_bytes(2, "big") + b"\x00" * 28
        self.assertIsNone(parse_hello_reply(short))
        # length claims a payload the datagram does not carry
        oversize = MAGIC + (0xFFFF).to_bytes(2, "big") + b"\x00" * 28
        self.assertIsNone(parse_hello_reply(oversize))
        # exact header-length frame still parses
        exact = _frame(42)
        parsed = parse_hello_reply(exact)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["did"], 42)
        # declared 32 with trailing payload bytes is still a valid reply
        padded = _frame(42) + b"\x00" * 8
        self.assertIsNotNone(parse_hello_reply(padded))

    def test_is_hello(self):
        self.assertTrue(is_hello(HELLO))
        self.assertTrue(is_hello(bytearray(HELLO)))
        self.assertFalse(is_hello(_frame(1990000423)))
        self.assertFalse(is_hello(HELLO[:31]))


if __name__ == "__main__":
    unittest.main()
