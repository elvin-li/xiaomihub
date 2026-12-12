"""Unit tests for Lane 3 miio_lan MD5 checksum and trailing-comma fixes."""
from __future__ import annotations

import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import miio_lan  # noqa: E402


class MiioLanFixesTests(unittest.TestCase):
    def test_strip_trailing_commas_preserves_strings(self) -> None:
        raw = '{"id":1,"params":{"a":[1,2,],"b":"keep,}" ,},}'
        parsed = json.loads(miio_lan._strip_trailing_commas(raw))
        self.assertEqual(parsed, {"id": 1, "params": {"a": [1, 2], "b": "keep,}"}})

    def test_serve_verifies_md5_before_decrypt_and_handles_trailing_commas(self) -> None:
        if not miio_lan.HAVE_AES:
            self.skipTest("AES backend unavailable")
        tok = bytes.fromhex("00112233445566778899aabbccddeeff")
        snap = ({"did": "200000002", "model": "xiaomi.gateway.hub1", "mac": "00:11:22:33:44:55"}, {"token": tok.hex()})

        payload_bad = miio_lan.encrypt(tok, b'{"id":1,"method":"miIO.info"}')
        bad_pkt = (
            struct.pack(">HHIII", 0x2131, 32 + len(payload_bad), 0, 200000002, 1)
            + (b"\xAA" * 16)
            + payload_bad
        )

        good_raw = b'{"id":2,"method":"miIO.ota",}'
        payload_good = miio_lan.encrypt(tok, good_raw)
        hdr16 = struct.pack(">HHIII", 0x2131, 32 + len(payload_good), 0, 200000002, 2)
        good_md5 = hashlib.md5(hdr16 + tok + payload_good).digest()
        good_pkt = hdr16 + good_md5 + payload_good

        class _FakeUdpSock:
            def __init__(self, frames: list[bytes]) -> None:
                self._frames = list(frames)
                self.sent: list[bytes] = []
                self._closed = False

            def fileno(self) -> int:
                return -1 if self._closed else 99

            def recvfrom(self, _n: int):
                if self._frames:
                    return self._frames.pop(0), ("127.0.0.1", 55555)
                self._closed = True
                miio_lan._CLOSED.set()
                raise OSError("done")

            def sendto(self, data: bytes, _peer) -> int:
                self.sent.append(data)
                return len(data)

        fake_sock = _FakeUdpSock([bad_pkt, good_pkt])
        decrypt_calls: list[bytes] = []
        orig_decrypt = miio_lan.decrypt

        def spy_decrypt(key: bytes, ct: bytes) -> bytes:
            decrypt_calls.append(ct)
            return orig_decrypt(key, ct)

        miio_lan._CLOSED.clear()
        try:
            with mock.patch.object(miio_lan, "identity", return_value=snap), \
                    mock.patch.object(miio_lan, "decrypt", side_effect=spy_decrypt), \
                    mock.patch.object(miio_lan, "packet_log", lambda _m: None), \
                    mock.patch.object(miio_lan, "log", lambda _m: None):
                miio_lan.serve(fake_sock)
        finally:
            miio_lan._CLOSED.clear()

        # Bad MD5 packet was dropped before decrypt() ran; trailing-comma packet was answered.
        self.assertEqual(decrypt_calls, [payload_good])
        self.assertEqual(len(fake_sock.sent), 1)
        resp = fake_sock.sent[0]
        reply_obj = json.loads(orig_decrypt(tok, resp[32:]).rstrip(b"\x00").decode("utf-8"))
        self.assertEqual(reply_obj, {"id": 2, "result": ["ok"]})

    def test_encrypt_decrypt_all_padding_lengths(self) -> None:
        if not miio_lan.HAVE_AES:
            self.skipTest("AES backend unavailable")
        tok = bytes.fromhex("00112233445566778899aabbccddeeff")
        for n in range(33):
            pt = bytes(range(n))
            ct = miio_lan.encrypt(tok, pt)
            self.assertEqual(len(ct) % 16, 0)
            self.assertEqual(miio_lan.decrypt(tok, ct), pt)
        # Reject invalid PKCS#7 padding byte
        enc = miio_lan.crypto(tok).encryptor()
        invalid_pad = enc.update(b"A" * 15 + b"\x11") + enc.finalize()
        with self.assertRaises(ValueError):
            miio_lan.decrypt(tok, invalid_pad)


if __name__ == "__main__":
    unittest.main()
