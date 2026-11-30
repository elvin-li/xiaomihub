"""Offline tests for scripts/decrypt-unqlite-ot.py.

This was the one module in the tree with no test file at all, which is an odd
place for the gap to be: it is a hand-rolled parser for a binary format, it is
pointed at a real miio config.db by definition, and the values it pulls out are
the device token and bind_key. Everything here builds its own UnQLite-shaped
blob, so no test reads a real database and none needs the key material.

pycryptodome is optional and is not installed in the offline test container, so
`decrypt()` raises SystemExit from `_load_aes()`. The cases that need to reach
try_key()'s classification substitute a decrypt() of their own rather than skip:
what they are testing is which branch a value lands in, not AES.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import re
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "decrypt-unqlite-ot.py"


def _load():
    """A fresh module object. The name has dashes, so it cannot be imported."""
    spec = importlib.util.spec_from_file_location("xh_decrypt_unqlite_ot", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


duo = _load()


# A device key nothing here is derived from: every case that decrypts either
# stubs decrypt() or expects it to fail, so this only has to be bytes.
DUMMY_KEY = b"not-a-real-device-key"


# Stands in for the key name that follows the last pair. Only its *length* is
# written, and that length has to be one the parser recognises: it accepts a
# marker whose uint32 is a known key-name length outright, and otherwise wants
# to see "ot_config_" in the bytes after it -- which for the final record is the
# end of the blob. 13 is len("ot_config_mac"). Without this the last value in
# every fixture resolved by the printable-run fallback instead of its marker,
# which reads its own bytes and so carried whatever of the crc happened to be
# printable, making the fixtures depend on a checksum.
_TRAILER = "x" * len("ot_config_mac")


def build_db(pairs, magic: bool = True, trailer: str = _TRAILER) -> bytes:
    """A blob framed the way the module's own docstring describes.

      <keyname><value><crc32 4 bytes><uint32 BE next_key_len>...
    """
    out = bytearray(b"unqlite" if magic else b"sqlite3")
    out += b"\x00" * 9
    for i, (name, value) in enumerate(pairs):
        out += name.encode() + value
        out += struct.pack(">I", zlib.crc32(value))
        nxt = pairs[i + 1][0] if i + 1 < len(pairs) else trailer
        out += struct.pack(">I", len(nxt))
    # The marker search is bounded by len(db) - 4, so a blob that stops right
    # after the last length field puts that field out of reach and sends the
    # last record down the printable-run fallback. A real database has pages
    # after the last record; give the fixture the same room.
    out += b"\x00" * 32
    return bytes(out)


def failing_decrypt(_key, _ct):
    """What a wrong key does almost every time: the pad does not check out."""
    raise ValueError("bad pkcs7")


# Runs the real main() with pycryptodome forced absent, so the CLI case asserts
# the same behaviour on a machine that has it installed as in this container,
# which does not.
_FORCE_NO_AES_RUNNER = f"""
import importlib.util, sys
spec = importlib.util.spec_from_file_location("duo", {str(SCRIPT)!r})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
def no_aes():
    raise mod.AesUnavailable(mod.AES_MISSING_NOTE)
mod._load_aes = no_aes
sys.argv = ["decrypt-unqlite-ot.py"] + sys.argv[1:]
mod.main()
"""

# Substitutes a decrypt() that succeeds, so the CLI reaches the branch only a
# real decryption can reach: a value carrying a control character. pycryptodome
# is absent in the offline container, and what is under test is which sink that
# value lands in.
_ESCAPE_PLAINTEXT_RUNNER = f"""
import importlib.util, sys
spec = importlib.util.spec_from_file_location("duo", {str(SCRIPT)!r})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.decrypt = lambda _key, _ct: b"\\x1b[2Jxiaomi"
sys.argv = ["decrypt-unqlite-ot.py"] + sys.argv[1:]
mod.main()
"""


class BuilderTests(unittest.TestCase):
    """The fixture builder has to be right or nothing below means anything."""

    def test_a_built_db_round_trips_through_the_real_parser(self):
        pairs = [
            ("ot_config_mac", b"11:22:33:44:55:66"),
            ("ot_config_vendor", b"xiaomi"),
            ("ot_config_model", b"xiaomi.router.rd03"),
            ("ot_config_token", b"0123456789abcdef"),
            ("ot_config_did", b"1234567890"),
            ("ot_config_country", b"CN"),
        ]
        got = duo.extract_records(build_db(pairs))
        self.assertEqual(got, {name: value for name, value in pairs})

    def test_the_builder_writes_the_magic_read_db_insists_on(self):
        self.assertTrue(build_db([("ot_config_mac", b"x")]).startswith(b"unqlite"))
        self.assertFalse(
            build_db([("ot_config_mac", b"x")], magic=False).startswith(b"unqlite")
        )


class ExtractRecordsTests(unittest.TestCase):
    def test_a_value_longer_than_the_old_window_is_no_longer_truncated(self):
        """The regression this file was started for.

        The next-key marker sits at value_end+4, so a value past the marker
        search window was never found by it and fell through to a printable-run
        fallback that stopped at 32 bytes -- silently, with nothing in the
        record saying so. ot_config_offline_info is JSON and clears 120 bytes
        without trying, so the field most likely to need the fallback was the
        one guaranteed to be cut by it.
        """
        for size in (60, 118, 120, 121, 130, 200, 1000, 4000):
            with self.subTest(size=size):
                value = b'{"v":"' + b"A" * (size - 8) + b'"}'
                got = duo.extract_records(
                    build_db(
                        [
                            ("ot_config_offline_info", value),
                            ("ot_config_mac", b"aa:bb:cc:dd:ee:ff"),
                        ]
                    )
                )
                self.assertEqual(got.get("ot_config_offline_info"), value)

    def test_a_value_past_the_window_is_cut_but_only_far_outside_real_sizes(self):
        """The bound is a backstop, not a fix. Say where it is."""
        value = b"A" * (duo._VALUE_WINDOW + 64)
        got = duo.extract_records(build_db([("ot_config_offline_info", value)]))
        self.assertEqual(len(got["ot_config_offline_info"]), duo._VALUE_WINDOW)
        # Far above anything these fields hold: the largest is a short JSON blob.
        self.assertGreaterEqual(duo._VALUE_WINDOW, 4096)

    def test_widening_the_window_did_not_move_a_record_it_already_resolved(self):
        """First match wins, so a larger window can only add later candidates.

        Asserted against the old 128 rather than argued about: every value short
        enough for the old search must come out of the new one unchanged.
        """
        pairs = [
            ("ot_config_mac", b"11:22:33:44:55:66"),
            ("ot_config_vendor", b"xiaomi"),
            ("ot_config_model", b"xiaomi.router.rd03"),
            ("ot_config_token", b"0123456789abcdef"),
            ("ot_config_bind_key", bytes(range(1, 33))),
            ("ot_config_did", b"1234567890"),
            ("ot_config_country", b"CN"),
            ("ot_config_uid", b"1122334455"),
        ]
        db = build_db(pairs)
        with patch.object(duo, "_VALUE_WINDOW", 128):
            narrow = duo.extract_records(db)
        self.assertEqual(duo.extract_records(db), narrow)
        self.assertEqual(narrow, {name: value for name, value in pairs})

    def test_a_printable_value_cannot_contain_a_false_marker(self):
        """Why widening is safe for the values it was widened for.

        A marker is a big-endian uint32 in 8..40; four printable bytes are at
        least 0x20202020. So no offset inside readable text can be mistaken for
        one, which is what makes a long text value come out exact.
        """
        for quad in (b"    ", b"~~~~", b'{"v"', b"9999", b"0000"):
            with self.subTest(quad=quad):
                (as_uint,) = struct.unpack(">I", quad)
                self.assertGreater(as_uint, 40)

    def test_a_missing_key_name_is_absent_rather_than_empty(self):
        got = duo.extract_records(build_db([("ot_config_mac", b"11:22:33:44:55:66")]))
        self.assertIn("ot_config_mac", got)
        self.assertNotIn("ot_config_token", got)

    def test_no_extracted_value_is_ever_empty(self):
        """try_key() reads val[-1] and divides by len(val) downstream."""
        for db in (
            build_db([("ot_config_mac", b"1")]),
            build_db([("ot_config_token", bytes(16))]),
            b"unqlite" + b"ot_config_did",
            b"unqlite" + b"ot_config_did" + b"\x00" * 64,
        ):
            with self.subTest(db=db[:32]):
                for name, value in duo.extract_records(db).items():
                    self.assertTrue(value, name)

    def test_a_truncated_or_junk_blob_does_not_raise(self):
        for db in (b"", b"u", b"unqlite", b"\x00" * 4, b"ot_config_mac", b"\xff" * 3):
            with self.subTest(db=db[:16]):
                self.assertIsInstance(duo.extract_records(db), dict)


class PrintableRunStartsAtTheValueTests(unittest.TestCase):
    """The fallback run has to begin where the value begins.

    The marker search resolves a record off the framing that delimits it; when
    it finds nothing, extract_records() falls back to "the printable run that
    starts at the value". That is what the loop said and not what it did: a
    leading non-printable byte left `run` empty, and an empty run did not break,
    so the scan walked *past* the value and returned the first printable run it
    met anywhere in the next 4 KiB -- the crc, the next record's key name,
    another record's value, a page of the file.

    For an encrypted field that is the normal case, because ciphertext has no
    printable prefix to speak of. And the bytes it lands on do not read as
    noise: try_key()'s `elif printable(val) and plausible(...)` branch promotes
    them to `kind: plaintext`, and plausible() accepts any 8..64 character ascii
    run for a `_token`. So the report claims an encrypted token is stored in
    clear and hands back three characters of something else as the secret's
    prefix -- the one leak redact() spends its docstring justifying, spent on
    bytes that are not the value.

    No marker is found here because the value carries no 0x00: a marker is a
    big-endian uint32 in 8..40, so every four-byte window of 0xff is far too
    large to be one. See test_a_printable_value_cannot_contain_a_false_marker
    for the same arithmetic from the other side.
    """

    #: 32 bytes with no printable prefix and no zero byte: ciphertext, as far as
    #: both the marker search and the fallback are concerned.
    CIPHERTEXT = b"\xff" * 32

    def _db(self, name: bytes, value: bytes, trailing: bytes) -> bytes:
        return b"unqlite" + b"\x00" * 9 + name + value + trailing

    def test_a_secret_field_is_not_credited_with_the_bytes_after_it(self):
        db = self._db(b"ot_config_token", self.CIPHERTEXT,
                      b"PLAINTEXTJUNK1234" + b"\xff" * 8)
        got = duo.extract_records(db)
        self.assertNotIn(
            "ot_config_token", got,
            "the run started after the value and claimed the bytes it found",
        )

    def test_the_false_reading_it_produced_is_the_reason(self):
        """End to end through try_key(), which is where it became a claim."""
        db = self._db(b"ot_config_token", self.CIPHERTEXT,
                      b"PLAINTEXTJUNK1234" + b"\xff" * 8)
        result = duo.try_key("cand", b"k" * 16, duo.extract_records(db),
                             cipher=False)
        field = result["fields"].get("ot_config_token")
        if field is not None:  # pragma: no cover - the record is dropped now
            self.assertNotEqual(field["kind"], "plaintext")
            self.assertNotIn("PLA", field.get("value", ""))

    def test_a_readable_value_is_still_read_by_the_fallback(self):
        """The control: this must not turn the fallback off.

        A value whose own first byte is printable is exactly what the fallback
        is for, and it is unaffected -- the run began there before and begins
        there now.
        """
        db = self._db(b"ot_config_model", b"xiaomi.router.rd03", b"\xff" * 8)
        self.assertEqual(duo.extract_records(db),
                         {"ot_config_model": b"xiaomi.router.rd03"})

    def test_the_run_still_stops_at_the_end_of_the_value(self):
        db = self._db(b"ot_config_country", b"CN", b"\xff" * 16 + b"TRAILING")
        self.assertEqual(duo.extract_records(db), {"ot_config_country": b"CN"})

    def test_a_record_the_fallback_cannot_read_is_absent_not_empty(self):
        """try_key() reads val[-1] and divides by len(val) downstream."""
        db = self._db(b"ot_config_bind_key", self.CIPHERTEXT, b"\xff" * 8)
        for name, value in duo.extract_records(db).items():
            with self.subTest(name=name):
                self.assertTrue(value, name)


class Pkcs7Tests(unittest.TestCase):
    def test_an_empty_block_is_a_bad_pad_not_an_index_error(self):
        with self.assertRaises(ValueError):
            duo.pkcs7_unpad(b"")

    def test_a_good_pad_is_stripped(self):
        self.assertEqual(duo.pkcs7_unpad(b"abc" + b"\x03" * 3), b"abc")
        self.assertEqual(duo.pkcs7_unpad(b"\x10" * 16), b"")

    def test_a_bad_pad_is_a_value_error(self):
        for data in (b"\x00", b"abc\x04\x04\x04", b"x" + b"\x11" * 17):
            with self.subTest(data=data):
                with self.assertRaises(ValueError):
                    duo.pkcs7_unpad(data)


class PrintableTests(unittest.TestCase):
    def test_empty_is_not_printable(self):
        self.assertFalse(duo.printable(b""))

    def test_the_boundaries_are_space_and_tilde(self):
        self.assertTrue(duo.printable(b" ~"))
        self.assertFalse(duo.printable(b"\x1f"))
        self.assertFalse(duo.printable(b"\x7f"))
        self.assertFalse(duo.printable(b"ok\n"))


class ClassificationTests(unittest.TestCase):
    """Which branch of try_key() a value lands in, and what that branch reports."""

    def setUp(self):
        patcher = patch.object(duo, "decrypt", failing_decrypt)
        patcher.start()
        self.addCleanup(patcher.stop)

    def field(self, name: str, value: bytes) -> dict:
        return duo.try_key("t", DUMMY_KEY, {name: value})["fields"][name]

    def test_plaintext_at_or_over_one_block_was_called_ciphertext(self):
        """The bug: the plaintext test was `len(val) < 16`, one AES block.

        Nothing shorter than a block can be ciphertext, which is true, but the
        converse does not hold -- and the fields worth reading sit on the far
        side of it. A mac in the usual colon form is 17 bytes and a model like
        xiaomi.router.rd03 is 18, so the two fields that score 5 were both
        excluded, reported `kind: ciphertext`, and scored 0.
        """
        for name, value in (
            ("ot_config_mac", b"11:22:33:44:55:66"),
            ("ot_config_model", b"xiaomi.router.rd03"),
            ("ot_config_offline_info", b'{"ip":"10.0.0.2","up":123456}'),
        ):
            with self.subTest(name=name):
                info = self.field(name, value)
                self.assertEqual(info["kind"], "plaintext")
                self.assertEqual(info["value"], value.decode())
                self.assertEqual(info["pt_len"], len(value))

    def test_a_plaintext_token_is_redacted_rather_than_hex_dumped(self):
        """plausible() says a token is "often 16 ascii or 32 hex". 16 is not <16.

        So a plaintext token took the ciphertext branch, whose report carries
        hex_prefix -- val[:4].hex(), which for plaintext is four characters of
        the token, one more than the three redact() spends its docstring
        justifying, under a key that reads as "this is still encrypted".
        """
        for token in (b"0123456789abcdef", b"0123456789abcdef" * 2):
            with self.subTest(length=len(token)):
                info = self.field("ot_config_token", token)
                self.assertEqual(info["kind"], "plaintext")
                self.assertEqual(info["value"], duo.redact("ot_config_token", token))
                self.assertNotIn("hex_prefix", info)
                # Three characters, and no fourth anywhere in the record.
                rendered = json.dumps(info)
                self.assertIn(token[:3].decode(), rendered)
                self.assertNotIn(token[:4].decode(), rendered)
                self.assertNotIn(token[:4].hex(), rendered)

    def test_a_short_plaintext_value_is_reported_the_way_it_always_was(self):
        info = self.field("ot_config_vendor", b"xiaomi")
        self.assertEqual(info, {"kind": "plaintext", "value": "xiaomi", "pt_len": 6})

    def test_opaque_bytes_keep_the_hex_prefix_that_is_there_to_tell_them_apart(self):
        info = self.field("ot_config_offline_info", bytes(range(1, 33)))
        self.assertEqual(info["kind"], "ciphertext")
        self.assertEqual(info["hex_prefix"], "01020304")
        self.assertEqual(info["len"], 32)

    def test_a_readable_secret_that_is_not_plausible_still_keeps_its_bytes_back(self):
        """The remaining corner: printable, secretish, but plausible() says no.

        For a token or a key plausible() wants 8..64 ASCII characters, so the
        way to be readable and implausible at once is to be too long -- which is
        what a run-on extraction of a mis-framed record looks like. Nothing here
        is willing to say "plaintext" about it, so it lands on the ciphertext
        branch, where hex_prefix would still have been four characters of it.
        """
        for name in ("ot_config_token", "ot_config_bind_key"):
            with self.subTest(name=name):
                value = b"Sekret" + b"x" * 80  # printable, 86 > plausible()'s 64
                self.assertFalse(duo.plausible(name, value))
                self.assertTrue(duo.printable(value))
                info = self.field(name, value)
                self.assertEqual(info["kind"], "ciphertext")
                self.assertNotIn("hex_prefix", info)
                rendered = json.dumps(info)
                self.assertNotIn("Sekr", rendered)
                self.assertNotIn(value[:4].hex(), rendered)

    def test_a_readable_non_secret_that_is_not_plausible_keeps_its_prefix(self):
        """The guard is about secrets, not about being unable to classify."""
        value = b"?" * 40
        info = self.field("ot_config_mac", value)
        self.assertEqual(info["kind"], "ciphertext")
        self.assertEqual(info["hex_prefix"], value[:4].hex())

    def test_a_secretish_field_of_opaque_bytes_still_gets_a_prefix(self):
        """Withholding it is about plaintext, not about the field's name.

        Four bytes of real ciphertext say nothing about the secret, and that is
        the case hex_prefix exists for.
        """
        info = self.field("ot_config_token", bytes(range(1, 33)))
        self.assertEqual(info["kind"], "ciphertext")
        self.assertEqual(info["hex_prefix"], "01020304")

    def test_reading_plaintext_does_not_claim_the_candidate_key_worked(self):
        """score answers "did this key decrypt anything", so the new branch adds none.

        Otherwise a database with nothing encrypted in it would report
        decrypt_ok for every candidate key, including the wrong ones.
        """
        result = duo.try_key(
            "t",
            DUMMY_KEY,
            {
                "ot_config_mac": b"11:22:33:44:55:66",
                "ot_config_model": b"xiaomi.router.rd03",
                "ot_config_vendor": b"xiaomi",
            },
        )
        self.assertEqual(result["score"], 0)
        self.assertTrue(
            all(f["kind"] == "plaintext" for f in result["fields"].values())
        )

    def test_a_value_that_decrypts_is_still_preferred_over_reading_it_raw(self):
        """Decryption is attempted first, so real ciphertext is unaffected."""
        plain = b"aa:bb:cc:dd:ee:ff"
        with patch.object(duo, "decrypt", lambda _k, _ct: plain):
            info = self.field("ot_config_mac", b"encrypted-looking-bytes!")
        self.assertEqual(info["kind"], "decrypted")
        self.assertEqual(info["value"], plain.decode())


class AesUnavailableTests(unittest.TestCase):
    """A missing optional dependency must not cost the run its report.

    pycryptodome is genuinely absent from the offline test container, so these
    exercise the real path; they force it anyway so they assert the same thing
    on a machine that has it.
    """

    def setUp(self):
        def no_aes():
            raise duo.AesUnavailable(duo.AES_MISSING_NOTE)

        patcher = patch.object(duo, "_load_aes", no_aes)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_refusal_is_catchable_rather_than_a_system_exit(self):
        """It used to be SystemExit, which is a BaseException.

        So it went straight through try_key()'s `except Exception` -- four
        frames up, mid-loop, out of main(), and past write_report().
        """
        self.assertTrue(issubclass(duo.AesUnavailable, Exception))
        with self.assertRaises(duo.AesUnavailable):
            duo.decrypt(DUMMY_KEY, b"\x00" * 16)

    def test_aes_available_answers_no_without_raising(self):
        self.assertFalse(duo.aes_available())

    def test_a_plaintext_database_is_still_fully_read(self):
        """The case that needs the cipher least was the one that died on it."""
        records = {
            "ot_config_mac": b"11:22:33:44:55:66",
            "ot_config_model": b"xiaomi.router.rd03",
            "ot_config_vendor": b"xiaomi",
        }
        result = duo.try_key("t", DUMMY_KEY, records)
        self.assertEqual(
            {n: f["kind"] for n, f in result["fields"].items()},
            {n: "plaintext" for n in records},
        )

    def test_an_encrypted_field_is_reported_as_ciphertext_not_as_a_crash(self):
        info = duo.try_key("t", DUMMY_KEY, {"ot_config_token": bytes(range(1, 33))})
        self.assertEqual(info["fields"]["ot_config_token"]["kind"], "ciphertext")


class SecretRenderingTests(unittest.TestCase):
    def test_every_secretish_name_in_KNOWN_is_recognised(self):
        for name in ("ot_config_token", "ot_config_bind_key", "ot_config_uid"):
            self.assertTrue(duo.is_secretish(name), name)
        for name in ("ot_config_mac", "ot_config_model", "ot_config_vendor",
                     "ot_config_did", "ot_config_country"):
            self.assertFalse(duo.is_secretish(name), name)

    def test_redact_spends_exactly_three_characters_of_a_secret(self):
        rendered = duo.redact("ot_config_token", b"0123456789abcdef")
        self.assertEqual(rendered, "PRESENT len=16 prefix=012…")
        self.assertNotIn("0123", rendered)

    def test_terse_spends_none_of_it(self):
        info = {"kind": "plaintext", "value": duo.redact("ot_config_token", b"secret-token-xy"),
                "pt_len": 15}
        rendered = duo.terse("ot_config_token", info)
        self.assertEqual(rendered, "PRESENT len=15 (prefix in the report only)")
        self.assertNotIn("sec", rendered)

    def test_terse_passes_a_non_secret_through(self):
        self.assertEqual(
            duo.terse("ot_config_mac", {"value": "11:22:33:44:55:66"}),
            "11:22:33:44:55:66",
        )

    def test_a_binary_secret_leaks_three_bytes_not_the_value(self):
        rendered = duo.redact("ot_config_bind_key", bytes(range(200, 232)))
        self.assertEqual(rendered, "PRESENT bin_len=32 hex_prefix=c8c9ca…")
        self.assertNotIn("c8c9cacb", rendered)


class OneLineTests(unittest.TestCase):
    """The bound on a progress line's two untrusted fields.

    stdout has none of write_report()'s guards and several more readers, and
    the two things printed there that this process did not write are a field's
    value (bytes out of the database) and a candidate key's label (strings out
    of --keys-json). Neither was sanitised or bounded.
    """

    def test_the_control_set_is_the_one_the_rest_of_the_repo_strips(self):
        """Same characters as identity_store, miio_info, lanplane and the shim."""
        for ch in ("\x00", "\x07", "\x1b", "\n", "\r", "\x7f", "\x85",
                   "\x9f", "\u2028", "\u2029"):
            with self.subTest(ch=ch):
                self.assertEqual(duo._oneline(f"a{ch}b"), "ab")

    def test_an_ordinary_value_is_untouched(self):
        for text in ("11:22:33:44:55:66", "xiaomi.router.rd03", "CN", ""):
            with self.subTest(text=text):
                self.assertEqual(duo._oneline(text), text)

    def test_a_long_value_is_clamped_and_reads_as_clamped(self):
        got = duo._oneline("A" * (duo.MAX_SHOWN_CHARS + 40))
        self.assertEqual(got, "A" * duo.MAX_SHOWN_CHARS + "...")
        # Well clear of every field this tool reports: the longest is a model.
        self.assertGreater(duo.MAX_SHOWN_CHARS, 2 * len("xiaomi.router.rd03"))

    def test_a_value_exactly_at_the_bound_keeps_all_of_itself(self):
        text = "A" * duo.MAX_SHOWN_CHARS
        self.assertEqual(duo._oneline(text), text)

    def test_terse_strips_an_escape_sequence_a_plausible_value_can_carry(self):
        """plausible() is a substring test for vendor and 90% printable in general.

        So `\\x1b[2Jxiaomi` is a plausible vendor, redact() decodes it as utf-8
        and hands it straight back, and the progress line used to clear the
        operator's screen. The value is not secretish, so terse() is what
        stands between it and stdout.
        """
        raw = b"\x1b[2Jxiaomi"
        self.assertTrue(duo.plausible("ot_config_vendor", raw))
        self.assertIn("\x1b", duo.redact("ot_config_vendor", raw))
        info = {"kind": "decrypted", "value": duo.redact("ot_config_vendor", raw),
                "pt_len": len(raw)}
        rendered = duo.terse("ot_config_vendor", info)
        self.assertEqual(rendered, "[2Jxiaomi")
        self.assertNotIn("\x1b", rendered)

    def test_terse_bounds_a_value_only_the_extraction_window_bounded(self):
        raw = b"xiaomi.router." + b"z" * duo._VALUE_WINDOW
        self.assertTrue(duo.plausible("ot_config_model", raw))
        info = {"kind": "plaintext", "value": duo.redact("ot_config_model", raw),
                "pt_len": len(raw)}
        self.assertEqual(len(duo.terse("ot_config_model", info)),
                         duo.MAX_SHOWN_CHARS + 3)

    def test_the_report_still_carries_the_value_unclamped(self):
        """json.dumps escapes the control set, and the report is the 0600 sink.

        So the fix belongs in terse(), not in redact(): stdout is the sink with
        no guards, and the report is the one designed to hold the real value.
        """
        raw = b"\x1b[2Jxiaomi"
        rendered = duo.redact("ot_config_vendor", raw)
        self.assertEqual(rendered, raw.decode())
        self.assertNotIn("\x1b", json.dumps({"value": rendered}))


class KeyCandidateTests(unittest.TestCase):
    def test_an_ascii_value_yields_the_raw_bytes(self):
        got = duo._key_candidates({"src": "s", "field": "f", "value": "hunter2!"})
        self.assertIn(("s:f:ascii", b"hunter2!"), got)

    def test_a_hex_value_is_also_tried_decoded(self):
        got = dict(duo._key_candidates({"src": "s", "field": "f", "value": "00ff10"}))
        self.assertEqual(got["s:f:hex"], b"\x00\xff\x10")

    def test_an_odd_length_hex_value_is_not_decoded(self):
        got = dict(duo._key_candidates({"src": "s", "field": "f", "value": "00ff1"}))
        self.assertNotIn("s:f:hex", got)

    def test_a_base64_value_is_tried_when_it_decodes_to_a_key_sized_blob(self):
        got = dict(duo._key_candidates(
            {"src": "s", "field": "f", "value": "YWJjZGVmZ2hpamtsbW5vcA=="}
        ))
        self.assertEqual(got["s:f:b64"], b"abcdefghijklmnop")

    def test_one_unusable_record_does_not_lose_the_others(self):
        """The JSON is scraped output, so a bad row must not be fatal."""
        for entry in (None, [], 7, "str", {}, {"value": None}, {"value": ""}, {"value": 5}):
            with self.subTest(entry=entry):
                self.assertEqual(duo._key_candidates(entry), [])


class LoadKeysTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="xh-duo-keys-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)

    def write(self, name: str, text: str) -> Path:
        path = self.tmp / name
        path.write_text(text)
        return path

    def test_an_absent_keys_json_is_not_an_error(self):
        self.assertEqual(duo.load_keys(self.tmp / "nope.json", []), [])

    def test_a_keys_json_that_is_not_a_list_is_a_clean_exit(self):
        path = self.write("k.json", '{"value": "x"}')
        with self.assertRaises(SystemExit) as caught:
            duo.load_keys(path, [])
        self.assertIn("must be a JSON list", str(caught.exception))

    def test_invalid_json_is_a_clean_exit_not_a_traceback(self):
        path = self.write("k.json", "{not json")
        with self.assertRaises(SystemExit) as caught:
            duo.load_keys(path, [])
        self.assertIn("not valid JSON", str(caught.exception))

    def test_an_oversized_keys_json_is_refused_by_size_not_read(self):
        path = self.write("k.json", "[]" + " " * duo.MAX_KEYS_JSON_BYTES)
        with self.assertRaises(SystemExit) as caught:
            duo.load_keys(path, [])
        self.assertIn("oversized", str(caught.exception))

    def test_an_extra_key_file_is_stripped_and_labelled_by_path(self):
        path = self.write("key.bin", "  device-key-here \n")
        self.assertEqual(duo.load_keys(self.tmp / "nope.json", [str(path)]),
                         [(str(path), b"device-key-here")])

    def test_an_empty_extra_key_file_contributes_nothing(self):
        path = self.write("key.bin", "   \n")
        self.assertEqual(duo.load_keys(self.tmp / "nope.json", [str(path)]), [])


def _stat_understates(size: int):
    """A Path.stat that reports `size`, keeping every other field real.

    Two ordinary kinds of regular file are longer than stat says: a procfs entry
    is S_ISREG, reports st_size 0 and yields content, and a file being rewritten
    in place can be statted short and read long. The second is a race, and a
    test of a bound should not be one, so it is constructed here instead. The
    other fields are kept because Path.exists() and Path.is_file() go through
    this same call and read st_mode from it.
    """
    real = Path.stat

    def fake(self, **kwargs):
        fields = list(real(self, **kwargs))
        fields[stat.ST_SIZE] = size
        return os.stat_result(fields)

    return fake


class ReadBoundIsOnTheReadTests(unittest.TestCase):
    """The caps have to bound what enters memory, not what stat reported.

    Both readers in this script checked `st_size > cap` and then called
    read_bytes(), which reads whatever is there when it runs -- so the bound was
    on a number rather than on the process. _read_capped() was named for a cap it
    did not apply. lib/device_list.py _read_json_file(), lib/mesh_role.py load(),
    lib/mesh_view.py _read_inventory() and lib/miio_discover.py all read cap + 1
    and refuse a longer document, and each records the same reason; these were
    the last two readers in the tree still expressing it the other way.

    The keys JSON is scraped output from another tool and the database is a
    capture, so whether either is replaced atomically is not this script's
    choice.
    """

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="xh-duo-cap-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)

    def test_a_procfs_entry_is_not_empty_just_because_stat_says_zero(self):
        # No mocking: this is the case the docstrings name, and it is on disk.
        # `empty file` came from st_size, so a file with 1486 bytes to give was
        # refused as empty -- and the read that followed it was unbounded.
        proc = Path("/proc/self/status")
        if not proc.is_file() or proc.stat().st_size != 0:
            self.skipTest("no procfs entry with an understated st_size here")
        self.assertGreater(len(proc.read_bytes()), 0)
        with self.assertRaises(SystemExit) as caught:
            duo.read_db(str(proc))
        message = str(caught.exception)
        self.assertIn("bad magic", message)
        self.assertNotIn("empty file", message)

    def test_a_db_statted_short_is_refused_on_the_read(self):
        path = self.tmp / "grew.db"
        path.write_bytes(b"unqlite" + b"x" * 64)
        with patch.object(duo, "MAX_DB_BYTES", 32):
            with patch.object(Path, "stat", _stat_understates(8)):
                with self.assertRaises(SystemExit) as caught:
                    duo.read_db(str(path))
        message = str(caught.exception)
        self.assertIn("oversized", message)
        self.assertIn("whatever stat said", message)

    def test_a_db_inside_the_cap_still_reads_whole_when_stat_understates(self):
        # So the branch above is a bound and not a refusal of everything: a
        # short file whose stat lies is still returned, all of it.
        blob = build_db([("ot_config_mac", b"11:22:33:44:55:66")])
        path = self.tmp / "ok.db"
        path.write_bytes(blob)
        with patch.object(Path, "stat", _stat_understates(1)):
            self.assertEqual(duo.read_db(str(path)), blob)

    def test_a_keys_json_statted_short_is_refused_on_the_read(self):
        path = self.tmp / "keys.json"
        path.write_bytes(b"[]" + b" " * 64)
        with patch.object(duo, "MAX_KEYS_JSON_BYTES", 32):
            with patch.object(Path, "stat", _stat_understates(2)):
                with self.assertRaises(SystemExit) as caught:
                    duo.load_keys(path, [])
        message = str(caught.exception)
        self.assertIn("oversized", message)
        self.assertIn("--keys-json", message)

    def test_an_extra_key_file_statted_short_is_refused_on_the_read(self):
        path = self.tmp / "key.bin"
        path.write_bytes(b"k" * 64)
        with patch.object(duo, "MAX_KEY_FILE_BYTES", 32):
            with patch.object(Path, "stat", _stat_understates(4)):
                with self.assertRaises(SystemExit) as caught:
                    duo.load_keys(self.tmp / "nope.json", [str(path)])
        self.assertIn("--extra-key-file", str(caught.exception))

    def test_an_absent_file_is_still_absent_and_not_a_refusal(self):
        # The None path has to survive the change: --keys-json has a default, so
        # "not there" is an ordinary condition rather than an error.
        self.assertIsNone(
            duo._read_capped(self.tmp / "nope.json", 1024, "--keys-json")
        )


class ReadDbTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="xh-duo-db-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)

    def test_each_refusal_names_its_own_reason(self):
        missing = self.tmp / "nope.db"
        empty = self.tmp / "empty.db"
        empty.write_bytes(b"")
        wrong = self.tmp / "wrong.db"
        wrong.write_bytes(b"sqlite3 format")
        for path, expected in (
            (missing, "no such file"),
            (self.tmp, "not a regular file"),
            (empty, "empty file"),
            (wrong, "bad magic"),
        ):
            with self.subTest(expected=expected):
                with self.assertRaises(SystemExit) as caught:
                    duo.read_db(str(path))
                self.assertIn(expected, str(caught.exception))

    def test_a_well_formed_blob_is_returned_whole(self):
        db = build_db([("ot_config_mac", b"11:22:33:44:55:66")])
        path = self.tmp / "config.db"
        path.write_bytes(db)
        self.assertEqual(duo.read_db(str(path)), db)

    def test_a_directory_this_uid_cannot_search_is_a_refusal_not_a_traceback(self):
        # `path.exists()` re-raises everything but ENOENT/ENOTDIR/EBADF/ELOOP,
        # so this was a PermissionError traceback out of the first line of the
        # run, from a function documented as "with clear errors (no traceback)".
        closed = self.tmp / "closed"
        closed.mkdir()
        (closed / "config.db").write_bytes(b"unqlite" + b"\x00" * 8)
        os.chmod(closed, 0o000)
        self.addCleanup(os.chmod, closed, 0o700)
        if os.access(closed / "config.db", os.R_OK):
            self.skipTest("running as a uid that ignores directory permissions")
        with self.assertRaises(SystemExit) as caught:
            duo.read_db(str(closed / "config.db"))
        self.assertIn("cannot stat", str(caught.exception))

    def test_an_overlong_path_is_a_refusal_not_a_traceback(self):
        # ENAMETOOLONG is the other errno those predicates let through, and a
        # path from a shell variable that expanded to the wrong thing is how it
        # arrives.
        with self.assertRaises(SystemExit) as caught:
            duo.read_db(str(self.tmp / ("z" * 5000) / "config.db"))
        self.assertIn("cannot stat", str(caught.exception))

    def test_a_stat_error_is_named_rather_than_read_as_an_absent_file(self):
        # Not "no such file": the operand may well name something, and sending
        # the reader off to check whether they typed the path right is the wrong
        # answer for a permission or a name-length problem.
        def _boom(*_a, **_kw):
            raise PermissionError(13, "Permission denied")

        with patch.object(Path, "stat", _boom):
            with self.assertRaises(SystemExit) as caught:
                duo.read_db(str(self.tmp / "config.db"))
        message = str(caught.exception)
        self.assertIn("cannot stat", message)
        self.assertNotIn("no such file", message)

    def test_a_path_component_that_is_not_a_directory_still_reads_as_absent(self):
        # ENOTDIR is what exists() already answered False for, and "no such
        # file" stays the right reading: nothing is at that name.
        blocker = self.tmp / "afile"
        blocker.write_bytes(b"unqlite")
        with self.assertRaises(SystemExit) as caught:
            duo.read_db(str(blocker / "config.db"))
        self.assertIn("no such file", str(caught.exception))


class ReportTests(unittest.TestCase):
    """write_report()'s guards, which exist because the default --out is in /tmp."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="xh-duo-out-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)

    def test_a_fresh_report_is_never_group_or_world_readable(self):
        out = self.tmp / "sub" / "report.json"
        duo.write_report({"ok": True}, out)
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        self.assertEqual(json.loads(out.read_text()), {"ok": True})

    def test_a_report_that_already_existed_wide_open_is_narrowed(self):
        out = self.tmp / "report.json"
        out.write_text("{}")
        os.chmod(out, 0o644)
        duo.write_report({"ok": 1}, out)
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)

    def test_a_symlink_at_the_report_is_refused_rather_than_written_through(self):
        target = self.tmp / "someone-elses-file"
        target.write_text("keep")
        link = self.tmp / "report.json"
        link.symlink_to(target)
        with self.assertRaises(SystemExit) as caught:
            duo.write_report({"leak": True}, link)
        self.assertIn("symlink", str(caught.exception))
        self.assertEqual(target.read_text(), "keep")

    def test_a_symlink_at_the_reports_directory_is_refused_too(self):
        """O_NOFOLLOW covers the last component only; the parent is the plant."""
        elsewhere = self.tmp / "attacker-dir"
        elsewhere.mkdir()
        link = self.tmp / "xh_cfg_decrypt"
        link.symlink_to(elsewhere)
        with self.assertRaises(SystemExit) as caught:
            duo.write_report({"leak": True}, link / "report.json")
        self.assertIn("symlink", str(caught.exception))
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_a_directory_at_out_is_named_as_one(self):
        with self.assertRaises(SystemExit) as caught:
            duo.write_report({}, self.tmp)
        self.assertIn("is a directory", str(caught.exception))

    def test_an_out_under_an_unsearchable_directory_is_a_refusal_not_a_traceback(self):
        # The worst place in the run for a traceback: the database has been
        # read, the records extracted and every candidate key tried by the time
        # write_report() is reached, and `is_dir()` re-raises EACCES.
        closed = self.tmp / "closed"
        closed.mkdir()
        os.chmod(closed, 0o000)
        self.addCleanup(os.chmod, closed, 0o700)
        if os.access(closed, os.W_OK):
            self.skipTest("running as a uid that ignores directory permissions")
        with self.assertRaises(SystemExit) as caught:
            duo.write_report({"ok": True}, closed / "report.json")
        self.assertIn("cannot write report to", str(caught.exception))

    def test_a_stat_that_cannot_be_taken_is_left_for_the_open_to_refuse(self):
        # "Not a directory" is the honest reading of a stat that failed, and the
        # open below it already turns the errno into the documented refusal.
        out = self.tmp / "report.json"
        real_is_dir = Path.is_dir

        def _boom_for_out(self, *args, **kwargs):
            # Only the report path: Path.mkdir() calls is_dir() on the parent
            # for its own exist_ok handling.
            if self == out:
                raise PermissionError(13, "Permission denied")
            return real_is_dir(self, *args, **kwargs)

        with patch.object(Path, "is_dir", _boom_for_out):
            duo.write_report({"ok": True}, out)
        self.assertEqual(json.loads(out.read_text()), {"ok": True})


class ReportNoteTests(unittest.TestCase):
    """`note` is the one report field in prose, so it is the one most believed.

    It used to be a single hard-coded sentence written into every report
    whatever happened, saying a device key "was not found on disk" -- next to a
    `decrypt_ok: true` on the runs where one was. And it named a real device's
    DID, in the tree and in every report, for a device unrelated to whatever
    database the tool was pointed at.
    """

    RECS = {"ot_config_mac": b"11:22:33:44:55:66"}

    def test_a_run_that_worked_does_not_say_the_key_was_not_found(self):
        note = duo.report_note(self.RECS, [("a", b"k")], True,
                               {"score": duo.DECRYPT_OK_SCORE})
        self.assertIn("decrypted", note)
        self.assertNotIn("not found", note)
        self.assertNotIn("not among them", note)

    def test_the_threshold_is_the_one_decrypt_ok_uses(self):
        """A note and a flag that disagree is the whole bug."""
        for score, worked in ((duo.DECRYPT_OK_SCORE - 1, False),
                              (duo.DECRYPT_OK_SCORE, True)):
            with self.subTest(score=score):
                note = duo.report_note(self.RECS, [("a", b"k")], True,
                                       {"score": score})
                self.assertEqual("decrypted" in note, worked, note)

    def test_no_candidates_is_reported_as_that_and_not_as_a_wrong_key(self):
        note = duo.report_note(self.RECS, [], True, {"score": 0})
        self.assertIn("no candidate device keys were supplied", note)
        self.assertIn("--keys-json", note)

    def test_a_missing_cipher_is_the_reason_rather_than_a_verdict_on_the_keys(self):
        # Nothing reached a cipher, so "none of them worked" would be a claim
        # about keys that were never tried.
        note = duo.report_note(self.RECS, [("a", b"k")], False, {"score": 0})
        self.assertEqual(note, duo.AES_MISSING_NOTE)
        self.assertNotIn("not among them", note)

    def test_keys_that_all_failed_are_counted(self):
        note = duo.report_note(self.RECS, [("a", b"k"), ("b", b"k2")], True,
                               {"score": 1})
        self.assertIn("none of the 2 candidate", note)
        self.assertIn("not among them", note)

    def test_an_empty_database_says_so_instead_of_blaming_the_key(self):
        note = duo.report_note({}, [("a", b"k")], True, None)
        self.assertIn("no ot_config_* records found", note)

    def test_every_branch_is_a_non_empty_sentence(self):
        """A note that came back "" would pass most of the checks above."""
        for keys, aes, best in (([], True, {"score": 0}),
                                ([("a", b"k")], False, {"score": 0}),
                                ([("a", b"k")], True, {"score": 0}),
                                ([("a", b"k")], True, {"score": 9})):
            with self.subTest(keys=len(keys), aes=aes, best=best):
                note = duo.report_note(self.RECS, keys, aes, best)
                self.assertGreater(len(note.strip()), 20, repr(note))
        self.assertGreater(len(duo.report_note({}, [], True, None).strip()), 20)

    def test_no_note_carries_a_did_shaped_literal(self):
        """The checked-in DID, at the function rather than at the file."""
        notes = [duo.report_note({}, [], True, None)]
        for keys, aes, best in (([], True, {"score": 0}),
                                ([("a", b"k")], False, {"score": 0}),
                                ([("a", b"k")], True, {"score": 0}),
                                ([("a", b"k")], True, {"score": 9})):
            notes.append(duo.report_note(self.RECS, keys, aes, best))
        for note in notes:
            with self.subTest(note=note[:40]):
                self.assertIsNone(re.search(r"\d{7,}", note), note)


class NoCandidateKeyPassTests(unittest.TestCase):
    """With no key, the report used to carry no fields at all.

    try_key() reads a value it recognises as plaintext without any cipher --
    that is why a missing pycryptodome no longer costs the report -- but it only
    ever ran from inside main()'s loop over the candidates. So zero candidates
    meant zero passes, `best: null`, and a `records_found` counting records
    whose plaintext values went unreported. Same shape as the `kind:
    ciphertext` claim try_key()'s plaintext fallback fixed one level down.
    """

    RECORDS = {
        "ot_config_mac": b"11:22:33:44:55:66",
        "ot_config_model": b"xiaomi.router.rd03",
        "ot_config_token": b"0123456789abcdef",
        "ot_config_country": b"CN",
    }

    def test_cipher_false_still_reads_the_fields_stored_in_clear(self):
        got = duo.try_key(duo.NO_KEY_LABEL, b"", self.RECORDS, cipher=False)
        for name in self.RECORDS:
            with self.subTest(name=name):
                self.assertEqual(got["fields"][name]["kind"], "plaintext")
        self.assertEqual(got["fields"]["ot_config_model"]["value"],
                         "xiaomi.router.rd03")

    def test_cipher_false_attempts_nothing_so_it_can_claim_nothing(self):
        """An empty key that survived pkcs7 and plausible() would score."""
        calls = []
        real = duo.decrypt
        duo.decrypt = lambda k, ct: (calls.append(k), b"xiaomi.router.rd03")[1]
        try:
            got = duo.try_key("x", b"", self.RECORDS, cipher=False)
        finally:
            duo.decrypt = real
        self.assertEqual(calls, [], "decryption was attempted with no key")
        self.assertEqual(got["score"], 0)
        self.assertNotIn("decrypted",
                         [i["kind"] for i in got["fields"].values()])

    def test_cipher_true_is_the_default_and_still_decrypts(self):
        """The flag must not have quietly turned the normal path off."""
        real = duo.decrypt
        duo.decrypt = lambda _k, _ct: b"xiaomi.router.rd03"
        try:
            got = duo.try_key("x", b"k" * 16,
                              {"ot_config_model": b"c" * 32})
        finally:
            duo.decrypt = real
        self.assertEqual(got["fields"]["ot_config_model"]["kind"], "decrypted")
        self.assertEqual(got["score"], 5)


class AesAvailableIsAboutTheBoxTests(unittest.TestCase):
    """`aes_available` is a statement about this machine, on every path.

    main() asked `aes_available() if keys else True`, so a run with no candidate
    keys wrote `aes_available: true` without ever attempting the import -- on a
    box where `import Crypto` fails, which is the offline container this repo's
    own suite runs in. The short-circuit was right about the *note* (nothing was
    going to be decrypted, so there is nothing to warn about) and wrong about
    the field, because a reader cannot tell "we did not need to ask" from "we
    asked and the answer was yes".

    What it costs is a wrong reading of the report that is worse than no
    reading. Next to `decrypt_ok: false` and `records_found: 4`,
    `aes_available: true` says the cipher was present and the fields must simply
    be plaintext or the key wrong -- so the operator goes looking for a better
    device_key. The truth was that nothing on the box could have decrypted
    anything, and `pip install pycryptodome` was the whole answer. That is the
    confusion report_note() exists to fix ("four different outcomes, one
    answer") arriving through the machine-readable field beside it.
    """

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="xh-duo-aes-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)
        self.db = self.tmp / "config.db"
        self.db.write_bytes(build_db([
            ("ot_config_mac", b"11:22:33:44:55:66"),
            ("ot_config_model", b"xiaomi.router.rd03"),
        ]))

    def _run(self, *args):
        """The CLI with _load_aes() forced to fail, as a subprocess.

        Forced rather than assumed: the assertion has to hold on a machine that
        does have pycryptodome, or it silently stops testing anything wherever
        the library is installed.
        """
        out = self.tmp / "report.json"
        done = subprocess.run(
            [sys.executable, "-c", _FORCE_NO_AES_RUNNER, str(self.db),
             "--out", str(out), *args],
            capture_output=True, text=True, timeout=120,
            env=dict(os.environ, XH_DUO_FORCE_NO_AES="1"),
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(out.is_file(), "the report was not written")
        return json.loads(out.read_text()), done

    def test_a_run_with_no_candidate_keys_does_not_claim_a_cipher_it_lacks(self):
        report, _done = self._run("--keys-json", str(self.tmp / "absent.json"))
        self.assertEqual(report["attempts_count"], 0)
        self.assertFalse(
            report["aes_available"],
            "the report claimed pycryptodome on a box that cannot import it",
        )

    def test_the_no_key_advice_is_not_buried_under_a_library_warning(self):
        """The note stays the one that names the missing thing: a key.

        Warning about a library nothing was going to use would push the only
        actionable line -- "supply the device_key" -- down the output, and
        report_note() deliberately answers "no candidates" ahead of its own
        have_aes branch.
        """
        report, done = self._run("--keys-json", str(self.tmp / "absent.json"))
        self.assertIn("no candidate device keys were supplied", report["note"])
        self.assertNotIn("pycryptodome is required", done.stderr)
        self.assertNotIn("pycryptodome is required", done.stdout)

    def test_the_fields_stored_in_clear_are_still_read(self):
        """The control: honesty about the cipher must not cost the run."""
        report, _done = self._run("--keys-json", str(self.tmp / "absent.json"))
        self.assertEqual(report["records_found"], 2)
        self.assertEqual(report["best"]["label"], duo.NO_KEY_LABEL)
        self.assertEqual(
            report["best"]["fields"]["ot_config_mac"],
            {"kind": "plaintext", "value": "11:22:33:44:55:66", "pt_len": 17},
        )

    def test_a_run_with_candidates_still_warns_and_still_reports_false(self):
        """The path that already worked, so the gate cannot have closed it."""
        keys = self.tmp / "keys.json"
        keys.write_text(json.dumps(
            [{"src": "t", "field": "f", "value": "wrong-key"}]))
        report, done = self._run("--keys-json", str(keys))
        self.assertFalse(report["aes_available"])
        self.assertEqual(report["note"], duo.AES_MISSING_NOTE)
        self.assertIn("pycryptodome is required", done.stderr)


class PathArgTests(unittest.TestCase):
    def test_a_blank_path_is_a_usage_error_not_the_current_directory(self):
        import argparse

        with self.assertRaises(argparse.ArgumentTypeError):
            duo._path_arg("")

    def test_a_single_space_is_a_legal_relative_path(self):
        self.assertEqual(duo._path_arg(" "), " ")


class CliTests(unittest.TestCase):
    """End to end, as a subprocess, with no key candidates anywhere near it."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="xh-duo-cli-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)

    def run_cli(self, *args, **kwargs):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True, text=True, timeout=120, **kwargs
        )

    def test_a_run_with_no_candidate_keys_still_writes_its_report(self):
        db = self.tmp / "config.db"
        db.write_bytes(build_db([
            ("ot_config_mac", b"11:22:33:44:55:66"),
            ("ot_config_model", b"xiaomi.router.rd03"),
            ("ot_config_token", b"0123456789abcdef"),
        ]))
        out = self.tmp / "report.json"
        done = self.run_cli(str(db), "--keys-json", str(self.tmp / "none.json"),
                            "--out", str(out))
        self.assertEqual(done.returncode, 0, done.stderr)
        report = json.loads(out.read_text())
        self.assertEqual(report["records_found"], 3)
        self.assertFalse(report["decrypt_ok"])
        self.assertEqual(report["attempts_count"], 0)
        self.assertIn("no candidate keys", done.stdout)

    def test_a_run_with_no_candidate_keys_still_reports_what_it_could_read(self):
        """`records_found: 3` and `best: null` named three records and read none."""
        db = self.tmp / "config.db"
        db.write_bytes(build_db([
            ("ot_config_mac", b"11:22:33:44:55:66"),
            ("ot_config_model", b"xiaomi.router.rd03"),
            ("ot_config_token", b"0123456789abcdef"),
        ]))
        out = self.tmp / "report.json"
        done = self.run_cli(str(db), "--keys-json", str(self.tmp / "none.json"),
                            "--out", str(out))
        self.assertEqual(done.returncode, 0, done.stderr)
        report = json.loads(out.read_text())
        best = report["best"]
        self.assertIsNotNone(best, "no key meant no reading at all")
        self.assertEqual(best["label"], duo.NO_KEY_LABEL)
        self.assertEqual(best["fields"]["ot_config_model"]["value"],
                         "xiaomi.router.rd03")
        # And it is still a reading rather than an attempt: nothing was tried,
        # so nothing may score and nothing may claim to have decrypted.
        self.assertEqual(best["score"], 0)
        self.assertEqual(report["attempts_count"], 0)
        self.assertFalse(report["decrypt_ok"])
        self.assertIn("xiaomi.router.rd03", done.stdout)

    def test_the_no_key_pass_keeps_the_token_off_stdout_like_every_other(self):
        """The new sink gets terse() too, or it is a new leak."""
        db = self.tmp / "config.db"
        db.write_bytes(build_db([
            ("ot_config_mac", b"11:22:33:44:55:66"),
            ("ot_config_token", b"0123456789abcdef"),
            ("ot_config_bind_key", b"zqvw-secret-val1"),
        ]))
        out = self.tmp / "report.json"
        done = self.run_cli(str(db), "--keys-json", str(self.tmp / "none.json"),
                            "--out", str(out))
        self.assertEqual(done.returncode, 0, done.stderr)
        combined = done.stdout + done.stderr
        for secret in (b"0123456789abcdef", b"zqvw-secret-val1"):
            self.assertNotIn(secret.decode(), combined)
            self.assertNotIn(secret[:4].decode(), combined)
        self.assertIn("PRESENT len=16", done.stdout)

    def test_the_reports_note_is_about_this_run(self):
        db = self.tmp / "config.db"
        db.write_bytes(build_db([("ot_config_mac", b"11:22:33:44:55:66")]))
        out = self.tmp / "report.json"
        done = self.run_cli(str(db), "--keys-json", str(self.tmp / "none.json"),
                            "--out", str(out))
        self.assertEqual(done.returncode, 0, done.stderr)
        note = json.loads(out.read_text())["note"]
        self.assertIn("no candidate device keys were supplied", note)
        self.assertIsNone(re.search(r"\d{7,}", note), note)

    def test_the_token_never_reaches_stdout_even_in_full_plaintext(self):
        """The report has O_NOFOLLOW and 0600. stdout has a CI log and `tee`."""
        token = b"0123456789abcdef"
        db = self.tmp / "config.db"
        db.write_bytes(build_db([
            ("ot_config_mac", b"11:22:33:44:55:66"),
            ("ot_config_token", token),
            # Not "bind-...": a value whose first characters spell part of its
            # own field name cannot be searched for in the field name's output.
            ("ot_config_bind_key", b"zqvw-secret-val1"),
        ]))
        keys = self.tmp / "keys.json"
        keys.write_text(json.dumps([{"src": "t", "field": "f", "value": "wrong-key"}]))
        out = self.tmp / "report.json"
        done = self.run_cli(str(db), "--keys-json", str(keys), "--out", str(out))
        self.assertEqual(done.returncode, 0, done.stderr)
        combined = done.stdout + done.stderr
        for secret in (token, b"zqvw-secret-val1"):
            self.assertNotIn(secret.decode(), combined)
            self.assertNotIn(secret[:4].decode(), combined)
            self.assertNotIn(secret[:4].hex(), combined)
        # Non-vacuous: the fields were found and reported, just not their values.
        self.assertIn("ot_config_token: PRESENT len=16", done.stdout)
        # And the report, which is the sink designed for it, does carry three.
        report = json.loads(out.read_text())
        self.assertEqual(
            report["best"]["fields"]["ot_config_token"]["value"],
            "PRESENT len=16 prefix=012…",
        )

    def test_a_run_without_pycryptodome_still_writes_its_report(self):
        """It used to exit 1 from inside the attempts loop and write nothing."""
        db = self.tmp / "config.db"
        db.write_bytes(build_db([
            ("ot_config_mac", b"11:22:33:44:55:66"),
            ("ot_config_token", bytes(range(1, 33))),
        ]))
        keys = self.tmp / "keys.json"
        keys.write_text(json.dumps([{"src": "t", "field": "f", "value": "wrong-key"}]))
        out = self.tmp / "report.json"
        env = dict(os.environ, XH_DUO_FORCE_NO_AES="1")
        done = subprocess.run(
            [sys.executable, "-c", _FORCE_NO_AES_RUNNER, str(db),
             "--keys-json", str(keys), "--out", str(out)],
            capture_output=True, text=True, timeout=120, env=env,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("pycryptodome is required", done.stderr)
        self.assertTrue(out.is_file(), "the missing library took the report")
        report = json.loads(out.read_text())
        self.assertFalse(report["aes_available"])
        self.assertFalse(report["decrypt_ok"])
        # The plaintext mac is read anyway -- that is the point.
        self.assertEqual(
            report["best"]["fields"]["ot_config_mac"],
            {"kind": "plaintext", "value": "11:22:33:44:55:66", "pt_len": 17},
        )

    def test_a_candidate_label_out_of_keys_json_cannot_redraw_the_terminal(self):
        """`src`/`field` are scraped strings and they name every `try ...` line.

        MAX_KEYS_JSON_BYTES is four megabytes, so one label was up to four
        megabytes of one progress line, with the whole control set intact.
        """
        db = self.tmp / "config.db"
        db.write_bytes(build_db([("ot_config_mac", b"11:22:33:44:55:66")]))
        keys = self.tmp / "keys.json"
        keys.write_text(json.dumps([{
            "src": "\x1b[2Jsrc" + "A" * 4000, "field": "f\nfield",
            "value": "wrong-key",
        }]))
        out = self.tmp / "report.json"
        done = self.run_cli(str(db), "--keys-json", str(keys), "--out", str(out))
        self.assertEqual(done.returncode, 0, done.stderr)
        lines = [ln for ln in done.stdout.splitlines() if ln.startswith("try ")]
        self.assertTrue(lines, done.stdout)
        for line in lines:
            with self.subTest(line=line[:40]):
                self.assertNotIn("\x1b", line)
                self.assertLess(len(line), duo.MAX_SHOWN_CHARS + 64)
        # The report keeps the label whole: two candidates have to stay
        # tellable apart there.
        report = json.loads(out.read_text())
        self.assertIn("A" * 4000, report["best"]["label"])

    def test_a_decrypted_value_cannot_redraw_the_terminal_either(self):
        """The other untrusted field on a progress line: the value itself.

        Only the decrypted branch can produce one carrying a control character
        -- the plaintext branches both require printable() -- and a plausible
        vendor only has to *contain* "xiaomi", so an escape sequence rides
        along into redact(), which decodes it as utf-8 and hands it back
        verbatim. pycryptodome is absent here, so the decrypt is substituted
        the same way _FORCE_NO_AES_RUNNER substitutes its absence: what is
        under test is which sink the value reaches, not AES.
        """
        db = self.tmp / "config.db"
        db.write_bytes(build_db([("ot_config_vendor", bytes(range(1, 33)))]))
        keys = self.tmp / "keys.json"
        keys.write_text(json.dumps([{"src": "s", "field": "f", "value": "any-key"}]))
        out = self.tmp / "report.json"
        done = subprocess.run(
            [sys.executable, "-c", _ESCAPE_PLAINTEXT_RUNNER, str(db),
             "--keys-json", str(keys), "--out", str(out)],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("\x1b", done.stdout)
        self.assertNotIn("\x1b", done.stderr)
        # Non-vacuous: the field really did decrypt, and the report -- the sink
        # designed to hold it -- carries the value with its escape intact.
        report = json.loads(out.read_text())
        info = report["best"]["fields"]["ot_config_vendor"]
        self.assertEqual(info["kind"], "decrypted")
        self.assertEqual(info["value"], "\x1b[2Jxiaomi")
        self.assertIn("ot_config_vendor: [2Jxiaomi", done.stdout)

    def test_a_blank_operand_is_usage_and_exit_two(self):
        done = self.run_cli("")
        self.assertEqual(done.returncode, 2)
        self.assertIn("empty string", done.stderr)

    def test_a_db_that_is_not_unqlite_exits_one_without_a_traceback(self):
        db = self.tmp / "x.db"
        db.write_bytes(b"sqlite3 format 3\x00")
        done = self.run_cli(str(db), "--out", str(self.tmp / "r.json"))
        self.assertEqual(done.returncode, 1)
        self.assertIn("bad magic", done.stderr)
        self.assertNotIn("Traceback", done.stderr)

    def test_a_closed_stdout_costs_the_chatter_and_not_the_report(self):
        """`... | head -1` used to raise inside the attempts loop, before the
        report was written -- so the pipe turned a finished run into no output."""
        import shlex

        db = self.tmp / "config.db"
        db.write_bytes(build_db([("ot_config_mac", b"11:22:33:44:55:66")]))
        out = self.tmp / "report.json"
        # Pass the f-string to subprocess.run so the static shell=True
        # quoting scan can see each interpolation is shlex.quote().
        done = subprocess.run(
            f"{shlex.quote(sys.executable)} {shlex.quote(str(SCRIPT))} "
            f"{shlex.quote(str(db))} --keys-json {shlex.quote(str(self.tmp / 'no.json'))} "
            f"--out {shlex.quote(str(out))} | head -1",
            shell=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertNotIn("Exception ignored", done.stderr)
        self.assertNotIn("BrokenPipeError", done.stderr)
        self.assertEqual(done.stderr, "")
        self.assertTrue(out.is_file(), "the report is the output; the pipe took it")
        self.assertEqual(json.loads(out.read_text())["records_found"], 1)


class ClosedSinkTests(unittest.TestCase):
    """Both sinks gone, for the failure _say() exists to absorb.

    _say() covers a closed stdout. Two notes were still bare print()s to stderr,
    and both are written before write_report(), so `2>&1 | head -1` reached the
    fixed bug through the sink the fix did not cover. And _say() only notices at
    all if one of its writes reaches the fd: a pipe makes stdout block-buffered,
    so a run whose whole progress output fits in that buffer left the first
    failing write to the interpreter's shutdown flush, which answers with exit
    120 and cannot be absorbed.

    Every case here hands the child a pipe whose read end is already closed, as
    stdout *and* as stderr. That is `2>&1` into a reader that has hung up, with
    no race over when it hangs up: the first write to either sink fails. One
    case below drives the real pipeline as well, to show the shape is reachable
    without the harness.
    """

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="xh-duo-pipe-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)
        self.db = self.tmp / "config.db"
        self.db.write_bytes(build_db([
            ("ot_config_mac", b"11:22:33:44:55:66"),
            ("ot_config_model", b"xiaomi.router.rd03"),
        ]))

    def run_hungup(self, *args):
        """The child's exit status with both sinks on a pipe nobody is reading."""
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        try:
            proc = subprocess.Popen(
                [sys.executable, str(SCRIPT), *args],
                stdout=write_fd, stderr=write_fd,
            )
        finally:
            os.close(write_fd)
        return proc.wait(timeout=120)

    def test_a_note_on_a_closed_stderr_does_not_cost_the_report(self):
        """The bug, exactly: one absent --extra-key-file and `2>&1`.

        load_keys() print()ed that note straight to stderr, so the write raised
        BrokenPipeError out of load_keys() and out of main() — before
        write_report(). The report is this tool's output, so the redirection
        turned a finished run into nothing at all.
        """
        out = self.tmp / "report.json"
        code = self.run_hungup(
            str(self.db),
            "--keys-json", str(self.tmp / "none.json"),
            "--extra-key-file", str(self.tmp / "absent-key"),
            "--out", str(out),
        )
        self.assertEqual(code, 0)
        self.assertTrue(out.is_file(), "the stderr note took the report")
        self.assertEqual(json.loads(out.read_text())["records_found"], 2)

    def test_the_missing_cipher_note_is_the_other_one(self):
        """The second bare stderr print(), reached the same way.

        It needs a candidate key to be worth saying, and _FORCE_NO_AES_RUNNER
        is how the rest of this file makes pycryptodome absent on a machine
        that has it. Run through the script itself here rather than the runner:
        the offline container has no pycryptodome, so the note is genuine, and
        what is under test is the sink it goes to.
        """
        keys = self.tmp / "keys.json"
        keys.write_text(json.dumps([{"src": "s", "field": "f", "value": "a-key"}]))
        out = self.tmp / "report.json"
        code = self.run_hungup(
            str(self.db), "--keys-json", str(keys), "--out", str(out),
        )
        self.assertEqual(code, 0)
        self.assertTrue(out.is_file())
        report = json.loads(out.read_text())
        self.assertEqual(report["attempts_count"], 1)
        # Non-vacuous only while the container really lacks the cipher; when it
        # has one the run still has to reach here, which is the assertion above.
        if not duo.aes_available():
            self.assertFalse(report["aes_available"])

    def test_a_finished_run_still_exits_zero_and_not_one_hundred_and_twenty(self):
        """The status the tool chose, not the one a failed shutdown flush picks.

        Nothing here is absent and nothing fails: the report is written and the
        run is a success. stdout being block-buffered meant no _say() write ever
        reached the fd, so the interpreter's own flush was the first to fail —
        "Exception ignored in: <_io.TextIOWrapper name='<stdout>'>" and exit
        120, for a run that did everything it was asked to.
        """
        out = self.tmp / "report.json"
        code = self.run_hungup(
            str(self.db), "--keys-json", str(self.tmp / "none.json"),
            "--out", str(out),
        )
        self.assertEqual(code, 0)
        self.assertTrue(out.is_file())

    def test_each_documented_refusal_keeps_its_status_behind_a_closed_pipe(self):
        """120 replaced the status on the error paths rather than adding to it.

        Every refusal in the module is `raise SystemExit(f"error: ...")`, and a
        SystemExit carrying a string is printed by the *interpreter*, after this
        module has stopped running — so the write cannot be absorbed and the
        exit became 120. `bad magic` is the exit 1
        test_a_db_that_is_not_unqlite_exits_one_without_a_traceback pins, and
        the usage exit 2 is what test_a_blank_operand_is_usage_and_exit_two
        pins; both had to survive the pipe or those statuses only hold when
        someone is watching.
        """
        wrong = self.tmp / "x.db"
        wrong.write_bytes(b"sqlite3 format 3\x00")
        bad_json = self.tmp / "bad.json"
        bad_json.write_text("{not json")
        out = str(self.tmp / "report.json")
        cases = (
            (1, "bad magic", (str(wrong), "--out", out)),
            (1, "unparseable --keys-json",
             (str(self.db), "--keys-json", str(bad_json), "--out", out)),
            (2, "no db operand", ()),
            (2, "blank db operand", ("",)),
        )
        for want, label, args in cases:
            with self.subTest(label=label):
                self.assertEqual(self.run_hungup(*args), want)

    def test_the_same_loss_through_an_ordinary_shell_pipeline(self):
        """`2>&1 | head -1`, with no harness, so the shape is not the fixture's.

        head prints the first line and exits, and the notes are what races it —
        so the run needs more of them than head will read. Each absent
        --extra-key-file is one note on stderr, which is not block-buffered, so
        by note two the reader is reliably gone.
        """
        import shlex

        out = self.tmp / "report.json"
        absent = [
            arg
            for i in range(200)
            for arg in ("--extra-key-file", str(self.tmp / f"absent-{i}"))
        ]
        # shlex.join(absent) inline, and not a joined-up local: ShellTrueQuotingTests
        # reads the f-string and clears a placeholder only when the call it can see
        # is a quoter. It caught this line as `' '.join(absent)` with the elements
        # quoted one at a time, which is the same bytes and not the same guarantee
        # to a static reader. join is shlex.quote() for a whole argv.
        done = subprocess.run(
            f"{shlex.quote(sys.executable)} {shlex.quote(str(SCRIPT))} "
            f"{shlex.quote(str(self.db))} "
            f"--keys-json {shlex.quote(str(self.tmp / 'none.json'))} "
            f"--out {shlex.quote(str(out))} {shlex.join(absent)} 2>&1 | head -1",
            shell=True, capture_output=True, text=True, timeout=120,
        )
        self.assertIn("not found, skipped", done.stdout)
        self.assertTrue(out.is_file(), "the pipe took the report")
        self.assertEqual(json.loads(out.read_text())["records_found"], 2)


class NoneSinkTests(unittest.TestCase):
    """A pipe with no reader is not the only broken sink; a *missing* one is.

    ClosedSinkTests above hands the child a pipe whose read end is gone, so the
    guards see BrokenPipeError. A stream whose fd was closed *before* exec is
    not a closed file at all: sys.stdout and sys.stderr are None. Each guard
    broke differently on that, and neither failure is one this tool documents:

      * `print(*parts, file=sys.stderr)` with a stderr of None is
        `print(file=None)`, which print() reads as "use sys.stdout". So the
        notes _warn() exists to keep off the report's path went onto the
        progress stream instead, and so did the `error: ...` message _cli()
        routes through it;
      * `stream.flush()` in _settle() is an AttributeError out of the `finally`
        in _cli(), so a run that wrote the report reported exit 1.

    `2>&-` and not a redirect to /dev/null: this state cannot be produced from
    inside the interpreter (`os.close(2)` leaves a TextIOWrapper on a bad fd,
    which fails EBADF and is caught), so only a shell closing the descriptor
    across the exec reaches it.
    """

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="xh-duo-none-"))
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)
        self.db = self.tmp / "config.db"
        self.db.write_bytes(build_db([
            ("ot_config_mac", b"11:22:33:44:55:66"),
            ("ot_config_model", b"xiaomi.router.rd03"),
        ]))

    def _no_sink(self, *args, close="2"):
        import shlex

        command = " ".join(
            shlex.quote(word) for word in (sys.executable, str(SCRIPT), *args)
        )
        redirect = "2>&-" if close == "2" else ">&-"
        return subprocess.run(
            ["sh", "-c", f"exec {command} {redirect}"],
            capture_output=True, text=True, timeout=120,
        )

    def test_the_shell_really_hands_the_child_a_none_stderr(self):
        """The control for _no_sink(): without this the cases below prove nothing."""
        proc = subprocess.run(
            ["sh", "-c", 'exec "$1" -c "$2" 2>&-', "sh", sys.executable,
             "import sys; sys.stdout.write(repr(sys.stderr))"],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.stdout, "None")

    def test_a_finished_run_with_no_stderr_still_exits_zero(self):
        out = self.tmp / "report.json"
        proc = self._no_sink(
            str(self.db), "--keys-json", str(self.tmp / "none.json"),
            "--out", str(out),
        )
        self.assertEqual(proc.returncode, 0, proc.stdout)
        self.assertNotIn("Traceback", proc.stdout)
        self.assertTrue(out.is_file())
        self.assertEqual(json.loads(out.read_text())["records_found"], 2)

    def test_a_finished_run_with_no_stdout_still_exits_zero(self):
        out = self.tmp / "report.json"
        proc = self._no_sink(
            str(self.db), "--keys-json", str(self.tmp / "none.json"),
            "--out", str(out), close="1",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertTrue(out.is_file())

    def test_a_refusal_with_no_stderr_never_lands_on_stdout(self):
        """stdout is the progress stream a caller pipes; `error:` is not progress."""
        proc = self._no_sink(
            str(self.tmp / "nope.db"), "--out", str(self.tmp / "report.json")
        )
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, "")

    def test_an_absent_key_file_note_with_no_stderr_never_lands_on_stdout(self):
        out = self.tmp / "report.json"
        proc = self._no_sink(
            str(self.db), "--keys-json", str(self.tmp / "none.json"),
            "--extra-key-file", str(self.tmp / "absent-key"), "--out", str(out),
        )
        self.assertEqual(proc.returncode, 0)
        self.assertNotIn("not found, skipped", proc.stdout)
        self.assertTrue(out.is_file())

    def test_each_documented_refusal_keeps_its_status_with_no_stderr(self):
        wrong = self.tmp / "x.db"
        wrong.write_bytes(b"sqlite3 format 3\x00")
        bad_json = self.tmp / "bad.json"
        bad_json.write_text("{not json")
        out = str(self.tmp / "report.json")
        cases = (
            (1, "bad magic", (str(wrong), "--out", out)),
            (1, "unparseable --keys-json",
             (str(self.db), "--keys-json", str(bad_json), "--out", out)),
            (2, "no db operand", ()),
            (2, "blank db operand", ("",)),
        )
        for want, label, args in cases:
            with self.subTest(label=label):
                proc = self._no_sink(*args)
                self.assertEqual(proc.returncode, want, proc.stdout)

    def test_settle_survives_either_sink_being_none(self):
        for out, err in ((None, io.StringIO()),
                         (io.StringIO(), None),
                         (None, None)):
            with self.subTest(out=out is None, err=err is None):
                with patch.object(duo, "_stdout_lost", False), \
                     patch.object(duo, "_stderr_lost", False), \
                     patch("sys.stdout", out), patch("sys.stderr", err):
                    duo._settle()          # must not raise

    def test_a_note_on_a_none_stderr_never_reaches_stdout(self):
        out = io.StringIO()
        with patch.object(duo, "_stderr_lost", False), \
             patch("sys.stdout", out), patch("sys.stderr", None):
            duo._warn("note: something")
            self.assertTrue(duo._stderr_lost)
        self.assertEqual(out.getvalue(), "")

    def test_a_progress_line_on_a_none_stdout_is_latched(self):
        with patch.object(duo, "_stdout_lost", False), \
             patch("sys.stdout", None):
            duo._say("extracted:", {})     # must not raise
            self.assertTrue(duo._stdout_lost)


class SettleTests(unittest.TestCase):
    """_settle() and _cli() in-process, where the branches are visible."""

    class _Refuses:
        """A stream whose flush fails, and that records being pointed away."""

        def __init__(self, exc):
            self.exc = exc
            self.flushes = 0

        def flush(self):
            self.flushes += 1
            raise self.exc

        def fileno(self):
            raise ValueError("stand-in has no fd")

    def test_a_flush_that_cannot_happen_is_absorbed_and_the_sink_dropped(self):
        for exc in (BrokenPipeError(32, "Broken pipe"), OSError(28, "No space"),
                    ValueError("closed file")):
            with self.subTest(exc=type(exc).__name__):
                bad = self._Refuses(exc)
                with patch.object(duo.sys, "stdout", bad), \
                     patch.object(duo, "_stdout_lost", False):
                    duo._settle()
                    self.assertTrue(duo._stdout_lost)
                self.assertEqual(bad.flushes, 1)

    def test_a_working_flush_leaves_the_sink_alone(self):
        import io

        good = io.StringIO()
        with patch.object(duo.sys, "stdout", good), \
             patch.object(duo, "_stdout_lost", False):
            duo._settle()
            self.assertFalse(duo._stdout_lost)

    def test_each_sink_is_settled_independently(self):
        """A broken stdout must not stop stderr being flushed, or the reverse."""
        import io

        good = io.StringIO()
        bad = self._Refuses(BrokenPipeError(32, "Broken pipe"))
        with patch.object(duo.sys, "stdout", bad), \
             patch.object(duo.sys, "stderr", good), \
             patch.object(duo, "_stdout_lost", False), \
             patch.object(duo, "_stderr_lost", False):
            duo._settle()
            self.assertTrue(duo._stdout_lost)
            self.assertFalse(duo._stderr_lost)
        self.assertEqual(bad.flushes, 1)

    def test_a_string_exit_is_reported_through_the_guarded_sink(self):
        """Not left to the interpreter, which prints it where it cannot fail safely."""
        said = []
        with patch.object(duo, "main", side_effect=SystemExit("error: nope")), \
             patch.object(duo, "_warn", side_effect=lambda *p: said.append(p)), \
             patch.object(duo, "_settle", lambda: None):
            self.assertEqual(duo._cli(), 1)
        self.assertEqual(said, [("error: nope",)])

    def test_an_int_exit_is_passed_through_without_a_message(self):
        for code in (0, 1, 2, 3):
            with self.subTest(code=code):
                with patch.object(duo, "main", side_effect=SystemExit(code)), \
                     patch.object(duo, "_warn") as warn, \
                     patch.object(duo, "_settle", lambda: None):
                    self.assertEqual(duo._cli(), code)
                warn.assert_not_called()

    def test_a_bare_exit_and_a_clean_return_are_both_zero(self):
        for effect in (SystemExit(), SystemExit(None), None):
            with self.subTest(effect=repr(effect)):
                with patch.object(duo, "main", side_effect=effect), \
                     patch.object(duo, "_settle", lambda: None):
                    self.assertEqual(duo._cli(), 0)

    def test_the_sinks_are_settled_even_when_main_raises(self):
        """In a finally, so a refusal path gets the same flush a clean run does."""
        for effect in (SystemExit("error: nope"), SystemExit(2), None):
            with self.subTest(effect=repr(effect)):
                with patch.object(duo, "main", side_effect=effect), \
                     patch.object(duo, "_warn"), \
                     patch.object(duo, "_settle") as settle:
                    duo._cli()
                settle.assert_called_once_with()

    def test_a_real_bug_is_not_turned_into_an_exit_status(self):
        """Only SystemExit is translated: a genuine fault still shows itself."""
        with patch.object(duo, "main", side_effect=ZeroDivisionError("bug")), \
             patch.object(duo, "_settle") as settle:
            with self.assertRaises(ZeroDivisionError):
                duo._cli()
        settle.assert_called_once_with()


class WarnTests(unittest.TestCase):
    """_warn() is _say() for the other sink and has to behave like it."""

    class _Broken:
        def __init__(self, exc):
            self.exc = exc
            self.writes = 0

        def write(self, _text):
            self.writes += 1
            raise self.exc

        def flush(self):
            pass

        def fileno(self):
            raise ValueError("stand-in has no fd")

    def test_a_closed_stderr_is_absorbed_and_not_retried(self):
        for exc in (BrokenPipeError(32, "Broken pipe"), OSError(5, "I/O error"),
                    ValueError("closed file")):
            with self.subTest(exc=type(exc).__name__):
                broken = self._Broken(exc)
                with patch.object(duo.sys, "stderr", broken), \
                     patch.object(duo, "_stderr_lost", False):
                    duo._warn("first")
                    self.assertTrue(duo._stderr_lost)
                    duo._warn("second")
                    duo._warn("third")
                # One attempt, then dropped: the same contract as _say().
                self.assertEqual(broken.writes, 1)

    def test_a_working_stderr_gets_the_note(self):
        import io

        out = io.StringIO()
        with patch.object(duo.sys, "stderr", out), \
             patch.object(duo, "_stderr_lost", False):
            duo._warn("note: hello")
            duo._warn("note: again")
        self.assertEqual(out.getvalue(), "note: hello\nnote: again\n")

    def test_losing_one_sink_does_not_lose_the_other(self):
        """_say() and _warn() keep separate flags, or one pipe closes both."""
        import io

        broken = self._Broken(BrokenPipeError(32, "Broken pipe"))
        alive = io.StringIO()
        with patch.object(duo.sys, "stderr", broken), \
             patch.object(duo.sys, "stdout", alive), \
             patch.object(duo, "_stderr_lost", False), \
             patch.object(duo, "_stdout_lost", False):
            duo._warn("lost")
            duo._say("kept")
            self.assertTrue(duo._stderr_lost)
            self.assertFalse(duo._stdout_lost)
        self.assertEqual(alive.getvalue(), "kept\n")


class CheckedInTests(unittest.TestCase):
    def test_no_key_material_is_checked_in_beside_the_tool(self):
        """The default --keys-json lives in /tmp for a reason."""
        text = SCRIPT.read_text()
        self.assertIn("/tmp/xh_cfg_decrypt/all_cands.json", text)
        self.assertNotIn("miot_key=", text)

    def test_no_devices_did_is_checked_in_beside_the_tool_either(self):
        """A DID is the other half of what --keys-json is kept out of the tree for.

        The report's `note` carried "Gifted DID 1357419683 key was not found on
        disk" -- a real ten-digit device identifier, in the tree and written
        into every report this tool produced, for a device unrelated to
        whichever config.db it was pointed at. A key without a DID is not much
        use and neither is the reverse, so both belong in /tmp with the rest of
        the run's inputs.

        Narrow on purpose: a standalone run of seven or more digits. Long
        enough that no size, offset, mode or errno in here reaches it -- the
        largest is MAX_KEYS_JSON_BYTES, written as `4 * 1024 * 1024` -- and
        short enough to catch a nine- or ten-digit DID however it is spelled.

        Standalone matters, and an exemption list is what this avoids by being
        it: `0x20202020` in _VALUE_WINDOW's docstring and the hex alphabet
        `0123456789abcdefABCDEF:-` in plausible() are both long digit runs
        welded to neighbouring word characters, which a DID never is. Excluding
        them by shape keeps working when the next such constant arrives;
        naming them would not.
        """
        offenders = []
        pattern = re.compile(r"(?<![0-9A-Za-z_])\d{7,}(?![0-9A-Za-z_])")
        for lineno, line in enumerate(SCRIPT.read_text().splitlines(), 1):
            for found in pattern.finditer(line):
                offenders.append(f"{lineno}: {found.group(0)}")
        self.assertEqual(
            offenders, [],
            f"{offenders}: a DID-shaped literal in {SCRIPT.name}; the DID a run "
            f"is about comes out of the database it was pointed at")

    def test_that_scan_still_catches_the_line_it_was_written_for(self):
        """Its failure mode is matching nothing, and then it passes forever."""
        pattern = re.compile(r"(?<![0-9A-Za-z_])\d{7,}(?![0-9A-Za-z_])")
        removed = ('"note": "Needs matching device_key (miot_key/HMAC key for '
                   'that DID). Gifted DID 1357419683 key was not found on '
                   'disk.",')
        self.assertTrue(pattern.search(removed))
        for spelling in ("did=1357419683", "DID 100000001.", "(1357419683)",
                         '"1357419683"'):
            with self.subTest(spelling=spelling):
                self.assertTrue(pattern.search(spelling), spelling)
        # And the two shapes it deliberately walks past, so a rewrite that
        # widened it into `\d{7,}` fails here rather than in six months.
        for benign in ("0x20202020", '0123456789abcdefABCDEF:-',
                       "4 * 1024 * 1024", "0o600"):
            with self.subTest(benign=benign):
                self.assertIsNone(pattern.search(benign), benign)

    def test_the_db_operand_has_no_default(self):
        """So the tool can never read a production path on its own."""
        done = subprocess.run(
            [sys.executable, str(SCRIPT)], capture_output=True, text=True, timeout=60
        )
        self.assertEqual(done.returncode, 2)
        self.assertIn("db", done.stderr)


if __name__ == "__main__":
    unittest.main()
