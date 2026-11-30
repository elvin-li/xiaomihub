#!/usr/bin/env python3
"""Offline tests for scripts/patch-mosq-plugin.py. No qemu, no live .so writes."""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PATCHER = REPO / "scripts" / "patch-mosq-plugin.py"
PACK65 = REPO / "image" / "pack65" / "usr" / "lib" / "libmosq_central_plugin.so"
V008_ORIG = REPO / "data" / "local" / "libmosq_central_plugin.so.orig"

V008_SIZE = 38032
V0108_SIZE = 66704
MOV_R0_0 = bytes.fromhex("0000a0e3")


def load_patcher():
    spec = importlib.util.spec_from_file_location("patch_mosq_plugin", PATCHER)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def put(buf: bytearray, off: int, raw: bytes) -> None:
    buf[off : off + len(raw)] = raw


class PatchMosqPluginTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = load_patcher()

    def run_patch(self, src: Path, dst: Path) -> tuple[int, str]:
        from io import StringIO
        from contextlib import redirect_stdout, redirect_stderr

        out = StringIO()
        err = StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            st = self.mod.main(["patch-mosq-plugin.py", str(src), str(dst)])
        return st, out.getvalue() + err.getvalue()

    def test_v0108_synthetic_three_sites_then_idempotent(self) -> None:
        blob = bytearray(V0108_SIZE)
        put(blob, 0x65CC, bytes.fromhex("b5f2ffeb"))
        put(blob, 0x66C4, bytes.fromhex("77f2ffeb"))
        put(blob, 0x65D4, bytes.fromhex("4400000a"))
        put(blob, 0x5760, bytes.fromhex("0c40a0e3"))
        with tempfile.TemporaryDirectory(prefix="xh-mosq-") as td:
            src = Path(td) / "in.so"
            dst = Path(td) / "out.so"
            again = Path(td) / "out2.so"
            src.write_bytes(blob)
            st, text = self.run_patch(src, dst)
            self.assertEqual(st, 0, text)
            self.assertIn("4 new patch(es)", text)
            out = dst.read_bytes()
            self.assertEqual(out[0x65CC : 0x65CC + 4], MOV_R0_0)
            self.assertEqual(out[0x66C4 : 0x66C4 + 4], MOV_R0_0)
            self.assertEqual(out[0x65D4 : 0x65D4 + 4], bytes.fromhex("f40000ea"))
            self.assertEqual(out[0x5760 : 0x5760 + 4], bytes.fromhex("0040a0e3"))
            st2, text2 = self.run_patch(dst, again)
            self.assertEqual(st2, 0, text2)
            self.assertIn("0 new patch(es)", text2)
            self.assertEqual(again.read_bytes(), out)

    def test_v008_synthetic_then_idempotent(self) -> None:
        blob = bytearray(V008_SIZE)
        put(blob, 0x6014, bytes.fromhex("83f3ffeb"))
        put(blob, 0x60E0, bytes.fromhex("0e0057e3"))
        put(blob, 0x6104, bytes.fromhex("32f3ffeb007050e2"))
        with tempfile.TemporaryDirectory(prefix="xh-mosq-") as td:
            src = Path(td) / "in.so"
            dst = Path(td) / "out.so"
            again = Path(td) / "out2.so"
            src.write_bytes(blob)
            st, text = self.run_patch(src, dst)
            self.assertEqual(st, 0, text)
            self.assertIn("3 new patch(es)", text)
            out = dst.read_bytes()
            self.assertEqual(out[0x6014 : 0x6014 + 4], MOV_R0_0)
            self.assertEqual(out[0x60E0 : 0x60E0 + 4], bytes.fromhex("070057e1"))
            self.assertEqual(out[0x6104 : 0x6104 + 8], bytes.fromhex("0060a0e3870000ea"))
            st2, text2 = self.run_patch(dst, again)
            self.assertEqual(st2, 0, text2)
            self.assertIn("0 new patch(es)", text2)

    def test_unknown_blob_fails_cleanly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="xh-mosq-") as td:
            src = Path(td) / "in.so"
            dst = Path(td) / "out.so"
            src.write_bytes(b"\x00" * 64)
            st, text = self.run_patch(src, dst)
            self.assertEqual(st, 1)
            self.assertIn("unrecognised", text)
            self.assertFalse(dst.exists())

    def test_missing_input_does_not_crash(self) -> None:
        with tempfile.TemporaryDirectory(prefix="xh-mosq-") as td:
            src = Path(td) / "no-such.so"
            dst = Path(td) / "out.so"
            st, text = self.run_patch(src, dst)
            self.assertEqual(st, 1)
            self.assertIn("missing input", text)

    def test_pack65_v0108_if_present(self) -> None:
        if not PACK65.is_file() or PACK65.stat().st_size != V0108_SIZE:
            self.skipTest(f"no 66704-byte pack65 plugin at {PACK65}")
        with tempfile.TemporaryDirectory(prefix="xh-mosq-") as td:
            dst = Path(td) / "out.so"
            again = Path(td) / "out2.so"
            st, text = self.run_patch(PACK65, dst)
            self.assertEqual(st, 0, text)
            self.assertIn("4 new patch(es)", text)
            out = dst.read_bytes()
            self.assertEqual(len(out), V0108_SIZE)
            self.assertEqual(out[0x65CC : 0x65CC + 4], MOV_R0_0)
            self.assertEqual(out[0x66C4 : 0x66C4 + 4], MOV_R0_0)
            self.assertEqual(out[0x65D4 : 0x65D4 + 4], bytes.fromhex("f40000ea"))
            self.assertEqual(out[0x5760 : 0x5760 + 4], bytes.fromhex("0040a0e3"))
            st2, text2 = self.run_patch(dst, again)
            self.assertEqual(st2, 0, text2)
            self.assertIn("0 new patch(es)", text2)

    def test_v008_orig_if_present(self) -> None:
        if not V008_ORIG.is_file():
            print(
                f"skip v0.0.8 orig: {V008_ORIG} is absent",
                file=sys.stderr,
            )
            self.skipTest(f"no v0.0.8 orig at {V008_ORIG}")
        self.assertEqual(V008_ORIG.stat().st_size, V008_SIZE)
        with tempfile.TemporaryDirectory(prefix="xh-mosq-") as td:
            dst = Path(td) / "out.so"
            st, text = self.run_patch(V008_ORIG, dst)
            self.assertEqual(st, 0, text)
            out = dst.read_bytes()
            self.assertEqual(out[0x6014 : 0x6014 + 4], MOV_R0_0)
            self.assertEqual(out[0x60E0 : 0x60E0 + 4], bytes.fromhex("070057e1"))
            self.assertEqual(out[0x6104 : 0x6104 + 8], bytes.fromhex("0060a0e3870000ea"))


if __name__ == "__main__":
    unittest.main()
