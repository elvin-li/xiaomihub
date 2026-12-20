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

    def run_patch(self, src: Path, dst: Path, *, flags: list[str] | None = None) -> tuple[int, str]:
        from io import StringIO
        from contextlib import redirect_stdout, redirect_stderr

        out = StringIO()
        err = StringIO()
        argv = ["patch-mosq-plugin.py", *(flags or []), str(src), str(dst)]
        with redirect_stdout(out), redirect_stderr(err):
            st = self.mod.main(argv)
        return st, out.getvalue() + err.getvalue()

    def test_default_invocation_refuses_to_weaken_auth_or_acl(self) -> None:
        blob = bytearray(V0108_SIZE)
        put(blob, 0x65CC, bytes.fromhex("b5f2ffeb"))
        put(blob, 0x66C4, bytes.fromhex("77f2ffeb"))
        put(blob, 0x65D4, bytes.fromhex("4400000a"))
        put(blob, 0x5760, bytes.fromhex("0c40a0e3"))
        with tempfile.TemporaryDirectory(prefix="xh-mosq-") as td:
            src = Path(td) / "in.so"
            dst = Path(td) / "out.so"
            src.write_bytes(blob)
            st, text = self.run_patch(src, dst)
            self.assertEqual(st, 2, text)
            self.assertIn("refusing to weaken", text)
            self.assertFalse(dst.exists())

    def test_v0108_cn_only_preserves_acl_fail_closed_and_auth_guard(self) -> None:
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
            st, text = self.run_patch(src, dst, flags=["--unsafe-cn-only"])
            self.assertEqual(st, 0, text)
            self.assertIn("2 new patch(es)", text)
            out = dst.read_bytes()
            self.assertEqual(out[0x65CC : 0x65CC + 4], MOV_R0_0)
            self.assertEqual(out[0x66C4 : 0x66C4 + 4], MOV_R0_0)
            # Auth skip & ACL denial MUST remain intact (fail-closed)
            self.assertEqual(out[0x65D4 : 0x65D4 + 4], bytes.fromhex("4400000a"))
            self.assertEqual(out[0x5760 : 0x5760 + 4], bytes.fromhex("0c40a0e3"))
            st2, text2 = self.run_patch(dst, again, flags=["--unsafe-cn-only"])
            self.assertEqual(st2, 0, text2)
            self.assertIn("0 new patch(es)", text2)
            self.assertEqual(again.read_bytes(), out)

    def test_v0108_restores_weakened_acl_and_auth_skip(self) -> None:
        blob = bytearray(V0108_SIZE)
        put(blob, 0x65CC, MOV_R0_0)
        put(blob, 0x66C4, MOV_R0_0)
        put(blob, 0x65D4, bytes.fromhex("f40000ea"))  # weakened skip
        put(blob, 0x5760, bytes.fromhex("0040a0e3"))  # weakened ACL allow
        with tempfile.TemporaryDirectory(prefix="xh-mosq-") as td:
            src = Path(td) / "weak.so"
            dst = Path(td) / "hardened.so"
            src.write_bytes(blob)
            st, text = self.run_patch(src, dst, flags=["--unsafe-cn-only"])
            self.assertEqual(st, 0, text)
            self.assertIn("restored ACL fail-closed", text)
            self.assertIn("restored type/auth_device_block guard", text)
            out = dst.read_bytes()
            self.assertEqual(out[0x65D4 : 0x65D4 + 4], bytes.fromhex("4400000a"))
            self.assertEqual(out[0x5760 : 0x5760 + 4], bytes.fromhex("0c40a0e3"))

    def test_v008_cn_only_preserves_device_type_and_auth_device_block(self) -> None:
        blob = bytearray(V008_SIZE)
        put(blob, 0x6014, bytes.fromhex("83f3ffeb"))
        put(blob, 0x60E0, bytes.fromhex("0e0057e3"))
        put(blob, 0x6104, bytes.fromhex("32f3ffeb007050e2"))
        with tempfile.TemporaryDirectory(prefix="xh-mosq-") as td:
            src = Path(td) / "in.so"
            dst = Path(td) / "out.so"
            again = Path(td) / "out2.so"
            src.write_bytes(blob)
            st, text = self.run_patch(src, dst, flags=["--unsafe-cn-only"])
            self.assertEqual(st, 0, text)
            self.assertIn("1 new patch(es)", text)
            out = dst.read_bytes()
            self.assertEqual(out[0x6014 : 0x6014 + 4], MOV_R0_0)
            # Device-type cmp and auth_device_block MUST stay untouched
            self.assertEqual(out[0x60E0 : 0x60E0 + 4], bytes.fromhex("0e0057e3"))
            self.assertEqual(out[0x6104 : 0x6104 + 8], bytes.fromhex("32f3ffeb007050e2"))
            st2, text2 = self.run_patch(dst, again, flags=["--unsafe-cn-only"])
            self.assertEqual(st2, 0, text2)
            self.assertIn("0 new patch(es)", text2)

    def test_unknown_blob_fails_cleanly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="xh-mosq-") as td:
            src = Path(td) / "in.so"
            dst = Path(td) / "out.so"
            src.write_bytes(b"\x00" * 64)
            st, text = self.run_patch(src, dst, flags=["--unsafe-cn-only"])
            self.assertEqual(st, 1)
            self.assertIn("unrecognised", text)
            self.assertFalse(dst.exists())

    def test_missing_input_does_not_crash(self) -> None:
        with tempfile.TemporaryDirectory(prefix="xh-mosq-") as td:
            src = Path(td) / "no-such.so"
            dst = Path(td) / "out.so"
            st, text = self.run_patch(src, dst, flags=["--unsafe-cn-only"])
            self.assertEqual(st, 1)
            self.assertIn("missing input", text)

    def test_pack65_v0108_if_present(self) -> None:
        if not PACK65.is_file() or PACK65.stat().st_size != V0108_SIZE:
            self.skipTest(f"no 66704-byte pack65 plugin at {PACK65}")
        with tempfile.TemporaryDirectory(prefix="xh-mosq-") as td:
            dst = Path(td) / "out.so"
            again = Path(td) / "out2.so"
            st, text = self.run_patch(PACK65, dst, flags=["--unsafe-cn-only"])
            self.assertEqual(st, 0, text)
            self.assertIn("2 new patch(es)", text)
            out = dst.read_bytes()
            self.assertEqual(len(out), V0108_SIZE)
            self.assertEqual(out[0x65CC : 0x65CC + 4], MOV_R0_0)
            self.assertEqual(out[0x66C4 : 0x66C4 + 4], MOV_R0_0)
            self.assertEqual(out[0x65D4 : 0x65D4 + 4], bytes.fromhex("4400000a"))
            self.assertEqual(out[0x5760 : 0x5760 + 4], bytes.fromhex("0c40a0e3"))
            st2, text2 = self.run_patch(dst, again, flags=["--unsafe-cn-only"])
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
            st, text = self.run_patch(V008_ORIG, dst, flags=["--unsafe-cn-only"])
            self.assertEqual(st, 0, text)
            out = dst.read_bytes()
            self.assertEqual(out[0x6014 : 0x6014 + 4], MOV_R0_0)
            self.assertEqual(out[0x60E0 : 0x60E0 + 4], bytes.fromhex("0e0057e3"))
            self.assertEqual(out[0x6104 : 0x6104 + 8], bytes.fromhex("32f3ffeb007050e2"))


if __name__ == "__main__":
    unittest.main()
