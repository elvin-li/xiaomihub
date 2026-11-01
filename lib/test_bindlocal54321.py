"""Compile-and-run unittest for scripts/bindlocal54321.c.

Vendor miio_client binds UDP 0.0.0.0:54321; the preload rewrites that to
127.0.0.1:54321 so OrbStack does not publish *:54321. Helper ports
54322/54323 must not be rewritten. Host `cc -DTEST_BINDLOCAL` (the aarch64
.so is built without that flag).
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "scripts" / "bindlocal54321.c"

# Declared for scripts/test-parallel.py, which never runs two modules that name
# the same resource at once. The compiled helper's live check binds
# 0.0.0.0:54321, which the preload rewrites to 127.0.0.1:54321.
XH_TEST_EXCLUSIVE = ("udp:54321",)


class Bindlocal54321Tests(unittest.TestCase):
    def test_source_rewrites_only_inaddr_any_54321(self):
        text = SRC.read_text(encoding="utf-8")
        self.assertIn("54321", text)
        self.assertIn("INADDR_LOOPBACK", text)
        self.assertIn("INADDR_ANY", text)
        self.assertIn("Do not interpose socket()", text)
        self.assertNotRegex(text, r"(?m)^int socket\(")
        self.assertIn("54322", text)
        self.assertIn("54323", text)
        # ifhide getifaddrs already did this; bind() used to call a NULL
        # function pointer when dlsym(RTLD_NEXT, "bind") failed.
        self.assertIn("ENOSYS", text)
        self.assertIn("a NULL from dlsym must not be called", text)

    def test_rewrite_and_live_bind(self):
        cc = None
        for name in ("cc", "clang", "gcc"):
            if subprocess.call(
                ["sh", "-c", f"command -v {name} >/dev/null"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ) == 0:
                cc = name
                break
        if cc is None:
            self.skipTest("no C compiler for TEST_BINDLOCAL")
        tmp = tempfile.mkdtemp(prefix="xh-bindlocal-")
        bin_path = os.path.join(tmp, "test-bindlocal54321")
        proc = subprocess.run(
            [cc, "-DTEST_BINDLOCAL", "-o", bin_path, str(SRC)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        run = subprocess.run(
            [bin_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )
        self.assertEqual(run.returncode, 0, run.stderr.decode("utf-8", "replace"))
        self.assertIn(b"bindlocal rewrite ok", run.stdout)

    def test_null_dlsym_returns_enosys(self):
        cc = None
        for name in ("cc", "clang", "gcc"):
            if subprocess.call(
                ["sh", "-c", f"command -v {name} >/dev/null"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ) == 0:
                cc = name
                break
        if cc is None:
            self.skipTest("no C compiler for TEST_BINDLOCAL")
        tmp = tempfile.mkdtemp(prefix="xh-bindlocal-null-")
        bin_path = os.path.join(tmp, "test-bindlocal54321-null")
        proc = subprocess.run(
            [cc, "-DTEST_BINDLOCAL", "-DTEST_BINDLOCAL_NULL_DLSYM",
             "-o", bin_path, str(SRC)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        run = subprocess.run(
            [bin_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )
        self.assertEqual(run.returncode, 0, run.stderr.decode("utf-8", "replace"))
        self.assertIn(b"bindlocal null dlsym ok", run.stdout)


if __name__ == "__main__":
    unittest.main()
