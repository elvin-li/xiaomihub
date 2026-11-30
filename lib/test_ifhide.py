"""Compile-and-run unittest for scripts/ifhide.c eth0 netmask widen.

Live xh_mdnsd (aarch64 libifhide.so) was the reason: Apple mdnsd logged
"Rejected N packets because of interface mismatch, Accepted 0" while eth0
was 192.168.139.2/24 and the reflected source was 192.168.1.202. A /16
mask puts those two addresses in the same subnet. This test compiles the
widen helper on the host with -DTEST_IFHIDE (the aarch64 .so is built
without that flag).
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "scripts" / "ifhide.c"


class IfhideWidenTests(unittest.TestCase):
    def test_source_presents_eth0_as_slash16(self):
        text = SRC.read_text(encoding="utf-8")
        self.assertIn("0xffff0000", text)
        self.assertIn("bits <= 16", text)
        self.assertIn("0xc0a88b02", text)
        self.assertIn('strcmp(n, "lo")', text)
        self.assertIn('strcmp(n, "eth0")', text)
        self.assertIn("Do not interpose socket()", text)
        self.assertNotRegex(text, r"(?m)^int socket\(")
        self.assertIn("filter_ifaddrs", text)
        self.assertIn("swap_ifa_identity", text)
        self.assertIn("freeifaddrs are free(head)", text)

    def test_fake_ifaddrs_widens_to_slash16(self):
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
            self.skipTest("no C compiler for TEST_IFHIDE")
        tmp = tempfile.mkdtemp(prefix="xh-ifhide-")
        bin_path = os.path.join(tmp, "test-ifhide")
        proc = subprocess.run(
            [cc, "-DTEST_IFHIDE", "-o", bin_path, str(SRC)],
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
        self.assertIn(b"/16", run.stdout)
        src, dst = 0xC0A801CA, 0xC0A88B02
        self.assertEqual(src & 0xFFFF0000, dst & 0xFFFF0000)
        self.assertNotEqual(src & 0xFFFFFF00, dst & 0xFFFFFF00)


if __name__ == "__main__":
    unittest.main()
