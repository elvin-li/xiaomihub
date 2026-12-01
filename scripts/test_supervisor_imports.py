"""The pack's heavy modules are not imported while the pack is off (C25)."""
from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

_PROBE = """
import sys
root = sys.argv[1]
for p in ("lib", "ot", "lan", "luci", ""):
    sys.path.insert(0, root + "/" + p if p else root)
import central_pack_runtime  # what supervisor.main imports to ask is_available()
heavy = [m for m in ("mips_http_service", "dnssd_bridge", "http.client", "concurrent.futures") if m in sys.modules]
print(",".join(heavy))
"""


class PackImportsAreLazyTests(unittest.TestCase):
    def test_importing_central_pack_runtime_does_not_load_the_http_service(self) -> None:
        out = subprocess.run(
            [sys.executable, "-c", _PROBE, str(ROOT)], capture_output=True, text=True, timeout=60, check=True
        ).stdout.strip()
        loaded = set(filter(None, out.split(",")))
        self.assertNotIn("mips_http_service", loaded)
        self.assertNotIn("dnssd_bridge", loaded)

    def test_supervisor_imports_dnssd_bridge_only_inside_the_pack_branch(self) -> None:
        src = (ROOT / "scripts" / "supervisor.py").read_text(encoding="utf-8").splitlines()
        lines = [i for i, ln in enumerate(src) if ln.strip().startswith("import dnssd_bridge")]
        self.assertEqual(len(lines), 1)
        branch = [i for i, ln in enumerate(src) if ln.strip() == "if pack_active:"]
        self.assertEqual(len(branch), 1)
        self.assertGreater(lines[0], branch[0])
        self.assertTrue(src[lines[0]].startswith(" " * 12), "import must sit inside the if-branch")


if __name__ == "__main__":
    unittest.main()
