"""Offline unit tests for ot/linux_ota_apply.py (in-place Linux/HAOS OTA)."""
from __future__ import annotations

import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import linux_ota_apply  # noqa: E402


def _build_oci_tar_xz(dest: Path, files: dict[str, tuple[bytes, int]]) -> None:
    """Create a minimal OCI image `.tar.xz` with one layer matching Xiaomi OTA."""
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w:gz") as ltf:
        for rel, (content, mode) in files.items():
            ti = tarfile.TarInfo(name=rel)
            ti.size = len(content)
            ti.mode = mode
            ltf.addfile(ti, io.BytesIO(content))
    layer_bytes = layer_buf.getvalue()

    manifest = json.dumps([{"Layers": ["blobs/layer0.tar.gz"]}]).encode("utf-8")
    with tarfile.open(dest, mode="w:xz") as outer:
        mi = tarfile.TarInfo(name="manifest.json")
        mi.size = len(manifest)
        outer.addfile(mi, io.BytesIO(manifest))
        li = tarfile.TarInfo(name="blobs/layer0.tar.gz")
        li.size = len(layer_bytes)
        outer.addfile(li, io.BytesIO(layer_bytes))


class LinuxOtaApplyTests(unittest.TestCase):
    def test_process_once_unpacks_patches_shebang_and_swaps_atomically(self):
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            ext = data / "external"
            rootfs = data / "miot_rootfs"
            ext.mkdir(parents=True)
            (rootfs / "usr" / "lib").mkdir(parents=True)
            (rootfs / "usr" / "lib" / "os-release").write_text('XIAOMI_VERSION="v0.10.8"\n', encoding="utf-8")

            pkg = data / "ota_package.tar.xz"
            _build_oci_tar_xz(
                pkg,
                {
                    "usr/lib/os-release": (b'XIAOMI_VERSION="v0.11.5"\n', 0o644),
                    "usr/bin/miio_ota.sh": (b"echo ok\n", 0o755),
                },
            )
            req = ext / "ota-apply.request"
            req.write_text(json.dumps({"package": "/data/ota_package.tar.xz"}), encoding="utf-8")

            status = linux_ota_apply.process_once(data, rootfs, ext)
            self.assertEqual(status, "applied")
            self.assertFalse(req.exists())
            self.assertIn("v0.11.5", (rootfs / "usr" / "lib" / "os-release").read_text(encoding="utf-8"))
            self.assertTrue((rootfs / "usr" / "bin" / "miio_ota.sh").read_text(encoding="utf-8").startswith("#!/bin/sh\n"))
            # Previous rootfs preserved for rollback
            prev = data / "miot_rootfs.prev" / "usr" / "lib" / "os-release"
            self.assertIn("v0.10.8", prev.read_text(encoding="utf-8"))

    def test_refuses_package_escaping_data_root(self):
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            ext = data / "external"
            rootfs = data / "miot_rootfs"
            ext.mkdir(parents=True)
            (ext / "ota-apply.request").write_text(
                json.dumps({"package": "/etc/passwd"}), encoding="utf-8"
            )
            self.assertEqual(linux_ota_apply.process_once(data, rootfs, ext), "failed")

    def test_safe_extract_rejects_traversal(self):
        with tempfile.TemporaryDirectory() as td:
            bad_tar = Path(td) / "bad.tar"
            with tarfile.open(bad_tar, "w") as tf:
                ti = tarfile.TarInfo(name="../escape.txt")
                ti.size = 4
                tf.addfile(ti, io.BytesIO(b"evil"))
            with self.assertRaises(ValueError):
                linux_ota_apply._safe_extract_tar(bad_tar, Path(td) / "out")

    def test_help_and_bad_arg(self):
        self.assertEqual(linux_ota_apply.main(["--help"]), 0)
        self.assertEqual(linux_ota_apply.main(["--bogus"]), 2)


if __name__ == "__main__":
    unittest.main()
