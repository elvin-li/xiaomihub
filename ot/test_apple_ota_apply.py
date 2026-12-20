"""Unit tests for ot/apple_ota_apply.py."""
from __future__ import annotations

import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "ot", ROOT / "lib", ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import apple_ota_apply as aoa  # noqa: E402
import ota_apply  # noqa: E402


def _make_oci_tar_xz(dest: Path, tag: str = "central_software_pack:v0.10.9", arch: str = "arm") -> None:
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w") as ltf:
        content = b"XIAOMI_VERSION=v0.10.9\n"
        info = tarfile.TarInfo("etc/os-release")
        info.size = len(content)
        ltf.addfile(info, io.BytesIO(content))
    layer_bytes = layer_buf.getvalue()

    cfg_bytes = json.dumps({"architecture": arch}).encode("utf-8")
    manifest_bytes = json.dumps([
        {
            "Config": "blobs/sha256/cfg",
            "RepoTags": [tag],
            "Layers": ["blobs/sha256/layer0"],
        }
    ]).encode("utf-8")

    with tarfile.open(dest, mode="w:xz") as tf:
        for name, data in (
            ("manifest.json", manifest_bytes),
            ("blobs/sha256/cfg", cfg_bytes),
            ("blobs/sha256/layer0", layer_bytes),
        ):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))


class AppleOtaApplyTests(unittest.TestCase):
    def test_help_and_bad_args(self):
        self.assertEqual(aoa.main(["--help"]), 0)
        self.assertEqual(aoa.main(["bogus"]), 2)

    def test_extract_rootfs_and_apply(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "data").mkdir()
            (root / "external").mkdir()
            (root / "image").mkdir()
            old_tar = root / "image" / "armv7_image.tar"
            old_tar.write_bytes(b"old-rootfs")

            pkg = root / "data" / "ota_package.tar.xz"
            _make_oci_tar_xz(pkg, tag="central_software_pack:v0.10.9", arch="arm")
            receipt = ota_apply.sign_receipt("/data/ota_package.tar.xz", root / "data", root / "external")
            (root / "external" / "ota-apply.request").write_text(
                json.dumps(receipt),
                encoding="utf-8",
            )

            called: list[tuple[list[str], dict]] = []

            def fake_run(cmd, cwd=None, env=None, **_kwargs):
                called.append((cmd, env))
                return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

            status = aoa.process_once(root, run=fake_run)
            self.assertEqual(status, "applied")
            self.assertFalse((root / "external" / "ota-apply.request").exists())
            self.assertEqual((root / "image" / "armv7_image.tar.prev").read_bytes(), b"old-rootfs")
            self.assertEqual(len(called), 1)
            self.assertEqual(called[0][0][-1], "rebuild")
            self.assertEqual(called[0][1]["XH_OTA_APPLY"], "0")
            with tarfile.open(old_tar, "r:*") as tf:
                self.assertIn("etc/os-release", tf.getnames())

    def test_refuses_traversal_package(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "data").mkdir()
            (root / "external").mkdir()
            (root / "external" / "ota-apply.request").write_text(
                json.dumps({"package": "/data/../etc/passwd", "ts": 1}),
                encoding="utf-8",
            )
            called = []
            status = aoa.process_once(root, run=lambda *a, **kw: called.append(a))
            self.assertEqual(status, "failed")
            self.assertEqual(called, [])

    def test_rejects_unsigned_and_tampered_receipts(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "data").mkdir()
            (root / "external").mkdir()
            (root / "image").mkdir()
            pkg = root / "data" / "ota_package.tar.xz"
            _make_oci_tar_xz(pkg)
            called = []
            # Unsigned
            (root / "external" / "ota-apply.request").write_text(
                json.dumps({"package": "/data/ota_package.tar.xz", "ts": 1}),
                encoding="utf-8",
            )
            self.assertEqual(aoa.process_once(root, run=lambda *a, **kw: called.append(a)), "failed")
            # Tampered HMAC
            rec = ota_apply.sign_receipt("/data/ota_package.tar.xz", root / "data", root / "external")
            rec["hmac"] = "a" * 64
            (root / "external" / "ota-apply.request").write_text(json.dumps(rec), encoding="utf-8")
            self.assertEqual(aoa.process_once(root, run=lambda *a, **kw: called.append(a)), "failed")
            self.assertEqual(called, [])

    def test_failed_rebuild_rolls_back_and_retry_preserves_known_good_prev(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "data").mkdir()
            (root / "external").mkdir()
            (root / "image").mkdir()
            active = root / "image" / "armv7_image.tar"
            active.write_bytes(b"known-good-image")
            pkg = root / "data" / "ota_package.tar.xz"
            _make_oci_tar_xz(pkg)
            rec = ota_apply.sign_receipt("/data/ota_package.tar.xz", root / "data", root / "external")
            (root / "external" / "ota-apply.request").write_text(json.dumps(rec), encoding="utf-8")

            def fail_run(cmd, **_kw):
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="rebuild boom")

            # First failure restores known-good active image and preserves .prev
            self.assertEqual(aoa.process_once(root, run=fail_run), "failed")
            self.assertEqual(active.read_bytes(), b"known-good-image")
            self.assertEqual((root / "image" / "armv7_image.tar.prev").read_bytes(), b"known-good-image")

            # Simulate corrupted active image after failed rebuild; retry must keep .prev intact
            active.write_bytes(b"broken-active")
            aoa._write_apple_state(root / "image", "rebuild_failed")
            self.assertEqual(aoa.process_once(root, run=fail_run), "failed")
            self.assertEqual((root / "image" / "armv7_image.tar.prev").read_bytes(), b"known-good-image")

    def test_backup_failure_aborts_before_replacing_active_image(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "data").mkdir()
            (root / "external").mkdir()
            (root / "image").mkdir()
            active = root / "image" / "armv7_image.tar"
            active.write_bytes(b"known-good-image")
            # Symlink backup target forces backup failure
            (root / "image" / "armv7_image.tar.prev").symlink_to(root / "outside")
            pkg = root / "data" / "ota_package.tar.xz"
            _make_oci_tar_xz(pkg)
            rec = ota_apply.sign_receipt("/data/ota_package.tar.xz", root / "data", root / "external")
            (root / "external" / "ota-apply.request").write_text(json.dumps(rec), encoding="utf-8")

            called = []
            self.assertEqual(aoa.process_once(root, run=lambda *a, **kw: called.append(a)), "failed")
            self.assertEqual(called, [])
            self.assertEqual(active.read_bytes(), b"known-good-image")

    def test_health_check_failure_rolls_back(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "data").mkdir()
            (root / "external").mkdir()
            (root / "image").mkdir()
            active = root / "image" / "armv7_image.tar"
            active.write_bytes(b"known-good-image")
            pkg = root / "data" / "ota_package.tar.xz"
            _make_oci_tar_xz(pkg)
            rec = ota_apply.sign_receipt("/data/ota_package.tar.xz", root / "data", root / "external")
            (root / "external" / "ota-apply.request").write_text(json.dumps(rec), encoding="utf-8")

            ok_run = lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")
            self.assertEqual(aoa.process_once(root, run=ok_run, health_check=lambda _r: False), "failed")
            self.assertEqual(active.read_bytes(), b"known-good-image")
            self.assertEqual((root / "image" / "armv7_image.tar.prev").read_bytes(), b"known-good-image")

    def test_merge_layers_oci_whiteout_and_opaque_dir(self):
        def _layer_bytes(items: list[tuple[str, bytes]]) -> bytes:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as ltf:
                for name, payload in items:
                    ti = tarfile.TarInfo(name)
                    if name.endswith("/"):
                        ti.type = tarfile.DIRTYPE
                        ti.mode = 0o755
                        ltf.addfile(ti)
                    else:
                        ti.size = len(payload)
                        ltf.addfile(ti, io.BytesIO(payload))
            return buf.getvalue()

        layer0 = _layer_bytes([
            ("etc/keep.txt", b"keep"),
            ("etc/del.txt", b"bye"),
            ("opt/dir/old1.txt", b"old1"),
            ("opt/dir/sub/old2.txt", b"old2"),
            ("opt/tree/a.txt", b"tree-old"),
            ("opt/override.txt", b"v1"),
        ])
        layer1 = _layer_bytes([
            ("etc/.wh.del.txt", b""),
            # Same-layer addition before opaque marker must survive per OCI spec.
            ("opt/dir/new.txt", b"new-in-opaque"),
            ("opt/dir/.wh..wh..opq", b""),
            ("opt/.wh.tree", b""),
            ("opt/override.txt", b"v2"),
        ])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "multi.tar.xz"
            dest = root / "out" / "rootfs.tar"
            cfg_bytes = json.dumps({"architecture": "arm"}).encode("utf-8")
            manifest_bytes = json.dumps([
                {
                    "Config": "blobs/sha256/cfg",
                    "RepoTags": ["central_software_pack:v0.10.10"],
                    "Layers": ["blobs/sha256/l0", "blobs/sha256/l1"],
                }
            ]).encode("utf-8")
            with tarfile.open(pkg, mode="w:xz") as tf:
                for name, data in (
                    ("manifest.json", manifest_bytes),
                    ("blobs/sha256/cfg", cfg_bytes),
                    ("blobs/sha256/l0", layer0),
                    ("blobs/sha256/l1", layer1),
                ):
                    ti = tarfile.TarInfo(name)
                    ti.size = len(data)
                    tf.addfile(ti, io.BytesIO(data))

            tag, arch = aoa.extract_rootfs_tar(pkg, dest)
            self.assertEqual(tag, "central_software_pack:v0.10.10")
            self.assertEqual(arch, "arm")

            with tarfile.open(dest, "r:*") as out_tf:
                files = {
                    m.name: out_tf.extractfile(m).read()
                    for m in out_tf.getmembers()
                    if m.isfile()
                }
            self.assertEqual(
                set(files.keys()),
                {"etc/keep.txt", "opt/dir/new.txt", "opt/override.txt"},
            )
            self.assertEqual(files["etc/keep.txt"], b"keep")
            self.assertEqual(files["opt/dir/new.txt"], b"new-in-opaque")
            self.assertEqual(files["opt/override.txt"], b"v2")


if __name__ == "__main__":
    unittest.main()
