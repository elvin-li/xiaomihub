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
from unittest import mock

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


class _ScriptedStop:
    """threading.Event stand-in: wait() records the delay and never sleeps."""

    def __init__(self, max_waits: int) -> None:
        self.max_waits = max_waits
        self.waits: list[float] = []
        self._set = False

    def is_set(self) -> bool:
        return self._set

    def set(self) -> None:
        self._set = True

    def wait(self, timeout: float | None = None) -> bool:
        self.waits.append(float(timeout or 0.0))
        if len(self.waits) >= self.max_waits:
            self._set = True
        return self._set


class FailingRequestTests(unittest.TestCase):
    """C15: a request that cannot be applied is retried a few times, then set aside."""

    def _layout(self, td: str, request: dict | None = None) -> tuple[Path, Path, Path, Path]:
        data = Path(td) / "data"
        ext = data / "external"
        rootfs = data / "miot_rootfs"
        ext.mkdir(parents=True)
        (data / "ota_package.tar.xz").write_bytes(b"not an xz archive")
        req = ext / "ota-apply.request"
        req.write_text(json.dumps(request or {"package": "/data/ota_package.tar.xz"}), encoding="utf-8")
        return data, ext, rootfs, req

    def test_gives_up_after_five_attempts_and_moves_request_aside(self):
        with tempfile.TemporaryDirectory() as td:
            data, ext, rootfs, req = self._layout(td)
            stop = _ScriptedStop(max_waits=12)
            lines: list[str] = []
            with mock.patch.object(
                linux_ota_apply, "apply_package_to_rootfs", side_effect=OSError(28, "No space left")
            ) as apply, mock.patch.object(linux_ota_apply, "log", side_effect=lines.append):
                linux_ota_apply.watch_forever(stop, data, rootfs, ext)  # type: ignore[arg-type]
            self.assertEqual(apply.call_count, 5)  # old code: one full extraction per wait, for ever
            self.assertFalse(req.exists())
            self.assertTrue((ext / "ota-apply.rejected").is_file())
            self.assertEqual(stop.waits[:4], [15.0, 30.0, 60.0, 120.0])
            failed = [ln for ln in lines if "OTA apply failed" in ln]
            self.assertEqual(len(failed), 1, lines)
            self.assertEqual(len([ln for ln in lines if "giving up" in ln]), 1, lines)

    def test_refused_package_is_logged_once_and_set_aside(self):
        with tempfile.TemporaryDirectory() as td:
            data, ext, rootfs, req = self._layout(td, {"package": "/etc/passwd"})
            stop = _ScriptedStop(max_waits=12)
            lines: list[str] = []
            with mock.patch.object(linux_ota_apply, "log", side_effect=lines.append):
                linux_ota_apply.watch_forever(stop, data, rootfs, ext)  # type: ignore[arg-type]
            self.assertEqual(len([ln for ln in lines if "refused or missing" in ln]), 1, lines)
            self.assertTrue((ext / "ota-apply.rejected").is_file())
            self.assertFalse(req.exists())

    def test_a_newer_request_is_not_moved_and_gets_its_own_count(self):
        with tempfile.TemporaryDirectory() as td:
            data, ext, rootfs, req = self._layout(td)
            calls: list[int] = []

            def fail(*_a: object, **_k: object) -> None:
                calls.append(1)
                if len(calls) == 4:  # a newer request arrives during the 4th attempt
                    req.write_text(json.dumps({"package": "/data/other.tar.xz"}), encoding="utf-8")
                raise OSError("boom")

            stop = _ScriptedStop(max_waits=50)
            with mock.patch.object(linux_ota_apply, "apply_package_to_rootfs", side_effect=fail), mock.patch.object(
                linux_ota_apply, "log"
            ):
                (data / "other.tar.xz").write_bytes(b"x")
                linux_ota_apply.watch_forever(stop, data, rootfs, ext)  # type: ignore[arg-type]
            # 4 attempts at the first payload, then 5 at the newer one before it is set aside
            self.assertEqual(len(calls), 4 + 5)
            self.assertTrue((ext / "ota-apply.rejected").is_file())
            self.assertEqual(
                json.loads((ext / "ota-apply.rejected").read_text())["package"], "/data/other.tar.xz"
            )


class RmtreeConfinedTests(unittest.TestCase):
    """C17: removing `.prev` never walks into a mount point."""

    def _pkg(self, data: Path) -> Path:
        pkg = data / "ota_package.tar.xz"
        _build_oci_tar_xz(pkg, {"usr/lib/os-release": (b'XIAOMI_VERSION="v9"\n', 0o644)})
        return pkg

    def test_prev_tree_with_a_mount_point_is_refused_not_deleted(self):
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            rootfs = data / "miot_rootfs"
            prev = data / "miot_rootfs.prev"
            (rootfs / "usr").mkdir(parents=True)
            (prev / "data").mkdir(parents=True)
            (prev / "data" / "keep.txt").write_text("volume content")
            (prev / "etc").mkdir()
            (prev / "etc" / "x").write_text("x")
            pkg = self._pkg(data)
            mounts = {str((prev / "data").resolve())}
            with mock.patch.object(linux_ota_apply, "_mount_points", return_value=mounts, create=True):
                with self.assertRaises(OSError):
                    linux_ota_apply.apply_package_to_rootfs(pkg, rootfs)
            self.assertEqual((prev / "data" / "keep.txt").read_text(), "volume content")
            self.assertTrue((prev / "etc" / "x").is_file())

    def test_prev_tree_without_mounts_is_still_replaced(self):
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            rootfs = data / "miot_rootfs"
            prev = data / "miot_rootfs.prev"
            (rootfs / "usr" / "lib").mkdir(parents=True)
            (rootfs / "usr" / "lib" / "os-release").write_text("new-live")
            (prev / "old").mkdir(parents=True)
            (prev / "old" / "f").write_text("f")
            pkg = self._pkg(data)
            with mock.patch.object(linux_ota_apply, "_mount_points", return_value=set(), create=True):
                linux_ota_apply.apply_package_to_rootfs(pkg, rootfs)
            self.assertFalse((prev / "old").exists())
            self.assertIn("new-live", (prev / "usr" / "lib" / "os-release").read_text())
            self.assertIn("v9", (rootfs / "usr" / "lib" / "os-release").read_text())

    def test_mountinfo_parse_unescapes_paths(self):
        raw = b"36 35 98:0 /a /mnt/with\\040space rw - ext3 /dev/x rw\n1 2 0:1 / /data rw - ext4 d rw\n"
        with mock.patch.object(linux_ota_apply, "_read_file_capped", return_value=raw):
            self.assertEqual(linux_ota_apply._mount_points(), {"/mnt/with space", "/data"})

    def test_failed_final_rename_puts_the_live_tree_back(self):
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            rootfs = data / "miot_rootfs"
            (rootfs / "usr").mkdir(parents=True)
            (rootfs / "usr" / "marker").write_text("live")
            pkg = self._pkg(data)
            real_replace = os.replace

            def flaky(src, dst):
                if str(src).endswith(".next"):
                    raise OSError(18, "boom")
                return real_replace(src, dst)

            with mock.patch.object(linux_ota_apply, "_mount_points", return_value=set(), create=True), mock.patch.object(
                linux_ota_apply.os, "replace", side_effect=flaky
            ):
                with self.assertRaises(OSError):
                    linux_ota_apply.apply_package_to_rootfs(pkg, rootfs)
            self.assertEqual((rootfs / "usr" / "marker").read_text(), "live")


class HardLinkConfinementTests(unittest.TestCase):
    """C18: hard-link members cannot point outside the rootfs."""

    def _tar_with_link(self, path: Path, linkname: str) -> None:
        with tarfile.open(path, "w") as tf:
            ti = tarfile.TarInfo(name="usr/bin/escape")
            ti.type = tarfile.LNKTYPE
            ti.linkname = linkname
            tf.addfile(ti)

    def test_hard_link_to_outside_is_refused(self):
        for bad in ("../../outside.txt", "/etc/hostname", "usr/../../outside.txt"):
            with self.subTest(linkname=bad), tempfile.TemporaryDirectory() as td:
                outside = Path(td) / "outside.txt"
                outside.write_text("secret")
                tarp = Path(td) / "bad.tar"
                self._tar_with_link(tarp, bad)
                out = Path(td) / "a" / "b"
                with self.assertRaises(ValueError):
                    linux_ota_apply._safe_extract_tar(tarp, out)
                self.assertFalse((out / "usr" / "bin" / "escape").exists())

    def test_hard_link_inside_rootfs_is_extracted(self):
        with tempfile.TemporaryDirectory() as td:
            tarp = Path(td) / "ok.tar"
            with tarfile.open(tarp, "w") as tf:
                ti = tarfile.TarInfo(name="usr/bin/busybox")
                ti.size = 3
                tf.addfile(ti, io.BytesIO(b"abc"))
                li = tarfile.TarInfo(name="usr/bin/sh")
                li.type = tarfile.LNKTYPE
                li.linkname = "./usr/bin/busybox"
                tf.addfile(li)
            out = Path(td) / "out"
            linux_ota_apply._safe_extract_tar(tarp, out)
            self.assertEqual((out / "usr" / "bin" / "sh").read_bytes(), b"abc")
            self.assertEqual(os.stat(out / "usr/bin/sh").st_ino, os.stat(out / "usr/bin/busybox").st_ino)

    def test_member_cannot_be_written_through_a_symlinked_directory(self):
        with tempfile.TemporaryDirectory() as td:
            outside = Path(td) / "outside"
            outside.mkdir()
            tarp = Path(td) / "sym.tar"
            with tarfile.open(tarp, "w") as tf:
                si = tarfile.TarInfo(name="usr/lib")
                si.type = tarfile.SYMTYPE
                si.linkname = str(outside)
                tf.addfile(si)
                fi = tarfile.TarInfo(name="usr/lib/pwn")
                fi.size = 1
                tf.addfile(fi, io.BytesIO(b"x"))
            with self.assertRaises(ValueError):
                linux_ota_apply._safe_extract_tar(tarp, Path(td) / "out")
            self.assertFalse((outside / "pwn").exists())


class RootfsHelperSymlinkTests(unittest.TestCase):
    def test_prune_miot_rootfs_skips_symlinked_subtrees(self):
        with tempfile.TemporaryDirectory() as td:
            outside = Path(td) / "outside"
            outside.mkdir()
            victim = outside / "keep.txt"
            victim.write_text("keep", encoding="utf-8")

            rootfs = Path(td) / "rootfs"
            rootfs.mkdir()
            (rootfs / "etc").symlink_to(outside)
            (rootfs / "usr").symlink_to(outside)

            linux_ota_apply.prune_miot_rootfs(rootfs)
            self.assertTrue(victim.exists())

    def test_patch_rootfs_shebangs_skips_symlinked_usr_bin(self):
        with tempfile.TemporaryDirectory() as td:
            outside = Path(td) / "outside"
            outside.mkdir()
            script = outside / "tool.sh"
            script.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")

            rootfs = Path(td) / "rootfs"
            (rootfs / "usr").mkdir(parents=True)
            (rootfs / "usr" / "bin").symlink_to(outside)

            patched = linux_ota_apply.patch_rootfs_shebangs(rootfs)
            self.assertEqual(patched, 0)
            self.assertEqual(script.read_text(encoding="utf-8"), "#!/bin/sh\necho hi\n")


if __name__ == "__main__":
    unittest.main()
