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
import ota_apply  # noqa: E402


def _minimal_arm_elf(e_machine: int = 40) -> bytes:
    """Return a minimal valid 64-byte little-endian ELF header with ``e_machine``."""
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 1  # ELFCLASS32
    hdr[5] = 1  # ELFDATA2LSB
    hdr[6] = 1  # EV_CURRENT
    hdr[16:18] = (2).to_bytes(2, "little")  # ET_EXEC
    hdr[18:20] = e_machine.to_bytes(2, "little")
    return bytes(hdr)


def _valid_pack_files(extra: dict[str, tuple[bytes, int]] | None = None, *, primary: bool = False) -> dict[str, tuple[bytes, int]]:
    files: dict[str, tuple[bytes, int]] = {
        "usr/lib/os-release": (b'XIAOMI_VERSION="v0.11.5"\n', 0o644),
        "usr/bin/central_service": (_minimal_arm_elf(40), 0o755),
        "usr/bin/property_service": (_minimal_arm_elf(40), 0o755),
    }
    if primary:
        files["usr/bin/bridge_service"] = (_minimal_arm_elf(40), 0o755)
        files["usr/bin/proxy_service"] = (_minimal_arm_elf(40), 0o755)
        files["usr/sbin/mosquitto"] = (_minimal_arm_elf(40), 0o755)
    if extra:
        files.update(extra)
    return files


def _write_signed_request(data: Path, ext: Path, package: str = "/data/ota_package.tar.xz") -> dict:
    rec = ota_apply.sign_receipt(package, data, ext)
    (ext / "ota-apply.request").write_text(json.dumps(rec), encoding="utf-8")
    return rec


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
                _valid_pack_files(
                    {
                        "usr/lib/os-release": (b'XIAOMI_VERSION="v0.11.5"\n', 0o644),
                        "usr/bin/miio_ota.sh": (b"echo ok\n", 0o755),
                    }
                ),
            )
            req = ext / "ota-apply.request"
            _write_signed_request(data, ext)

            status = linux_ota_apply.process_once(data, rootfs, ext)
            self.assertEqual(status, "applied")
            self.assertFalse(req.exists())
            self.assertIn("v0.11.5", (rootfs / "usr" / "lib" / "os-release").read_text(encoding="utf-8"))
            self.assertTrue((rootfs / "usr" / "bin" / "miio_ota.sh").read_text(encoding="utf-8").startswith("#!/bin/sh\n"))
            # Previous rootfs preserved for rollback
            prev = data / "miot_rootfs.prev" / "usr" / "lib" / "os-release"
            self.assertIn("v0.10.8", prev.read_text(encoding="utf-8"))
            phase = linux_ota_apply.read_ota_phase(rootfs)
            self.assertEqual(phase["phase"], "pending_health")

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

    def test_rejects_unsigned_and_tampered_requests(self):
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            ext = data / "external"
            rootfs = data / "miot_rootfs"
            ext.mkdir(parents=True)
            (rootfs / "usr" / "lib").mkdir(parents=True)
            (rootfs / "usr" / "lib" / "os-release").write_text('XIAOMI_VERSION="v0.10.8"\n', encoding="utf-8")
            pkg = data / "ota_package.tar.xz"
            _build_oci_tar_xz(pkg, _valid_pack_files())

            # Unsigned legacy request must fail
            (ext / "ota-apply.request").write_text(json.dumps({"package": "/data/ota_package.tar.xz"}), encoding="utf-8")
            self.assertEqual(linux_ota_apply.process_once(data, rootfs, ext), "failed")
            self.assertIn("v0.10.8", (rootfs / "usr" / "lib" / "os-release").read_text(encoding="utf-8"))

            # Tampered HMAC must fail
            rec = _write_signed_request(data, ext)
            rec["hmac"] = "f" * 64
            (ext / "ota-apply.request").write_text(json.dumps(rec), encoding="utf-8")
            self.assertEqual(linux_ota_apply.process_once(data, rootfs, ext), "failed")
            self.assertIn("v0.10.8", (rootfs / "usr" / "lib" / "os-release").read_text(encoding="utf-8"))

    def test_safe_extract_rejects_escaping_and_absolute_symlinks(self):
        for bad in ("/data", "../../etc/passwd", "usr/../../outside"):
            with self.subTest(linkname=bad), tempfile.TemporaryDirectory() as td:
                bad_tar = Path(td) / "sym.tar"
                with tarfile.open(bad_tar, "w") as tf:
                    si = tarfile.TarInfo(name="tmp")
                    si.type = tarfile.SYMTYPE
                    si.linkname = bad
                    tf.addfile(si)
                with self.assertRaises(ValueError):
                    linux_ota_apply._safe_extract_tar(bad_tar, Path(td) / "out")

    def test_crash_recovery_preserves_and_restores_missing_live_rootfs(self):
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            rootfs = data / "miot_rootfs"
            prev = data / "miot_rootfs.prev"
            nxt = data / "miot_rootfs.next"
            (prev / "usr" / "lib").mkdir(parents=True)
            (prev / "usr" / "lib" / "os-release").write_text("prev-ok\n", encoding="utf-8")
            (nxt / "usr" / "lib").mkdir(parents=True)
            (nxt / "usr" / "lib" / "os-release").write_text("next-new\n", encoding="utf-8")
            # Simulate crash between the two renames (live rootfs missing!)
            linux_ota_apply._write_ota_phase(rootfs, "swapping_old")
            linux_ota_apply._cleanup_stale_ota_trees(rootfs)
            self.assertTrue(rootfs.is_dir())
            self.assertEqual((rootfs / "usr" / "lib" / "os-release").read_text(encoding="utf-8"), "prev-ok\n")

            # Now simulate crash during swapping_new: should finish swapping .next
            linux_ota_apply._write_ota_phase(rootfs, "swapping_new")
            (rootfs / "usr" / "lib" / "os-release").unlink()
            (rootfs / "usr" / "lib").rmdir()
            (rootfs / "usr").rmdir()
            rootfs.rmdir()
            (nxt / "usr" / "lib").mkdir(parents=True, exist_ok=True)
            (nxt / "usr" / "lib" / "os-release").write_text("next-new\n", encoding="utf-8")
            linux_ota_apply._cleanup_stale_ota_trees(rootfs)
            self.assertTrue(rootfs.is_dir())
            self.assertEqual((rootfs / "usr" / "lib" / "os-release").read_text(encoding="utf-8"), "next-new\n")

            # While phase is pending_health, .prev MUST NOT be deleted
            (prev / "usr" / "lib").mkdir(parents=True, exist_ok=True)
            (prev / "usr" / "lib" / "os-release").write_text("prev-keep\n", encoding="utf-8")
            linux_ota_apply._cleanup_stale_ota_trees(rootfs)
            self.assertTrue(prev.is_dir())

            # After explicit commit, .prev may be reclaimed
            linux_ota_apply._write_ota_phase(rootfs, "committed")
            linux_ota_apply._cleanup_stale_ota_trees(rootfs)
            self.assertFalse(prev.exists())

    def test_pre_swap_validation_rejects_empty_missing_role_nonexec_and_wrong_arch(self):
        cases = (
            ("empty", {}, "secondary"),
            ("missing_primary_bins", _valid_pack_files(primary=False), "primary"),
            (
                "non_executable",
                _valid_pack_files({"usr/bin/central_service": (_minimal_arm_elf(40), 0o644)}),
                "secondary",
            ),
            (
                "wrong_arch_x86_64",
                _valid_pack_files({"usr/bin/central_service": (_minimal_arm_elf(62), 0o755)}),
                "secondary",
            ),
        )
        for name, files, role in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as td:
                data = Path(td) / "data"
                ext = data / "external"
                rootfs = data / "miot_rootfs"
                ext.mkdir(parents=True)
                (rootfs / "usr" / "lib").mkdir(parents=True)
                (rootfs / "usr" / "lib" / "os-release").write_text('XIAOMI_VERSION="v0.10.8"\n', encoding="utf-8")
                pkg = data / "ota_package.tar.xz"
                _build_oci_tar_xz(pkg, files)
                _write_signed_request(data, ext)
                status = linux_ota_apply.process_once(data, rootfs, ext, role=role)
                self.assertEqual(status, "failed", f"expected {name} to be rejected before swap")
                self.assertIn("v0.10.8", (rootfs / "usr" / "lib" / "os-release").read_text(encoding="utf-8"))

    def test_ota_request_dir_contract_writer_equals_applier_and_compose(self):
        import centralctl_peer
        import miio_spec_responder

        with mock.patch.dict(os.environ, {"EXTERNAL_DIR": "/shared/external", "XH_DATA_DIR": "/data"}):
            self.assertEqual(centralctl_peer.request_path(), linux_ota_apply.request_path(Path("/data")))
            self.assertEqual(centralctl_peer.request_path(), miio_spec_responder._ota_request_path(Path("/data")))
        with mock.patch.dict(os.environ, {"XH_DATA_DIR": "/custom_data"}, clear=False):
            env_copy = dict(os.environ)
            env_copy.pop("EXTERNAL_DIR", None)
            with mock.patch.dict(os.environ, env_copy, clear=True):
                self.assertEqual(
                    centralctl_peer.request_path(),
                    linux_ota_apply.request_path(Path("/custom_data")),
                )
                self.assertEqual(
                    centralctl_peer.request_path(),
                    miio_spec_responder._ota_request_path(Path("/custom_data")),
                )
        # Verify docker-compose.yml maps ot_host and miot_central EXTERNAL_DIR to the same host path (./external).
        compose_text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        ot_block = compose_text.split("  ot_host:\n", 1)[1].split("  miot_central:\n", 1)[0]
        mc_block = compose_text.split("  miot_central:\n", 1)[1].split("\n  cloud_ot:\n", 1)[0]
        self.assertIn("EXTERNAL_DIR: /work/external", ot_block)
        self.assertIn("- ./external:/work/external", ot_block)
        self.assertIn("EXTERNAL_DIR: /tmp/external", mc_block)
        self.assertIn("- ./external:/tmp/external", mc_block)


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
        if request is not None:
            req.write_text(json.dumps(request), encoding="utf-8")
        else:
            _write_signed_request(data, ext)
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
                    _write_signed_request(data, ext, "/data/other.tar.xz")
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
        _build_oci_tar_xz(pkg, _valid_pack_files({"usr/lib/os-release": (b'XIAOMI_VERSION="v9"\n', 0o644)}))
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


class PruneAndBugPatchTests(unittest.TestCase):
    def _make_rootfs(self, rootfs: Path) -> None:
        for d in (
            "usr/bin",
            "usr/sbin",
            "usr/lib",
            "usr/share/applications",
            "usr/share/icons",
            "usr/share/pixmaps",
            "usr/share/terminfo",
            "usr/share/udhcpc",
            "usr/share/ca-certificates/mozilla",
            "usr/share/zoneinfo/Asia",
            "usr/share/zoneinfo/Europe",
            "etc/ssl/certs",
            "etc/ssl/misc",
            "etc/stunnel",
            "etc/libnl",
            "etc/logrotate.d",
            "etc/crontabs",
            "etc/network",
            "etc/init.d",
            "etc/profile.d",
            "etc/mqtt_server_service",
        ):
            (rootfs / d).mkdir(parents=True, exist_ok=True)

        # Required anchors + preserved binaries/libs
        for name in (
            "miio_ota",
            "busybox",
            "zstd",
            "stunnel",
            "rsync",
            "jshon",
            "mips_callapi",
        ):
            (rootfs / "usr" / "bin" / name).write_bytes(b"ELF")

        for lib in ("libstunnel.so", "libjansson.so.4", "libmosq_central_plugin.so"):
            (rootfs / "usr" / "lib" / lib).write_bytes(b"SO")

        # Broken procps-ng/ncurses ELFs & unused binaries/scripts
        for name in (
            "top", "ps", "watch", "tload", "pgrep", "pkill", "pwait", "vmstat",
            "pmap", "free", "kill", "slabtop", "pidof", "pwdx", "uptime", "w",
            "mosquitto_pub", "mosquitto_sub", "mosquitto_rr", "mips_sub",
            "libdeflate-gunzip", "upload_log", "upload_log.sh", "ldd",
            "rsync-ssl", "stunnel3", "perp_reset_record", "run_mips_broker.sh",
            "sys_stat.sh", "diag_tcpdump.sh", "zstdgrep", "zstdless",
        ):
            (rootfs / "usr" / "bin" / name).write_bytes(b"dead")

        for lib in ("libmosquittopp.so.1", "libprocps.so.8", "libncursesw.so.6"):
            (rootfs / "usr" / "lib" / lib).write_bytes(b"dead-so")

        for rel in (
            "etc/ssl/openssl.cnf.dist",
            "etc/ssl/ct_log_list.cnf.dist",
            "etc/inittab",
            "etc/init.d/rcS",
            "etc/init.d/rcK",
            "etc/init.d/S01syslogd",
            "etc/init.d/S30wait-async",
            "etc/init.d/S40post_ota",
            "etc/init.d/S50runlevel-setup",
            "etc/profile.d/set_perp_base.sh",
            "usr/share/ca-certificates/mozilla/Root.crt",
        ):
            (rootfs / rel).write_text("x\n", encoding="utf-8")

        (rootfs / "etc" / "ssl" / "certs" / "ca-certificates.crt").write_text("CERT\n", encoding="utf-8")
        (rootfs / "etc" / "ssl" / "certs" / "Root.pem").symlink_to("../../../usr/share/ca-certificates/mozilla/Root.crt")
        (rootfs / "etc" / "ssl" / "certs" / "2e5ac55d.0").symlink_to("Root.pem")

    def test_prune_miot_rootfs_deletes_bloat_keeps_essential_and_fixes_certs(self):
        with tempfile.TemporaryDirectory() as td:
            rootfs = Path(td) / "rootfs"
            self._make_rootfs(rootfs)

            removed = linux_ota_apply.prune_miot_rootfs(rootfs)
            self.assertGreater(removed, 30)

            # Preserved essential binaries and libs
            for keep in (
                "usr/bin/miio_ota",
                "usr/bin/busybox",
                "usr/bin/zstd",
                "usr/bin/stunnel",
                "usr/bin/rsync",
                "usr/bin/jshon",
                "usr/bin/mips_callapi",
                "usr/lib/libstunnel.so",
                "usr/lib/libjansson.so.4",
                "usr/lib/libmosq_central_plugin.so",
            ):
                self.assertTrue((rootfs / keep).exists(), f"unexpectedly deleted {keep}")

            # Broken/unused libs and files removed
            self.assertFalse((rootfs / "usr" / "lib" / "libmosquittopp.so.1").exists())
            self.assertFalse((rootfs / "usr" / "bin" / "mosquitto_pub").exists())
            self.assertFalse((rootfs / "usr" / "bin" / "tload").exists())
            self.assertFalse((rootfs / "etc" / "inittab").exists())
            self.assertFalse((rootfs / "usr" / "share" / "terminfo").exists())
            self.assertFalse((rootfs / "usr" / "share" / "ca-certificates").exists())
            self.assertFalse((rootfs / "usr" / "share" / "zoneinfo" / "Europe").exists())
            self.assertTrue((rootfs / "usr" / "share" / "zoneinfo" / "Asia").is_dir())

            # BusyBox symlinks created
            for applet in ("ps", "kill", "uptime", "free", "pidof", "pgrep", "pkill", "top", "watch"):
                link = rootfs / "usr" / "bin" / applet
                self.assertTrue(link.is_symlink(), applet)
                self.assertEqual(os.readlink(link), "busybox")

            # libcurl CApath fixes
            self.assertFalse((rootfs / "etc" / "ssl" / "certs" / "Root.pem").is_symlink())
            hash_link = rootfs / "etc" / "ssl" / "certs" / "2e5ac55d.0"
            self.assertTrue(hash_link.is_symlink())
            self.assertEqual(os.readlink(hash_link), "ca-certificates.crt")
            cert_pem = rootfs / "etc" / "ssl" / "cert.pem"
            self.assertTrue(cert_pem.is_symlink())
            self.assertEqual(os.readlink(cert_pem), "certs/ca-certificates.crt")

            # Idempotent second pass removes nothing
            self.assertEqual(linux_ota_apply.prune_miot_rootfs(rootfs), 0)

    def test_patch_miot_rootfs_bugs_fixes_all_eight_bugs_idempotently(self):
        with tempfile.TemporaryDirectory() as td:
            rootfs = Path(td) / "rootfs"
            (rootfs / "usr" / "bin").mkdir(parents=True)
            (rootfs / "etc" / "mqtt_server_service").mkdir(parents=True)

            for name in (
                "basegw_system_restore.sh",
                "basegw_system_restore_and_reboot.sh",
                "basegw_system_clear_net_data.sh",
            ):
                p = rootfs / "usr" / "bin" / name
                p.write_text("#!/bin/sh\nrm -rf /data/local\nreboot\n", encoding="utf-8")
                os.chmod(p, 0o755)

            clear_app = rootfs / "usr" / "bin" / "basegw_system_clear_app_data_and_reboot.sh"
            clear_app.write_text(
                "#!/bin/sh\nrm -rf /data/share\nmsetprop persist.http.access_token \"$http_token_expire\"\nreboot\n",
                encoding="utf-8",
            )
            os.chmod(clear_app, 0o755)

            on_online = rootfs / "usr" / "bin" / "miio_ota_on_online.sh"
            on_online.write_text(
                'OT_MESSAGE_ID="$RANDOM"\nmips_pub -m "{\\"id\\":$OT_MESSAGE_ID}"\n'
                'OT_MESSAGE_ID="$RANDOM"\nmips_pub -m "{\\"id\\":$OT_MESSAGE_ID}"\n',
                encoding="utf-8",
            )
            os.chmod(on_online, 0o755)

            get_url = rootfs / "usr" / "bin" / "get_autowebconfig_url.sh"
            get_url.write_text(
                "#!/bin/sh\n"
                "if [ -z \"$a\" ]; then\n    reply_error\n    exit 1\nfi\n"
                "if [ -z \"$b\" ]; then\n    reply_error\n    exit 1\nfi\n"
                "if [ -z \"$c\" ]; then\n    reply_error\n    exit 1\nfi\n"
                "if [ -z \"$d\" ]; then\n    reply_error\n    exit 1\nfi\n",
                encoding="utf-8",
            )
            os.chmod(get_url, 0o755)

            mget = rootfs / "usr" / "bin" / "mgetconfig.sh"
            mget.write_text("#!/bin/sh\nsed -n \"s/^$CONFIG_KEY\\s*=\\s*\\(.*\\)\\s*$/\\1/p\" \"$CONFIG_FILE\"\n", encoding="utf-8")
            os.chmod(mget, 0o755)

            set_env = rootfs / "usr" / "bin" / "set_autowebconfig_env.sh"
            set_env.write_text("#!/bin/sh\nkill -9 $(cat /var/run/autowebconfig_nginx.pid)\n", encoding="utf-8")
            os.chmod(set_env, 0o755)

            diag_ping = rootfs / "usr" / "bin" / "diag_ping.sh"
            diag_ping.write_text("#!/bin/sh\nping -c \"$count\" \"$addr\"\n", encoding="utf-8")
            os.chmod(diag_ping, 0o755)

            othook = rootfs / "etc" / "othook_config.json"
            othook.write_text(
                json.dumps(
                    {
                        "message_hooks": [
                            {"method": "async_device_feedback_log", "cmd": "upload_log.sh"},
                            {"method": "csp_diag_ping", "cmd": "diag_ping.sh"},
                            {"method": "csp_diag_tcpdump", "cmd": "diag_tcpdump.sh"},
                            {"method": "csp_config_loglevel", "cmd": "config_loglevel.sh"},
                            {"method": "miIO.ota_central", "cmd": "miio_ota.sh"},
                        ],
                        "online_hooks": [{"cmd": "miio_ota_on_online.sh", "only_once": True}],
                    }
                ),
                encoding="utf-8",
            )

            mosq_conf = rootfs / "etc" / "mqtt_server_service" / "mosquitto.conf"
            mosq_conf.write_text(
                "listener 8883 0.0.0.0\nconnection remote-broker\naddress localhost:8884\ntopic # both 0\n",
                encoding="utf-8",
            )

            count = linux_ota_apply.patch_miot_rootfs_bugs(rootfs)
            self.assertEqual(count, 11)
            # Second pass is fully idempotent
            self.assertEqual(linux_ota_apply.patch_miot_rootfs_bugs(rootfs), 0)

            for name in (
                "basegw_system_restore.sh",
                "basegw_system_restore_and_reboot.sh",
                "basegw_system_clear_net_data.sh",
            ):
                txt = (rootfs / "usr" / "bin" / name).read_text(encoding="utf-8")
                self.assertNotIn("rm -rf", txt)
                self.assertNotIn("\nreboot", txt)
                self.assertIn("exit 0", txt)

            ca_txt = clear_app.read_text(encoding="utf-8")
            self.assertIn("persist.http.expire_time", ca_txt)
            self.assertNotIn("rm -rf", ca_txt)
            self.assertNotIn("\nreboot", ca_txt)

            oo_txt = on_online.read_text(encoding="utf-8")
            self.assertTrue(oo_txt.startswith("#!/bin/sh\n"))
            self.assertNotIn('"$RANDOM"', oo_txt)

            gu_txt = get_url.read_text(encoding="utf-8")
            self.assertEqual(gu_txt.count('reply_error "$@"'), 4)

            mg_txt = mget.read_text(encoding="utf-8")
            self.assertIn("awk -v key=", mg_txt)

            se_txt = set_env.read_text(encoding="utf-8")
            self.assertIn("[ -s /var/run/autowebconfig_nginx.pid ]", se_txt)

            dp_txt = diag_ping.read_text(encoding="utf-8")
            self.assertIn('ping -c "$count" -W 2 -- "$addr"', dp_txt)
            self.assertIn('"$count" -gt 20', dp_txt)

            hooks_obj = json.loads(othook.read_text(encoding="utf-8"))
            methods = [h["method"] for h in hooks_obj["message_hooks"]]
            self.assertEqual(methods, ["csp_diag_ping", "miIO.ota_central"])
            self.assertEqual(hooks_obj["online_hooks"], [{"cmd": "miio_ota_on_online.sh", "only_once": True}])

            mc_txt = mosq_conf.read_text(encoding="utf-8")
            self.assertIn("address 127.0.0.1:8884", mc_txt)
            self.assertIn("notifications false", mc_txt)

    def test_prune_removes_native_replaced_glue_binaries_and_keeps_core_bins(self):
        with tempfile.TemporaryDirectory() as td:
            rootfs = Path(td) / "rootfs"
            ubin = rootfs / "usr" / "bin"
            ubin.mkdir(parents=True)
            replaced = (
                "centralCtl_service",
                "othook_service",
                "file_sync_secondary",
                "ot_service",
                "basegw_service",
            )
            kept = (
                "busybox",
                "central_service",
                "hotdatasync_secondary",
                "property_service",
                "bridge_service",
                "proxy_service",
                "miio_ota",
                "miio_ota.sh",
            )
            for name in replaced + kept:
                (ubin / name).write_bytes(b"stub")

            pruned = linux_ota_apply.prune_miot_rootfs(rootfs)
            self.assertEqual(pruned, len(replaced))
            for name in replaced:
                self.assertFalse((ubin / name).exists(), name)
            for name in kept:
                self.assertTrue((ubin / name).exists(), name)

    def test_process_once_invalidates_native_compat_caches_and_audits(self):
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            ext = data / "external"
            rootfs = data / "miot_rootfs"
            ext.mkdir(parents=True)
            (data / "local").mkdir(parents=True)
            (rootfs / "usr" / "lib").mkdir(parents=True)
            (rootfs / "usr" / "lib" / "os-release").write_text('XIAOMI_VERSION="v0.10.8"\n', encoding="utf-8")

            stale = []
            for cname in (".xh_prop_abi.json", ".xh_hdsync_compat.json", ".xh_central_compat.json"):
                p = data / "local" / cname
                p.write_text('{"stale":true}\n', encoding="utf-8")
                stale.append(p)

            pkg = data / "ota_package.tar.xz"
            _build_oci_tar_xz(
                pkg,
                _valid_pack_files({"usr/lib/os-release": (b'XIAOMI_VERSION="v0.11.6"\n', 0o644)}),
            )
            _write_signed_request(data, ext)

            with mock.patch.object(linux_ota_apply, "log"):
                status = linux_ota_apply.process_once(data, rootfs, ext)
            self.assertEqual(status, "applied")
            for p in stale:
                self.assertFalse(p.exists(), p.name)


if __name__ == "__main__":
    unittest.main()
