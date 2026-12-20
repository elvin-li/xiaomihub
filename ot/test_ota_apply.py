"""Offline tests for ot/ota_apply.py. Docker CLI is mocked; no daemon."""
from __future__ import annotations

import json
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from ot import ota_apply


class FakeDocker:
    def __init__(self):
        self.calls: list[list[str]] = []
        self.cwds: list[str | None] = []
        self.arch = "arm64"
        self.load_stdout = (
            "Loaded image: micr.cloud.mioffice.cn/"
            "central_software_pack/central_software_pack:v0.10.8\n"
        )
        self.mdnsd = False
        self.load_rc = 0
        self.tag_rc = 0
        self.compose_rc = 0

    def __call__(self, args, cwd=None, timeout=600.0):
        del timeout
        self.calls.append(list(args))
        self.cwds.append(str(cwd) if cwd is not None else None)
        if args[:1] == ["load"]:
            return subprocess.CompletedProcess(args, self.load_rc, self.load_stdout, "")
        if args[:1] == ["tag"]:
            return subprocess.CompletedProcess(args, self.tag_rc, "", "")
        if args[:2] == ["image", "inspect"]:
            return subprocess.CompletedProcess(args, 0, self.arch + "\n", "")
        if args[:1] == ["inspect"]:
            if self.mdnsd:
                return subprocess.CompletedProcess(args, 0, "true\n", "")
            return subprocess.CompletedProcess(args, 1, "", "No such object")
        if args[:1] == ["compose"]:
            return subprocess.CompletedProcess(args, self.compose_rc, "", "")
        return subprocess.CompletedProcess(args, 1, "", "unexpected docker argv")


class MapPackageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.data = self.root / "data"
        self.data.mkdir()
        self.tar = self.data / "ota_package.tar.xz"
        self.tar.write_bytes(b"tar-bytes")

    def test_maps_data_prefix_onto_repo_data(self):
        got = ota_apply.map_package("/data/ota_package.tar.xz", self.root)
        self.assertEqual(got, self.tar)

    def test_refuses_dotdot(self):
        (self.root / "etc").mkdir()
        (self.root / "etc" / "passwd").write_text("x", encoding="utf-8")
        for package in (
            "/data/../etc/passwd",
            "/data/foo/../../etc/passwd",
            "/data/./../ota_package.tar.xz",
        ):
            with self.subTest(package=package):
                with self.assertRaises(ValueError):
                    ota_apply.map_package(package, self.root)

    def test_refuses_symlink_that_escapes_data(self):
        outside = self.root / "outside.tar.xz"
        outside.write_bytes(b"nope")
        link = self.data / "escape.tar.xz"
        link.symlink_to(outside)
        with self.assertRaises(ValueError) as ctx:
            ota_apply.map_package("/data/escape.tar.xz", self.root)
        self.assertIn("symlink", str(ctx.exception))

    def test_allows_symlink_that_stays_under_data(self):
        link = self.data / "alias.tar.xz"
        link.symlink_to(self.tar)
        got = ota_apply.map_package("/data/alias.tar.xz", self.root)
        self.assertEqual(got.resolve(), self.tar.resolve())

    def test_refuses_non_files_and_missing(self):
        (self.data / "dir").mkdir()
        with self.assertRaises(ValueError):
            ota_apply.map_package("/data/dir", self.root)
        with self.assertRaises(ValueError):
            ota_apply.map_package("/data/missing.tar.xz", self.root)
        with self.assertRaises(ValueError):
            ota_apply.map_package("/tmp/ota_package.tar.xz", self.root)
        with self.assertRaises(ValueError):
            ota_apply.map_package("ota_package.tar.xz", self.root)
        with self.assertRaises(ValueError):
            ota_apply.map_package("/data/", self.root)

    def test_refuses_non_string(self):
        with self.assertRaises(ValueError):
            ota_apply.map_package(None, self.root)  # type: ignore[arg-type]


class ParseAndPlatformTests(unittest.TestCase):
    def test_parse_loaded_name_and_id(self):
        self.assertEqual(
            ota_apply.parse_loaded_ref(
                "Loaded image: micr.cloud.mioffice.cn/"
                "central_software_pack/central_software_pack:v0.10.8\n"
            ),
            "micr.cloud.mioffice.cn/central_software_pack/central_software_pack:v0.10.8",
        )
        self.assertEqual(
            ota_apply.parse_loaded_ref("Loaded image ID: sha256:abc\n"),
            "sha256:abc",
        )
        self.assertEqual(ota_apply.parse_loaded_ref(""), "")

    def test_platform_for_arch(self):
        self.assertEqual(ota_apply.platform_for_arch("arm64"), "linux/arm64")
        self.assertEqual(ota_apply.platform_for_arch("aarch64"), "linux/arm64")
        self.assertEqual(ota_apply.platform_for_arch("ARM64"), "linux/arm64")
        self.assertIsNone(ota_apply.platform_for_arch("arm"))
        self.assertIsNone(ota_apply.platform_for_arch("amd64"))


class ApplyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "data" / "local").mkdir(parents=True)
        (self.root / "external").mkdir()
        (self.root / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
        self.tar = self.root / "data" / "ota_package.tar.xz"
        self.tar.write_bytes(b"tar-bytes")
        self.fake = FakeDocker()

    def _signed_receipt(self, **overrides):
        rec = ota_apply.sign_receipt(
            "/data/ota_package.tar.xz",
            self.root / "data",
            self.root / "external",
        )
        rec.update(overrides)
        return rec

    def _apply(self, payload=None):
        return ota_apply.apply_request(
            self.root,
            self._signed_receipt() if payload is None else payload,
            docker_fn=self.fake,
        )

    def test_load_tag_and_compose_recreate_this_repo(self):
        self.assertTrue(self._apply())
        self.assertEqual(self.fake.calls[0][:2], ["load", "-i"])
        self.assertEqual(Path(self.fake.calls[0][2]).resolve(), self.tar.resolve())
        self.assertEqual(
            self.fake.calls[1],
            [
                "tag",
                "micr.cloud.mioffice.cn/central_software_pack/central_software_pack:v0.10.8",
                "miot_central:local",
            ],
        )
        compose = next(c for c in self.fake.calls if c[:1] == ["compose"])
        self.assertIn("-f", compose)
        self.assertIn(str(self.root / "docker-compose.yml"), compose)
        self.assertIn("--force-recreate", compose)
        self.assertIn("miot_central", compose)
        self.assertNotIn("ot_host", compose)
        self.assertNotIn("--remove-orphans", compose)
        self.assertNotIn("xh_mdnsd", compose)
        self.assertNotIn("xh_vendor", compose)
        self.assertNotIn("run", compose)
        self.assertFalse(any("prune" in c for call in self.fake.calls for c in call))
        self.assertFalse(any(call[:1] == ["run"] for call in self.fake.calls))
        self.assertFalse(any(call[:2] == ["image", "rm"] for call in self.fake.calls))
        self.assertFalse(any(call[:2] == ["image", "prune"] for call in self.fake.calls))
        plat = self.root / "data" / "local" / "compose.platform.yml"
        self.assertTrue(plat.is_file())
        text = plat.read_text(encoding="utf-8")
        self.assertIn("miot_central:", text)
        self.assertIn("platform: linux/arm64", text)
        self.assertIn(str(plat), compose)
        compose_cwd = self.fake.cwds[self.fake.calls.index(compose)]
        self.assertEqual(compose_cwd, str(self.root))

    def test_arm_v7_does_not_pin_arm64(self):
        self.fake.arch = "arm"
        plat = self.root / "data" / "local" / "compose.platform.yml"
        plat.write_text(ota_apply._PLATFORM_BODY, encoding="utf-8")
        self.assertTrue(self._apply())
        self.assertFalse(plat.exists())
        compose = next(c for c in self.fake.calls if c[:1] == ["compose"])
        self.assertNotIn(str(plat), compose)

    def test_includes_xh_vendor_only_when_already_running(self):
        self.fake.mdnsd = True
        self.assertTrue(self._apply())
        compose = next(c for c in self.fake.calls if c[:1] == ["compose"])
        self.assertIn("--profile", compose)
        self.assertIn("xh_vendor", compose)
        self.assertNotIn("xh_mdnsd", compose)

    def test_path_escape_never_calls_docker(self):
        ok = ota_apply.apply_request(
            self.root,
            {"package": "/data/../etc/passwd", "ts": 1},
            docker_fn=self.fake,
        )
        self.assertFalse(ok)
        self.assertEqual(self.fake.calls, [])

    def test_watch_consumes_request_after_success(self):
        req = self.root / "external" / "ota-apply.request"
        req.write_text(
            json.dumps(self._signed_receipt()),
            encoding="utf-8",
        )
        stop = threading.Event()
        t = threading.Thread(
            target=ota_apply.watch,
            kwargs={
                "root": self.root,
                "stop": stop,
                "poll": 0.05,
                "docker_fn": self.fake,
            },
            daemon=True,
        )
        t.start()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if not req.exists() and self.fake.calls:
                break
            time.sleep(0.02)
        stop.set()
        t.join(2.0)
        self.assertFalse(req.exists())
        self.assertTrue(any(c[:1] == ["load"] for c in self.fake.calls))

    def test_rejects_unsigned_tampered_expired_replayed_and_swapped_receipts(self):
        # Unsigned legacy {package, ts}
        self.assertFalse(self._apply({"package": "/data/ota_package.tar.xz", "ts": int(time.time())}))
        self.assertEqual(self.fake.calls, [])

        # Tampered HMAC
        bad_mac = self._signed_receipt()
        bad_mac["hmac"] = "0" * 64
        self.assertFalse(self._apply(bad_mac))

        # Tampered size / sha256
        bad_size = self._signed_receipt(size=999)
        self.assertFalse(self._apply(bad_size))

        # Expired receipt
        expired = ota_apply.sign_receipt(
            "/data/ota_package.tar.xz",
            self.root / "data",
            self.root / "external",
            ts=int(time.time()) - ota_apply.RECEIPT_MAX_AGE_S - 60,
        )
        self.assertFalse(self._apply(expired))

        # File modified after signing (sha256 mismatch on open fd)
        valid = self._signed_receipt()
        self.tar.write_bytes(b"tampered-bytes")
        self.assertFalse(self._apply(valid))
        self.tar.write_bytes(b"tar-bytes")

        # Nonce replay rejected after consume_request
        rec = self._signed_receipt()
        req = self.root / "external" / "ota-apply.request"
        req.write_text(json.dumps(rec), encoding="utf-8")
        self.assertTrue(self._apply(rec))
        ota_apply.consume_request(req, rec)
        self.fake.calls.clear()
        self.assertFalse(self._apply(rec))
        self.assertEqual(self.fake.calls, [])

    def test_request_symlink_is_not_followed(self):
        target = self.root / "external" / "other.json"
        target.write_text("{}", encoding="utf-8")
        req = self.root / "external" / "ota-apply.request"
        req.symlink_to(target)
        self.assertIsNone(ota_apply.read_request(req))
        self.assertEqual(self.fake.calls, [])


class DockerHelperTests(unittest.TestCase):
    def test_docker_invokes_cli_argv_not_the_sdk(self):
        with patch("ot.ota_apply.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess(["docker"], 0, "", "")
            ota_apply.docker(["load", "-i", "/tmp/x"])
        run.assert_called_once()
        argv = run.call_args[0][0]
        self.assertEqual(argv[:1], ["docker"])
        self.assertNotIn("docker.client", "".join(argv).lower())


class CloseTests(unittest.TestCase):
    def test_close_unblocks_watch(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "external").mkdir()
        (root / "data").mkdir()
        ota_apply._STOP.clear()
        t = threading.Thread(
            target=ota_apply.watch,
            kwargs={"root": root, "poll": 0.05, "docker_fn": FakeDocker()},
            daemon=True,
        )
        t.start()
        time.sleep(0.05)
        ota_apply.close()
        t.join(2.0)
        self.assertFalse(t.is_alive())
        ota_apply._STOP.clear()


if __name__ == "__main__":
    unittest.main()
