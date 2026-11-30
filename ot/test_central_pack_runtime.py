"""Offline unit tests for de-shelled ot/central_pack_runtime.py."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import central_pack_runtime as cpr  # noqa: E402


class CentralPackRuntimeTests(unittest.TestCase):
    def test_help_and_bad_args(self) -> None:
        self.assertEqual(cpr.main(["--help"]), 0)
        self.assertEqual(cpr.main(["--bogus"]), 2)

    def test_prepare_rootfs_and_native_filesync_configs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            rootfs = base / "rootfs"
            data_dir = base / "data"
            (rootfs / "etc" / "file_sync").mkdir(parents=True)
            (rootfs / "etc" / "central_service").mkdir(parents=True)
            (rootfs / "etc" / "mqtt_server_service").mkdir(parents=True)
            (rootfs / "bin").mkdir(parents=True)
            (rootfs / "usr" / "bin").mkdir(parents=True)
            (rootfs / "bin" / "busybox").write_text("#!/bin/sh\n", encoding="utf-8")
            (rootfs / "bin" / "netstat").symlink_to("busybox")

            (rootfs / "etc" / "central_service" / "acl.json").write_text('{"version":46}\n', encoding="utf-8")
            (rootfs / "etc" / "file_sync" / "stunnel_server.conf").write_text(
                "foreground = yes\n[StunnelRsyncServer]\naccept = 0\nconnect = 873\n",
                encoding="utf-8",
            )
            (rootfs / "etc" / "mqtt_server_service" / "mosquitto.conf").write_text(
                "listener 8883 0.0.0.0\nallow_anonymous false\n",
                encoding="utf-8",
            )
            # Leftover OTA file should be cleaned automatically when no ota-apply.request exists
            data_dir.mkdir(parents=True)
            (data_dir / "ota_package.tar.xz").write_bytes(b"stale")

            cpr.prepare_rootfs(rootfs, data_dir, "192.168.1.206")

            self.assertFalse((data_dir / "ota_package.tar.xz").exists())
            stunnel = (rootfs / "etc" / "file_sync" / "stunnel_server.conf").read_text(encoding="utf-8")
            self.assertIn("accept = 0.0.0.0:18873", stunnel)

            pconf = (rootfs / "etc" / "platform.conf").read_text(encoding="utf-8")
            self.assertIn("ro.sys.lanip=192.168.1.206", pconf)
            self.assertIn("ro.sys.priority=160.0.0", pconf)

            gw = (rootfs / "usr" / "bin" / "gw_runlevel").read_text(encoding="utf-8")
            self.assertIn("/data/local/gw_role", gw)
            self.assertNotIn("perphup", gw)

            st_conf, rs_conf = cpr.prepare_native_filesync(rootfs, data_dir, "200000002", 18873)
            st_txt = st_conf.read_text(encoding="utf-8")
            rs_txt = rs_conf.read_text(encoding="utf-8")
            self.assertIn("accept = 0.0.0.0:18873", st_txt)
            self.assertIn("exec = /usr/bin/rsync", st_txt)
            self.assertIn("rsync --daemon --config=", st_txt)
            self.assertIn("[fileSyncRoot]", rs_txt)
            psk_txt = (rootfs / "tmp" / "stunnel" / "PSK" / "serverpsk.txt").read_text(encoding="utf-8")
            self.assertTrue(psk_txt.startswith("200000002:"))

            mosq_dst = cpr.prepare_primary_mosquitto_conf(rootfs, 18883)
            self.assertIn("listener 18883 0.0.0.0", mosq_dst.read_text(encoding="utf-8"))

            self.assertTrue((data_dir / "local" / "central_service" / "acl.json").is_file())
            self.assertFalse((rootfs / "bin" / "netstat").is_symlink())
            self.assertIn('/proc/$pid/cmdline', (rootfs / "bin" / "netstat").read_text(encoding="utf-8"))

    def test_runlevel_supervisor_preserves_shared_daemons_across_transitions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            sup = cpr.RunlevelSupervisor(base / "rfs", base / "data", "200000002", {"PATH": "/bin"})
            spawned: list[str] = []
            stopped: list[str] = []

            class _FakeProc:
                def __init__(self, name: str) -> None:
                    self.name = name
                    self.alive = True

                def poll(self) -> int | None:
                    return None if self.alive else 0

                def terminate(self) -> None:
                    self.alive = False
                    stopped.append(self.name)

                def wait(self, timeout: float | None = None) -> int:
                    return 0

            def fake_spawn(name: str, _stop: threading.Event) -> subprocess.Popen | None:
                spawned.append(name)
                return _FakeProc(name)  # type: ignore[return-value]

            with mock.patch.object(sup, "_spawn_service", side_effect=fake_spawn):
                evt = threading.Event()
                sup.apply_level("bind", evt)
                self.assertEqual(set(sup.procs.keys()), set(cpr.RUNLEVEL_SERVICES["bind"]))
                bind_count = len(spawned)

                # Transition bind -> secondary: bind services stay untouched, only 3 secondary services spawn
                sup.apply_level("secondary", evt)
                self.assertEqual(stopped, [])
                self.assertEqual(
                    spawned[bind_count:],
                    ["stunnel_server", "filesync_secondary", "hotdatasync_secondary"],
                )

                # Transition secondary -> primary: secondary-only services stop, primary services spawn
                sup.apply_level("primary", evt)
                self.assertEqual(
                    set(stopped),
                    {"stunnel_server", "filesync_secondary", "hotdatasync_secondary"},
                )
                self.assertIn("automation_service", sup.procs)
                self.assertIn("mosquitto", sup.procs)

                sup.shutdown()
                self.assertEqual(sup.procs, {})

    def test_is_available_honours_env_and_offline_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td)
            with mock.patch.dict(os.environ, {"XH_ENABLE_CENTRAL_PACK": "0"}, clear=False):
                self.assertFalse(cpr.is_available(rfs, rfs))
            with mock.patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
                self.assertFalse(cpr.is_available(rfs, rfs))


if __name__ == "__main__":
    unittest.main()
