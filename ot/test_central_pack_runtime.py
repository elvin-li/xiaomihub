"""Offline unit tests for de-shelled ot/central_pack_runtime.py."""
from __future__ import annotations

import json
import os
import types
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
            self.assertIn("ciphers = PSK:!kDHEPSK:!eNULL", st_txt)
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

    def test_prepare_rootfs_injects_configured_model_acl_and_patches_mosq(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            rootfs = base / "rootfs"
            data_dir = base / "data"
            (rootfs / "etc" / "central_service").mkdir(parents=True)
            (rootfs / "etc" / "mqtt_server_service").mkdir(parents=True)
            (rootfs / "etc" / "central_service" / "acl.json").write_text(
                json.dumps({"version": 46, "model": {"xiaomi.router.rd08": {"role": 2, "acl": [1, 2, 3, 7]}}}),
                encoding="utf-8",
            )
            (rootfs / "etc" / "mqtt_server_service" / "mosquitto.conf").write_text(
                "listener 8883 0.0.0.0\nconnection remote-broker\naddress localhost:8884\ntopic # both 0\n",
                encoding="utf-8",
            )
            with mock.patch.object(cpr.hubconf, "get", side_effect=lambda k, d=None: "xiaomi.custom.hub" if k == "production.model" else d):
                cpr.prepare_rootfs(rootfs, data_dir, "192.168.1.206")
            acl_obj = json.loads((data_dir / "local" / "central_service" / "acl.json").read_text(encoding="utf-8"))
            self.assertEqual(acl_obj["model"]["xiaomi.custom.hub"], {"role": 2, "acl": [1, 2, 3, 7]})
            mosq_txt = (rootfs / "etc" / "mqtt_server_service" / "mosquitto.conf").read_text(encoding="utf-8")
            self.assertIn("address 127.0.0.1:8884", mosq_txt)
            self.assertIn("notifications false", mosq_txt)

    def test_want_offline_primary_stat_caches_ble_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            data_dir = base / "data"
            (data_dir / "local").mkdir(parents=True)
            cfg_path = data_dir / "local" / "ble-gateway.json"
            cfg_path.write_text('{"offline_mode":true,"offline_standalone_primary":true}\n', encoding="utf-8")
            cpr._OFFLINE_FLAGS_CACHE = None
            with mock.patch.object(cpr.ble_config, "config_path", return_value=cfg_path), mock.patch.object(
                cpr.ble_config, "load_offline_flags", return_value=(True, True)
            ) as loader:
                self.assertTrue(cpr._want_offline_primary(data_dir, "192.168.1.206"))
                self.assertTrue(cpr._want_offline_primary(data_dir, "192.168.1.206"))
                self.assertEqual(loader.call_count, 1)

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

                # Transition bind -> secondary: bind services stay untouched, only 2 secondary services spawn
                sup.apply_level("secondary", evt)
                self.assertEqual(stopped, [])
                self.assertEqual(
                    spawned[bind_count:],
                    ["stunnel_server", "hotdatasync_secondary"],
                )

                # Transition secondary -> primary: secondary-only services stop, primary services spawn
                sup.apply_level("primary", evt)
                self.assertEqual(
                    set(stopped),
                    {"stunnel_server", "hotdatasync_secondary"},
                )
                self.assertIn("bridge_service", sup.procs)
                self.assertIn("proxy_service", sup.procs)
                self.assertIn("filesync_primary", sup.procs)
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

    def test_prepare_native_filesync_refuses_symlinked_tmp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            outside = Path(td) / "outside"
            outside.mkdir()
            rfs = Path(td) / "rootfs"
            rfs.mkdir()
            (rfs / "tmp").symlink_to(outside)
            data_dir = Path(td) / "data"
            data_dir.mkdir()
            with self.assertRaises(OSError):
                cpr.prepare_native_filesync(rfs, data_dir, "200000002")
            self.assertEqual(list(outside.iterdir()), [])

    def test_is_available_requires_primary_role_exec_binaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td) / "rootfs"
            (rfs / "usr" / "bin").mkdir(parents=True)
            (rfs / "usr" / "sbin").mkdir(parents=True)
            for name in ("central_service", "property_service"):
                p = rfs / "usr" / "bin" / name
                p.write_bytes(b"#!/bin/sh\n")
                os.chmod(p, 0o755)
            with mock.patch.dict(os.environ, {"XH_ENABLE_CENTRAL_PACK": "1", "XH_OFFLINE": "0"}, clear=False):
                # Missing bridge_service / proxy_service / mosquitto for primary role
                self.assertFalse(cpr.is_available(rfs, Path(td), allow_offline_primary=True, role="primary"))
                # Add remaining required primary binaries as regular exec files
                for rel in (("usr", "bin", "bridge_service"), ("usr", "bin", "proxy_service"), ("usr", "sbin", "mosquitto")):
                    p = rfs.joinpath(*rel)
                    p.write_bytes(b"#!/bin/sh\n")
                    os.chmod(p, 0o755)
                self.assertTrue(cpr.is_available(rfs, Path(td), allow_offline_primary=True, role="primary"))


class _Proc:
    """Stands in for subprocess.Popen."""

    def __init__(self, alive: bool = True) -> None:
        self.alive = alive

    def poll(self) -> int | None:
        return None if self.alive else 1

    def terminate(self) -> None:
        self.alive = False

    def kill(self) -> None:
        self.alive = False

    def wait(self, timeout: float | None = None) -> int:
        return 0


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class PackSurvivesFailuresTests(unittest.TestCase):
    """C1: a failure inside the pack never stops it for good."""

    def _sup(self, td: str) -> "cpr.RunlevelSupervisor":
        base = Path(td)
        return cpr.RunlevelSupervisor(base / "rfs", base / "data", "100000001", {"PATH": "/bin"})

    def test_spawn_failure_is_contained_and_retried_by_reap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sup = self._sup(td)
            calls: list[str] = []

            def fake_spawn(name: str, _stop: threading.Event) -> object:
                calls.append(name)
                if name == "hotdatasync_secondary" and calls.count(name) == 1:
                    raise subprocess.TimeoutExpired("autolocal_upgrader.sh", 15.0)
                return _Proc()

            evt = threading.Event()
            clock = _Clock()
            with mock.patch.object(cpr.time, "monotonic", clock), mock.patch.object(
                sup, "_spawn_service", side_effect=fake_spawn
            ):
                sup.apply_level("secondary", evt)  # Failed transient launch returns without raising TimeoutExpired
                self.assertEqual(set(sup.procs), {"central_service", "stunnel_server"})
                clock.now += 3.0
                sup.reap_and_restart(evt)
            self.assertIn("hotdatasync_secondary", sup.procs)
            self.assertEqual(calls.count("hotdatasync_secondary"), 2)

    def test_autolocal_upgrader_timeout_still_starts_service(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sup = self._sup(td)
            popen = mock.Mock(return_value=_Proc())
            with mock.patch.object(
                cpr.subprocess, "run", side_effect=subprocess.TimeoutExpired("x", 15.0)
            ), mock.patch.object(cpr.subprocess, "Popen", popen):
                proc = sup._spawn_service("autolocal_service", threading.Event())
            self.assertIsNotNone(proc)
            self.assertTrue(popen.called)

    def _run_serve(self, td: str, spawn, extra_patches=()):
        """Run serve_forever on fakes in a thread; returns (stop, thread, data_dir, calls)."""
        base = Path(td)
        rfs, data = base / "rfs", base / "data"
        (data / "local").mkdir(parents=True)
        (rfs / "tmp").mkdir(parents=True)

        def fake_broker(rootfs: Path) -> _Proc:
            (rootfs / "tmp" / "mosquitto.sock").write_text("")
            return _Proc()

        class _Http:
            def __init__(self, **_kw: object) -> None:
                pass

            def serve_forever(self, stop: threading.Event) -> None:
                stop.wait(30)

        class _Glue:
            def __init__(self, **_kw: object) -> None:
                pass

            def set_filesync_secondary(self, _enabled: bool, **_kw: object) -> None:
                pass

            def serve_forever(self, stop: threading.Event, **_kw: object) -> None:
                stop.wait(30)

        patches = [
            mock.patch.dict(os.environ, {"XH_MIOT_ROOTFS": str(rfs), "XH_DATA_DIR": str(data)}),
            mock.patch.object(cpr, "is_available", return_value=True),
            mock.patch.object(cpr.central_secondary, "resolve_did", return_value="100000001"),
            mock.patch.object(cpr, "_start_native_mips_broker", side_effect=fake_broker),
            mock.patch.object(cpr, "_start_native_syslogd", side_effect=lambda *a, **k: _Proc()),
            mock.patch.object(cpr.subprocess, "Popen", side_effect=lambda *a, **k: _Proc()),
            mock.patch.object(
                cpr.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, stdout=b"model\n"),
            ),
            mock.patch.object(cpr, "_mips_http_service", return_value=types.SimpleNamespace(MipsHttpService=_Http), create=True),
            mock.patch.object(cpr, "_mips_glue_services", return_value=types.SimpleNamespace(MipsGlueService=_Glue), create=True),
            mock.patch.object(cpr.RunlevelSupervisor, "_spawn_service", spawn),
            mock.patch.object(cpr, "_START_BACKOFF_FIRST_S", 0.01, create=True),
            *extra_patches,
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        stop = threading.Event()
        errors: list[BaseException] = []

        def target() -> None:
            try:
                cpr.serve_forever(stop)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        th = threading.Thread(target=target, daemon=True)
        th.start()
        return stop, th, data, errors

    def test_serve_forever_retries_a_failed_start(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            started = threading.Event()
            prepare_calls: list[int] = []

            class _Glue:
                def __init__(self, **_kw: object) -> None:
                    pass

                def set_filesync_secondary(self, _enabled: bool, **_kw: object) -> None:
                    pass

                def serve_forever(self, stop: threading.Event, **_kw: object) -> None:
                    started.set()
                    stop.wait(30)

            def fake_prepare(*_a: object, **_k: object) -> None:
                prepare_calls.append(1)
                if len(prepare_calls) == 1:
                    raise OSError(28, "No space left on device")

            def spawn(self_: object, name: str, _stop: threading.Event) -> _Proc:
                return _Proc()

            stop, th, _data, errors = self._run_serve(
                td,
                spawn,
                [
                    mock.patch.object(cpr, "prepare_rootfs", side_effect=fake_prepare),
                    mock.patch.object(cpr, "_mips_glue_services", return_value=types.SimpleNamespace(MipsGlueService=_Glue), create=True),
                ],
            )
            try:
                self.assertTrue(started.wait(10), "pack did not come back after a failed start")
            finally:
                stop.set()
                th.join(10)
            self.assertEqual(errors, [])
            self.assertGreaterEqual(len(prepare_calls), 2)
            self.assertFalse(th.is_alive())

    def test_a_retried_start_prepares_the_rootfs_once(self) -> None:
        # prepare_rootfs() ends by writing gw_role=secondary. Run inside the
        # retried start, it rewrote gw_role on every attempt (1, 2, 4 .. 60 s,
        # for ever while the start kept failing), over whatever another writer
        # had put there in between.
        with tempfile.TemporaryDirectory() as td:
            started = threading.Event()
            prepare_calls: list[int] = []
            http_calls: list[int] = []

            class _Http:
                def __init__(self, **_kw: object) -> None:
                    pass

                def serve_forever(self, stop: threading.Event) -> None:
                    stop.wait(30)

            class _Glue:
                def __init__(self, **_kw: object) -> None:
                    pass

                def set_filesync_secondary(self, _enabled: bool, **_kw: object) -> None:
                    pass

                def serve_forever(self, stop: threading.Event, **_kw: object) -> None:
                    started.set()
                    stop.wait(30)

            def flaky_http() -> object:
                http_calls.append(1)
                if len(http_calls) <= 2:
                    raise RuntimeError("mips http service failed to load")
                return types.SimpleNamespace(MipsHttpService=_Http)

            def spawn(self_: object, name: str, _stop: threading.Event) -> _Proc:
                return _Proc()

            stop, th, _data, errors = self._run_serve(
                td,
                spawn,
                [
                    mock.patch.object(cpr, "prepare_rootfs", side_effect=lambda *a, **k: prepare_calls.append(1)),
                    mock.patch.object(cpr, "_mips_http_service", side_effect=flaky_http, create=True),
                    mock.patch.object(cpr, "_mips_glue_services", return_value=types.SimpleNamespace(MipsGlueService=_Glue), create=True),
                ],
            )
            try:
                self.assertTrue(started.wait(10), "pack did not come back after two failed starts")
            finally:
                stop.set()
                th.join(10)
            self.assertEqual(errors, [])
            self.assertEqual(len(http_calls), 3)
            self.assertEqual(prepare_calls, [1])
            self.assertFalse(th.is_alive())

    def test_serve_forever_survives_a_loop_exception(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bound = threading.Event()
            spawned: list[str] = []
            real_read = cpr._read_bytes_nofollow
            seen_role_reads: list[int] = []

            def spawn(self_: object, name: str, _stop: threading.Event) -> _Proc:
                spawned.append(name)
                if name == "central_service":
                    bound.set()
                return _Proc()

            def flaky_read(path: Path, limit: int = 65536) -> bytes:
                if Path(path).name == "gw_role":
                    seen_role_reads.append(1)
                    if len(seen_role_reads) == 1:
                        raise RuntimeError("boom")
                return real_read(path, limit)

            stop, th, data, errors = self._run_serve(
                td,
                spawn,
                [
                    mock.patch.object(cpr, "prepare_rootfs"),
                    mock.patch.object(cpr, "_read_bytes_nofollow", side_effect=flaky_read),
                ],
            )
            try:
                pause = threading.Event()
                for _ in range(500):
                    if len(seen_role_reads) >= 3 or not th.is_alive():
                        break
                    pause.wait(0.02)
                self.assertTrue(th.is_alive(), "pack thread died on a loop exception")
                cpr._atomic_write_bytes(data / "local" / "gw_role", b"bind\n", 0o644)
                self.assertTrue(bound.wait(10), "pack stopped reacting to gw_role")
            finally:
                stop.set()
                th.join(10)
            self.assertEqual(errors, [])

    def test_glue_filesync_toggles_around_secondary_and_primary_transitions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            events: list[tuple[str, object]] = []
            unbind_ready = threading.Event()
            primary_ready = threading.Event()
            secondary_ready = threading.Event()

            class _TrackedGlue:
                def __init__(self, **_kw: object) -> None:
                    pass

                def set_filesync_secondary(self, enabled: bool, **kw: object) -> None:
                    events.append(("filesync", (enabled, kw.get("did"), kw.get("port"))))
                    if enabled:
                        secondary_ready.set()
                    else:
                        unbind_ready.set()

                def serve_forever(self, stop: threading.Event, **_kw: object) -> None:
                    stop.wait(30)

                def close(self) -> None:
                    events.append(("glue_close", None))

            def spawn(self_: object, name: str, _stop: threading.Event) -> _Proc:
                events.append(("spawn", name))
                if name == "filesync_primary":
                    primary_ready.set()
                return _Proc()

            stop, th, data, errors = self._run_serve(
                td,
                spawn,
                [
                    mock.patch.object(cpr, "prepare_rootfs"),
                    mock.patch.object(
                        cpr,
                        "_mips_glue_services",
                        return_value=types.SimpleNamespace(MipsGlueService=_TrackedGlue),
                        create=True,
                    ),
                ],
            )
            try:
                self.assertTrue(unbind_ready.wait(5))
                cpr._atomic_write_bytes(data / "local" / "gw_role", b"secondary\n", 0o644)
                self.assertTrue(secondary_ready.wait(10))
                # filesync secondary must enable after stunnel_server prepares serverpsk.txt
                idx_stunnel = events.index(("spawn", "stunnel_server"))
                idx_fs_on = events.index(("filesync", (True, "100000001", cpr.STUNNEL_PORT)))
                self.assertLess(idx_stunnel, idx_fs_on)

                cpr._atomic_write_bytes(data / "local" / "gw_role", b"primary\n", 0o644)
                self.assertTrue(primary_ready.wait(10))
                # filesync secondary must unsubscribe BEFORE filesync_primary spawns
                idx_fs_off = events.index(("filesync", (False, None, None)))
                idx_pri = events.index(("spawn", "filesync_primary"))
                self.assertLess(idx_fs_off, idx_pri)
            finally:
                stop.set()
                th.join(10)
            self.assertEqual(errors, [])
            self.assertIn(("glue_close", None), events)

    def test_glue_hdsync_toggles_before_primary_spawn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            events: list[tuple[str, object]] = []
            unbind_ready = threading.Event()
            primary_ready = threading.Event()
            secondary_ready = threading.Event()

            class _TrackedGlue:
                def __init__(self, **_kw: object) -> None:
                    pass

                def set_filesync_secondary(self, _enabled: bool, **_kw: object) -> None:
                    pass

                def set_hotdatasync_secondary(self, enabled: bool) -> None:
                    events.append(("hdsync", enabled))
                    if enabled:
                        secondary_ready.set()
                    else:
                        unbind_ready.set()

                def serve_forever(self, stop: threading.Event, **_kw: object) -> None:
                    stop.wait(30)

                def close(self) -> None:
                    pass

            class _FakeHdsync:
                hot_spec = object()

                @staticmethod
                def probe_hotdatasync_compat(_rfs: Path, _data: Path):
                    return True, _FakeHdsync.hot_spec, "test"

            def spawn(self_: object, name: str, _stop: threading.Event) -> _Proc:
                events.append(("spawn", name))
                if name == "hotdatasync_primary":
                    primary_ready.set()
                return _Proc()

            stop, th, data, errors = self._run_serve(
                td,
                spawn,
                [
                    mock.patch.object(cpr, "prepare_rootfs"),
                    mock.patch.object(cpr, "_mips_hotdatasync", return_value=_FakeHdsync, create=True),
                    mock.patch.object(
                        cpr,
                        "_mips_glue_services",
                        return_value=types.SimpleNamespace(MipsGlueService=_TrackedGlue),
                        create=True,
                    ),
                ],
            )
            try:
                self.assertTrue(unbind_ready.wait(5))
                cpr._atomic_write_bytes(data / "local" / "gw_role", b"secondary\n", 0o644)
                self.assertTrue(secondary_ready.wait(10))
                self.assertNotIn(("spawn", "hotdatasync_secondary"), events)

                cpr._atomic_write_bytes(data / "local" / "gw_role", b"primary\n", 0o644)
                self.assertTrue(primary_ready.wait(10))
                self.assertLess(events.index(("hdsync", False)), events.index(("spawn", "hotdatasync_primary")))
            finally:
                stop.set()
                th.join(10)
            self.assertEqual(errors, [])


class RestartBackoffTests(unittest.TestCase):
    """C2: a service that keeps dying is restarted with backoff, not every 2 s."""

    def test_restart_storm_is_bounded_over_ten_minutes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            sup = cpr.RunlevelSupervisor(base / "rfs", base / "data", "100000001", {"PATH": "/bin"})
            spawns: list[tuple[str, float]] = []
            clock = _Clock()

            def fake_spawn(name: str, _stop: threading.Event) -> _Proc:
                spawns.append((name, clock.now))
                return _Proc(alive=False)  # exits at once, like a missing vendor binary

            evt = threading.Event()
            with mock.patch.object(cpr.time, "monotonic", clock), mock.patch.object(
                cpr, "log"
            ), mock.patch.object(sup, "_spawn_service", side_effect=fake_spawn):
                t0 = clock.now
                sup.apply_level("bind", evt)
                for _ in range(300):  # 10 simulated minutes, one reap per 2 s
                    clock.now += 2.0
                    sup.reap_and_restart(evt)
            per = [t - t0 for n, t in spawns if n == "central_service"]
            self.assertLessEqual(len(per), 11, per)  # Exponential backoff caps restarts across 300 ticks
            gaps = [b - a for a, b in zip(per, per[1:], strict=False)]
            self.assertEqual(gaps, [2.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0])
            # Initial restart waits one base interval (2 s) after first failure
            self.assertEqual(per[1] - per[0], 2.0)

    def test_gap_doubles_to_the_cap_and_resets_after_healthy_run(self) -> None:
        gate = cpr.RestartBackoff()
        now = 0.0
        gate.started("svc", now, 1.5)
        gaps = []
        for _ in range(12):
            now += 400.0
            self.assertTrue(gate.due("svc", now))
            gaps.append(gate.restarted("svc", now))
        self.assertEqual(gaps[:8], [2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0])
        self.assertEqual(max(gaps), 300.0)
        # healthy for 10 min: back to 2 s
        gate.note_alive("svc", now + 601.0)
        self.assertEqual(gate.restarted("svc", now + 602.0), 2.0)
        # not healthy long enough: keeps doubling
        self.assertEqual(gate.restarted("svc", now + 700.0), 4.0)
        gate.forget("svc")
        self.assertEqual(gate.restarted("svc", now + 800.0), 2.0)

    def test_glue_hdsync_and_native_services_skip_chroot_spawns(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sup = cpr.RunlevelSupervisor(
                Path(td) / "rfs",
                Path(td) / "data",
                "100000001",
                {"PATH": "/bin"},
                native_services={"central_service", "hotdatasync_secondary"},
            )
            spawned: list[str] = []
            evt = threading.Event()
            with mock.patch.object(sup, "_spawn_service", side_effect=lambda name, _s: spawned.append(name) or _Proc()):
                sup.apply_level("secondary", evt)
                self.assertEqual(spawned, ["stunnel_server"])
                sup.reap_and_restart(evt)
                self.assertEqual(spawned, ["stunnel_server"])
                sup.shutdown()

    def test_service_not_due_inside_gate(self) -> None:
        gate = cpr.RestartBackoff()
        gate.restarted("svc", 100.0)
        self.assertFalse(gate.due("svc", 101.9))
        self.assertTrue(gate.due("svc", 102.0))


if __name__ == "__main__":
    unittest.main()
