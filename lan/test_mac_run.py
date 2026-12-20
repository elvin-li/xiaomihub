"""Offline tests for lan/mac_run.py.

Nothing here binds :5353, :54321, :18883, or 224.0.0.251. Spawn is a
fake; reap tests SIGTERM a `sleep` dummy in this process's pid namespace
and never the live Mac daemons.
"""
from __future__ import annotations

import importlib.util
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location(
        "mac_run_under_test", REPO / "lan" / "mac_run.py"
    )
    mod = importlib.util.module_from_spec(spec)
    # dataclass on 3.14 looks the class up in sys.modules; without this
    # the frozen ChildSpec decorator raises during exec_module.
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _hub_text(**gates) -> str:
    keys = {
        "lan_plane.enabled": "true",
        "lan_plane.miio_udp_54321": "false",
        "lan_plane.mdns_miot_central": "false",
        "lan_plane.miwifi_discovery": "false",
        "lan_plane.allow_secondary": "false",
        "lan_plane.allow_primary": "false",
        "lan_plane.mosquitto_18883": "false",
        "lan_plane.cab_meshd_join": "false",
        "lan_plane.ble_mesh": "false",
        "lan_plane.cloud_ot": "false",
        "production.host": "192.168.1.202",
        "production.lan_mac": "02:00:00:00:02:02",
        "local.host": "192.168.1.206",
    }
    for name, value in gates.items():
        keys[f"lan_plane.{name}"] = value
    sections: dict[str, dict[str, str]] = {}
    for dotted, value in keys.items():
        sec, _, key = dotted.partition(".")
        sections.setdefault(sec, {})[key] = value
    lines = []
    for sec, vals in sections.items():
        lines.append(f"{sec}:")
        for key, value in vals.items():
            lines.append(f"  {key}: {value}")
    return "\n".join(lines) + "\n"


class FakeProc:
    def __init__(self, pid: int = 4242, *, exit_code=None, stdout=None):
        self.pid = pid
        self._code = exit_code
        self.stdout = stdout
        self.signals: list[int] = []

    def poll(self):
        return self._code

    def send_signal(self, sig):
        self.signals.append(sig)
        self._code = 0

    def kill(self):
        self.signals.append(9)
        self._code = -9

    def wait(self, timeout=None):
        return self._code if self._code is not None else 0


class MacRunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "data" / "local").mkdir(parents=True)
        (self.root / "data" / "log").mkdir(parents=True)
        self.hub = self.root / "hub.yaml"
        self.hub.write_text(_hub_text(), encoding="utf-8")
        self.mod = _load()
        import hubconf

        self._orig_hub = hubconf.HUB
        hubconf.HUB = self.hub
        hubconf.invalidate_cache()
        self.addCleanup(self._restore_hub)
        self.env = patch.dict(
            os.environ,
            {
                "XIAOMIHUB_ROOT": str(self.root),
                "XH_MAC_PIDFILE": str(self.root / "data" / "local" / "xh-mac.pid"),
                "XH_OFFLINE": "",
                "XH_MESH_OFFLINE": "",
                "XH_TBUS_BIND": "",
                "XH_CAP_LAN_MAC": "",
                "MDNS_PROFILE_ROLE": "",
                "MDNS_INSTANCE": "",
                "XH_MDNS_OBSERVER_ONLY": "",
            },
            clear=False,
        )
        self.env.start()
        self.addCleanup(self.env.stop)

    def _restore_hub(self):
        import hubconf

        hubconf.HUB = self._orig_hub
        hubconf.invalidate_cache()

    def _gates(self, **flags):
        self.hub.write_text(_hub_text(**flags), encoding="utf-8")
        import hubconf

        hubconf.invalidate_cache()

    def _wanted_names(self, mode: str) -> list[str]:
        return [
            spec.name
            for spec in self.mod.children_for(mode)
            if self.mod.wanted(spec, mode)
        ]

    def test_child_table_honours_each_gate(self):
        # enabled, every per-feature key off: central-pass starts (mosquitto_18883
        # is the skip-if, same as mesh-up.sh) and prod-splice has no gate.
        self.assertEqual(
            self._wanted_names("all"), ["central-pass", "prod-splice"]
        )

        self._gates(cab_meshd_join="true")
        self.assertIn("meshctl", self._wanted_names("all"))
        self.assertNotIn("mdns-advertise", self._wanted_names("all"))

        self._gates(mdns_miot_central="true")
        self.assertIn("mdns-advertise", self._wanted_names("all"))
        self.assertNotIn("meshctl", self._wanted_names("all"))

        self._gates(miio_udp_54321="true")
        self.assertIn("miio-pass", self._wanted_names("all"))

        self._gates(allow_secondary="true")
        self.assertIn("observer", self._wanted_names("all"))

        self._gates(mosquitto_18883="true")
        names = self._wanted_names("all")
        self.assertNotIn("central-pass", names)
        self.assertIn("prod-splice", names)

    def test_observe_starts_only_observer(self):
        self._gates(allow_secondary="true", mdns_miot_central="true",
                    cab_meshd_join="true", miio_udp_54321="true")
        self.assertEqual(self._wanted_names("observe"), ["observer"])
        self.assertNotIn("mdns-advertise", self._wanted_names("observe"))
        self.assertNotIn("meshctl", self._wanted_names("observe"))
        self.assertNotIn("prod-splice", self._wanted_names("observe"))
        self._gates(allow_secondary="false")
        self.assertEqual(self._wanted_names("observe"), [])

    def test_observe_table_does_not_include_advertiser(self):
        names = [s.name for s in self.mod.children_for("observe")]
        self.assertEqual(names, ["observer"])

    def test_mdns_advertise_does_not_export_a_profile_role(self):
        """mesh-up.sh exported primary here; the 备 shape comes from hub.yaml.

        profile_prefix() only lets this env demote, so the old export was
        already inert — but it would promote again the moment allow_primary
        opens, which is the competing 主 the App refuses.
        """
        spec = next(s for s in self.mod.CHILDREN if s.name == "mdns-advertise")
        self.assertNotIn(
            "MDNS_PROFILE_ROLE", [key for key, _value in spec.extra_env]
        )
        env = self.mod._child_env(spec, self.root)
        self.assertEqual(env.get("MDNS_PROFILE_ROLE", ""), "")
        self.assertNotIn("MDNS_INSTANCE", spec.extra_env)
        self.assertNotIn("xiaomi-gateway-hub1-0001", env.get("MDNS_INSTANCE", ""))

    def test_observer_env_forces_observer_only(self):
        spec = next(s for s in self.mod.CHILDREN if s.name == "observer")
        env = self.mod._child_env(spec, self.root)
        self.assertEqual(env["XH_MDNS_OBSERVER_ONLY"], "1")
        self.assertTrue(env["XH_PRODUCTION_SEEN_FILE"].endswith("production-central.seen"))

    def test_meshctl_argv_is_no_join(self):
        spec = next(s for s in self.mod.CHILDREN if s.name == "meshctl")
        self.assertEqual(spec.argv, ("up", "--no-join"))
        argv = self.mod._argv(spec, "python3")
        self.assertEqual(argv[-2:], ["up", "--no-join"])
        env = self.mod._child_env(spec, self.root)
        self.assertEqual(env["XH_TBUS_BIND"], "0.0.0.0")
        self.assertEqual(env["XH_CAP_LAN_MAC"], "02:00:00:00:02:02")

    def test_single_instance_refuses_live_pidfile(self):
        path = self.root / "data" / "local" / "xh-mac.pid"
        self.assertEqual(
            self.mod.mdns_advertise.claim_pidfile(
                path, role="xh-mac", what="a second python -m lan.mac_run"
            ),
            "",
        )
        self.addCleanup(self.mod.mdns_advertise._release_role)
        why = self.mod.mdns_advertise.claim_pidfile(
            path, role="xh-mac", what="a second python -m lan.mac_run"
        )
        self.assertTrue(why)
        self.assertIn("already running", why)

    def test_legacy_pidfile_reaping_verifies_identity_before_sigterm(self):
        # 1) Bare-PID file pointing at unrelated `sleep 60` must NOT be signalled.
        dummy = subprocess.Popen(["sleep", "60"])
        self.addCleanup(dummy.kill)
        pf = self.root / "data" / "local" / "mdns-advertise.pid"
        pf.write_text(f"{dummy.pid}\n", encoding="ascii")
        lease = pf.with_name(pf.name + ".lease")
        lease.write_text(f"{int(time.time())} {dummy.pid}\n", encoding="ascii")
        seen: list[str] = []
        pids = self.mod.reap_legacy(self.root, log_fn=seen.append)
        self.assertEqual(pids, [])
        self.assertIsNone(dummy.poll(), "unrelated process must not be killed")
        self.assertFalse(pf.exists())
        self.assertFalse(lease.exists())

        # 2) Validated start-time + module + repo-root pidfile IS signalled.
        tagged = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", "mdns_advertise", str(self.root)])
        self.addCleanup(tagged.kill)
        start_tok = self.mod.mdns_advertise._proc_start_token(tagged.pid)
        self.assertTrue(start_tok)
        pf.write_text(f"{tagged.pid} {start_tok} deadbeef01020304\n", encoding="ascii")
        pids2 = self.mod.reap_legacy(self.root, log_fn=seen.append)
        self.assertIn(tagged.pid, pids2)
        tagged.wait(timeout=2.0)
        self.assertIsNotNone(tagged.poll())

    def test_supervise_stops_running_child_when_gate_closes_and_restarts_on_reopen(self):
        spec = next(s for s in self.mod.CHILDREN if s.name == "miio-pass")
        lines: list[str] = []
        state = self.mod.ChildState(spec, lines.append)
        spawned: list[FakeProc] = []
        gate = {"open": True}
        ticks = [0]
        stop = threading.Event()

        def spawn(_spec):
            p = FakeProc(pid=200 + len(spawned), exit_code=None)
            spawned.append(p)
            return p

        def fake_wait(_t=None):
            ticks[0] += 1
            if ticks[0] == 1:
                gate["open"] = False
            elif ticks[0] == 2:
                gate["open"] = True
            elif ticks[0] >= 4:
                stop.set()
            return stop.is_set()

        orig_wait = stop.wait
        stop.wait = fake_wait  # type: ignore[method-assign]
        try:
            self.mod._supervise(
                [state],
                self.mod.MODE_ALL,
                stop,
                self.root,
                poll=0.0,
                spawn=spawn,
                gate_open=lambda _name: gate["open"],
            )
        finally:
            stop.wait = orig_wait  # type: ignore[method-assign]
        self.assertEqual(len(spawned), 2)
        self.assertIn(self.mod.signal.SIGTERM, spawned[0].signals)

    def test_observe_reap_set_is_observer_only(self):
        self.assertEqual(self.mod.OBSERVE_REAP, ("mdns-observer.pid",))
        self.assertIn("prod-splice.pid", self.mod.LEGACY_PIDFILES)
        self.assertIn("mdns-advertise.pid", self.mod.LEGACY_PIDFILES)

    def test_child_restart_with_backoff(self):
        spec = next(s for s in self.mod.CHILDREN if s.name == "prod-splice")
        lines: list[str] = []
        state = self.mod.ChildState(spec, lines.append)
        spawned = []
        now = [1000.0]
        ticks = [0]
        stop = threading.Event()

        def spawn(_spec):
            proc = FakeProc(pid=100 + len(spawned), exit_code=1)
            spawned.append(proc)
            return proc

        orig_start = self.mod.BACKOFF_START_S
        orig_cap = self.mod.BACKOFF_CAP_S
        orig_reset = self.mod.BACKOFF_RESET_AFTER_S
        self.mod.BACKOFF_START_S = 1.0
        self.mod.BACKOFF_CAP_S = 4.0
        self.mod.BACKOFF_RESET_AFTER_S = 100.0
        self.addCleanup(lambda: setattr(self.mod, "BACKOFF_START_S", orig_start))
        self.addCleanup(lambda: setattr(self.mod, "BACKOFF_CAP_S", orig_cap))
        self.addCleanup(lambda: setattr(self.mod, "BACKOFF_RESET_AFTER_S", orig_reset))

        def time_fn():
            ticks[0] += 1
            if ticks[0] > 50:
                stop.set()
            if len(spawned) == 1 and state.proc is None:
                now[0] = max(now[0], state.next_start)
            if len(spawned) >= 2:
                stop.set()
            return now[0]

        rc = self.mod._supervise(
            [state],
            "all",
            stop,
            self.root,
            poll=0.0,
            spawn=spawn,
            time_fn=time_fn,
        )
        self.assertEqual(rc, 0)
        self.assertGreaterEqual(len(spawned), 2)
        self.assertGreater(state.backoff, 1.0)
        self.assertTrue(any("exited" in line for line in lines))

    def test_rate_limited_child_log(self):
        spec = next(s for s in self.mod.CHILDREN if s.name == "mdns-advertise")
        seen: list[str] = []
        clock = [0.0]
        limiter = self.mod.RateLimitedLog(
            seen.append, window=60.0, burst=3, time_fn=lambda: clock[0]
        )
        state = self.mod.ChildState(spec, limiter)
        state.limiter = limiter
        for _i in range(200):
            state.limiter("bind failed: Address already in use")
        self.assertEqual(len([s for s in seen if "bind failed" in s]), 3)
        clock[0] += 61.0
        state.limiter("bind failed: Address already in use")
        self.assertTrue(any("suppressed" in s for s in seen))
        self.assertLess(len(seen), 10)

    def test_status_not_running(self):
        text = self.mod.status_text(self.root)
        self.assertIn("not running", text)
        self.assertIn("xh-mac.log", text)

    def test_run_refuses_second_instance(self):
        dummy = subprocess.Popen(["sleep", "60"])
        self.addCleanup(dummy.kill)
        path = self.root / "data" / "local" / "xh-mac.pid"
        path.write_text(f"{dummy.pid}\n", encoding="ascii")
        rc = self.mod.run("observe")
        self.assertEqual(rc, 1)
        dummy.send_signal(signal.SIGTERM)
        dummy.wait(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
