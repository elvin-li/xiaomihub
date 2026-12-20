"""Offline unit tests for lib/ble_config.py (BLE + Mesh 2.0 runtime store)."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "lib") not in sys.path:
    sys.path.insert(0, str(ROOT / "lib"))

import ble_config  # noqa: E402


class BleConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg_path = Path(self.tmp.name) / "ble-gateway.json"
        self.env_patch = mock.patch.dict(
            os.environ,
            {"XH_BLE_CONFIG_PATH": str(self.cfg_path)},
            clear=False,
        )
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()
        self.tmp.cleanup()

    def test_defaults_standard_ble_on_and_mesh2_off(self):
        with mock.patch.object(ble_config.lanplane, "open_gate", return_value=False):
            cfg = ble_config.load_config()
        self.assertTrue(cfg["enabled"])
        self.assertFalse(cfg["mesh_enabled"])
        self.assertFalse(cfg["mesh_prov_enabled"])
        self.assertEqual(cfg["rssi_min"], ble_config.DEFAULT_RSSI_MIN)
        self.assertEqual(cfg["keepalive_s"], ble_config.DEFAULT_KEEPALIVE_S)
        self.assertEqual(cfg["offline_s"], ble_config.DEFAULT_OFFLINE_S)
        self.assertEqual(cfg["mesh_proxy_rssi_min"], ble_config.DEFAULT_MESH_PROXY_RSSI_MIN)
        self.assertEqual(cfg["mesh_proxy_filter"], "")
        self.assertEqual(cfg["mesh_reconnect_s"], ble_config.DEFAULT_MESH_RECONNECT_S)
        self.assertEqual(cfg["source"], "default")

    def test_save_and_reload_roundtrip_and_partial_merge(self):
        with mock.patch.object(ble_config.lanplane, "open_gate", return_value=False):
            saved = ble_config.save_config(
                {
                    "mesh_enabled": True,
                    "rssi_min": -88,
                    "mesh_proxy_filter": "yeelink-lamp\n",
                    "unknown_extra_field": "ignored",
                }
            )
            self.assertTrue(saved["enabled"])
            self.assertTrue(saved["mesh_enabled"])
            self.assertEqual(saved["rssi_min"], -88)
            self.assertEqual(saved["mesh_proxy_filter"], "yeelink-lamp")
            self.assertEqual(saved["source"], "file")
            self.assertNotIn("unknown_extra_field", saved)

            raw = json.loads(self.cfg_path.read_text(encoding="utf-8"))
            self.assertNotIn("unknown_extra_field", raw)

            # Partial update preserves mesh_enabled & rssi_min
            saved2 = ble_config.save_config({"enabled": False})
            self.assertFalse(saved2["enabled"])
            self.assertTrue(saved2["mesh_enabled"])
            self.assertEqual(saved2["rssi_min"], -88)

    def test_validation_rejects_invalid_types_and_bounds(self):
        bad_cases = [
            {"enabled": "maybe"},
            {"mesh_enabled": 2},
            {"mesh_prov_enabled": "nope"},
            {"rssi_min": True},
            {"rssi_min": -10},
            {"rssi_min": -150},
            {"keepalive_s": 5},
            {"keepalive_s": 900},
            {"offline_s": 100},
            {"keepalive_s": 400, "offline_s": 350},
            {"mesh_proxy_rssi_min": -20},
            {"mesh_reconnect_s": 3},
            {"mesh_proxy_filter": "x" * 65},
            {"mesh_proxy_filter": 123},
        ]
        for body in bad_cases:
            with self.subTest(body=body):
                with self.assertRaises(ValueError):
                    ble_config.validate_config(body)

    def test_refuses_symlink_config_target(self):
        real = Path(self.tmp.name) / "real.json"
        real.write_text("{}\n", encoding="utf-8")
        self.cfg_path.symlink_to(real)
        with self.assertRaises(OSError):
            ble_config.save_config({"mesh_enabled": True})

    def test_status_roundtrip_sanitizes_control_chars(self):
        ble_config.write_gateway_status(
            running=True,
            connected=True,
            authed_count=6,
            events_sent=12,
            keepalives_sent=24,
            frames_rx=50,
            last_event_ts=1700000100,
            mesh_active=True,
            mesh_keys_ready=True,
            mesh_proxy_connected=True,
            mesh_proxy_count=3,
            mesh_proxy_rssi=-68,
            mesh_dev_count=4,
            mesh_cmds_sent=9,
            mesh_unprov_count=2,
            mesh_prov_active=True,
            mesh_prov_count=1,
            mesh_prov_stage="wait_dev_cert",
            mesh_prov_error="hint\x00\n1",
            mesh_rx_pdus=7,
            mesh_tx_pdus=2,
            mesh_events_sent=4,
            mesh_error="ok\x00\nline",
        )
        ble_config.write_scanner_status(
            scanning=True,
            bleak_available=True,
            frames_tx=48,
            error="warn\r\nerr",
            proxy_connected=True,
            proxy_count=3,
            proxy_rssi=-68,
        )
        st = ble_config.read_status()
        self.assertTrue(st["running"])
        self.assertEqual(st["authed_count"], 6)
        self.assertTrue(st["mesh_active"])
        self.assertTrue(st["mesh_proxy_connected"])
        self.assertEqual(st["mesh_proxy_rssi"], -68)
        self.assertEqual(st["mesh_dev_count"], 4)
        self.assertEqual(st["mesh_cmds_sent"], 9)
        self.assertEqual(st["mesh_unprov_count"], 2)
        self.assertTrue(st["mesh_prov_active"])
        self.assertEqual(st["mesh_prov_count"], 1)
        self.assertEqual(st["mesh_prov_stage"], "wait_dev_cert")
        self.assertEqual(st["mesh_prov_error"], "hint1")
        self.assertEqual(st["mesh_error"], "okline")
        self.assertEqual(st["scanner_error"], "warnerr")

        # When Mesh is inactive, mesh control/prov counters read zero, while passive unprov count stays readable
        ble_config.write_gateway_status(
            running=True,
            connected=True,
            authed_count=6,
            events_sent=12,
            keepalives_sent=24,
            frames_rx=50,
            last_event_ts=1700000100,
            mesh_active=False,
            mesh_dev_count=4,
            mesh_cmds_sent=9,
            mesh_unprov_count=2,
            mesh_prov_active=True,
            mesh_prov_count=1,
        )
        st_off = ble_config.read_status()
        self.assertFalse(st_off["mesh_active"])
        self.assertEqual(st_off["mesh_dev_count"], 0)
        self.assertEqual(st_off["mesh_cmds_sent"], 0)
        self.assertFalse(st_off["mesh_prov_active"])
        self.assertEqual(st_off["mesh_prov_count"], 0)
        self.assertEqual(st_off["mesh_unprov_count"], 2)

    def test_status_writes_skip_fsync_and_deduplicate_unchanged_payloads(self):
        with mock.patch.object(ble_config.os, "fsync") as m_fsync, mock.patch.object(
            ble_config.os, "replace", wraps=ble_config.os.replace
        ) as m_replace:
            ble_config.write_scanner_status(scanning=True, bleak_available=True, frames_tx=10)
            ble_config.write_scanner_status(scanning=True, bleak_available=True, frames_tx=10)
            self.assertEqual(m_fsync.call_count, 0)
            self.assertEqual(m_replace.call_count, 1)

            ble_config.write_scanner_status(scanning=True, bleak_available=True, frames_tx=11)
            self.assertEqual(m_fsync.call_count, 0)
            self.assertEqual(m_replace.call_count, 2)

    def test_load_config_stat_cache_avoids_repeated_reads(self):
        with mock.patch.object(ble_config.lanplane, "open_gate", return_value=False):
            ble_config.save_config({"rssi_min": -81})
            with mock.patch.object(
                ble_config, "_read_json_capped", wraps=ble_config._read_json_capped
            ) as m_read:
                c1 = ble_config.load_config()
                c2 = ble_config.load_config()
                self.assertEqual(c1["rssi_min"], -81)
                self.assertEqual(c2["rssi_min"], -81)
                self.assertLessEqual(m_read.call_count, 1)

    def test_gateway_mode_and_esphome_psk_masking(self):
        import base64

        psk = base64.b64encode(b"\x11" * 32).decode("ascii")
        with mock.patch.object(ble_config.lanplane, "open_gate", return_value=False):
            saved = ble_config.save_config(
                {
                    "gateway_mode": "central_slave",
                    "local_ble_enabled": False,
                    "esphome_enabled": True,
                    "esphome_proxies_text": f"# comment\n10.0.0.51:6053,{psk},客厅探头\n10.0.0.52\n",
                }
            )
            self.assertEqual(saved["gateway_mode"], "central_slave")
            self.assertFalse(saved["local_ble_enabled"])
            self.assertEqual(len(saved["esphome_proxies"]), 2)
            self.assertEqual(saved["esphome_proxies"][0]["noise_psk"], psk)

            # public_payload masks noise_psk and never leaks raw PSK
            pub = ble_config.public_payload()
            self.assertNotIn(psk, json.dumps(pub))
            self.assertEqual(pub["esphome_proxies"][0]["has_psk"], True)
            self.assertNotIn("noise_psk", pub["esphome_proxies"][0])
            self.assertIn("10.0.0.51,***,客厅探头", pub["esphome_proxies_text"])

            # Editing name with "***" preserves existing PSK
            saved2 = ble_config.save_config(
                {"esphome_proxies_text": "10.0.0.51:6053,***,主卧探头"}
            )
            self.assertEqual(saved2["esphome_proxies"][0]["noise_psk"], psk)
            self.assertEqual(saved2["esphome_proxies"][0]["name"], "主卧探头")

            for bad in (
                {"gateway_mode": "invalid_mode"},
                {"esphome_proxies_text": "10.0.0.51,not_base64"},
                {"esphome_proxies_text": "0.0.0.0:6053"},
                {"esphome_proxies_text": "10.0.0.51:99999"},
            ):
                with self.assertRaises(ValueError):
                    ble_config.validate_config(bad)

            mode_stat = os.stat(self.cfg_path).st_mode & 0o777
            self.assertEqual(mode_stat, 0o600)

    def test_ipv6_bracketed_proxy_parsing_and_change_listener(self):
        import base64

        psk = base64.b64encode(b"\x22" * 32).decode("ascii")
        events: list[str] = []

        def _on_change() -> None:
            events.append("changed")

        ble_config.add_change_listener(_on_change)
        try:
            with mock.patch.object(ble_config.lanplane, "open_gate", return_value=False):
                saved = ble_config.save_config(
                    {
                        "esphome_proxies_text": f"[::1]:6054,{psk},IPv6Proxy\n[fe80::1]\n",
                    }
                )
                self.assertEqual(events, ["changed"])
                self.assertEqual(saved["esphome_proxies"][0]["host"], "::1")
                self.assertEqual(saved["esphome_proxies"][0]["port"], 6054)
                self.assertEqual(saved["esphome_proxies"][1]["host"], "fe80::1")
                self.assertEqual(saved["esphome_proxies"][1]["port"], 6053)
                pub = ble_config.public_payload()
                self.assertIn("[::1]:6054,***,IPv6Proxy", pub["esphome_proxies_text"])
                self.assertIn("[fe80::1]", pub["esphome_proxies_text"])
                # Unchanged save is a no-op and does not fire listener again
                ble_config.save_config(
                    {"esphome_proxies_text": f"[::1]:6054,{psk},IPv6Proxy\n[fe80::1]\n"}
                )
                self.assertEqual(events, ["changed"])
        finally:
            ble_config.remove_change_listener(_on_change)

    def test_hub_yaml_ble_gateway_gate_disables_default_enabled(self):
        with tempfile.TemporaryDirectory() as td:
            hub = Path(td) / "hub.yaml"
            hub.write_text("lan_plane:\n  enabled: true\n  ble_gateway: false\n  ble_mesh: false\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"XIAOMIHUB_CONFIG": str(hub)}, clear=False):
                ble_config.hubconf.invalidate_cache()
                try:
                    cfg = ble_config.load_config()
                    self.assertFalse(cfg["enabled"])
                    self.assertFalse(cfg["mesh_enabled"])
                    self.assertEqual(cfg["source"], "hub.yaml")
                finally:
                    ble_config.hubconf.invalidate_cache()

    def test_atomic_write_json_concurrent_sync_false_keeps_last_bytes_consistent(self):
        target = Path(self.tmp.name) / "concurrent-status.json"
        errs: list[Exception] = []

        def _writer(wid: int) -> None:
            try:
                for step in range(25):
                    ble_config._atomic_write_json(target, {"wid": wid, "step": step}, sync=False)
            except Exception as exc:
                errs.append(exc)

        threads = [threading.Thread(target=_writer, args=(i,)) for i in range(4)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=5.0)
        self.assertEqual(errs, [])
        on_disk = target.read_bytes()
        with ble_config._CACHE_LOCK:
            cached = ble_config._LAST_STATUS_BYTES.get(str(target))
        self.assertIsNotNone(cached)
        self.assertEqual(cached[1], on_disk)


if __name__ == "__main__":
    unittest.main()
