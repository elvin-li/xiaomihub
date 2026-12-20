"""Offline unit tests for scripts/docker_config.py (HAOS & generic Docker config)."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "scripts", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import docker_config  # noqa: E402
import hubconf  # noqa: E402


class DockerConfigTests(unittest.TestCase):
    def test_haos_options_json_generates_safe_hub_yaml(self):
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            data.mkdir()
            (data / "options.json").write_text(
                json.dumps(
                    {
                        "lan_ip": "192.0.2.88",
                        "production_host": "192.0.2.1",
                        "production_did": "123456789",
                        "miwifi_hostname": "MiWiFi-RD08-ABCD",
                        "geek_ui_port": 8086,
                        "luci_port": 18088,
                        "mqtt_lan_port": 18883,
                        "enable_secondary": True,
                        "enable_mesh_re": False,
                        "enable_cloud_ot": True,
                    }
                ),
                encoding="utf-8",
            )
            docker_config.ensure_runtime_config(data, env={})
            hub = data / "hub.yaml"
            self.assertTrue(hub.is_file())
            parsed = hubconf._parse(hub.read_text(encoding="utf-8"))
            self.assertEqual(parsed["local"]["host"], "192.0.2.88")
            self.assertEqual(parsed["local"]["geek_ui_port"], "8086")
            self.assertEqual(parsed["production"]["host"], "192.0.2.1")
            self.assertEqual(parsed["production"]["did"], "123456789")
            self.assertEqual(parsed["lan_plane"]["miwifi_hostname"], "MiWiFi-RD08-ABCD")
            self.assertEqual(parsed["lan_plane"]["cloud_ot"], "true")
            # Competing gates stay closed unconditionally
            self.assertEqual(parsed["lan_plane"]["allow_primary"], "false")
            self.assertEqual(parsed["lan_plane"]["allow_production_identity"], "false")
            self.assertEqual(parsed["lan_plane"]["mosquitto_18883"], "false")

    def test_refuses_xiaoqiang_hostname_and_bad_ip(self):
        cfg = docker_config.build_config_dict(
            options={"lan_ip": "224.0.0.1", "miwifi_hostname": "XiaoQiang"},
            env={},
            detected_ip="192.0.2.55",
        )
        self.assertEqual(cfg["lan_ip"], "192.0.2.55")
        self.assertEqual(cfg["miwifi_hostname"], "MiWiFi-RD08-0000")

    def test_preserves_hand_edited_hub_yaml_in_generic_docker_mode(self):
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            data.mkdir()
            custom = "local:\n  host: 192.0.2.99\n"
            (data / "hub.yaml").write_text(custom, encoding="utf-8")
            docker_config.ensure_runtime_config(data, env={"XH_LAN_IP": "192.0.2.10"})
            self.assertEqual((data / "hub.yaml").read_text(encoding="utf-8"), custom)

            # XH_REGEN_CONFIG=1 forces regeneration
            docker_config.ensure_runtime_config(
                data, env={"XH_LAN_IP": "192.0.2.10", "XH_REGEN_CONFIG": "1"}
            )
            self.assertIn("192.0.2.10", (data / "hub.yaml").read_text(encoding="utf-8"))

    def test_sync_share_assets_imports_optional_files(self):
        with tempfile.TemporaryDirectory() as td:
            share = Path(td) / "share"
            data = Path(td) / "data"
            share.mkdir()
            (share / "miio_client").write_bytes(b"#!/bin/sh\n")
            (share / "armv7_image.tar").write_bytes(b"tar-stub")
            docker_config.sync_share_assets(share, data)
            self.assertTrue((data / "tools" / "miio" / "miio_client").is_file())
            self.assertTrue((data / "image" / "armv7_image.tar").is_file())

    def test_hubconf_respects_xiaomihub_config_env(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "custom.yaml"
            cfg.write_text("local:\n  host: 192.0.2.77\n", encoding="utf-8")
            old = os.environ.get("XIAOMIHUB_CONFIG")
            try:
                os.environ["XIAOMIHUB_CONFIG"] = str(cfg)
                hubconf.invalidate_cache()
                self.assertEqual(hubconf.get("local.host"), "192.0.2.77")
            finally:
                if old is None:
                    os.environ.pop("XIAOMIHUB_CONFIG", None)
                else:
                    os.environ["XIAOMIHUB_CONFIG"] = old
                hubconf.invalidate_cache()

    def test_help_and_bad_arg(self):
        self.assertEqual(docker_config.main(["--help"]), 0)
        self.assertEqual(docker_config.main(["--bogus"]), 2)

    def test_sync_share_assets_refuses_dangling_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            share = Path(td) / "share"
            data = Path(td) / "data"
            share.mkdir()
            (share / "miio_client").write_bytes(b"#!/bin/sh\n")
            (share / "armv7_image.tar").write_bytes(b"tar-stub")
            dst_miio = data / "tools" / "miio" / "miio_client"
            dst_img = data / "image" / "armv7_image.tar"
            dst_miio.parent.mkdir(parents=True, exist_ok=True)
            dst_img.parent.mkdir(parents=True, exist_ok=True)
            target_secret = Path(td) / "outside_target"
            os.symlink(target_secret, dst_miio)
            os.symlink(target_secret, dst_img)
            docker_config.sync_share_assets(share, data)
            self.assertTrue(dst_miio.is_symlink())
            self.assertTrue(dst_img.is_symlink())
            self.assertFalse(target_secret.exists())

    def test_main_gates_cloud_ot_on_lan_plane_enabled(self):
        import io
        from contextlib import redirect_stdout

        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            share = Path(td) / "share"
            data.mkdir()
            (data / "hub.yaml").write_text(
                "local:\n  host: 192.0.2.50\n"
                "production:\n  host: 192.0.2.1\n"
                "lan_plane:\n  enabled: false\n  cloud_ot: true\n",
                encoding="utf-8",
            )
            old_env = {k: os.environ.get(k) for k in ("XH_DATA_DIR", "XH_SHARE_DIR", "XIAOMIHUB_CONFIG")}
            buf = io.StringIO()
            try:
                os.environ["XH_DATA_DIR"] = str(data)
                os.environ["XH_SHARE_DIR"] = str(share)
                os.environ["XIAOMIHUB_CONFIG"] = str(data / "hub.yaml")
                with redirect_stdout(buf):
                    rc = docker_config.main([])
                self.assertEqual(rc, 0)
            finally:
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
                hubconf.invalidate_cache()
            self.assertIn("CLOUD_OT=0\n", buf.getvalue())

    def test_detect_lan_ip_skips_virtual_and_cgnat_prefers_real_lan(self):
        with tempfile.TemporaryDirectory() as td:
            route = Path(td) / "route"
            route.write_text(
                "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
                "tailscale0\t00000000\t00000000\t0003\t0\t0\t5\t00000000\t0\t0\t0\n"
                "wg0\t00000000\t00000000\t0003\t0\t0\t10\t00000000\t0\t0\t0\n"
                "tun0\t00000000\t00000000\t0003\t0\t0\t20\t00000000\t0\t0\t0\n"
                "docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
                "br-1234\t000112AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
                "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
                encoding="utf-8",
            )
            ips = {
                "lo": "127.0.0.1",
                "tailscale0": "100.88.12.34",
                "wg0": "10.66.66.2",
                "tun0": "10.8.0.6",
                "docker0": "172.17.0.1",
                "br-1234": "172.18.0.1",
                "veth99a": "169.254.1.2",
                "eth1": "100.64.0.9",
                "eth0": "192.168.1.88",
            }
            self.assertEqual(docker_config.detect_lan_ip(route_path=route, iface_ips=ips), "192.168.1.88")

    def test_enable_ble_gateway_controls_both_ble_and_ble_mesh(self):
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            data.mkdir()
            (data / "options.json").write_text(
                json.dumps({"enable_ble_gateway": False}),
                encoding="utf-8",
            )
            docker_config.ensure_runtime_config(data, env={})
            parsed = hubconf._parse((data / "hub.yaml").read_text(encoding="utf-8"))
            self.assertEqual(parsed["lan_plane"]["ble_gateway"], "false")
            self.assertEqual(parsed["lan_plane"]["ble_mesh"], "false")

            (data / "options.json").write_text(
                json.dumps({"enable_ble_gateway": True}),
                encoding="utf-8",
            )
            docker_config.ensure_runtime_config(data, env={})
            parsed_on = hubconf._parse((data / "hub.yaml").read_text(encoding="utf-8"))
            self.assertEqual(parsed_on["lan_plane"]["ble_gateway"], "true")
            self.assertEqual(parsed_on["lan_plane"]["ble_mesh"], "true")

    def test_invalid_options_json_fails_fast_instead_of_keeping_stale_hub_yaml(self):
        for payload in ("{not json", "[]", json.dumps({"enable_ble_gateway": "yes"}), json.dumps({"luci_port": True})):
            with self.subTest(payload=payload):
                with tempfile.TemporaryDirectory() as td:
                    data = Path(td) / "data"
                    data.mkdir()
                    (data / "hub.yaml").write_text("local:\n  host: 192.0.2.99\n", encoding="utf-8")
                    (data / "options.json").write_text(payload, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        docker_config.ensure_runtime_config(data, env={})

    def test_detect_lan_ip_prefers_lower_metric_default_route_nic(self):
        with tempfile.TemporaryDirectory() as td:
            route = Path(td) / "route"
            route.write_text(
                "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
                "eth0\t00000000\t0101A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0\n"
                "enp3s0\t00000000\t0102A8C0\t0003\t0\t0\t50\t00000000\t0\t0\t0\n",
                encoding="utf-8",
            )
            ips = {"eth0": "192.168.1.50", "enp3s0": "192.168.2.50"}
            self.assertEqual(docker_config.detect_lan_ip(route_path=route, iface_ips=ips), "192.168.2.50")


if __name__ == "__main__":
    unittest.main()
