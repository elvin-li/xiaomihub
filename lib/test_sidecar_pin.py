"""Offline guard: compose, hub.yaml and platform.conf name the same sidecar.

LAN identity lives in three files that nothing rewrites from the other two.
A drifted SIDECAR_LAN_IP, mqtt port, priority or python image used to be
invisible until 206 advertised the wrong address or vendor central_service
picked a different webcfg port than local.geek_ui_port.

Reads the three files as text (plus hubconf.get for hub.yaml scalars). Never
invokes docker, never writes hub.yaml.
"""
from __future__ import annotations

import unittest
from pathlib import Path

import hubconf

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "docker-compose.yml"
PLATFORM = ROOT / "platform.conf"

LAN_IP = "192.168.1.206"
CAP_IP = "192.168.1.202"
PRIORITY = "160.0.0"
GEEK_UI_PORT = "18086"
MQTT_PORT = "18883"
MIPS_PORT = "8884"
PYTHON_IMAGE = "ghcr.io/music-assistant/server:latest"
MODEL = "xiaomi.router.rd08"


def _platform() -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in PLATFORM.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or "=" not in line:
            continue
        key, _, value = line.partition("=")
        out[key.strip()] = value.strip()
    return out


class SidecarPinTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose = COMPOSE.read_text(encoding="utf-8")
        cls.plat = _platform()

    def test_lan_ip_is_206_in_all_three(self):
        self.assertEqual(hubconf.get("local.host"), LAN_IP)
        self.assertEqual(hubconf.get("local.mac_host"), LAN_IP)
        self.assertEqual(self.plat["ro.sys.lanip"], LAN_IP)
        self.assertIn(f'SIDECAR_LAN_IP: "{LAN_IP}"', self.compose)
        self.assertEqual(self.compose.count(f'SIDECAR_LAN_IP: "{LAN_IP}"'), 2)
        self.assertNotIn("SIDECAR_LAN_IP: \"192.168.1.202\"", self.compose)

    def test_production_host_is_the_compose_gateway(self):
        self.assertEqual(hubconf.get("production.host"), CAP_IP)
        self.assertIn(f'SIDECAR_LAN_GW: "{CAP_IP}"', self.compose)
        self.assertEqual(self.compose.count(f'SIDECAR_LAN_GW: "{CAP_IP}"'), 2)
        self.assertNotIn(f'SIDECAR_LAN_GW: "{LAN_IP}"', self.compose)

    def test_priority_webcfg_mqtt_mips_match_platform_conf(self):
        self.assertEqual(hubconf.get("local.priority"), PRIORITY)
        self.assertEqual(self.plat["ro.sys.priority"], PRIORITY)
        self.assertEqual(hubconf.get("local.geek_ui_port"), GEEK_UI_PORT)
        self.assertEqual(self.plat["ro.sys.webcfgport"], GEEK_UI_PORT)
        self.assertEqual(hubconf.get("local.mqtt_lan_port"), MQTT_PORT)
        self.assertEqual(self.plat["ro.sys.mqttport"], MQTT_PORT)
        self.assertEqual(hubconf.get("local.mips_port"), MIPS_PORT)
        self.assertEqual(self.plat["ro.sys.mipsport"], MIPS_PORT)
        self.assertEqual(hubconf.get("production.model"), MODEL)
        self.assertEqual(self.plat["ro.sys.model"], MODEL)

    def test_python_image_default_matches_hub_yaml(self):
        self.assertEqual(hubconf.get("local.python_image"), PYTHON_IMAGE)
        self.assertIn(
            "${XIAOMIHUB_PYTHON_IMAGE:-%s}" % PYTHON_IMAGE, self.compose
        )

    def test_compose_does_not_hardcode_production_did(self):
        self.assertNotIn("100000001", self.compose)
        self.assertNotIn("MDNS_PROFILE_ROLE: primary", self.compose)

    def test_platform_conf_comment_does_not_cite_a_stale_main_sha(self):
        """platform.conf used to say it was cross-checked against main @ adc766c.

        That SHA is not this branch. The pin is the assertions above, not a
        comment that rot-dates the next time hub.yaml moves.
        """
        text = PLATFORM.read_text(encoding="utf-8")
        self.assertNotRegex(text, r"main @ [0-9a-f]{7}")
        self.assertNotIn("adc766c", text)


if __name__ == "__main__":
    unittest.main()
