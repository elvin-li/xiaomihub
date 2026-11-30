"""Offline tests for lib/central_host.py: resolver precedence, self-refusal,
hub.yaml-wins role files. Nothing here sends mDNS or dials the LAN.
"""
from __future__ import annotations

import os
import socket
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "lib"))

import hubconf  # noqa: E402
import lanplane  # noqa: E402
import central_host  # noqa: E402


def _hub_text(**overrides) -> str:
    keys = {
        "production.host": "192.168.1.202",
        "production.central_instance": "xiaomi-gateway-hub1-0001",
        "local.host": "192.168.1.206",
        "local.mac_host": "192.168.1.206",
        "local.intended_role": "secondary",
        "lan_plane.enabled": "true",
        "lan_plane.allow_primary": "false",
    }
    keys.update(overrides)
    sections: dict[str, dict[str, str]] = {}
    for dotted, value in keys.items():
        sec, _, name = dotted.partition(".")
        sections.setdefault(sec, {})[name] = value
    lines = []
    for sec, vals in sections.items():
        lines.append(f"{sec}:")
        for name, value in vals.items():
            lines.append(f"  {name}: {value}")
    return "\n".join(lines) + "\n"


def _mdns_packet(instance: str, target: str, ip: str) -> bytes:
    inst = f"{instance}._miot-central._tcp.local"

    def rec(name: str, rtype: int, rdata: bytes) -> bytes:
        return (
            central_host._encode_name(name)
            + struct.pack(">HHIH", rtype, 1, 120, len(rdata))
            + rdata
        )

    ptr = central_host._encode_name(inst)
    srv = struct.pack(">HHH", 0, 0, 18883) + central_host._encode_name(target)
    addr = socket.inet_aton(ip)
    body = (
        rec("_miot-central._tcp.local", 12, ptr)
        + rec(inst, 33, srv)
        + rec(target, 1, addr)
    )
    return struct.pack(">HHHHHH", 0, 0x8400, 0, 3, 0, 0) + body


class CentralHostTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "data" / "local").mkdir(parents=True)
        self.hub = self.root / "hub.yaml"
        self.hub.write_text(_hub_text(), encoding="utf-8")
        self.seen = self.root / "data" / "local" / "production-central.seen"
        self._orig_hub = hubconf.HUB
        hubconf.HUB = self.hub
        hubconf.invalidate_cache()
        self.addCleanup(self._restore_hub)
        self.env = patch.dict(
            os.environ,
            {
                "XIAOMIHUB_ROOT": str(self.root),
                "XH_CENTRAL_HOST": "",
                "XH_CENTRAL_MDNS": "0",
                "XH_OFFLINE": "",
                "XH_PRODUCTION_SEEN_FILE": str(self.seen),
                "GW_POLICY": str(self.root / "data" / "local" / "role-policy"),
                "GW_ROLEFILE": str(self.root / "data" / "local" / "gw_role"),
            },
            clear=False,
        )
        self.env.start()
        self.addCleanup(self.env.stop)

    def _restore_hub(self):
        hubconf.HUB = self._orig_hub
        hubconf.invalidate_cache()

    def _rewrite(self, **overrides):
        self.hub.write_text(_hub_text(**overrides), encoding="utf-8")
        hubconf.invalidate_cache()

    def test_env_wins(self):
        with patch.dict(os.environ, {"XH_CENTRAL_HOST": "192.168.1.50"}, clear=False):
            got = central_host.resolve()
        self.assertEqual(got, central_host.Resolved("192.168.1.50", "env"))
    def test_env_self_is_refused(self):
        for ip in ("192.168.1.206", "192.168.1.204", "127.0.0.1"):
            with self.subTest(ip=ip), patch.dict(
                os.environ, {"XH_CENTRAL_HOST": ip}, clear=False
            ):
                with self.assertRaises(central_host.CentralRefused) as ctx:
                    central_host.resolve()
                self.assertIn("this box", str(ctx.exception))
    def test_fresh_seen_from_another_host_does_not_move_the_central(self):
        # The old resolver trusted a fresh heartbeat from any host, which is how
        # the RP02 backup at .129 became "the 中枢".
        self.seen.write_text(f"{int(time.time())} 192.168.1.129\n", encoding="ascii")
        got = central_host.resolve()
        self.assertEqual(got, central_host.Resolved("192.168.1.202", "production.host"))
    def test_resolve_takes_no_mdns_or_seen_steps(self):
        with patch.object(central_host, "browse_mdns", side_effect=AssertionError("mDNS")):
            got = central_host.resolve()
        self.assertEqual(got.source, "production.host")
    def test_production_host_is_the_default(self):
        got = central_host.resolve()
        self.assertEqual(got, central_host.Resolved("192.168.1.202", "production.host"))
    def test_production_host_that_is_this_box_is_refused(self):
        self._rewrite(**{"production.host": "192.168.1.206"})
        with self.assertRaises(central_host.CentralRefused):
            central_host.resolve()
    def test_leftover_central_host_key_is_not_a_resolve_step(self):
        # A hand-edited leftover must not beat production.host the way the
        # removed production.central_host step used to.
        self._rewrite(**{"production.central_host": "192.168.1.129"})
        got = central_host.resolve()
        self.assertEqual(got, central_host.Resolved("192.168.1.202", "production.host"))
    def test_yaml_central_hints_at_production_host(self):
        self.assertEqual(central_host.yaml_central(), "192.168.1.202")
        self._rewrite(**{"production.host": "192.168.1.50"})
        self.assertEqual(central_host.yaml_central(), "192.168.1.50")

    def test_a_for_instance_reads_srv_a(self):
        packet = _mdns_packet(
            "xiaomi-gateway-hub1-0003", "XiaoQiang.local", "192.168.1.129"
        )
        self.assertEqual(
            central_host.a_for_instance(packet, "xiaomi-gateway-hub1-0003"),
            "192.168.1.129",
        )
        self.assertEqual(
            central_host.a_for_instance(packet, "xiaomi-gateway-hub1-0001"),
            "",
        )

    def test_a_for_instance_ignores_self(self):
        packet = _mdns_packet(
            "xiaomi-gateway-hub1-0003", "XiaoQiang.local", "192.168.1.206"
        )
        self.assertEqual(
            central_host.a_for_instance(packet, "xiaomi-gateway-hub1-0003"),
            "",
        )

    def test_sync_role_policy_writes_prod_host_and_allow_primary(self):
        policy = self.root / "data" / "local" / "role-policy"
        policy.write_text(
            "PROD_DID=100000001\nPROD_HOST=192.168.1.129\nALLOW_PRIMARY=1\n",
            encoding="ascii",
        )
        changes = central_host.sync_role_policy(
            policy, self.root / "data" / "local" / "gw_role"
        )
        text = policy.read_text(encoding="ascii")
        self.assertIn("PROD_HOST=192.168.1.202", text)
        self.assertIn("ALLOW_PRIMARY=0", text)
        self.assertTrue(any("PROD_HOST" in c for c in changes))
        self.assertTrue(any("ALLOW_PRIMARY" in c for c in changes))

    def test_sync_role_policy_leaves_primary_for_gw_runlevel_to_fuse(self):
        # gw_runlevel auto turns a `primary` file into the primary-blocked fuse;
        # rewriting it to `secondary` here meant the fuse was never written.
        role = self.root / "data" / "local" / "gw_role"
        role.write_text("primary\n", encoding="utf-8")
        central_host.sync_role_policy(self.root / "data" / "local" / "role-policy", role)
        self.assertEqual(role.read_text(encoding="utf-8").strip(), "primary")
    def test_sync_role_policy_prod_host_ignores_env_override(self):
        policy = self.root / "data" / "local" / "role-policy"
        with patch.dict(os.environ, {"XH_CENTRAL_HOST": "192.168.1.129"}, clear=False):
            central_host.sync_role_policy(policy, self.root / "data" / "local" / "gw_role")
        self.assertIn("PROD_HOST=192.168.1.202", policy.read_text(encoding="ascii"))

    def test_sync_role_policy_leaves_secondary_alone(self):
        role = self.root / "data" / "local" / "gw_role"
        role.write_text("secondary\n", encoding="utf-8")
        central_host.sync_role_policy(self.root / "data" / "local" / "role-policy", role)
        self.assertEqual(role.read_text(encoding="utf-8").strip(), "secondary")

    def test_sync_role_policy_keeps_primary_when_gate_open(self):
        self._rewrite(**{"lan_plane.allow_primary": "true"})
        self.assertTrue(lanplane.open_gate("allow_primary"))
        role = self.root / "data" / "local" / "gw_role"
        role.write_text("primary\n", encoding="utf-8")
        policy = self.root / "data" / "local" / "role-policy"
        central_host.sync_role_policy(policy, role)
        self.assertEqual(role.read_text(encoding="utf-8").strip(), "primary")
        self.assertIn("ALLOW_PRIMARY=1", policy.read_text(encoding="ascii"))

    def test_is_self_covers_alias_and_loopback(self):
        self.assertTrue(central_host.is_self("192.168.1.204"))
        self.assertTrue(central_host.is_self("192.168.1.206"))
        self.assertTrue(central_host.is_self("127.0.0.1"))
        self.assertFalse(central_host.is_self("192.168.1.129"))
        self.assertFalse(central_host.is_self("192.168.1.202"))


if __name__ == "__main__":
    unittest.main()
