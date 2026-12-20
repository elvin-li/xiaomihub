"""Unit tests for lib/runtime.py, lib/wire/central_profile.py, lib/central_certs.py, and wire/mqtt.py."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import central_certs  # noqa: E402
import runtime  # noqa: E402
from wire import central_profile as cp  # noqa: E402
from wire import mqtt as mqtt_wire  # noqa: E402


class RuntimeHelpersTests(unittest.TestCase):
    def test_loopback_and_ipv4_validation(self):
        for addr in ("127.0.0.1", "localhost", "::1", "::ffff:127.0.0.1"):
            self.assertTrue(runtime.is_loopback_ip(addr))
        for addr in ("192.168.1.206", "0.0.0.0", "not-an-ip"):
            self.assertFalse(runtime.is_loopback_ip(addr))
        self.assertTrue(runtime.dotted_quad("192.168.1.202"))
        self.assertFalse(runtime.dotted_quad("192.168.1.999"))
        self.assertFalse(runtime.dotted_quad(""))

    def test_argless_and_server_slot(self):
        self.assertIsNone(runtime.argless([], "demo.py", "usage"))
        self.assertEqual(runtime.argless(["--help"], "demo.py", "usage"), 0)
        self.assertEqual(runtime.argless(["--bad"], "demo.py", "usage"), 2)

        slot = runtime.ServerSlot()
        called = []

        class _Srv:
            def shutdown(self):
                called.append(1)

        srv = _Srv()
        self.assertTrue(slot.register(srv))
        self.assertIs(slot.close(), srv)
        self.assertEqual(called, [1])
        self.assertFalse(slot.register(srv))


class CentralProfileWireTests(unittest.TestCase):
    def test_profile_pack_unpack_b64_and_comparison(self):
        mid = cp.compute_mid("123456", "987654")
        self.assertEqual(len(mid), 8)
        prof = cp.CentralProfile(
            ver=1,
            online=1,
            bit0=0,
            did=200000002,
            mid=mid,
            priority=(160, 0, 1),
            role=cp.ROLE_SECONDARY,
            link_type=1,
            signed_b21=-7,
            flags_b22=2,
        )
        raw = prof.pack()
        self.assertEqual(len(raw), 23)
        unpacked = cp.CentralProfile.unpack(raw)
        self.assertEqual(unpacked, prof)
        self.assertEqual(cp.CentralProfile.from_b64(prof.to_b64()), prof)

        hi = cp.CentralProfile(did=100, priority=(192, 0, 0), online=1)
        self.assertGreater(cp.compare_profiles(hi, prof), 0)
        self.assertEqual(cp.parse_priority_str("192.168.1"), (192, 168, 1))
        self.assertEqual(cp.parse_priority_str("bad"), (160, 0, 0))
        self.assertIn("mips.100.", cp.compute_cert_cn("100", "200", 14))

    def test_ot_beacon_and_txt_helpers(self):
        prof = cp.CentralProfile(did=12345, priority=(180, 1, 2), role=cp.ROLE_PRIMARY)
        pkt = cp.pack_ot_beacon(prof, mqtt_port=18883)
        parsed = cp.parse_ot_beacon(pkt)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed[0], prof)
        self.assertEqual(parsed[1], 18883)

        b64 = cp.synthesize_profile_b64({"role_byte": 0x14, "did": 100000001, "mid": "0102030405060708", "priority": "192.0.0"})
        item = f"profile={b64}".encode("ascii")
        rdata = bytes([len(item)]) + item
        self.assertEqual(cp.parse_txt_profile(rdata), b64)
        blob = cp.parse_profile_blob(b64)
        self.assertIsNotNone(blob)
        assert blob is not None
        self.assertEqual(blob[0], 0x14)
        self.assertEqual(blob[1], 100000001)
        self.assertEqual(blob[3], (192, 0, 0))


class CentralCertsTests(unittest.TestCase):
    def test_validate_cert_pair_without_importing_cryptography(self):
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            ok = central_certs.ensure_offline_certs(data_dir, did="200000002")
            self.assertTrue(ok)
            cdir = data_dir / "local" / "central_service"
            exp_cn = "mips.200000002.0000000000000000000000000000000000000000.2"

            script = (
                "import json, sys; from pathlib import Path; "
                f"sys.path[:0] = [{str(ROOT / 'lib')!r}, {str(ROOT)!r}]; "
                "import central_certs; "
                f"cdir = Path({str(cdir)!r}); "
                "ok_good = central_certs.validate_cert_pair(cdir/'ca.crt', cdir/'device.crt', cdir/'device.key', "
                f"expected_cn={exp_cn!r}); "
                "ok_bad = central_certs.validate_cert_pair(cdir/'ca.crt', cdir/'device.crt', cdir/'device.key', "
                "expected_cn='mips.wrong.cn.2'); "
                "print(json.dumps({'ok_good': ok_good, 'ok_bad': ok_bad, 'crypto': 'cryptography' in sys.modules}))"
            )
            res = subprocess.run(
                [sys.executable, "-c", script],
                capture_output=True,
                text=True,
                timeout=30,
                check=True,
            )
            info = json.loads(res.stdout.strip())
            self.assertTrue(info["ok_good"])
            self.assertFalse(info["ok_bad"])
            self.assertFalse(info["crypto"], "validate_cert_pair should not import cryptography on CPython")

    def test_device_key_mode_0600_and_mismatched_ca_rejected(self):
        with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
            d1, d2 = Path(td1), Path(td2)
            self.assertTrue(central_certs.ensure_offline_certs(d1, did="200000002"))
            self.assertTrue(central_certs.ensure_offline_certs(d2, did="200000003"))
            c1 = d1 / "local" / "central_service"
            c2 = d2 / "local" / "central_service"
            # Creation enforces 0600
            self.assertEqual((c1 / "device.key").stat().st_mode & 0o777, 0o600)
            # Reuse tightens loosened 0644 back to 0600
            os.chmod(c1 / "device.key", 0o644)
            self.assertTrue(central_certs.ensure_offline_certs(d1, did="200000002"))
            self.assertEqual((c1 / "device.key").stat().st_mode & 0o777, 0o600)
            # Valid matching CA passes; mismatched CA fails
            self.assertTrue(central_certs.validate_cert_pair(c1 / "ca.crt", c1 / "device.crt", c1 / "device.key"))
            self.assertFalse(central_certs.validate_cert_pair(c2 / "ca.crt", c1 / "device.crt", c1 / "device.key"))


class MqttWildcardTests(unittest.TestCase):
    def test_topic_matches_and_broker_packets(self):
        self.assertTrue(mqtt_wire.topic_matches("local/central/getRole", "local/central/getRole"))
        self.assertTrue(mqtt_wire.topic_matches("local/+/getRole", "local/central/getRole"))
        self.assertTrue(mqtt_wire.topic_matches("local/devInfo/devDel/#", "local/devInfo/devDel/12345"))
        self.assertTrue(mqtt_wire.topic_matches("local/devInfo/devDel/#", "local/devInfo/devDel"))
        self.assertFalse(mqtt_wire.topic_matches("#", "$SYS/broker/uptime"))
        self.assertFalse(mqtt_wire.topic_matches("+/monitor", "$SYS/monitor"))
        self.assertEqual(mqtt_wire.build_connack(0, False), b"\x20\x02\x00\x00")
        self.assertEqual(mqtt_wire.build_suback(7, [0, 1]), b"\x90\x04\x00\x07\x00\x01")
        self.assertEqual(mqtt_wire.build_unsuback(9), b"\xb0\x02\x00\x09")
        self.assertEqual(mqtt_wire.encode_pingresp(), b"\xd0\x00")


if __name__ == "__main__":
    unittest.main()
