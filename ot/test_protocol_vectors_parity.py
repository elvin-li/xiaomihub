"""Cross-repo parity tests validating XiaomiHub BLE protocol facades against shared golden vectors."""
from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from ot.ble import mesh_proxy, mibeacon, protocol_core  # noqa: E402

_VEC_PATH = _REPO_ROOT / "ot" / "fixtures" / "xiaomi_protocol_vectors.json"
_VECTORS = json.loads(_VEC_PATH.read_text("utf-8"))

# Deterministic RGB -> HSL16 golden batch matching UniHome/ESPHome half-away-from-zero rounding.
_RGB_HSL16_GOLDEN: tuple[tuple[tuple[int, int, int], tuple[int, int, int]], ...] = (
    ((221, 214, 132), (10064, 37150, 45361)),
    ((0, 0, 0), (0, 0, 0)),
    ((255, 255, 255), (0, 0, 65535)),
    ((127, 127, 127), (0, 0, 32639)),
    ((128, 128, 128), (0, 0, 32896)),
    ((255, 0, 0), (0, 65535, 32768)),
    ((0, 255, 0), (21845, 65535, 32768)),
    ((0, 0, 255), (43691, 65535, 32768)),
    ((64, 180, 220), (35569, 45237, 36494)),
    ((17, 52, 86), (38150, 43902, 13236)),
    ((200, 100, 50), (3641, 39321, 32125)),
    ((12, 234, 199), (31046, 59141, 31611)),
)


class TestProtocolVectorsParity(unittest.TestCase):
    def test_kdf_and_sar_vectors(self) -> None:
        kdf = _VECTORS["kdf"]
        for row in kdf["s1"]:
            expected = bytes.fromhex(row["expected_hex"])
            self.assertEqual(protocol_core.s1(bytes.fromhex(row["m_hex"])), expected)
            self.assertEqual(mesh_proxy.s1(bytes.fromhex(row["m_hex"])), expected)

        k1 = kdf["k1"]
        k1_exp = bytes.fromhex(k1["expected_hex"])
        self.assertEqual(
            mesh_proxy.k1(bytes.fromhex(k1["n_hex"]), bytes.fromhex(k1["salt_hex"]), bytes.fromhex(k1["p_hex"])),
            k1_exp,
        )

        for row in kdf["k2"]:
            nk = bytes.fromhex(row["net_key_hex"])
            p = bytes.fromhex(row["p_hex"])
            expected = (row["nid"], bytes.fromhex(row["enc_key_hex"]), bytes.fromhex(row["priv_key_hex"]))
            self.assertEqual(mesh_proxy.k2(nk, p), expected)

        self.assertEqual(mesh_proxy.k3(bytes.fromhex(kdf["k3"]["net_key_hex"])), bytes.fromhex(kdf["k3"]["expected_hex"]))
        self.assertEqual(mesh_proxy.k4(bytes.fromhex(kdf["k4"]["app_key_hex"])), kdf["k4"]["expected"])

        for row in _VECTORS["sar"]:
            expected = [bytes.fromhex(h) for h in row["expected_hex"]]
            self.assertEqual(
                mesh_proxy.sar_encode(row["msg_type"], bytes.fromhex(row["payload_hex"]), mtu=row["mtu"]),
                expected,
            )

    def test_hsl_and_miot_vectors(self) -> None:
        for row in _VECTORS["color_hsl"]:
            r, g, b = row["rgb"]
            hsl = tuple(row["hsl16"])
            self.assertEqual(mesh_proxy.rgb_to_hsl16(r, g, b), hsl)
            self.assertEqual(mesh_proxy.rgb24_to_hsl16(row["rgb24"]), hsl)
            self.assertEqual(list(mesh_proxy.hsl16_to_rgb(*hsl)), row["roundtrip_rgb"])
            rr, gg, bb = row["roundtrip_rgb"]
            self.assertEqual(mesh_proxy.hsl16_to_rgb24(*hsl), (rr << 16) | (gg << 8) | bb)

        miot = _VECTORS["miot"]
        for row in miot["get_property"]:
            self.assertEqual(
                mesh_proxy.encode_miot_get_property(row["siid"], row["piid"]),
                bytes.fromhex(row["expected_hex"]),
            )

        for row in miot["set_property_common"]:
            exp_hex = row.get("expected_hex") or row["expected_with_omit_hex"]
            got = mesh_proxy.encode_miot_set_property(
                row["siid"],
                row["piid"],
                bytes.fromhex(row["value_hex"]),
                ack=row["ack"],
                tid=row["tid"],
                miot_type=row["miot_type"],
            )
            self.assertEqual(got, bytes.fromhex(exp_hex))

        for row in miot["typed_values"]:
            res = mesh_proxy.encode_miot_typed_value(row["fmt"], row["value"])
            self.assertIsNotNone(res)
            assert res is not None
            self.assertEqual(res[0], bytes.fromhex(row["expected_hex"]))
            self.assertEqual(res[1], row["miot_type"])

        for row in miot["decode_values"]:
            self.assertEqual(mesh_proxy.decode_miot_value(row["fmt"], bytes.fromhex(row["raw_hex"])), row["expected"])

    def test_mibeacon_vectors(self) -> None:
        mb = _VECTORS["mibeacon"]
        for row in mb["placeholders"]:
            self.assertIs(mibeacon.is_placeholder_beaconkey(row["input"]), row["expected"])

        leg = mb["legacy_key_expansion"]
        self.assertEqual(
            mibeacon.expand_legacy_beaconkey(bytes.fromhex(leg["short12_hex"])),
            bytes.fromhex(leg["expanded16_hex"]),
        )

        objs = mibeacon.parse_mibeacon_objects(bytes.fromhex(mb["objects_tlv"]["raw_with_zero_and_tail_hex"]))
        self.assertEqual([[o.eid, o.edata.hex()] for o in objs], mb["objects_tlv"]["expected_keep_zero"])

        for fvec in mb["frames"]:
            frame = mibeacon.parse_mibeacon(bytes.fromhex(fvec["service_data_hex"]), fallback_mac=fvec["mac"])
            self.assertIsNotNone(frame)
            assert frame is not None
            dec = mibeacon.decrypt_mibeacon(frame, bytes.fromhex(fvec["bindkey_hex"]))
            self.assertIsNotNone(dec)
            assert dec is not None
            plain, fcnt = dec
            self.assertEqual(plain, bytes.fromhex(fvec["expected_plain_hex"]))
            self.assertEqual(fcnt, fvec["expected_full_cnt"])
            self.assertEqual([[o.eid, o.edata.hex()] for o in mibeacon.parse_mibeacon_objects(plain)], fvec["expected_objects"])

    def test_buffer_types_bytes_bytearray_memoryview(self) -> None:
        key = bytes.fromhex("f7a2a44f8e8a8029064f173ddc1e2b00")
        blk = bytes.fromhex("00112233445566778899aabbccddeeff")
        salt = bytes.fromhex("2ba14ffa0df8cfa59a50e0e0b2e1d523")
        p = b"\x00"
        mac_le = bytes.fromhex("665544332211")
        bcn = bytes.fromhex(_VECTORS["beacon"]["valid_hex"])
        net_id = bytes.fromhex(_VECTORS["beacon"]["network_id_hex"])
        bkey = bytes.fromhex(_VECTORS["beacon"]["beacon_key_hex"])
        leg12 = bytes.fromhex(_VECTORS["mibeacon"]["legacy_key_expansion"]["short12_hex"])
        tlv = bytes.fromhex(_VECTORS["mibeacon"]["objects_tlv"]["raw_with_zero_and_tail_hex"])

        def variants(data: bytes) -> list[bytes | bytearray | memoryview]:
            ba = bytearray(data)
            return [data, ba, memoryview(ba), memoryview(data)]

        exp_ecb = protocol_core.aes_ecb(key, blk)
        exp_cmac = protocol_core.aes_cmac(key, blk)
        exp_s1 = protocol_core.s1(b"smk2")
        exp_k1 = protocol_core.k1(key, salt, p)
        exp_k2 = protocol_core.k2(key, p)
        exp_k3 = protocol_core.k3(key)
        exp_k4 = protocol_core.k4(key)
        exp_id = protocol_core.derive_identity_key(key)
        exp_bk = protocol_core.derive_beacon_key(key)
        exp_bcn = protocol_core.verify_secure_network_beacon(bcn, net_id, bkey)
        exp_sar = protocol_core.sar_encode(0, blk, mtu=23)
        exp_leg = protocol_core.expand_legacy_beaconkey(leg12)
        exp_v4 = protocol_core.build_mibeacon_v4_nonce(mac_le, 0x1234, 0x56, 1, 2, 3)
        exp_v2 = protocol_core.build_mibeacon_v2_nonce(0x3058, 0x1234, 0x56, 1, 2, 3, mac_le)
        exp_dec = protocol_core.decode_miot_value("uint32", b"\x01\x02\x03\x04")
        exp_typed = protocol_core.encode_miot_typed_value("hex", b"\xaa\xbb")
        exp_set = protocol_core.encode_miot_set_property(2, 1, b"\x01", tid=7)
        exp_act = protocol_core.encode_miot_action(2, 1, 9, b"\x01\x02\x03\x04\x05")
        exp_objs = protocol_core.parse_mibeacon_objects(tlv, stop_on_zero_len=False)

        for v_key, v_blk in zip(variants(key), variants(blk)):
            self.assertEqual(protocol_core.aes_ecb(v_key, v_blk), exp_ecb)
            self.assertEqual(protocol_core.aes_cmac(v_key, v_blk), exp_cmac)
            self.assertEqual(protocol_core.k2(v_key, memoryview(bytearray(p))), exp_k2)
            self.assertEqual(protocol_core.k3(v_key), exp_k3)
            self.assertEqual(protocol_core.k4(v_key), exp_k4)
            self.assertEqual(protocol_core.derive_identity_key(v_key), exp_id)
            self.assertEqual(protocol_core.derive_beacon_key(v_key), exp_bk)
            self.assertEqual(protocol_core.k1(v_key, memoryview(bytearray(salt)), memoryview(bytearray(p))), exp_k1)
            self.assertEqual(protocol_core.sar_encode(0, v_blk, mtu=23), exp_sar)

        for v in variants(b"smk2"):
            self.assertEqual(protocol_core.s1(v), exp_s1)
        for v_bcn, v_nid, v_bk in zip(variants(bcn), variants(net_id), variants(bkey)):
            self.assertEqual(protocol_core.verify_secure_network_beacon(v_bcn, v_nid, v_bk), exp_bcn)
        for v in variants(leg12):
            self.assertEqual(protocol_core.expand_legacy_beaconkey(v), exp_leg)
            self.assertIsInstance(protocol_core.expand_legacy_beaconkey(v), bytes)
        for v in variants(b"\x00" * 16):
            self.assertTrue(protocol_core.is_placeholder_beaconkey(v))
        for v in variants(mac_le):
            self.assertEqual(protocol_core.build_mibeacon_v4_nonce(v, 0x1234, 0x56, 1, 2, 3), exp_v4)
            self.assertEqual(protocol_core.build_mibeacon_v2_nonce(0x3058, 0x1234, 0x56, 1, 2, 3, v), exp_v2)
        for v in variants(b"\x01\x02\x03\x04"):
            self.assertEqual(protocol_core.decode_miot_value("uint32", v), exp_dec)
        for v in variants(b"\xaa\xbb"):
            self.assertEqual(protocol_core.encode_miot_typed_value("hex", v), exp_typed)
        for v in variants(b"\x01"):
            self.assertEqual(protocol_core.encode_miot_set_property(2, 1, v, tid=7), exp_set)
        for v in variants(b"\x01\x02\x03\x04\x05"):
            self.assertEqual(protocol_core.encode_miot_action(2, 1, 9, v), exp_act)
        for v in variants(tlv):
            got = protocol_core.parse_mibeacon_objects(v, stop_on_zero_len=False)
            self.assertEqual(got, exp_objs)
            self.assertTrue(all(type(data) is bytes for _eid, data in got))

    def test_rgb_rounding_and_sar_small_mtu_golden(self) -> None:
        self.assertEqual(protocol_core.rgb_to_hsl16(221, 214, 132), (10064, 37150, 45361))
        for rgb, expected_hsl in _RGB_HSL16_GOLDEN:
            with self.subTest(rgb=rgb):
                self.assertEqual(protocol_core.rgb_to_hsl16(*rgb), expected_hsl)
                self.assertEqual(mesh_proxy.rgb_to_hsl16(*rgb), expected_hsl)

        # Audit vector for SAR MTU=4: msg_type=0x22, payload=b"\xbc\x63" -> [b'b\xbc', b'\xe2c']
        self.assertEqual(protocol_core.sar_encode(0x22, b"\xbc\x63", mtu=4), [b"b\xbc", b"\xe2c"])
        self.assertEqual(protocol_core.sar_encode(0, b"", mtu=4), [b"\x00"])
        self.assertEqual(protocol_core.sar_encode(0, b"\x01\x02\x03", mtu=1), [b"\x40\x01", b"\x80\x02", b"\xc0\x03"])
        self.assertEqual(protocol_core.sar_encode(0, b"\x01\x02\x03", mtu=3), [b"\x40\x01", b"\x80\x02", b"\xc0\x03"])
        self.assertEqual(protocol_core.sar_encode(0, b"\x01\x02\x03", mtu=5), [b"\x40\x01", b"\x80\x02", b"\xc0\x03"])
        self.assertEqual(protocol_core.sar_encode(0, b"\x01\x02\x03", mtu=6), [b"\x40\x01\x02", b"\xc0\x03"])
        self.assertEqual(protocol_core.sar_encode(0, b"\x01\x02\x03", mtu=7), [b"\x00\x01\x02\x03"])
        self.assertEqual(
            protocol_core.sar_encode(0, bytes(range(20)), mtu=23),
            [b"\x40" + bytes(range(19)), b"\xc0\x13"],
        )

    def test_miot_action_tid_after_golden(self) -> None:
        self.assertEqual(mesh_proxy.encode_miot_action(2, 1, 0x07), bytes.fromhex("ca8f03020107"))
        self.assertEqual(
            mesh_proxy.encode_miot_action(2, 1, 0x09, bytes.fromhex("010a000000")),
            bytes.fromhex("ca8f030201010a00000009"),
        )
        self.assertEqual(
            mesh_proxy.encode_miot_action(3, 2, 0x7F, bytes.fromhex("01010000000202000000")),
            bytes.fromhex("ca8f030302010100000002020000007f"),
        )

    def test_protocol_behavior_matches_optional_siblings(self) -> None:
        unihome_env = os.environ.get("XIAOMIHUB_PARITY_UNIHOME_ROOT", "").strip()
        esphome_env = os.environ.get("XIAOMIHUB_PARITY_ESPHOME_ROOT", "").strip()
        if not unihome_env and not esphome_env:
            self.skipTest("set XIAOMIHUB_PARITY_UNIHOME_ROOT and/or XIAOMIHUB_PARITY_ESPHOME_ROOT to run sibling parity")

        checked = 0
        for label, raw_root, mod_name in (
            ("unihome", unihome_env, "unihome.ble.protocol_core"),
            ("esphome", esphome_env, "xiaomi_mesh.protocol_core"),
        ):
            if not raw_root:
                continue
            root = Path(raw_root)
            if not root.is_dir():
                self.skipTest(f"{label} sibling root does not exist: {root}")
            root_str = str(root)
            added = root_str not in sys.path
            if added:
                sys.path.insert(0, root_str)
            try:
                sibling = __import__(mod_name, fromlist=["*"])
            except Exception as exc:
                self.skipTest(f"unable to import {mod_name}: {exc}")
            finally:
                if added and root_str in sys.path:
                    sys.path.remove(root_str)

            checked += 1
            for rgb, expected_hsl in _RGB_HSL16_GOLDEN:
                self.assertEqual(sibling.rgb_to_hsl16(*rgb), expected_hsl, f"{label} rgb {rgb}")
            self.assertEqual(sibling.sar_encode(0x22, b"\xbc\x63", mtu=4), [b"b\xbc", b"\xe2c"])
            self.assertEqual(
                sibling.encode_miot_action(2, 1, 0x09, bytes.fromhex("010a000000")),
                mesh_proxy.encode_miot_action(2, 1, 0x09, bytes.fromhex("010a000000")),
            )
            nk = bytes.fromhex(_VECTORS["kdf"]["k2"][0]["net_key_hex"])
            self.assertEqual(sibling.k2(nk, b"\x00"), protocol_core.k2(nk, b"\x00"))
            self.assertEqual(sibling.k3(nk), protocol_core.k3(nk))
            self.assertEqual(sibling.s1(b"smk2"), protocol_core.s1(b"smk2"))

        if checked == 0:
            self.skipTest("no sibling protocol_core module available")


if __name__ == "__main__":
    unittest.main()
