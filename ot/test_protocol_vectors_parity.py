"""Cross-repo parity tests validating XiaomiHub BLE protocol facades against shared golden vectors."""
from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from ot.ble import mesh_proxy, mibeacon, protocol_core  # noqa: E402

_VEC_PATH = _REPO_ROOT / "ot" / "fixtures" / "xiaomi_protocol_vectors.json"
_VECTORS = json.loads(_VEC_PATH.read_text("utf-8"))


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

    def test_protocol_core_and_vectors_match_siblings(self) -> None:
        unihome_root = Path("/Volumes/PhotoVault/ai-offload/unihome")
        esphome_root = Path("/Users/a0000/Services/esphome-xiaomi-mesh")
        if not (unihome_root.is_dir() and esphome_root.is_dir()):
            return

        local_core = hashlib.sha256((_REPO_ROOT / "ot/ble/protocol_core.py").read_bytes()).hexdigest()
        self.assertEqual(local_core, hashlib.sha256((unihome_root / "unihome/ble/protocol_core.py").read_bytes()).hexdigest())
        self.assertEqual(local_core, hashlib.sha256((esphome_root / "xiaomi_mesh/protocol_core.py").read_bytes()).hexdigest())

        local_vec = hashlib.sha256(_VEC_PATH.read_bytes()).hexdigest()
        self.assertEqual(local_vec, hashlib.sha256((unihome_root / "tests/fixtures/xiaomi_protocol_vectors.json").read_bytes()).hexdigest())
        self.assertEqual(local_vec, hashlib.sha256((esphome_root / "tests/fixtures/xiaomi_protocol_vectors.json").read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
