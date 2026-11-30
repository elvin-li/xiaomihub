"""Offline unit tests for ot/ble_gateway.py (Xiaomi MiBeacon BLE Gateway)."""
from __future__ import annotations

import json
import os
import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ble_gateway as bg  # noqa: E402

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM  # noqa: F401

    _HAS_CRYPTO = True
except Exception:
    _HAS_CRYPTO = False


def _build_mibeacon_v5(
    *,
    mac: str = "02:00:00:00:00:AA",
    pdid: int = 2038,
    frame_cnt: int = 42,
    obj_plain: bytes = b"",
    beaconkey: bytes | None = None,
    ext_cnt: bytes = b"\x01\x02\x00",
) -> bytes:
    mac_le = bytes(int(x, 16) for x in mac.split(":"))[::-1]
    fctrl = (5 << 12) | 0x0010  # v5 + MAC included
    if obj_plain:
        fctrl |= 0x0040  # object included
    if beaconkey is not None and obj_plain:
        fctrl |= 0x0008  # encrypted
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM

        nonce = mac_le + struct.pack("<HB", pdid, frame_cnt) + ext_cnt
        ct_mic = AESCCM(beaconkey, tag_length=4).encrypt(nonce, obj_plain, b"\x11")
        payload = ct_mic[:-4] + ext_cnt + ct_mic[-4:]
    else:
        payload = obj_plain
    return struct.pack("<HHB", fctrl, pdid, frame_cnt) + mac_le + payload


class MiBeaconCodecTests(unittest.TestCase):
    @unittest.skipUnless(_HAS_CRYPTO, "cryptography not installed")
    def test_parse_and_decrypt_v5_encrypted_mibeacon(self):
        key = bytes.fromhex("00112233445566778899aabbccddeeff")
        # eid=0x1004 (4100, temp), len=2, val=235 (23.5 C)
        obj = struct.pack("<HBH", 0x1004, 2, 235)
        raw = _build_mibeacon_v5(mac="02:00:00:00:00:AA", pdid=2038, frame_cnt=7, obj_plain=obj, beaconkey=key)

        frame = bg.parse_mibeacon(raw, rssi=-64)
        self.assertIsNotNone(frame)
        assert frame is not None
        self.assertEqual(frame.version, 5)
        self.assertEqual(frame.pdid, 2038)
        self.assertEqual(frame.mac, "02:00:00:00:00:AA")
        self.assertTrue(frame.is_encrypted)
        self.assertTrue(frame.has_object)

        dec = bg.decrypt_mibeacon(frame, key)
        self.assertIsNotNone(dec)
        assert dec is not None
        plain, full_cnt = dec
        self.assertEqual(plain, obj)
        self.assertEqual(full_cnt, 7 | (1 << 8) | (2 << 16))

        objs = bg.parse_mibeacon_objects(plain)
        self.assertEqual(len(objs), 1)
        self.assertEqual(objs[0].eid, 0x1004)
        self.assertEqual(objs[0].edata, struct.pack("<H", 235))

        # Wrong key fails AES-CCM authentication cleanly
        self.assertIsNone(bg.decrypt_mibeacon(frame, b"\xff" * 16))

    def test_decode_udp_datagram_roundtrip_and_invalid(self):
        raw = _build_mibeacon_v5(pdid=3641, frame_cnt=1)
        dgram = json.dumps({"m": "02:00:00:00:00:AA", "p": 3641, "r": -55, "d": raw.hex()}).encode()
        frame = bg.decode_udp_datagram(dgram)
        self.assertIsNotNone(frame)
        assert frame is not None
        self.assertEqual(frame.pdid, 3641)
        self.assertEqual(frame.rssi, -55)
        self.assertIsNone(bg.decode_udp_datagram(b"not-json"))
        self.assertIsNone(bg.decode_udp_datagram(b"x" * 2048))


class BleGatewayStateTests(unittest.TestCase):
    def test_full_auth_rule_decrypt_event_keepalive_and_offline_flow(self):
        st = bg.BleGatewayState()
        key = bytes.fromhex("00112233445566778899aabbccddeeff")
        obj = struct.pack("<HBB", 15, 1, 1)
        raw = _build_mibeacon_v5(
            mac="02:00:00:00:00:AA",
            pdid=2038,
            frame_cnt=9,
            obj_plain=obj,
            beaconkey=key if _HAS_CRYPTO else None,
        )
        frame = bg.parse_mibeacon(raw, rssi=-72)
        assert frame is not None

        # 1. Unknown device queues auth batch
        self.assertEqual(st.ingest_frame(frame, now=10.0, wall_ts=1700000010), [])
        out = st.tick(now=15.0, wall_ts=1700000015)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["method"], "_sync.ble_query_dev_list")
        q_id = out[0]["id"]

        # 2. Cloud authorizes device + returns denied neighbor; gateway requests prod rules
        follow = st.handle_downlink(
            {
                "id": q_id,
                "result": {
                    "authed_devs": [
                        {
                            "mac": "02:00:00:00:00:AA",
                            "did": "blt.3.synthetic001",
                            "pdid": 2038,
                            "beaconkey": key.hex(),
                            "ttl": 1800,
                            "spec_supported": 0,
                        }
                    ],
                    "denied_devs": [{"mac": "02:00:00:00:00:BB", "pdid": 3169, "code": -7}],
                },
            },
            now=16.0,
        )
        self.assertEqual(len(follow), 1)
        self.assertEqual(follow[0]["method"], "_sync.ble_query_prod")
        st.handle_downlink(
            {
                "id": follow[0]["id"],
                "result": {"pdid": 2038, "ttl": 1800, "thr": -95, "upRule": [{"eid": 15, "intvl": 60, "delta": 0}]},
            },
            now=16.5,
        )

        # 3. Denied neighbor is ignored without re-querying
        nb = bg.parse_mibeacon(_build_mibeacon_v5(mac="02:00:00:00:00:BB", pdid=3169), rssi=-80)
        assert nb is not None
        self.assertEqual(st.ingest_frame(nb, now=17.0, wall_ts=1700000017), [])
        self.assertEqual(st.tick(now=25.0, wall_ts=1700000025), [])

        # 4. Authorized device emits fast first keepalive + decrypted _async.ble_event
        rpcs = st.ingest_frame(frame, now=26.0, wall_ts=1700000026)
        methods = [r["method"] for r in rpcs]
        self.assertEqual(methods, ["_sync.ble_keep_alive", "_async.ble_event"])
        self.assertEqual(rpcs[1]["params"]["evt"], [{"eid": 15, "edata": "01"}])

        # 5. Duplicate frame counter suppressed
        self.assertEqual(st.ingest_frame(frame, now=27.0, wall_ts=1700000027), [])

        # 6. Long silence emits _sync.ble_dev_offline
        off_rpcs = st.tick(now=2000.0, wall_ts=1700002000)
        self.assertTrue(any(r["method"] == "_sync.ble_dev_offline" for r in off_rpcs))

    def test_downlink_gateway_rpc_replies(self):
        st = bg.BleGatewayState()
        r_ver = st.handle_downlink({"id": 1, "method": "miIO.bt_gateway_version"}, now=1.0)
        self.assertEqual(r_ver[0]["result"]["bt_gateway_version"], bg._BT_GW_VERSION)

        r_st = st.handle_downlink({"id": 2, "method": "miIO.ble_gateway_state"}, now=1.0)
        self.assertEqual(r_st[0]["result"]["gateway_status"], "enable")

        r_dis = st.handle_downlink({"id": 3, "method": "bt_gateway_disable"}, now=2.0)
        self.assertFalse(st.enabled)
        self.assertEqual(r_dis[0]["result"], ["ok"])
        self.assertEqual(r_dis[1]["params"]["ble_mesh_switch"], "disable")

        r_en = st.handle_downlink({"id": 4, "method": "bt_gateway_enable"}, now=3.0)
        self.assertTrue(st.enabled)
        self.assertEqual(r_en[1]["params"]["ble_mesh_switch"], "enable")

    def test_help_bad_arg_and_offline(self):
        self.assertEqual(bg.main(["--help"]), 0)
        self.assertEqual(bg.main(["--bogus"]), 2)
        with mock.patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            self.assertEqual(bg.serve_forever(), 0)


if __name__ == "__main__":
    unittest.main()
