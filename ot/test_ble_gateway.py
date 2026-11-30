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
import ble_mesh_proxy as bmp  # noqa: E402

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

        # 2. Cloud authorizes device + returns denied neighbor; gateway requests prod rules + immediate uptype=3 keepalive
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
            wall_ts=1700000016,
        )
        self.assertEqual([f["method"] for f in follow], ["_sync.ble_query_prod", "_sync.ble_keep_alive"])
        self.assertEqual(follow[1]["uptype"], 3)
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

        # 4. Authorized device emits decrypted _async.ble_event
        rpcs = st.ingest_frame(frame, now=26.0, wall_ts=1700000026)
        methods = [r["method"] for r in rpcs]
        self.assertEqual(methods, ["_async.ble_event"])
        self.assertEqual(rpcs[0]["params"]["evt"], [{"eid": 15, "edata": "01"}])

        # 5. Periodic tick emits uptype=2 keepalive even if device stayed quiet for >180s
        ka_rpcs = st.tick(now=260.0, wall_ts=1700000260)
        self.assertEqual([r["method"] for r in ka_rpcs], ["_sync.ble_keep_alive"])
        self.assertEqual(ka_rpcs[0]["uptype"], 2)

        # 6. Duplicate frame counter suppressed
        self.assertEqual(st.ingest_frame(frame, now=27.0, wall_ts=1700000027), [])

        # 7. Long silence emits _sync.ble_dev_offline
        off_rpcs = st.tick(now=2000.0, wall_ts=1700002000)
        self.assertTrue(any(r["method"] == "_sync.ble_dev_offline" for r in off_rpcs))

    def test_downlink_gateway_rpc_replies(self):
        st = bg.BleGatewayState()
        r_ver = st.handle_downlink({"id": 1, "method": "miIO.bt_gateway_version"}, now=1.0)
        self.assertEqual(r_ver[0]["result"]["bt_gateway_version"], bg._BT_GW_VERSION)

        r_bt = st.handle_downlink({"id": 19, "method": "bt_gateway_status"}, now=1.0)
        self.assertEqual(r_bt[0]["result"]["gateway_status"], "enable")
        self.assertEqual(r_bt[0]["result"]["gateway_version"], bg._BT_GW_VERSION)

        r_st = st.handle_downlink({"id": 2, "method": "miIO.ble_gateway_state"}, now=1.0)
        self.assertEqual(r_st[0]["result"]["state"], 1)

        r_dis = st.handle_downlink({"id": 3, "method": "bt_gateway_disable"}, now=2.0)
        self.assertFalse(st.enabled)
        self.assertEqual(r_dis[0]["result"], ["ok"])
        self.assertEqual(r_dis[1]["params"]["ble_mesh_switch"], "disable")
        r_bt_off = st.handle_downlink({"id": 20, "method": "bt_gateway_status"}, now=2.1)
        self.assertEqual(r_bt_off[0]["result"]["gateway_status"], "disable")
        r_st_off = st.handle_downlink({"id": 21, "method": "miIO.ble_gateway_state"}, now=2.1)
        self.assertEqual(r_st_off[0]["result"]["state"], 0)

        r_en = st.handle_downlink({"id": 4, "method": "bt_gateway_enable"}, now=3.0)
        self.assertTrue(st.enabled)
        self.assertEqual(r_en[1]["params"]["ble_mesh_switch"], "enable")

        r_cfg = st.handle_downlink({"id": 5, "method": "miIO.ble_gateway_enable", "params": {"state": 0}}, now=4.0)
        self.assertFalse(st.enabled)
        self.assertEqual(r_cfg[0]["result"], ["ok"])

    def test_help_bad_arg_and_offline(self):
        self.assertEqual(bg.main(["--help"]), 0)
        self.assertEqual(bg.main(["--bogus"]), 2)
        with mock.patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            self.assertEqual(bg.serve_forever(), 0)

    def test_rssi_min_filter_and_mesh2_lifecycle_purges_keys(self):
        st = bg.BleGatewayState()
        st.apply_config({"enabled": True, "rssi_min": -80, "mesh_enabled": False})
        weak = bg.parse_mibeacon(_build_mibeacon_v5(mac="02:00:00:00:00:CC", pdid=2038), rssi=-95)
        assert weak is not None
        self.assertEqual(st.ingest_frame(weak, now=1.0, wall_ts=1700000001), [])
        # Weak frame dropped before queuing cloud auth
        self.assertEqual(st.tick(now=10.0, wall_ts=1700000010), [])
        self.assertEqual(st.build_props_rpc()["params"]["group_mesh_ability"], 0)

        # Enable Mesh 2.0 -> requests _sync.ble_mesh_ctl_info
        st.apply_config({"enabled": True, "mesh_enabled": True})
        out = st.tick(now=20.0, wall_ts=1700000020)
        self.assertTrue(any(r["method"] == "_sync.ble_mesh_ctl_info" for r in out))
        if _HAS_CRYPTO:
            rid = [r["id"] for r in out if r["method"] == "_sync.ble_mesh_ctl_info"][0]
            nk_hex = "f7a2a44f8e8a8029064f173ddc1e2b00"
            ak_hex = "3216d1509884b533248541792b877f98"
            follow = st.handle_downlink(
                {
                    "id": rid,
                    "result": {
                        "iv_index": "00000005",
                        "uni_address": 0x0001,
                        "ctl_group_address": 0xC000,
                        "primary_netkey": {"id": "0", "key": nk_hex},
                        "ctl_appkey": {"id": "0", "key": ak_hex, "bind_id": "0"},
                    },
                },
                now=21.0,
                wall_ts=1700000021,
            )
            self.assertTrue(st.mesh.keys_ready)
            self.assertEqual(follow[0]["params"]["group_mesh_ability"], 1)
            # Sanitized config for scanner carries ONLY NetworkID, never raw keys
            mcfg = st.build_mesh_cfg_msg()
            self.assertTrue(mcfg["enabled"])
            self.assertEqual(mcfg["network_id"], "ff046958233db014")
            self.assertNotIn(nk_hex, json.dumps(mcfg))
            self.assertNotIn(ak_hex, json.dumps(mcfg))

            # Proxy connect triggers encrypted Blacklist filter write
            reps = st.handle_scanner_proxy_msg({"op": "proxy_state", "connected": True, "count": 2, "rssi": -66})
            self.assertEqual(len(reps), 1)
            self.assertEqual(reps[0]["op"], "proxy_tx")
            self.assertTrue(reps[0]["chunks"])

            # Disabling Mesh 2.0 purges NetKey & AppKey from memory immediately
            st.apply_config({"enabled": True, "mesh_enabled": False})
            self.assertFalse(st.mesh.keys_ready)
            self.assertEqual(st.mesh.net_key, b"")
            self.assertEqual(st.mesh.app_key, b"")


class BleMeshProxyCryptoTests(unittest.TestCase):
    @unittest.skipUnless(_HAS_CRYPTO, "cryptography not installed")
    def test_sig_mesh_appendix_a_test_vectors(self):
        # Bluetooth SIG Mesh Profile v1.0.1 Appendix A.1 / A.3 / A.4 / A.5
        self.assertEqual(bmp.s1(b"test").hex(), "b73cefbd641ef2ea598c2b6efb62f79c")
        nk = bytes.fromhex("f7a2a44f8e8a8029064f173ddc1e2b00")
        nid, enc_k, priv_k = bmp.k2(nk, b"\x00")
        self.assertEqual(nid, 0x7F)
        self.assertEqual(enc_k.hex(), "9f589181a0f50de73c8070c7a6d27f46")
        self.assertEqual(priv_k.hex(), "4c715bd4a64b938f99b453351653124f")
        self.assertEqual(bmp.k3(nk).hex(), "ff046958233db014")
        ak = bytes.fromhex("3216d1509884b533248541792b877f98")
        self.assertEqual(bmp.k4(ak), 0x38)

    @unittest.skipUnless(_HAS_CRYPTO, "cryptography not installed")
    def test_proxy_network_id_sar_and_access_roundtrip(self):
        nk = bytes.fromhex("f7a2a44f8e8a8029064f173ddc1e2b00")
        ak = bytes.fromhex("3216d1509884b533248541792b877f98")
        net_id = bmp.k3(nk)
        self.assertTrue(bmp.match_proxy_service_data(b"\x00" + net_id, net_id))
        self.assertFalse(bmp.match_proxy_service_data(b"\x00" + b"\x11" * 8, net_id))

        tx = bmp.BleMeshProxyState()
        rx = bmp.BleMeshProxyState()
        ctl_info = {
            "iv_index": "00000010",
            "uni_address": 0x0010,
            "ctl_group_address": 0xC000,
            "primary_netkey": {"id": "0", "key": nk.hex()},
            "ctl_appkey": {"id": "0", "key": ak.hex(), "bind_id": "0"},
        }
        self.assertTrue(tx.load_ctl_info(ctl_info, seq_seed=100))
        self.assertTrue(rx.load_ctl_info(ctl_info, seq_seed=200))

        # 1. Unsegmented Xiaomi 0x038F MIOT status round-trip via GATT Proxy SAR (MTU=23)
        access_short = bmp.OP_MIOT_STATUS + bytes([2, 1, 1])
        chunks = tx.build_mesh_access_tx(0x0022, access_short, mtu=23)
        self.assertGreaterEqual(len(chunks), 1)
        got = []
        for c in chunks:
            got.extend(rx.ingest_proxy_chunk(c))
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["kind"], "miot_status")
        self.assertEqual(got[0]["siid"], 2)
        self.assertEqual(got[0]["piid"], 1)
        self.assertEqual(got[0]["data_hex"], "01")

        # 2. Segmented Access message (>11 bytes) round-trip
        access_long = bmp.OP_MIOT_EVENT + bytes([3, 4]) + bytes(range(14))
        seg_chunks = tx.build_mesh_access_tx(0x0022, access_long, mtu=23)
        self.assertGreater(len(seg_chunks), 2)
        got_long = []
        for c in seg_chunks:
            got_long.extend(rx.ingest_proxy_chunk(c))
        self.assertEqual(len(got_long), 1)
        self.assertEqual(got_long[0]["kind"], "miot_event")
        self.assertEqual(got_long[0]["siid"], 3)
        self.assertEqual(got_long[0]["eiid"], 4)
        self.assertEqual(got_long[0]["data_hex"], bytes(range(14)).hex())

        # 3. Proxy Config Blacklist PDU decrypts with Proxy Nonce (0x03)
        cfg_chunks = tx.build_proxy_set_filter_blacklist(mtu=23)
        asm = bmp.ProxySarAssembler()
        res = None
        for c in cfg_chunks:
            res = asm.feed(c)
        self.assertIsNotNone(res)
        assert res is not None
        mtype, payload = res
        self.assertEqual(mtype, bmp.PROXY_MSG_CONFIG)
        dec = bmp.decrypt_network_pdu(
            payload,
            nid=rx.nid,
            enc_key=rx.enc_key,
            priv_key=rx.priv_key,
            iv_index=rx.iv_index,
            is_proxy_config=True,
        )
        self.assertIsNotNone(dec)
        assert dec is not None
        self.assertEqual(dec.transport_pdu, bytes([bmp.PROXY_CFG_SET_FILTER_TYPE, bmp.PROXY_FILTER_BLACKLIST]))


if __name__ == "__main__":
    unittest.main()
