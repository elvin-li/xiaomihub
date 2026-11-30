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


class BleMeshControlPlaneTests(unittest.TestCase):
    def _make_mesh_gateway(self, local_did: str = "100000999") -> tuple[bg.BleGatewayState, dict]:
        nk_hex = "f7a2a44f8e8a8029064f173ddc1e2b00"
        ak_hex = "3216d1509884b533248541792b877f98"
        ctl = {
            "iv_index": "00000010",
            "uni_address": 0x0001,
            "ctl_group_address": 0xC000,
            "primary_netkey": {"id": "0", "key": nk_hex},
            "ctl_appkey": {"id": "0", "key": ak_hex, "bind_id": "0"},
        }
        gw = bg.BleGatewayState(local_did=local_did)
        gw.apply_config({"enabled": True, "mesh_enabled": True})
        out = gw.tick(now=10.0, wall_ts=1700000010)
        rid = [r["id"] for r in out if r["method"] == "_sync.ble_mesh_ctl_info"][0]
        gw.handle_downlink({"id": rid, "result": ctl}, now=10.5, wall_ts=1700000010)
        gw.handle_scanner_proxy_msg(
            {"op": "proxy_state", "connected": True, "count": 1, "rssi": -62, "mtu": 69},
            now=11.0,
            wall_ts=1700000011,
        )
        return gw, ctl

    @unittest.skipUnless(_HAS_CRYPTO, "cryptography not installed")
    def test_mesh_discovery_spec_rules_set_properties_and_properties_changed(self):
        gw, ctl = self._make_mesh_gateway()
        # Simulated Mesh light node at primary unicast 0x00A4 (2 elements: 0x00A4, 0x00A5)
        node = bmp.BleMeshProxyState()
        node_ctl = dict(ctl, uni_address=0x00A4)
        self.assertTrue(node.load_ctl_info(node_ctl, seq_seed=500))

        # 1. Passive 0xFE95 Mesh beacon (is_mesh=True) triggers _sync.ble_mesh_query_dev
        mac = "02:00:00:00:00:D1"
        mac_le = bytes(int(x, 16) for x in mac.split(":"))[::-1]
        raw_adv = struct.pack("<HHB", (5 << 12) | 0x0010 | 0x0080, 3169, 1) + mac_le
        frame = bg.parse_mibeacon(raw_adv, rssi=-60)
        assert frame is not None and frame.is_mesh
        gw.ingest_frame(frame, now=12.0, wall_ts=1700000012)
        q_out = gw.tick(now=14.0, wall_ts=1700000014)
        q_mesh = [r for r in q_out if r["method"] == "_sync.ble_mesh_query_dev"]
        self.assertEqual(len(q_mesh), 1)
        self.assertEqual(q_mesh[0]["params"], {"mac": mac, "pdid": 3169})

        # 2. Cloud returns device mapping -> gateway sends uptype=3 keepalive + format_rules page 0
        f1 = gw.handle_downlink(
            {
                "id": q_mesh[0]["id"],
                "result": {
                    "pri_address": 0x00A4,
                    "ele_num": 2,
                    "did": "100009999",
                    "pdid": 3169,
                    "mac": mac,
                    "mesh_type": 0,
                },
            },
            now=14.5,
            wall_ts=1700000014,
        )
        self.assertEqual([m["method"] for m in f1], ["_sync.ble_mesh_keep_alive", "_sync.ble_mesh_format_rules"])
        self.assertEqual(f1[0]["uptype"], 3)
        self.assertEqual(len(gw.mesh.devices_by_did), 1)
        self.assertIn(0x00A4, gw.mesh.addr_to_dev)
        self.assertIn(0x00A5, gw.mesh.addr_to_dev)

        # 3. Cloud returns paginated format rules (SIG 8204/824E/8266 + Xiaomi C5 + element 1)
        f2 = gw.handle_downlink(
            {
                "id": f1[1]["id"],
                "result": {
                    "pdid": 3169,
                    "total": 5,
                    "key": ["siid", "piid", "format", "intvl", "delta", "index", "notify"],
                    "value": [
                        [2, 1, "bool", 86400, 1, 0, "8204"],
                        [2, 2, "uint8", 86400, 1, 0, "824E"],
                    ],
                },
            },
            now=15.0,
            wall_ts=1700000015,
        )
        self.assertEqual(len(f2), 1)
        self.assertEqual(f2[0]["params"]["offset"], 2)
        gw.handle_downlink(
            {
                "id": f2[0]["id"],
                "result": {
                    "pdid": 3169,
                    "total": 5,
                    "key": ["siid", "piid", "format", "intvl", "delta", "index", "notify"],
                    "value": [
                        [2, 3, "uint16", 86400, 1, 0, "8266"],
                        [3, 1, "uint8", 86400, 1, 0, "C5"],
                        [4, 1, "bool", 86400, 1, 1, "8204"],
                    ],
                },
            },
            now=15.5,
            wall_ts=1700000015,
        )

        # 4. Downlink set_properties -> encrypted SIG & Xiaomi PDUs decrypted by simulated Mesh node
        gw.pending_proxy_tx.clear()
        set_rep = gw.handle_downlink(
            {
                "id": 701,
                "method": "set_properties",
                "params": [
                    {"did": "100009999", "siid": 2, "piid": 1, "value": True},
                    {"did": "100009999", "siid": 2, "piid": 2, "value": 50},
                    {"did": "100009999", "siid": 2, "piid": 3, "value": 4000},
                    {"did": "100009999", "siid": 3, "piid": 1, "value": 3},
                    {"did": "100009999", "siid": 4, "piid": 1, "value": False},
                ],
            },
            now=16.0,
            wall_ts=1700000016,
        )
        self.assertEqual(len(set_rep), 1)
        self.assertEqual([r["code"] for r in set_rep[0]["result"]], [0, 0, 0, 0, 0])
        self.assertEqual(gw.mesh.cmds_sent, 5)
        decoded_at_node = []
        for chunk in gw.pending_proxy_tx:
            decoded_at_node.extend(node.ingest_proxy_chunk(chunk))
        self.assertEqual(len(decoded_at_node), 5)
        # 2.1 -> SIG Generic OnOff Set (8202) to 0x00A4
        self.assertEqual(decoded_at_node[0]["opcode"], "8202")
        self.assertEqual(decoded_at_node[0]["dst"], 0x00A4)
        self.assertTrue(decoded_at_node[0]["data_hex"].startswith("01"))
        # 2.2 -> SIG Light Lightness Set (824c) 50% -> 32768 (0x8000 LE = 0080)
        self.assertEqual(decoded_at_node[1]["opcode"], "824c")
        self.assertTrue(decoded_at_node[1]["data_hex"].startswith("0080"))
        # 2.3 -> SIG Light CTL Temp Set (8264) 4000K (0x0FA0 LE = a00f0000)
        self.assertEqual(decoded_at_node[2]["opcode"], "8264")
        self.assertTrue(decoded_at_node[2]["data_hex"].startswith("a00f0000"))
        # 3.1 -> Xiaomi 0x038F MIoT Set (c38f03) siid=3 piid=1 val=3
        self.assertEqual(decoded_at_node[3]["opcode"], "c38f03")
        self.assertTrue(decoded_at_node[3]["data_hex"].startswith("030103"))
        # 4.1 -> element index 1 -> dst = 0x00A5, OnOff=0
        self.assertEqual(decoded_at_node[4]["opcode"], "8202")
        self.assertEqual(decoded_at_node[4]["dst"], 0x00A5)
        self.assertTrue(decoded_at_node[4]["data_hex"].startswith("00"))

        # 5. Simulated Mesh node sends encrypted status + event notifications -> gateway emits properties_changed & event_occured
        tx_chunks: list[bytes] = []
        tx_chunks.extend(node.build_mesh_access_tx(0x0001, bmp.OP_GEN_ONOFF_STATUS + b"\x01", mtu=69))
        tx_chunks.extend(node.build_mesh_access_tx(0x0001, bmp.OP_LIGHTNESS_STATUS + struct.pack("<H", 32768), mtu=69))
        tx_chunks.extend(node.build_mesh_access_tx(0x0001, bmp.OP_MIOT_STATUS + bytes([3, 1, 3]), mtu=69))
        tx_chunks.extend(node.build_mesh_access_tx(0x0001, bmp.OP_MIOT_EVENT + bytes([5, 1]), mtu=69))
        for c in tx_chunks:
            gw.handle_scanner_proxy_msg({"op": "proxy_rx", "chunk": c.hex()}, now=17.0, wall_ts=1700000017)
        uplink = gw.tick(now=17.5, wall_ts=1700000017)
        prop_rpcs = [u for u in uplink if u["method"] == "properties_changed"]
        evt_rpcs = [u for u in uplink if u["method"] == "event_occured"]
        self.assertEqual(len(prop_rpcs), 3)
        self.assertEqual(prop_rpcs[0]["params"], [{"did": "100009999", "siid": 2, "piid": 1, "value": True}])
        self.assertEqual(prop_rpcs[1]["params"], [{"did": "100009999", "siid": 2, "piid": 2, "value": 50}])
        self.assertEqual(prop_rpcs[2]["params"], [{"did": "100009999", "siid": 3, "piid": 1, "value": 3}])
        self.assertEqual(len(evt_rpcs), 1)
        self.assertEqual(evt_rpcs[0]["params"]["did"], "100009999")
        self.assertEqual(evt_rpcs[0]["params"]["siid"], 5)
        self.assertEqual(evt_rpcs[0]["params"]["eiid"], 1)

    @unittest.skipUnless(_HAS_CRYPTO, "cryptography not installed")
    def test_mesh_local_did_guard_unknown_did_parking_get_action_and_offline(self):
        gw, ctl = self._make_mesh_gateway(local_did="100000999")
        node = bmp.BleMeshProxyState()
        self.assertTrue(node.load_ctl_info(dict(ctl, uni_address=0x00B0), seq_seed=600))

        # 1. Router's own DID is NEVER intercepted (belongs to miio_spec_responder)
        self.assertEqual(
            gw.handle_downlink(
                {"id": 801, "method": "set_properties", "params": [{"did": "100000999", "siid": 5, "piid": 1, "value": False}]},
                now=20.0,
                wall_ts=1700000020,
            ),
            [],
        )

        # 2. Unknown Mesh DID parks set_properties, queries cloud, loads rules, then executes automatically
        park_out = gw.handle_downlink(
            {"id": 802, "method": "set_properties", "params": [{"did": "100008888", "siid": 2, "piid": 1, "value": True}]},
            now=21.0,
            wall_ts=1700000021,
        )
        self.assertEqual([m["method"] for m in park_out], ["_sync.ble_mesh_query_dev"])
        self.assertEqual(park_out[0]["params"], {"did": "100008888"})

        after_q = gw.handle_downlink(
            {
                "id": park_out[0]["id"],
                "result": {"pri_address": 0x00B0, "ele_num": 1, "did": "100008888", "pdid": 4001, "mac": "02:00:00:00:00:E1"},
            },
            now=21.2,
            wall_ts=1700000021,
        )
        # Still waiting on format_rules before executing parked set_properties
        rules_req = [m for m in after_q if m["method"] == "_sync.ble_mesh_format_rules"][0]
        gw.pending_proxy_tx.clear()
        after_rules = gw.handle_downlink(
            {
                "id": rules_req["id"],
                "result": {
                    "pdid": 4001,
                    "total": 1,
                    "key": ["siid", "piid", "format", "intvl", "delta", "index", "notify"],
                    "value": [[2, 1, "bool", 86400, 1, 0, "8204"]],
                },
            },
            now=21.4,
            wall_ts=1700000021,
        )
        self.assertEqual(after_rules, [{"id": 802, "result": [{"did": "100008888", "siid": 2, "piid": 1, "code": 0}]}])
        self.assertTrue(gw.pending_proxy_tx)

        # 3. Live get_properties waits for 0x2ADE status reply
        gw.pending_proxy_tx.clear()
        self.assertEqual(
            gw.handle_downlink(
                {"id": 803, "method": "get_properties", "params": [{"did": "100008888", "siid": 2, "piid": 1}]},
                now=22.0,
                wall_ts=1700000022,
            ),
            [],
        )
        self.assertTrue(gw.pending_proxy_tx)
        for c in node.build_mesh_access_tx(0x0001, bmp.OP_GEN_ONOFF_STATUS + b"\x00", mtu=69):
            gw.handle_scanner_proxy_msg({"op": "proxy_rx", "chunk": c.hex()}, now=22.2, wall_ts=1700000022)
        up = gw.tick(now=22.3, wall_ts=1700000022)
        get_reps = [m for m in up if m.get("id") == 803]
        self.assertEqual(get_reps, [{"id": 803, "result": [{"did": "100008888", "siid": 2, "piid": 1, "value": False, "code": 0}]}])

        # 4. MIoT action transmits OP_MIOT_ACTION (0xCA 8F 03)
        gw.pending_proxy_tx.clear()
        act_rep = gw.handle_downlink(
            {"id": 804, "method": "action", "params": {"did": "100008888", "siid": 2, "aiid": 1, "in": []}},
            now=23.0,
            wall_ts=1700000023,
        )
        self.assertEqual(act_rep, [{"id": 804, "result": {"did": "100008888", "siid": 2, "aiid": 1, "code": 0, "out": []}}])
        act_dec = []
        for c in gw.pending_proxy_tx:
            act_dec.extend(node.ingest_proxy_chunk(c))
        self.assertEqual(act_dec[0]["opcode"], "ca8f03")

        # 5. Non-Mesh DID negative-cached cleanly without emitting competing error replies
        non_mesh = gw.handle_downlink(
            {"id": 805, "method": "set_properties", "params": [{"did": "zigbee.999", "siid": 2, "piid": 1, "value": True}]},
            now=24.0,
            wall_ts=1700000024,
        )
        self.assertEqual([m["method"] for m in non_mesh], ["_sync.ble_mesh_query_dev"])
        self.assertEqual(
            gw.handle_downlink({"id": non_mesh[0]["id"], "error": {"code": -7, "message": "not found"}}, now=24.2),
            [],
        )
        self.assertEqual(
            gw.handle_downlink(
                {"id": 806, "method": "set_properties", "params": [{"did": "zigbee.999", "siid": 2, "piid": 1, "value": True}]},
                now=25.0,
            ),
            [],
        )

        # 6. miIO.get_subdev_list filters mesh vs ble
        m_list = gw.handle_downlink({"id": 807, "method": "miIO.get_subdev_list", "params": {"type": "mesh"}}, now=26.0)
        self.assertEqual([d["did"] for d in m_list[0]["result"]["devices"]], ["100008888"])
        b_list = gw.handle_downlink({"id": 808, "method": "miIO.get_subdev_list", "params": {"type": "ble"}}, now=26.0)
        self.assertEqual(b_list[0]["result"]["devices"], [])

        # 7. Periodic mesh keepalive (uptype=2) and offline eviction
        ka_out = gw.tick(now=120.0, wall_ts=1700000120)
        m_ka = [m for m in ka_out if m["method"] == "_sync.ble_mesh_keep_alive"]
        self.assertEqual(len(m_ka), 1)
        self.assertEqual(m_ka[0]["uptype"], 2)
        off_out = gw.tick(now=2500.0, wall_ts=1700002500)
        self.assertTrue(any(m["method"] == "_sync.ble_mesh_offline" for m in off_out))
        self.assertEqual(len(gw.mesh.devices_by_did), 0)


if __name__ == "__main__":
    unittest.main()
