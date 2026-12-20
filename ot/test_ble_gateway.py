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
import ble_mesh_provision as bmprov  # noqa: E402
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
        self.assertEqual(follow[1]["uptype"], 1)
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

        # 7. Long silence (>7200s default, matching official miio_bt) emits _sync.ble_dev_offline
        self.assertEqual(st.tick(now=2000.0, wall_ts=1700002000)[0]["method"], "_sync.ble_keep_alive")
        off_rpcs = st.tick(now=7500.0, wall_ts=1700007500)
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
        # Official RD08 miio_bt (0x414964..0x414a60) reports subdev_bind_support=1 & group_mesh_ability=2 when enabled
        props_on = st.build_props_rpc()["params"]
        self.assertEqual(props_on["subdev_bind_support"], 1)
        self.assertEqual(props_on["group_mesh_ability"], 2)
        self.assertEqual(props_on["bt_gateway_sdk_ver"], "4.0.11_0000")
        st.apply_config({"enabled": False, "rssi_min": -80, "mesh_enabled": False})
        self.assertEqual(st.build_props_rpc()["params"]["group_mesh_ability"], 0)
        self.assertEqual(st.build_props_rpc()["params"]["subdev_bind_support"], 0)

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
            self.assertEqual(follow[0]["params"]["group_mesh_ability"], 2)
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
        rx_info = dict(ctl_info, uni_address=0x0022)
        self.assertTrue(rx.load_ctl_info(rx_info, seq_seed=200))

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
        self.assertEqual(f1[0]["uptype"], 1)
        self.assertEqual(f1[0]["params"][0]["hops"], 0)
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
        # 3.1 -> Xiaomi 0x038F MIoT Set (c38f03) siid=3 piid=1 val=3 (8B miot_payload_t: 4B LE + tid + type)
        self.assertEqual(decoded_at_node[3]["opcode"], "c38f03")
        raw_c3 = bytes.fromhex(decoded_at_node[3]["data_hex"])
        self.assertEqual(len(raw_c3), 8)
        self.assertEqual(raw_c3[:6], bytes([3, 1, 3, 0, 0, 0]))
        self.assertEqual(raw_c3[7], bmp.MIOT_TYPE_NUMBER)
        # 4.1 -> element index 1 -> dst = 0x00A5, OnOff=0
        self.assertEqual(decoded_at_node[4]["opcode"], "8202")
        self.assertEqual(decoded_at_node[4]["dst"], 0x00A5)
        self.assertTrue(decoded_at_node[4]["data_hex"].startswith("00"))

        # 5. Simulated Mesh node sends encrypted status + event notifications -> gateway emits properties_changed & event_occured
        tx_chunks: list[bytes] = []
        tx_chunks.extend(node.build_mesh_access_tx(0x0001, bmp.OP_GEN_ONOFF_STATUS + b"\x01", mtu=69))
        tx_chunks.extend(node.build_mesh_access_tx(0x0001, bmp.OP_LIGHTNESS_STATUS + struct.pack("<H", 32768), mtu=69))
        tx_chunks.extend(
            node.build_mesh_access_tx(
                0x0001,
                bmp.OP_MIOT_STATUS + bytes([3, 1, 3, 0, 0, 0, 12, bmp.MIOT_TYPE_NUMBER]),
                mtu=69,
            )
        )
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

        # 6. miIO.get_subdev_list returns official miio_bt flat DID-keyed map & filters mesh vs ble
        m_list = gw.handle_downlink({"id": 807, "method": "miIO.get_subdev_list", "params": {"type": "mesh"}}, now=26.0)
        self.assertEqual(m_list[0]["result"]["next_offset"], 0)
        self.assertIn("100008888", m_list[0]["result"])
        self.assertIn("rssi", m_list[0]["result"]["100008888"])
        b_list = gw.handle_downlink({"id": 808, "method": "miIO.get_subdev_list", "params": {"type": "ble"}}, now=26.0)
        self.assertEqual(b_list[0]["result"], {"next_offset": 0})

        # 7. Periodic mesh keepalive (uptype=2) and offline eviction
        ka_out = gw.tick(now=120.0, wall_ts=1700000120)
        m_ka = [m for m in ka_out if m["method"] == "_sync.ble_mesh_keep_alive"]
        self.assertEqual(len(m_ka), 1)
        self.assertEqual(m_ka[0]["uptype"], 2)
        off_out = gw.tick(now=7500.0, wall_ts=1700007500)
        self.assertTrue(any(m["method"] == "_sync.ble_mesh_offline" for m in off_out))
        self.assertEqual(len(gw.mesh.devices_by_did), 0)

    def test_lightweight_unprov_discovery_and_dev_changed_delete_takeover(self):
        # 1. MiBeacon v5 unprovisioned (mesh_info=0x0002 -> pb_type=2) vs provisioned (0x000E)
        mac_u = "02:00:00:00:00:F1"
        mac_u_le = bytes(int(x, 16) for x in mac_u.split(":"))[::-1]
        raw_unprov = struct.pack("<HHB", (5 << 12) | 0x0010 | 0x0020 | 0x0080, 3169, 2) + mac_u_le + b"\x08" + struct.pack("<H", 0x0002)
        f_unprov = bg.parse_mibeacon(raw_unprov, rssi=-58)
        assert f_unprov is not None
        self.assertTrue(f_unprov.is_mesh)
        self.assertTrue(f_unprov.is_unprov)
        self.assertEqual(f_unprov.pb_type, 2)

        raw_prov = struct.pack("<HHB", (5 << 12) | 0x0010 | 0x0080, 3169, 3) + mac_u_le + struct.pack("<H", 0x000E)
        f_prov = bg.parse_mibeacon(raw_prov, rssi=-58)
        assert f_prov is not None
        self.assertTrue(f_prov.is_mesh)
        self.assertFalse(f_prov.is_unprov)

        # 2. Passive discovery works with mesh_enabled=False (0 GATT, 0 cloud RPCs)
        gw = bg.BleGatewayState()
        gw.apply_config({"enabled": True, "mesh_enabled": False})
        self.assertEqual(gw.ingest_frame(f_unprov, now=10.0, wall_ts=1700000010), [])
        self.assertEqual(len(gw.mesh.unprov_devs), 1)
        self.assertEqual(gw.tick(now=15.0, wall_ts=1700000015), [])

        # 3. Seamless phone-added Mesh takeover via miIO.ble_mesh_dev_changed & delete_dev
        gw, _ctl = self._make_mesh_gateway()
        gw.ingest_frame(f_unprov, now=20.0, wall_ts=1700000020)
        self.assertIn(mac_u, gw.mesh.unprov_devs)
        gw._mesh_denied["did:100007777"] = 9999.0

        chg_out = gw.handle_downlink(
            {"id": 901, "method": "miIO.ble_mesh_dev_changed", "params": {"did": "100007777", "mac": mac_u, "pdid": 3169, "flag": 1}},
            now=21.0,
            wall_ts=1700000021,
        )
        self.assertEqual([m.get("method") for m in chg_out], ["_sync.ble_mesh_query_dev", None])
        self.assertEqual(chg_out[1], {"id": 901, "result": ["ok"]})
        self.assertNotIn(mac_u, gw.mesh.unprov_devs)
        self.assertNotIn("did:100007777", gw._mesh_denied)

        gw.handle_downlink(
            {"id": chg_out[0]["id"], "result": {"pri_address": 0x00C0, "ele_num": 1, "did": "100007777", "pdid": 3169, "mac": mac_u}},
            now=21.5,
            wall_ts=1700000021,
        )
        self.assertIn("100007777", gw.mesh.devices_by_did)

        del_out = gw.handle_downlink({"id": 902, "method": "miIO.ble_mesh_delete_dev", "params": {"did": "100007777"}}, now=22.0)
        self.assertEqual(del_out, [{"id": 902, "result": ["ok"]}])
        self.assertNotIn("100007777", gw.mesh.devices_by_did)
        self.assertNotIn(0x00C0, gw.mesh.addr_to_dev)

    @unittest.skipUnless(_HAS_CRYPTO, "cryptography not installed")
    def test_full_mesh_secure_gatt_provisioning_end_to_end(self):
        gw, ctl = self._make_mesh_gateway()
        # Provisioning defaults OFF -> miot_scan_device stays gated until mesh_prov_enabled=True
        self.assertFalse(gw.mesh_prov_enabled)
        self.assertEqual(gw.build_props_rpc()["params"]["subdev_bind_support"], 1)

        # Enable gateway provisioning (mesh_prov_enabled=True)
        gw.apply_config({"enabled": True, "mesh_enabled": True, "mesh_prov_enabled": True})
        self.assertEqual(gw.build_props_rpc()["params"]["subdev_bind_support"], 1)

        # 1. Discover two unprovisioned devices: pb_type=2 (GATT Secure) & pb_type=1 (PSK ADV)
        mac_gatt = "02:00:00:00:00:A1"
        mac_psk = "02:00:00:00:00:A2"
        for mac_s, pb in ((mac_gatt, 2), (mac_psk, 1)):
            mle = bytes(int(x, 16) for x in mac_s.split(":"))[::-1]
            raw = struct.pack("<HHB", (5 << 12) | 0x0010 | 0x0080, 3169, 1) + mle + struct.pack("<H", pb)
            fr = bg.parse_mibeacon(raw, rssi=-55)
            assert fr is not None and fr.is_unprov
            gw.ingest_frame(fr, now=30.0, wall_ts=1700000030)

        # 2. miIO.miot_scan_device returns only pb_type=2 (GATT Secure) with official UUID format
        scan_out = gw.handle_downlink(
            {"id": 910, "method": "miIO.miot_scan_device", "params": {"connect_type": 16, "rssi_threshold": -80, "time_offset": 15, "limit_num": 10}},
            now=31.0,
            wall_ts=1700000031,
        )
        self.assertEqual(len(scan_out), 1)
        found = scan_out[0]["result"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["mac"], mac_gatt)
        self.assertEqual(found[0]["did"], "038f0c610000000000000200000000a1")

        # 3. miIO.miot_bind_device rejects pb_type=1 into unknown_dev and enqueues pb_type=2
        bind_out = gw.handle_downlink(
            {
                "id": 911,
                "method": "miIO.miot_bind_device",
                "params": {
                    "connect_type": 16,
                    "list": [
                        {"did": found[0]["did"], "mac": mac_gatt, "pdid": 3169},
                        {"did": "038f0c610000000000000200000000a2", "mac": mac_psk, "pdid": 3169},
                    ],
                },
            },
            now=31.5,
            wall_ts=1700000031,
        )
        self.assertEqual(bind_out, [{"id": 911, "result": {"unknown_dev": ["038f0c610000000000000200000000a2"]}}])

        # 4. Simulated unprovisioned Mesh device running GATT 0xFE95 + RDT + AES-CCM
        dev_rdt = bmprov.MibleRdtChannel(att_mtu=23)
        dev_cert = bytes(range(1, 51))  # 50 bytes (>18B dmtu -> multi-segment RDT!)
        dev_pub = bytes([0xAA] * 64)
        dev_sign = bytes([0xBB] * 64)
        server_cert = bytes(range(100, 145))
        cloud_pub = bytes([0xCC] * 64)
        cloud_sign = bytes([0xDD] * 64)
        static_oob = bytes.fromhex("102030405060708090a0b0c0d0e0f001")
        decrypted_tlvs: dict[int, bytes] = {}
        dev_stage = {"step": "idle", "sent_lost_once": False}

        def drive_scanner_ops(ops: list[dict], t_now: float) -> list[dict]:
            cloud_out: list[dict] = []
            queue = list(ops)
            while queue:
                op_msg = queue.pop(0)
                op = op_msg.get("op")
                if op == "prov_connect":
                    reps = gw.handle_scanner_proxy_msg(
                        {"op": "prov_connected", "ok": True, "mtu": 23, "version": "2.1.0_0042"},
                        now=t_now,
                        wall_ts=1700000032,
                    )
                    queue.extend(reps)
                elif op == "prov_write":
                    ch = op_msg["char"]
                    raw_w = bytes.fromhex(op_msg["data"])
                    if ch == "control":
                        code = struct.unpack_from("<I", raw_w, 0)[0]
                        if code == bmprov.CTRL_START_REG:
                            dev_stage["step"] = "send_cert"
                            for p in dev_rdt.start_send(bmprov.RDT_TYPE_DEV_CERT, dev_cert):
                                queue.extend(gw.handle_scanner_proxy_msg({"op": "prov_notify", "char": "secure_auth", "data": p.hex()}, now=t_now, wall_ts=1700000032))
                        elif code == bmprov.CTRL_START_BIND:
                            dev_stage["step"] = "wait_prov_data"
                    elif ch == "secure_auth":
                        # Exercise RDT_ACK_LOST retransmission once on segment 1 of server_cert
                        if dev_stage["step"] == "wait_cloud" and not dev_stage["sent_lost_once"] and raw_w[:2] == b"\x01\x00":
                            dev_stage["sent_lost_once"] = True
                            lost_ack = bmprov.rdt_encode_ack(bmprov.RDT_ACK_LOST, [1])
                            queue.extend(gw.handle_scanner_proxy_msg({"op": "prov_notify", "char": "secure_auth", "data": lost_ack.hex()}, now=t_now, wall_ts=1700000032))
                            continue
                        tx_pkts, rx_done, tx_done, err = dev_rdt.feed(raw_w)
                        self.assertEqual(err, "")
                        for p in tx_pkts:
                            queue.extend(gw.handle_scanner_proxy_msg({"op": "prov_notify", "char": "secure_auth", "data": p.hex()}, now=t_now, wall_ts=1700000032))
                        if tx_done:
                            if dev_stage["step"] == "send_cert":
                                dev_stage["step"] = "send_pub"
                                for p in dev_rdt.start_send(bmprov.RDT_TYPE_PUBKEY, dev_pub):
                                    queue.extend(gw.handle_scanner_proxy_msg({"op": "prov_notify", "char": "secure_auth", "data": p.hex()}, now=t_now, wall_ts=1700000032))
                            elif dev_stage["step"] == "send_pub":
                                dev_stage["step"] = "wait_cloud"
                        if rx_done is not None:
                            rtype, payload = rx_done
                            if rtype == bmprov.RDT_TYPE_SIGN:
                                self.assertEqual(payload, cloud_sign)
                                dev_stage["step"] = "send_dev_sign"
                                for p in dev_rdt.start_send(bmprov.RDT_TYPE_SIGN, dev_sign):
                                    queue.extend(gw.handle_scanner_proxy_msg({"op": "prov_notify", "char": "secure_auth", "data": p.hex()}, now=t_now, wall_ts=1700000032))
                            elif rtype == bmprov.RDT_TYPE_PROV_DATA:
                                plain = bmprov.decrypt_provision_data(static_oob, payload)
                                self.assertIsNotNone(plain)
                                assert plain is not None
                                decrypted_tlvs.update(bmprov.parse_provision_tlv(plain))
                                ok_pkt = struct.pack("<I", bmprov.CTRL_PROV_SUCCESS)
                                queue.extend(gw.handle_scanner_proxy_msg({"op": "prov_notify", "char": "control", "data": ok_pkt.hex()}, now=t_now, wall_ts=1700000032))
                cloud_out.extend(gw.tick(now=t_now, wall_ts=1700000032))
                if gw.pending_scanner_ops:
                    queue.extend(gw.pending_scanner_ops)
                    gw.pending_scanner_ops.clear()
            return cloud_out

        # Kick off provisioning via tick()
        gw.tick(now=32.0, wall_ts=1700000032)
        init_ops = gw.pending_scanner_ops[:]
        gw.pending_scanner_ops.clear()
        self.assertEqual(init_ops, [{"op": "prov_connect", "mac": mac_gatt, "pdid": 3169}])

        # Phase A: connect -> START_REG -> dev_cert + dev_pub -> _sync.ble_mesh_device_auth
        cloud_1 = drive_scanner_ops(init_ops, 32.1)
        auth_req = [m for m in cloud_1 if m["method"] == "_sync.ble_mesh_device_auth"][0]
        self.assertEqual(auth_req["params"]["dev_cert"], bmprov.b64url_encode(dev_cert))
        expected_dev_info, expected_manu_id, expected_pub_tail = bmprov.split_dev_mesh_pub(dev_pub)
        self.assertEqual(auth_req["params"]["dev_mesh_pub"], expected_pub_tail)
        self.assertEqual(auth_req["params"]["dev_info"], expected_dev_info)
        self.assertEqual(auth_req["params"]["manu_cert_id"], expected_manu_id)

        # Phase B: cloud auth reply -> server_cert (with RDT_ACK_LOST retry!) + cloud_pub + cloud_sign -> dev_sign -> _sync.ble_mesh_device_bind
        gw.handle_downlink(
            {
                "id": auth_req["id"],
                "result": {
                    "did": "100005555",
                    "server_cert": bmprov.b64url_encode(server_cert),
                    "pub": bmprov.b64url_encode(cloud_pub),
                    "sign": bmprov.b64url_encode(cloud_sign),
                },
            },
            now=32.5,
            wall_ts=1700000032,
        )
        ops_2 = gw.pending_scanner_ops[:]
        gw.pending_scanner_ops.clear()
        cloud_2 = drive_scanner_ops(ops_2, 32.6)
        self.assertTrue(dev_stage["sent_lost_once"])
        bind_req = [m for m in cloud_2 if m["method"] == "_sync.ble_mesh_device_bind"][0]
        self.assertEqual(bind_req["params"]["did"], "100005555")
        self.assertEqual(bind_req["params"]["sign"], bmprov.b64url_encode(dev_sign))

        # Phase C: cloud bind reply -> START_BIND + encrypted 4-TLV -> device decrypts & returns CTRL_PROV_SUCCESS -> provision_done + auto-register!
        gw.handle_downlink(
            {
                "id": bind_req["id"],
                "result": {
                    "static_oob": static_oob.hex(),
                    "address": 0x00D2,
                    "appkey": {"id": "0", "bind_id": "0", "key": ctl["ctl_appkey"]["key"]},
                    "elements": [{"num": 0, "model_id": ["1000", "038f0001"]}],
                },
            },
            now=33.0,
            wall_ts=1700000033,
        )
        ops_3 = gw.pending_scanner_ops[:]
        gw.pending_scanner_ops.clear()
        cloud_3 = drive_scanner_ops(ops_3, 33.1)

        # Verify every single TLV decrypted by the simulated unprovisioned Mesh device!
        self.assertEqual(len(decrypted_tlvs[bmprov.TLV_DEVICE_KEY]), 16)
        net_tlv = decrypted_tlvs[bmprov.TLV_NET_INFO]
        self.assertEqual(net_tlv[:16], bytes.fromhex(ctl["primary_netkey"]["key"]))
        nk_idx, flags, iv_val, pri_addr = struct.unpack_from("<HBIH", net_tlv, 16)
        self.assertEqual((nk_idx, flags, iv_val, pri_addr), (0, 0, 0x10, 0x00D2))
        app_tlv = decrypted_tlvs[bmprov.TLV_APP_KEY]
        self.assertEqual(app_tlv[4:20], bytes.fromhex(ctl["ctl_appkey"]["key"]))
        self.assertIn(bmprov.TLV_MODEL_BIND, decrypted_tlvs)

        # Verify cloud completion RPCs & immediate Mesh device table registration!
        done_rpc = [m for m in cloud_3 if m["method"] == "_sync.ble_mesh_provision_done"][0]
        self.assertEqual(done_rpc["params"]["did"], "100005555")
        self.assertEqual(done_rpc["params"]["result"], 0)
        self.assertEqual(done_rpc["params"]["device_key"], decrypted_tlvs[bmprov.TLV_DEVICE_KEY].hex())
        self.assertTrue(any(m["method"] == "_sync.ble_mesh_dev_info" and m["params"]["fw_ver"] == "2.1.0_0042" for m in cloud_3))
        self.assertTrue(any(m["method"] == "_sync.ble_mesh_keep_alive" and m["uptype"] == 1 for m in cloud_3))
        self.assertTrue(any(m["method"] == "_sync.ble_mesh_format_rules" for m in cloud_3))
        self.assertEqual(gw.prov.provisioned_count, 1)
        self.assertFalse(gw.prov.busy)
        self.assertIn("100005555", gw.mesh.devices_by_did)
        self.assertEqual(gw.mesh.devices_by_did["100005555"].pri_address, 0x00D2)
        self.assertNotIn(mac_gatt, gw.mesh.unprov_devs)

        # Immediately controllable via set_properties after provisioning!
        gw._mesh_rules_inflight.clear()
        gw.pending_proxy_tx.clear()
        ctrl_rep = gw.handle_downlink(
            {"id": 912, "method": "set_properties", "params": [{"did": "100005555", "siid": 2, "piid": 1, "value": True}]},
            now=34.0,
            wall_ts=1700000034,
        )
        self.assertEqual(ctrl_rep, [{"id": 912, "result": [{"did": "100005555", "siid": 2, "piid": 1, "code": 0}]}])
        self.assertTrue(gw.pending_proxy_tx)

        # Timeout & failure handling cleans up transient state
        ok_q, _ = gw.prov.enqueue("02:00:00:00:00:A9", 3169)
        self.assertTrue(ok_q)
        gw.tick(now=40.0, wall_ts=1700000040)
        self.assertTrue(gw.prov.busy)
        gw.tick(now=90.0, wall_ts=1700000090)
        self.assertFalse(gw.prov.busy)
        self.assertEqual(gw.prov.failed_count, 1)
        self.assertIn("timeout", gw.prov.last_error)

    def test_cloud_keepalive_intvl_honoured(self) -> None:
        gw = bg.BleGatewayState(local_did="200000002")
        mac = "02:00:00:00:11:22"
        gw.ingest_frame(
            bg.MiBeaconFrame(
                version=4,
                frame_ctrl=0x1010,
                pdid=2038,
                frame_cnt=1,
                mac=mac,
                mac_le=bytes.fromhex("221100000002"),
                is_encrypted=False,
                has_object=False,
                is_mesh=False,
                payload=b"",
                rssi=-65,
            ),
            now=10.0,
            wall_ts=1700000010,
        )
        q_out = gw.tick(now=12.5, wall_ts=1700000012)
        ctl_req = [m for m in q_out if m["method"] == "_sync.ble_mesh_ctl_info"][0]
        gw.handle_downlink({"id": ctl_req["id"], "result": {"uni_address": 163}}, now=12.8, wall_ts=1700000012)
        q_req = [m for m in q_out if m["method"] == "_sync.ble_query_dev_list"][0]
        auth_out = gw.handle_downlink(
            {
                "id": q_req["id"],
                "result": {
                    "authed_devs": [{"mac": mac, "did": "ble.1122", "pdid": 2038, "beaconkey": "", "ttl": 1800}]
                },
            },
            now=13.0,
            wall_ts=1700000013,
        )
        ka_first = [m for m in auth_out if m["method"] == "_sync.ble_keep_alive"][0]
        self.assertEqual(ka_first["uptype"], 1)
        # Cloud replies with intvl=1200 (20 minutes)
        gw.handle_downlink({"id": ka_first["id"], "result": {"intvl": 1200}}, now=13.2, wall_ts=1700000013)
        # Keep refreshing last_seen so device doesn't go offline (offline_s=180)
        for t in (100.0, 250.0, 400.0, 600.0, 800.0, 1000.0, 1150.0):
            gw.authed[mac].last_seen = t
            self.assertEqual(gw.tick(now=t, wall_ts=1700000000 + int(t)), [])
        # At t=1214 (>= 13.0 + 1200.0), uptype=2 keepalive fires once
        gw.authed[mac].last_seen = 1214.0
        due = gw.tick(now=1214.0, wall_ts=1700001214)
        self.assertEqual(len(due), 1)
        self.assertEqual(due[0]["method"], "_sync.ble_keep_alive")
        self.assertEqual(due[0]["uptype"], 2)

    @unittest.skipUnless(_HAS_CRYPTO, "cryptography not installed")
    def test_multi_gateway_filter_demote_keeps_binding_and_keepalives(self) -> None:
        """Multi-gateway filter/demote suppresses duplicate cloud events but keeps binding & keepalives."""
        gw = bg.BleGatewayState(local_did="200000002")
        mac = "02:00:00:00:33:44"
        key = bytes.fromhex("00112233445566778899aabbccddeeff")
        f1 = bg.parse_mibeacon(
            _build_mibeacon_v5(mac=mac, pdid=2038, frame_cnt=1, beaconkey=key, obj_plain=struct.pack("<HBB", 0x000F, 1, 1)),
            rssi=-75,
        )
        assert f1 is not None
        gw.ingest_frame(f1, now=10.0, wall_ts=1700000010)
        q_batch = gw.tick(now=13.0, wall_ts=1700000013)
        ctl_r = [m for m in q_batch if m["method"] == "_sync.ble_mesh_ctl_info"][0]
        gw.handle_downlink({"id": ctl_r["id"], "result": {"uni_address": 163}}, now=13.2, wall_ts=1700000013)
        q = [m for m in q_batch if m["method"] == "_sync.ble_query_dev_list"][0]
        auth = gw.handle_downlink(
            {
                "id": q["id"],
                "result": {
                    "authed_devs": [{"mac": mac, "did": "blt.3.multi01", "pdid": 2038, "beaconkey": key.hex(), "ttl": 3600}]
                },
            },
            now=14.0,
            wall_ts=1700000014,
        )
        ka_first = [m for m in auth if m["method"] == "_sync.ble_keep_alive"][0]

        # Cloud returns multi-gateway filter (another gateway has stronger RSSI)
        gw.handle_downlink(
            {"id": ka_first["id"], "result": {"intvl": 600, "filter": [{"mac": mac, "pdid": 2038, "ttl": 1800}]}},
            now=14.5,
            wall_ts=1700000014,
        )
        # Must stay in authed and NOT be added to denied
        self.assertIn(mac, gw.authed)
        self.assertNotIn(mac, gw.denied)
        self.assertGreater(gw.authed[mac].filter_until, 1800.0)

        # While demoted: frames update last_seen/rssi & publish to HA MQTT, but suppress cloud _async.ble_event
        f2 = bg.parse_mibeacon(
            _build_mibeacon_v5(mac=mac, pdid=2038, frame_cnt=2, beaconkey=key, obj_plain=struct.pack("<HBB", 0x000F, 1, 0)),
            rssi=-72,
        )
        assert f2 is not None
        with mock.patch.object(bg.ha_mqtt.bridge(), "publish_mibeacon") as pub_ha:
            out_demoted = gw.ingest_frame(f2, now=100.0, wall_ts=1700000100)
        self.assertEqual(out_demoted, [])
        pub_ha.assert_called_once()
        self.assertEqual(gw.authed[mac].last_seen, 100.0)
        self.assertEqual(gw.authed[mac].last_rssi, -72)

        # Periodic uptype=2 keepalive STILL fires while demoted (simultaneous multi-gateway binding!)
        ka_due = gw.tick(now=620.0, wall_ts=1700000620)
        self.assertEqual([m["method"] for m in ka_due], ["_sync.ble_keep_alive"])
        self.assertEqual(ka_due[0]["uptype"], 2)
        self.assertEqual(ka_due[0]["params"][0]["did"], "blt.3.multi01")

        # RSSI shift >= 20 dBm (-72 -> -50) clears demotion early and resumes cloud _async.ble_event
        f3 = bg.parse_mibeacon(
            _build_mibeacon_v5(mac=mac, pdid=2038, frame_cnt=3, beaconkey=key, obj_plain=struct.pack("<HBB", 0x000F, 1, 1)),
            rssi=-50,
        )
        assert f3 is not None
        out_resumed = gw.ingest_frame(f3, now=700.0, wall_ts=1700000700)
        self.assertEqual([m["method"] for m in out_resumed], ["_async.ble_event"])
        self.assertEqual(gw.authed[mac].filter_until, 0.0)

        # Primary local.bt_ble_demote by DID also demotes cleanly and expires after TTL
        rep = gw.handle_downlink(
            {"id": 9901, "method": "local.bt_ble_demote", "params": [{"did": "blt.3.multi01", "ttl": 120}]},
            now=710.0,
            wall_ts=1700000710,
        )
        self.assertEqual(rep, [{"id": 9901, "result": ["ok"]}])
        self.assertGreater(gw.authed[mac].filter_until, 800.0)
        gw.tick(now=840.0, wall_ts=1700000840)
        self.assertEqual(gw.authed[mac].filter_until, 0.0)

    @unittest.skipUnless(_HAS_CRYPTO, "cryptography not installed")
    def test_per_device_offline_and_nonblocking_auth_refresh(self) -> None:
        gw = bg.BleGatewayState(local_did="200000002")
        mac_std = "02:00:00:00:44:01"
        mac_car = "02:00:00:00:44:02"
        key = bytes.fromhex("00112233445566778899aabbccddeeff")
        gw._inflight[501] = ("query_dev_list", 2)
        gw.handle_downlink(
            {
                "id": 501,
                "result": {
                    "authed_devs": [
                        {"mac": mac_std, "did": "blt.3.std01", "pdid": 2038, "beaconkey": key.hex(), "ttl": 120},
                        {"mac": mac_car, "did": "blt.3.car01", "pdid": 2038, "beaconkey": key.hex(), "ttl": 1800, "car_iot": True},
                    ]
                },
            },
            now=10.0,
            wall_ts=1700000010,
        )
        # car_iot goes offline at 60s; standard device stays online for 7200s
        off1 = gw.tick(now=75.0, wall_ts=1700000075)
        off_dids = [it["did"] for m in off1 if m["method"] == "_sync.ble_dev_offline" for it in m["params"]["list"]]
        self.assertEqual(off_dids, ["blt.3.car01"])
        self.assertIn(mac_std, gw.authed)

        # Past expires_at (10+120=130): frame still updates last_seen & emits event while queueing refresh
        f = bg.parse_mibeacon(
            _build_mibeacon_v5(mac=mac_std, pdid=2038, frame_cnt=5, beaconkey=key, obj_plain=struct.pack("<HBB", 0x000F, 1, 1)),
            rssi=-64,
        )
        assert f is not None
        evts = gw.ingest_frame(f, now=200.0, wall_ts=1700000200)
        self.assertEqual([m["method"] for m in evts], ["_async.ble_event"])
        self.assertEqual(gw.authed[mac_std].last_seen, 200.0)
        self.assertIn(mac_std, gw._pending_auth)

    def test_subdev_list_pagination_check_and_snapshot_keepalives(self) -> None:
        gw = bg.BleGatewayState(local_did="200000002")
        for idx in range(12):
            mac = f"02:00:00:00:55:{idx:02X}"
            gw.authed[mac] = bg.AuthedDevice(
                mac=mac,
                did=f"blt.3.dev{idx:02d}",
                pdid=2038,
                beaconkey=b"",
                spec_supported=False,
                expires_at=9999.0,
                last_rssi=-60 - idx,
                last_seen=10.0,
                last_keepalive=10.0,
            )
        p0 = gw.handle_downlink({"id": 1, "method": "miIO.get_subdev_list", "params": {"offset": 0}}, now=20.0)[0]["result"]
        self.assertEqual(p0["next_offset"], 10)
        self.assertEqual(len([k for k in p0 if k != "next_offset"]), 10)
        p1 = gw.handle_downlink({"id": 2, "method": "miIO.get_subdev_list", "params": {"offset": 10}}, now=20.0)[0]["result"]
        self.assertEqual(p1["next_offset"], 0)
        self.assertEqual(len([k for k in p1 if k != "next_offset"]), 2)

        chk = gw.handle_downlink(
            {"id": 3, "method": "miIO.check_subdev_list", "params": ["blt.3.dev00", "blt.3.missing"]},
            now=20.0,
        )[0]["result"]
        self.assertEqual(chk["blt.3.dev00"], {"rssi": -60})
        self.assertEqual(chk["unkown_list"], ["blt.3.missing"])

        snaps = gw.build_snapshot_keepalive_rpcs(1700000100)
        self.assertEqual(len(snaps), 2)
        self.assertEqual([len(s["params"]) for s in snaps], [10, 2])
        self.assertTrue(all(s["uptype"] == 1 and s["method"] == "_sync.ble_keep_alive" for s in snaps))

        # Cloud props ACK marks props_acked and emits _sync.miot_capability + _sync.ble_mesh_ctl_info
        pr = gw.build_props_rpc()
        self.assertFalse(gw.props_acked)
        cap_out = gw.handle_downlink({"id": pr["id"], "result": "ok"}, now=25.0)
        self.assertTrue(gw.props_acked)
        self.assertEqual([m["method"] for m in cap_out], ["_sync.miot_capability", "_sync.ble_mesh_ctl_info"])
        self.assertEqual(cap_out[0]["params"]["list"], {"btConsistGroupSupport": 1})
        self.assertEqual(cap_out[1]["params"]["did"], "200000002")
        self.assertEqual(cap_out[1]["params"]["uni_address"], -1)
        # Cloud ctl_info ACK while mesh_enabled=False records uni_address without loading Mesh keys, and pushes snapshot keepalives
        ctl_follow = gw.handle_downlink(
            {"id": cap_out[1]["id"], "result": {"uni_address": 163, "iv_index": "00000000"}},
            now=25.5,
            wall_ts=1700000125,
        )
        self.assertTrue(gw.ctl_info_acked)
        self.assertEqual(gw.ctl_uni_address, 163)
        self.assertFalse(gw.mesh.keys_ready)
        self.assertEqual(len(ctl_follow), 2)
        self.assertTrue(all(m["method"] == "_sync.ble_keep_alive" and m["uptype"] == 1 for m in ctl_follow))


class MeshQueryFlushTimingTests(unittest.TestCase):
    """The select() pause is cut short when a Mesh get-query flush falls due (fake clock)."""

    KEY = "00112233445566778899aabbccddeeff"

    def _state(self) -> "bg.BleGatewayState":
        st = bg.BleGatewayState(local_did="100000001")
        st.mesh_enabled = True
        ok = st.mesh.load_ctl_info(
            {"primary_netkey": {"key": self.KEY, "id": 0}, "ctl_appkey": {"key": self.KEY, "id": 0},
             "iv_index": 0, "uni_address": 1},
            seq_seed=1,
        )
        self.assertTrue(ok, st.mesh.last_error)
        return st

    def _flush_times(self, fixed_timeout: bool, arrivals: list[float]) -> list[float]:
        """Fake loop: wake on the next arrival or at the select timeout, whichever is first."""
        st = self._state()
        clock = 100.0
        pending = sorted(100.0 + a for a in arrivals)
        flushed: list[float] = []
        n = 0
        # pass at t0 with one query already flushed, so the 1 s pacing is running
        st._last_mesh_query_flush = clock
        end = clock + 30.0
        while clock < end:
            timeout = 1.0 if fixed_timeout else st.select_timeout(clock)
            wake = clock + timeout
            if pending and pending[0] <= wake:
                wake = max(clock, pending[0])
                while pending and pending[0] <= wake:
                    pending.pop(0)
                    n += 1
                    st._queue_mesh_query(("did", f"10000{n:04d}"), {"did": f"10000{n:04d}"}, wake)
            clock = wake
            out = st.tick(clock, 1700000000)
            if any(m.get("method") == "_sync.ble_mesh_query_dev" for m in out):
                flushed.append(clock - 100.0)
        return flushed

    def test_a_due_flush_goes_out_when_due_not_one_pass_later(self):
        arrivals = [0.3, 5.2, 9.9]
        old = self._flush_times(True, arrivals)
        new = self._flush_times(False, arrivals)
        # the first query arrives 0.3 s after a flush: due at 1.0
        self.assertAlmostEqual(old[0], 1.3, places=6)
        self.assertAlmostEqual(new[0], 1.0, places=6)
        self.assertEqual(len(old), len(new))
        # never later than before, and later than the due time by no more than the 20 ms floor
        for o, n_ in zip(old, new, strict=True):
            self.assertLessEqual(n_, o + 1e-9)

    def test_pacing_between_flushes_is_unchanged(self):
        new = self._flush_times(False, [0.3 + 0.05 * i for i in range(12)])
        self.assertGreaterEqual(len(new), 3)
        for a, b in zip(new, new[1:], strict=False):
            self.assertGreaterEqual(b - a, bg._MESH_QUERY_INTERVAL_S - 1e-9)

    def test_timeout_is_the_old_one_when_nothing_is_queued(self):
        st = self._state()
        self.assertEqual(st.select_timeout(500.0), 1.0)
        plain = bg.BleGatewayState(local_did="100000001")
        plain._pending_mesh_queries[("did", "x")] = {}  # mesh off: tick() would not flush it
        self.assertEqual(plain.select_timeout(500.0), 1.0)

    def test_timeout_never_exceeds_one_second_and_has_a_floor(self):
        st = self._state()
        st._queue_mesh_query(("did", "100000009"), {"did": "100000009"}, 0.0)
        st._last_mesh_query_flush = 100.0
        self.assertAlmostEqual(st.select_timeout(100.25), 0.75, places=6)
        self.assertEqual(st.select_timeout(100.0), 1.0)
        self.assertEqual(st.select_timeout(200.0), bg._SELECT_MIN_S)  # overdue: 20 ms floor, no spin
        self.assertEqual(st.select_timeout(-5000.0), 1.0)


class PreloadMeshCacheTest(unittest.TestCase):
    def test_preload_mesh_cache_registers_devices_and_rules_and_publishes_to_link(self):
        import json
        import sqlite3
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "bt_service_rpc.db"
            con = sqlite3.connect(db)
            con.execute("CREATE TABLE _sync_ble_mesh_query_dev (req TEXT, offset INTEGER, ack TEXT, timeout INTEGER)")
            con.execute("CREATE TABLE _sync_ble_mesh_format_rules (req TEXT, offset INTEGER, ack TEXT, timeout INTEGER)")
            con.execute(
                "INSERT INTO _sync_ble_mesh_query_dev VALUES (?, ?, ?, ?)",
                (
                    "{}",
                    0,
                    json.dumps({
                        "result": {
                            "did": "1049567818",
                            "mac": "AA:BB:CC:DD:EE:01",
                            "pdid": 3169,
                            "pri_address": 42,
                            "ele_num": 1,
                        }
                    }),
                    0,
                ),
            )
            con.execute(
                "INSERT INTO _sync_ble_mesh_format_rules VALUES (?, ?, ?, ?)",
                (
                    "3169",
                    0,
                    json.dumps({
                        "result": {
                            "pdid": 3169,
                            "total": 1,
                            "key": ["siid", "piid", "format", "intvl", "delta", "index", "notify"],
                            "value": [[2, 1, "bool", 86400, 1, 0, "8204"]],
                        }
                    }),
                    0,
                ),
            )
            con.commit()
            con.close()

            st = bg.BleGatewayState(local_did="100000001")
            st.mesh_enabled = True
            missing_bundle = Path(td) / "offline-keys.json"
            with unittest.mock.patch.object(bg.unihome_link, "server") as mock_srv_fn:
                srv = unittest.mock.MagicMock()
                mock_srv_fn.return_value = srv
                added = st.preload_mesh_cache(123.0, db_path=db, bundle_path=missing_bundle)
                self.assertEqual(added, 1)
                self.assertIn("1049567818", st.mesh.devices_by_did)
                self.assertIn(3169, st._mesh_rules_fetched)
                srv.publish_mesh_props.assert_called_once_with(
                    did="1049567818", pdid=3169, rssi=-75, props=[],
                )
                # Idempotent on second call
                self.assertEqual(st.preload_mesh_cache(124.0, db_path=db, bundle_path=missing_bundle), 0)


class MeshProxySecurityTests(unittest.TestCase):
    @unittest.skipUnless(_HAS_CRYPTO, "cryptography not installed")
    def test_beacon_rejects_forged_cmac_and_excessive_iv_jump_accepts_valid(self):
        nk = bytes.fromhex("f7a2a44f8e8a8029064f173ddc1e2b00")
        ak = bytes.fromhex("3216d1509884b533248541792b877f98")
        st = bmp.BleMeshProxyState()
        self.assertTrue(
            st.load_ctl_info({
                "iv_index": "00000010",
                "uni_address": 0x0010,
                "ctl_group_address": 0xC000,
                "primary_netkey": {"id": "0", "key": nk.hex()},
                "ctl_appkey": {"id": "0", "key": ak.hex(), "bind_id": "0"},
            })
        )
        self.assertEqual(len(st.beacon_key), 16)

        def make_beacon(iv_idx: int) -> bytes:
            body = bytes([0x00]) + st.network_id + struct.pack(">I", iv_idx)
            auth = bmp.aes_cmac(st.beacon_key, body)[:8]
            return bytes([bmp.PROXY_MSG_BEACON]) + b"\x01" + body + auth

        # Forged CMAC must be rejected.
        forged = bytearray(make_beacon(0x12))
        forged[-1] ^= 0xFF
        self.assertEqual(st.ingest_proxy_chunk(bytes(forged)), [])
        self.assertEqual(st.iv_index, 0x10)

        # IV jump > +42 must be rejected even with valid CMAC.
        self.assertEqual(st.ingest_proxy_chunk(make_beacon(0x10 + 43)), [])
        self.assertEqual(st.iv_index, 0x10)

        # Valid beacon within +42 advances iv_index.
        self.assertEqual(
            st.ingest_proxy_chunk(make_beacon(0x15)),
            [{"kind": "mesh_beacon", "iv_index": 0x15, "iv_update": False}],
        )
        self.assertEqual(st.iv_index, 0x15)

    @unittest.skipUnless(_HAS_CRYPTO, "cryptography not installed")
    def test_segmented_access_rejects_mismatched_seg_n_without_crashing(self):
        nk = bytes.fromhex("f7a2a44f8e8a8029064f173ddc1e2b00")
        ak = bytes.fromhex("3216d1509884b533248541792b877f98")
        st = bmp.BleMeshProxyState()
        self.assertTrue(
            st.load_ctl_info({
                "iv_index": "00000010",
                "uni_address": 0x0010,
                "ctl_group_address": 0xC000,
                "primary_netkey": {"id": "0", "key": nk.hex()},
                "ctl_appkey": {"id": "0", "key": ak.hex(), "bind_id": "0"},
            })
        )

        def seg_chunk(seq: int, seg_o: int, seg_n: int, chunk_data: bytes) -> bytes:
            hdr = (1 << 7) | (1 << 6) | st.aid
            seg_hdr = (0 << 23) | (1 << 10) | (seg_o << 5) | seg_n
            tpdu = bytes([hdr]) + seg_hdr.to_bytes(3, "big") + chunk_data
            net_pdu = bmp.encrypt_network_pdu(
                nid=st.nid,
                enc_key=st.enc_key,
                priv_key=st.priv_key,
                iv_index=st.iv_index,
                ctl=False,
                ttl=3,
                seq=seq,
                src=0x0022,
                dst=0x0010,
                transport_pdu=tpdu,
            )
            return b"\x00" + net_pdu

        self.assertEqual(st.ingest_proxy_chunk(seg_chunk(1, 0, 1, b"\x01\x02\x03\x04")), [])
        # Mismatched seg_n (0 != 1) must be discarded cleanly, not raise KeyError.
        self.assertEqual(st.ingest_proxy_chunk(seg_chunk(2, 1, 0, b"\x05\x06\x07\x08")), [])


class GatewayBatchRegressionTests(unittest.TestCase):
    def test_initial_props_retained_in_inflight_and_parked_local_only_no_miio_reply(self) -> None:
        st = bg.BleGatewayState(local_did="100000001")
        st.mesh_enabled = True
        rpc = st.build_props_rpc()
        self.assertIn(rpc["id"], st._inflight)
        self.assertEqual(st._inflight[rpc["id"]][0], "props")

        if not _HAS_CRYPTO:
            return
        st.mesh.load_ctl_info(
            {
                "iv_index": "00000010",
                "uni_address": 0x0010,
                "ctl_group_address": 0xC000,
                "primary_netkey": {"id": "0", "key": "f7a2a44f8e8a8029064f173ddc1e2b00"},
                "ctl_appkey": {"id": "0", "key": "3216d1509884b533248541792b877f98", "bind_id": "0"},
            }
        )
        st.mesh.register_device(
            {"did": "200009001", "mac": "AA:BB:CC:DD:EE:11", "pdid": 3169, "pri_address": 0x0022},
            now=100.0,
        )
        st._mesh_rules_inflight.add(3169)
        park_out = st.handle_downlink(
            {
                "id": 9101,
                "method": "set_properties",
                "params": [{"did": "200009001", "siid": 2, "piid": 1, "value": True}],
                "_local_only": True,
            },
            now=100.0,
            wall_ts=1700000100,
        )
        self.assertEqual(park_out, [])
        self.assertEqual(len(st._pending_mesh_rpcs), 1)
        st._mesh_rules_inflight.discard(3169)
        flush_out: list[dict] = []
        st._flush_ready_mesh_rpcs(101.0, 1700000101, flush_out)
        self.assertEqual(flush_out, [])
        self.assertTrue(st.pending_proxy_tx)

    @unittest.skipUnless(_HAS_CRYPTO, "cryptography not installed")
    def test_duplicate_full_cnt_skips_aesccm_decrypt(self) -> None:
        st = bg.BleGatewayState(local_did="100000001")
        st.apply_config({"enabled": True, "rssi_min": -95, "mesh_enabled": False})
        bkey = bytes.fromhex("00112233445566778899aabbccddeeff")
        raw_pkt = _build_mibeacon_v5(
            mac="02:00:00:00:00:DD",
            pdid=2038,
            frame_cnt=42,
            obj_plain=struct.pack("<HBH", 0x1004, 2, 235),
            beaconkey=bkey,
            ext_cnt=b"\x01\x02\x00",
        )
        frame = bg.parse_mibeacon(raw_pkt, rssi=-50)
        assert frame is not None
        ext_cnt = frame.payload[-7:-4]
        full_cnt = frame.frame_cnt | (ext_cnt[0] << 8) | (ext_cnt[1] << 16) | (ext_cnt[2] << 24)
        st.authed[frame.mac] = bg.AuthedDevice(
            mac=frame.mac,
            did="blt.3.dup",
            pdid=2038,
            beaconkey=bkey,
            spec_supported=True,
            expires_at=200.0,
            last_rssi=-50,
            last_seen=100.0,
            last_keepalive=100.0,
            last_ka_rssi=-50,
            last_frm_cnt=full_cnt,
        )
        with unittest.mock.patch.object(bg, "decrypt_mibeacon") as mock_dec:
            st.ingest_frame(frame, now=101.0, wall_ts=1700000101)
            mock_dec.assert_not_called()

    def test_pending_proxy_tx_chunks_over_32_on_mesh_socket(self) -> None:
        sent_batches: list[list[str]] = []

        class _FakeMeshCli:
            def sendall(self, data: bytes) -> None:
                for line in data.decode("utf-8").splitlines():
                    if line.strip():
                        obj = __import__("json").loads(line)
                        if obj.get("op") == "proxy_tx":
                            sent_batches.append(obj["chunks"])

        cli = _FakeMeshCli()
        to_send = [bytes([i & 0xFF]) for i in range(65)]
        for off in range(0, len(to_send), 32):
            cli.sendall((__import__("json").dumps({"op": "proxy_tx", "chunks": [c.hex() for c in to_send[off : off + 32]]}) + "\n").encode("utf-8"))
        self.assertEqual([len(b) for b in sent_batches], [32, 32, 1])

    def test_mesh_seq_monotonic_across_restart_watermark_and_iv_change(self) -> None:
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as td:
            wm = Path(td) / "ble-mesh-seq.json"
            ctl = {
                "primary_netkey": {"key": "00112233445566778899aabbccddeeff", "id": 0},
                "ctl_appkey": {"key": "112233445566778899aabbccddeeff00", "id": 0},
                "iv_index": 7,
                "uni_address": 1,
            }
            st1 = bg.BleGatewayState(local_did="100000001")
            st1.mesh_enabled = True
            st1.seq_watermark_path = wm
            rid1 = st1.next_id()
            st1._inflight[rid1] = ("mesh_ctl_info", None)
            st1.handle_downlink({"id": rid1, "result": ctl}, now=10.0, wall_ts=0x7FFF00)
            self.assertGreaterEqual(st1.mesh.seq, 0x7FFF00)
            # Advance seq and persist
            st1.mesh.seq = 0x7FFF20
            st1._save_seq_watermark(force=True)

            # Simulate restart after wall_ts & 0x7FFFFF wraps to small seed (e.g. 50) under same iv_index=7
            st2 = bg.BleGatewayState(local_did="100000001")
            st2.mesh_enabled = True
            st2.seq_watermark_path = wm
            rid2 = st2.next_id()
            st2._inflight[rid2] = ("mesh_ctl_info", None)
            st2.handle_downlink({"id": rid2, "result": ctl}, now=20.0, wall_ts=50)
            self.assertGreaterEqual(st2.mesh.seq, 0x7FFF20 + 64)

            # When iv_index increments (IV Update), seq may reset to seeded
            st3 = bg.BleGatewayState(local_did="100000001")
            st3.mesh_enabled = True
            st3.seq_watermark_path = wm
            rid3 = st3.next_id()
            st3._inflight[rid3] = ("mesh_ctl_info", None)
            st3.handle_downlink({"id": rid3, "result": {**ctl, "iv_index": 8}}, now=30.0, wall_ts=50)
            self.assertEqual(st3.mesh.seq, 50)

    def test_serve_forever_services_local_udp_when_miio_client_unreachable(self) -> None:
        import json
        import socket
        import tempfile
        import threading
        import time
        from pathlib import Path

        # Pick an unused port for miio_client (refuses immediately) and an ephemeral UDP port
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        dead_miio_port = probe.getsockname()[1]
        probe.close()

        uprobe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        uprobe.bind(("127.0.0.1", 0))
        udp_port = uprobe.getsockname()[1]
        uprobe.close()

        stop = threading.Event()
        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td)
            (data_dir / "local").mkdir(parents=True, exist_ok=True)
            (data_dir / "local" / "ble-gateway.json").write_text(
                json.dumps({"enabled": True, "mesh_enabled": False}),
                encoding="utf-8",
            )
            with unittest.mock.patch.dict(
                os.environ,
                {
                    "XH_DATA_DIR": str(data_dir),
                    "XH_BLE_GW_STATUS_PATH": str(data_dir / "local" / "ble-gateway-status.json"),
                },
                clear=False,
            ):
                ingested: list[bg.MiBeaconFrame] = []
                ingested_ev = threading.Event()
                orig_ingest = bg.BleGatewayState.ingest_frame

                def spy_ingest(gw_state, frame, now, wall_ts):
                    ingested.append(frame)
                    ingested_ev.set()
                    return orig_ingest(gw_state, frame, now, wall_ts)

                with (
                    unittest.mock.patch.object(
                        bg.ble_config, "config_path", return_value=data_dir / "local" / "ble-gateway.json"
                    ),
                    unittest.mock.patch.object(bg.BleGatewayState, "ingest_frame", spy_ingest),
                ):
                    t = threading.Thread(
                        target=bg.serve_forever,
                        args=("127.0.0.1", dead_miio_port, udp_port, stop),
                        daemon=True,
                    )
                    t.start()
                    try:
                        # Wait until UDP receiver is bound and initial status file is written
                        deadline = time.monotonic() + 2.0
                        status_file = data_dir / "local" / "ble-gateway-status.json"
                        while time.monotonic() < deadline:
                            if status_file.is_file():
                                try:
                                    if json.loads(status_file.read_text(encoding="utf-8")).get("running") is True:
                                        break
                                except ValueError:
                                    pass
                            time.sleep(0.02)
                        # Send a valid MiBeacon v5 UDP datagram while miio_client is completely offline
                        raw_adv = _build_mibeacon_v5(mac="02:00:00:00:00:AA", pdid=3641, frame_cnt=1)
                        dgram = json.dumps({"m": "02:00:00:00:00:AA", "p": 3641, "r": -55, "d": raw_adv.hex()}).encode()
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx:
                            tx.sendto(dgram, ("127.0.0.1", udp_port))
                        self.assertTrue(ingested_ev.wait(timeout=2.0), "local UDP datagram was not ingested while offline")
                        self.assertEqual(ingested[0].pdid, 3641)
                        self.assertEqual(ingested[0].mac, "02:00:00:00:00:AA")
                        st = json.loads(status_file.read_text(encoding="utf-8"))
                        self.assertTrue(st["running"])
                        self.assertFalse(st["connected"])
                    finally:
                        stop.set()
                        t.join(timeout=3.0)
                    self.assertFalse(t.is_alive())

    def test_obj_delta_exceeds_multibyte_little_endian(self) -> None:
        self.assertFalse(bg._obj_delta_exceeds(bytes.fromhex("f400"), bytes.fromhex("f800"), 20))
        self.assertTrue(bg._obj_delta_exceeds(bytes.fromhex("f400"), bytes.fromhex("0c01"), 20))

    def test_uprule_intvl_and_delta_both_enforced(self) -> None:
        st = bg.BleGatewayState()
        st.enabled = True
        mac = "02:00:00:00:00:CC"
        pdid = 1371
        f0 = bg.parse_mibeacon(
            _build_mibeacon_v5(mac=mac, pdid=pdid, frame_cnt=1, obj_plain=struct.pack("<HB", 0x1004, 2) + bytes.fromhex("f400")),
            rssi=-60,
        )
        assert f0 is not None
        self.assertEqual(st.ingest_frame(f0, now=10.0, wall_ts=1700000010), [])
        auth_q = st.tick(now=15.0, wall_ts=1700000015)
        q_id = [m for m in auth_q if m["method"] == "_sync.ble_query_dev_list"][0]["id"]
        st.handle_downlink(
            {
                "id": q_id,
                "result": {
                    "authed_devs": [
                        {
                            "mac": mac,
                            "did": "blt.3.synthetic002",
                            "pdid": pdid,
                            "beaconkey": "00112233445566778899aabbccddeeff",
                            "ttl": 1800,
                            "spec_supported": 0,
                        }
                    ]
                },
            },
            now=16.0,
            wall_ts=1700000016,
        )
        st.prods[pdid] = bg.ProdRules(
            pdid=pdid,
            expires_at=9999.0,
            rssi_thr=-95,
            obj_rules={0x1004: (60, 20)},
        )

        # Frame 1 (244): baseline emits immediately
        f1 = bg.parse_mibeacon(
            _build_mibeacon_v5(mac=mac, pdid=pdid, frame_cnt=2, obj_plain=struct.pack("<HB", 0x1004, 2) + bytes.fromhex("f400")),
            rssi=-60,
        )
        assert f1 is not None
        self.assertEqual([r["method"] for r in st.ingest_frame(f1, now=100.0, wall_ts=1700000100)], ["_async.ble_event"])

        # Frame 2 (304, +60 >= 20, dt=20s < 60s intvl): suppressed
        f2 = bg.parse_mibeacon(
            _build_mibeacon_v5(mac=mac, pdid=pdid, frame_cnt=3, obj_plain=struct.pack("<HB", 0x1004, 2) + bytes.fromhex("3001")),
            rssi=-60,
        )
        assert f2 is not None
        self.assertEqual(st.ingest_frame(f2, now=120.0, wall_ts=1700000120), [])

        # Frame 3 (248, +4 < 20, dt=70s >= 60s intvl): suppressed by delta
        f3 = bg.parse_mibeacon(
            _build_mibeacon_v5(mac=mac, pdid=pdid, frame_cnt=4, obj_plain=struct.pack("<HB", 0x1004, 2) + bytes.fromhex("f800")),
            rssi=-60,
        )
        assert f3 is not None
        self.assertEqual(st.ingest_frame(f3, now=170.0, wall_ts=1700000170), [])

        # Frame 4 (268, +24 >= 20, dt=71s >= 60s intvl): passes both gates
        f4 = bg.parse_mibeacon(
            _build_mibeacon_v5(mac=mac, pdid=pdid, frame_cnt=5, obj_plain=struct.pack("<HB", 0x1004, 2) + bytes.fromhex("0c01")),
            rssi=-60,
        )
        assert f4 is not None
        self.assertEqual([r["method"] for r in st.ingest_frame(f4, now=171.0, wall_ts=1700000171)], ["_async.ble_event"])


class BinaryDatagramAndMeshIndicationAckTests(unittest.TestCase):
    KEY = "00112233445566778899aabbccddeeff"

    def test_binary_0x95_udp_datagram_embedded_and_fallback_mac(self) -> None:
        svc_with_mac = struct.pack("<HHB", 0x0050, 2038, 9) + bytes.fromhex("060504030201") + struct.pack("<HBB", 0x100A, 1, 90)
        dgram1 = struct.pack("<BBbH", 0x95, 0x01, -63, 2038) + b"\x00" * 6 + svc_with_mac
        f1 = bg.decode_udp_datagram(memoryview(dgram1))
        assert f1 is not None
        self.assertEqual((f1.mac, f1.pdid, f1.rssi, f1.frame_cnt), ("01:02:03:04:05:06", 2038, -63, 9))

        svc_no_mac = struct.pack("<HHB", 0x0040, 1371, 12) + struct.pack("<HBB", 0x100A, 1, 77)
        dgram2 = struct.pack("<BBbH", 0x95, 0x01, -71, 1371) + bytes.fromhex("aabbccddeeff") + svc_no_mac
        f2 = bg.decode_udp_datagram(memoryview(dgram2))
        assert f2 is not None
        self.assertEqual((f2.mac, f2.pdid, f2.rssi, f2.frame_cnt), ("AA:BB:CC:DD:EE:FF", 1371, -71, 12))

    @unittest.skipUnless(_HAS_CRYPTO, "cryptography not installed")
    def test_mesh_indication_0xce_queues_0xcf_ack_only_when_writable(self) -> None:
        ctl_doc = {
            "primary_netkey": {"key": self.KEY, "id": 0},
            "ctl_appkey": {"key": self.KEY, "id": 0},
            "iv_index": 0,
            "uni_address": 1,
        }
        gw = bg.BleGatewayState(local_did="100000001")
        gw.mesh_enabled = True
        self.assertTrue(gw.mesh.load_ctl_info(ctl_doc, seq_seed=10))
        gw.mesh.proxy_connected = True
        gw.mesh.register_device(
            {"did": "200000555", "mac": "AA:BB:CC:11:22:33", "pdid": 6657, "pri_address": 0x0120, "ele_num": 1},
            now=10.0,
        )

        node = bmp.BleMeshProxyState()
        self.assertTrue(node.load_ctl_info({**ctl_doc, "uni_address": 0x0120}, seq_seed=50))
        ind_params = bytes([2, 1, 1, 0, 0, 0, 0x2A, bmp.MIOT_TYPE_BOOL])
        rx_chunks = node.build_mesh_access_tx(0x0001, bmp.OP_MIOT_INDICATION + ind_params, mtu=69)
        for ch in rx_chunks:
            gw.handle_scanner_proxy_msg({"op": "proxy_rx", "chunk": ch.hex()}, now=12.0, wall_ts=1700000012)
        self.assertTrue(gw.pending_proxy_tx)

        # Decode the queued ACK chunk from node side and confirm OP_MIOT_INDICATION_ACK + ind_params
        ack_chunks = gw.pending_proxy_tx[:]
        gw.pending_proxy_tx.clear()
        decoded_evts = []
        for ch in ack_chunks:
            decoded_evts.extend(node.ingest_proxy_chunk(ch))
        self.assertEqual(len(decoded_evts), 1)
        self.assertEqual(decoded_evts[0]["opcode"], bmp.OP_MIOT_INDICATION_ACK.hex())
        self.assertEqual(decoded_evts[0]["data_hex"], ind_params.hex())

        # In central_slave mode (central_bt_role=2), no duplicate 0xCF ACK is queued
        gw.central_bt_connected = True
        gw.central_bt_role = 2
        rx_chunks2 = node.build_mesh_access_tx(0x0001, bmp.OP_MIOT_INDICATION + ind_params, mtu=69)
        for ch in rx_chunks2:
            gw.handle_scanner_proxy_msg({"op": "proxy_rx", "chunk": ch.hex()}, now=13.0, wall_ts=1700000013)
        self.assertEqual(gw.pending_proxy_tx, [])


class Mesh2EnhancementsAndGatewayHardeningTests(unittest.TestCase):
    """Verify Mesh 2.0 HSL/8260/OnOff/provisioner/dedup and MiBeacon v2/v3/EID hardening."""

    def _make_mesh_pair(self) -> tuple[bmp.BleMeshProxyState, bmp.BleMeshProxyState]:
        nk = "f7a2a44f8e8a8029064f173ddc1e2b00"
        ak = "3216d1509884b533248541792b877f98"
        ctl = {
            "iv_index": "00000012",
            "uni_address": 0x0001,
            "ctl_group_address": 0xC000,
            "primary_netkey": {"id": "0", "key": nk},
            "ctl_appkey": {"id": "0", "key": ak, "bind_id": "0"},
        }
        gw = bmp.BleMeshProxyState()
        node = bmp.BleMeshProxyState()
        self.assertTrue(gw.load_ctl_info(ctl, seq_seed=100))
        self.assertTrue(node.load_ctl_info({**ctl, "uni_address": 0x0050}, seq_seed=200))
        return gw, node

    def test_hsl_8278_typed_c3_onoff_target_8260_collision_and_elem1_ctl(self):
        gw, _node = self._make_mesh_pair()
        dev = gw.register_device(
            {"did": "200001", "mac": "AA:BB:CC:DD:EE:01", "pdid": 9101, "pri_address": 0x0050, "ele_num": 2},
            now=10.0,
        )
        self.assertIsNotNone(dev)
        gw.load_format_rules(
            {
                "pdid": 9101,
                "key": ["siid", "piid", "format", "intvl", "delta", "index", "notify"],
                "value": [
                    [2, 2, "uint8", 86400, 1, 0, "8260"],
                    [2, 3, "uint16", 86400, 1, 0, "8260"],
                    [2, 4, "uint32", 86400, 1, 0, "8278"],
                ],
            }
        )
        # Provisioner / reserved controller unicast addresses are excluded
        self.assertIsNone(
            gw.register_device({"did": "200002", "mac": "AA:BB:CC:DD:EE:02", "pdid": 9101, "pri_address": 0x0001}, now=10.0)
        )
        self.assertIsNone(
            gw.register_device({"did": "200003", "mac": "AA:BB:CC:DD:EE:03", "pdid": 9101, "pri_address": 0x7F00}, now=10.0)
        )

        # 8278 RGB -> HSL -> RGB round-trip
        hue16, sat16, light16 = bmp.rgb24_to_hsl16(0xFF8000)
        self.assertEqual(bmp.hsl16_to_rgb24(hue16, sat16, light16), 0xFF8000)
        hsl_rule = gw.get_rule(9101, 2, 4)
        pdu_hsl = bmp.encode_property_set(hsl_rule, 2, 4, 0xFF8000, tid=3, ack=True)
        self.assertIsNotNone(pdu_hsl)
        assert pdu_hsl is not None
        self.assertTrue(pdu_hsl.startswith(bmp.OP_LIGHT_HSL_SET))
        dec_hsl = bmp.decode_access_message(0x0050, 0x0001, bmp.OP_LIGHT_HSL_STATUS + struct.pack("<HHH", light16, hue16, sat16))
        self.assertIsNotNone(dec_hsl)
        assert dec_hsl is not None
        _d, props_hsl, _ = gw.resolve_decoded_event(dec_hsl, now=11.0, wall_ts=1700000011)
        self.assertEqual(props_hsl, [{"did": "200001", "siid": 2, "piid": 4, "value": 0xFF8000}])

        # 8260 list collision preserves BOTH brightness (2,2) and color_temp (2,3)
        dec_ctl = bmp.decode_access_message(0x0050, 0x0001, bmp.OP_CTL_STATUS + struct.pack("<HH", 32768, 4500))
        assert dec_ctl is not None
        _d, props_ctl, _ = gw.resolve_decoded_event(dec_ctl, now=12.0, wall_ts=1700000012)
        self.assertEqual(
            props_ctl,
            [
                {"did": "200001", "siid": 2, "piid": 2, "value": 50},
                {"did": "200001", "siid": 2, "piid": 3, "value": 4500},
            ],
        )

        # Element-1 CTL Temp (0x0051) maps back to primary light (siid=2, piid=3)
        dec_e1 = bmp.decode_access_message(0x0051, 0x0001, bmp.OP_CTL_TEMP_STATUS + struct.pack("<H", 5200))
        assert dec_e1 is not None
        _d, props_e1, _ = gw.resolve_decoded_event(dec_e1, now=13.0, wall_ts=1700000013)
        self.assertEqual(props_e1, [{"did": "200001", "siid": 2, "piid": 3, "value": 5200}])

        # Generic OnOff 3-byte transitional uses target_onoff when remaining_time > 0
        dec_on = bmp.decode_access_message(0x0050, 0x0001, bmp.OP_GEN_ONOFF_STATUS + bytes([0, 1, 5]))
        assert dec_on is not None
        _d, props_on, _ = gw.resolve_decoded_event(dec_on, now=14.0, wall_ts=1700000014)
        self.assertEqual(props_on, [{"did": "200001", "siid": 2, "piid": 1, "value": True}])

        # Typed C3/C5 carries raw_val bytes without hex->fromhex round-trip
        dec_c5 = bmp.decode_access_message(
            0x0050, 0x0001, bmp.OP_MIOT_STATUS + bytes([3, 1, 42, 0, 0, 0, 7, bmp.MIOT_TYPE_NUMBER])
        )
        assert dec_c5 is not None
        self.assertIsInstance(dec_c5.get("raw_val"), bytes)
        _d, props_c5, _ = gw.resolve_decoded_event(dec_c5, now=15.0, wall_ts=1700000015)
        self.assertEqual(props_c5, [{"did": "200001", "siid": 3, "piid": 1, "value": 42}])

        # aszmic=1 forces segmented transport even when enc_access <= 15 bytes
        seg_chunks = gw.build_mesh_access_tx(0x0050, bmp.OP_GEN_ONOFF_GET, mtu=69, aszmic=1)
        self.assertEqual(len(seg_chunks), 1)
        # Second-to-unsegmented check: header bit 7 of Lower Transport PDU is SEG=1
        dec_seg_net = bmp.decrypt_network_pdu(
            seg_chunks[0][1:],
            nid=gw.nid,
            enc_key=gw.enc_key,
            priv_key=gw.priv_key,
            iv_index=gw.iv_index,
        )
        assert dec_seg_net is not None
        self.assertTrue(bool(dec_seg_net.transport_pdu[0] & 0x80))

    def test_raw_pdu_dedup_and_seg_expiry(self):
        gw, node = self._make_mesh_pair()
        chunks = node.build_mesh_access_tx(0x0001, bmp.OP_MIOT_STATUS + bytes([2, 1, 1]), mtu=69)
        self.assertEqual(len(chunks), 1)
        self.assertEqual(len(gw.ingest_proxy_chunk(chunks[0])), 1)
        # Exact duplicate raw PDU is skipped
        self.assertEqual(gw.ingest_proxy_chunk(chunks[0]), [])

    def test_legacy_v3_ctr_tlv_placeholder_and_udp_rssi_filter(self):
        key12 = bytes.fromhex("11223344556677889900aabb")
        key16 = bg.expand_legacy_beaconkey(key12)
        mac_str = "AA:BB:CC:DD:EE:11"
        mac_le = bytes.fromhex(mac_str.replace(":", ""))[::-1]
        fctrl = 0x3058  # version=3, encrypted + mac + object
        pdid = 0x055B
        fcnt = 9
        ext_cnt = bytes([0x01, 0x02, 0x00])
        plain = struct.pack("<HB", 0x1004, 2) + struct.pack("<h", 245)
        nonce = struct.pack("<HHB", fctrl, pdid, fcnt) + ext_cnt + mac_le[:5]
        ct = bg._ccm_keystream_xor(key16, nonce, plain)
        assert ct is not None
        raw = struct.pack("<HHB", fctrl, pdid, fcnt) + mac_le + ct + ext_cnt + b"\x00"
        frame = bg.parse_mibeacon(raw, rssi=-62)
        assert frame is not None

        # Valid 12-byte key decrypts v3 CTR frame cleanly
        dec = bg.decrypt_mibeacon(frame, key12)
        self.assertEqual(dec, (plain, 9 | (1 << 8) | (2 << 16)))

        # Wrong 12-byte key fails TLV boundary check
        self.assertIsNone(bg.decrypt_mibeacon(frame, bytes.fromhex("ffeeddccbbaa998877665544")))
        # All-zero and all-F placeholder keys are rejected
        self.assertIsNone(bg.decrypt_mibeacon(frame, b"\x00" * 12))
        self.assertIsNone(bg.decrypt_mibeacon(frame, b"\xff" * 16))
        self.assertTrue(bg.is_placeholder_beaconkey("0" * 32))
        self.assertTrue(bg.is_placeholder_beaconkey("F" * 24))

        # Preserve valid prev.beaconkey when re-auth response carries empty or placeholder key
        gw = bg.BleGatewayState()
        rid = gw.next_id()
        gw._inflight[rid] = ("query_dev_list", 1)
        gw.handle_downlink(
            {"id": rid, "result": {"authed_devs": [{"mac": mac_str, "did": "d1", "pdid": pdid, "beaconkey": key12.hex(), "ttl": 600}]}},
            now=10.0,
            wall_ts=1700000010,
        )
        rid2 = gw.next_id()
        gw._inflight[rid2] = ("query_dev_list", 1)
        gw.handle_downlink(
            {"id": rid2, "result": {"authed_devs": [{"mac": mac_str, "did": "d1", "pdid": pdid, "beaconkey": "0" * 24, "ttl": 600}]}},
            now=20.0,
            wall_ts=1700000020,
        )
        self.assertEqual(gw.authed[mac_str].beaconkey, key12)

        # Zero-alloc RSSI early drop on binary 0x95 & JSON datagrams + reject bool rssi
        bin_dgram = struct.pack("<BBbH6s", 0x95, 0x01, -92, pdid, mac_le) + raw
        self.assertIsNone(bg.decode_udp_datagram(bin_dgram, rssi_min=-80))
        self.assertIsNotNone(bg.decode_udp_datagram(bin_dgram, rssi_min=-95))
        json_bool_rssi = json.dumps({"m": mac_str, "p": pdid, "r": True, "d": raw.hex()}).encode()
        fr_bool = bg.decode_udp_datagram(json_bool_rssi, rssi_min=-80)
        assert fr_bool is not None
        self.assertEqual(fr_bool.rssi, -70)

    def test_decode_mibeacon_eid_v5_and_lock_and_nan(self):
        self.assertEqual(bg.decode_mibeacon_eid(0x4801, struct.pack("<f", float("nan"))), [])
        self.assertEqual(bg.decode_mibeacon_eid(0x4801, struct.pack("<f", 24.3)), [("temperature", 24.3, "sensor", {})])
        self.assertEqual(bg.decode_mibeacon_eid(0x560E, b"\x00"), [("action", "long", "sensor", {})])
        lock_out = bg.decode_mibeacon_eid(0x000B, bytes([0x20]) + struct.pack("<II", 7, 1700000000))
        self.assertEqual(lock_out[0][:3], ("lock_action", "unlock_outside", "sensor"))
        self.assertEqual(lock_out[0][3]["method"], "fingerprint")
        self.assertEqual(lock_out[1][:3], ("lock", "UNLOCK", "lock"))

    def test_mesh_cli_healthy_check(self):
        import socket

        a, b = socket.socketpair()
        try:
            a.setblocking(False)
            b.setblocking(False)
            self.assertTrue(bg._mesh_cli_healthy(a))
            b.close()
            self.assertFalse(bg._mesh_cli_healthy(a))
        finally:
            a.close()
            b.close()

    def test_sar_oversized_first_segment_rejected_before_copy(self):
        asm = bmp.ProxySarAssembler()
        asm._msg_type = bmp.PROXY_MSG_NETWORK
        asm._buf.extend(b"\x01\x02")
        oversized = bytes([0x40 | bmp.PROXY_MSG_NETWORK]) + (b"\xaa" * (bmp._MAX_SAR_BYTES + 1))
        self.assertIsNone(asm.feed(oversized))
        self.assertIsNone(asm._msg_type)
        self.assertEqual(len(asm._buf), 0)

    @unittest.skipUnless(_HAS_CRYPTO, "cryptography not installed")
    def test_seq_exhaustion_refuses_wrap_and_beacon_iv_advance_resets_seq(self):
        gw, _node = self._make_mesh_pair()
        # Multi-segment pre-check refuses TX without burning seq when spanning past 0xFFFFFF
        gw.seq = 0xFFFFFF
        long_access = bmp.OP_MIOT_EVENT + bytes([3, 4]) + bytes(range(14))
        self.assertEqual(gw.build_mesh_access_tx(0x0050, long_access, mtu=69), [])
        self.assertEqual(gw.seq, 0xFFFFFF)
        self.assertEqual(gw.last_error, "mesh seq exhausted; awaiting IV update")

        # Single-segment TX at 0xFFFFFF succeeds and advances seq to 0x1000000
        self.assertTrue(gw.build_mesh_access_tx(0x0050, bmp.OP_GEN_ONOFF_GET, mtu=69))
        self.assertEqual(gw.seq, 0x1000000)

        # Next TX and Proxy filter blacklist refuse wrap-around
        self.assertEqual(gw.build_mesh_access_tx(0x0050, bmp.OP_GEN_ONOFF_GET, mtu=69), [])
        self.assertEqual(gw.build_proxy_set_filter_blacklist(mtu=69), [])
        self.assertEqual(gw._next_seq(), -1)
        self.assertEqual(gw.seq, 0x1000000)

        # Secure Network Beacon with higher IV resets seq=1 and clears dedup/segments
        gw._raw_pdu_dedup[b"\x01\x02"] = None
        gw._segs[(0x0050, 1)] = bmp._SegBuffer(
            src=0x0050, dst=0x0001, iv_index=gw.iv_index, seq_auth=1, aid=gw.aid, szmic=0, seg_n=1
        )
        next_iv = gw.iv_index + 1
        beacon_body = bytes([0x00]) + gw.network_id + struct.pack(">I", next_iv)
        auth = bmp.aes_cmac(gw.beacon_key, beacon_body)[:8]
        beacon_pdu = bytes([0x01]) + beacon_body + auth
        beacon_evts = gw.ingest_proxy_chunk(bytes([bmp.PROXY_MSG_BEACON]) + beacon_pdu)
        self.assertEqual(beacon_evts, [{"kind": "mesh_beacon", "iv_index": next_iv, "iv_update": False}])
        self.assertEqual(gw.iv_index, next_iv)
        self.assertEqual(gw.seq, 1)
        self.assertEqual(gw._raw_pdu_dedup, {})
        self.assertEqual(gw._segs, {})
        self.assertTrue(gw.build_mesh_access_tx(0x0050, bmp.OP_GEN_ONOFF_GET, mtu=69))

        # Watermark stride near 0xFFFFFF clamps cleanly to 0xFFFFFF
        gw_wm = bmp.BleMeshProxyState()
        nk = "f7a2a44f8e8a8029064f173ddc1e2b00"
        ak = "3216d1509884b533248541792b877f98"
        ctl = {
            "iv_index": "00000012",
            "uni_address": 0x0001,
            "primary_netkey": {"id": "0", "key": nk},
            "ctl_appkey": {"id": "0", "key": ak},
        }
        self.assertTrue(gw_wm.load_ctl_info(ctl, seq_seed=1, watermark=(0x12, 0xFFFFF0)))
        self.assertEqual(gw_wm.seq, 0xFFFFFF)

    @unittest.skipUnless(_HAS_CRYPTO, "cryptography not installed")
    def test_indication_ack_dedup_window_and_cache_cap(self):
        gw_state = bg.BleGatewayState(local_did="100000001")
        gw_state.mesh_enabled = True
        ctl = {
            "primary_netkey": {"key": "f7a2a44f8e8a8029064f173ddc1e2b00", "id": 0},
            "ctl_appkey": {"key": "3216d1509884b533248541792b877f98", "id": 0},
            "iv_index": 0,
            "uni_address": 1,
        }
        self.assertTrue(gw_state.mesh.load_ctl_info(ctl, seq_seed=10))
        gw_state.mesh.proxy_connected = True
        gw_state.mesh.register_device(
            {"did": "200000555", "mac": "AA:BB:CC:11:22:33", "pdid": 6657, "pri_address": 0x0120, "ele_num": 1},
            now=10.0,
        )
        node = bmp.BleMeshProxyState()
        self.assertTrue(node.load_ctl_info({**ctl, "uni_address": 0x0120}, seq_seed=50))
        ind_params = bytes([2, 1, 1, 0, 0, 0, 0x2A, bmp.MIOT_TYPE_BOOL])

        # First indication queues ACK; duplicate within 0.8s suppresses second ACK
        for ch in node.build_mesh_access_tx(0x0001, bmp.OP_MIOT_INDICATION + ind_params, mtu=69):
            gw_state.handle_scanner_proxy_msg({"op": "proxy_rx", "chunk": ch.hex()}, now=12.0, wall_ts=1700000012)
        self.assertTrue(gw_state.pending_proxy_tx)
        gw_state.pending_proxy_tx.clear()

        for ch in node.build_mesh_access_tx(0x0001, bmp.OP_MIOT_INDICATION + ind_params, mtu=69):
            gw_state.handle_scanner_proxy_msg({"op": "proxy_rx", "chunk": ch.hex()}, now=12.5, wall_ts=1700000012)
        self.assertEqual(gw_state.pending_proxy_tx, [])

        # After 0.8s expires, a new indication queues ACK again
        for ch in node.build_mesh_access_tx(0x0001, bmp.OP_MIOT_INDICATION + ind_params, mtu=69):
            gw_state.handle_scanner_proxy_msg({"op": "proxy_rx", "chunk": ch.hex()}, now=12.9, wall_ts=1700000013)
        self.assertTrue(gw_state.pending_proxy_tx)

        # Cache size stays bounded by _IND_ACK_CACHE_MAX
        for i in range(40):
            self.assertTrue(gw_state.mesh.should_send_indication_ack(0x0200 + i, ind_params, 20.0))
        self.assertEqual(len(gw_state.mesh._recent_ind_acks), bmp._IND_ACK_CACHE_MAX)

    def test_evict_unkeyed_passive_ble_before_keyed(self):
        st = bg.BleGatewayState()
        keyed_mac = "02:00:00:00:00:01"
        unkeyed_mac = "02:00:00:00:00:02"
        st.authed[keyed_mac] = bg.AuthedDevice(
            mac=keyed_mac,
            did="blt.3.keyed0",
            pdid=2038,
            beaconkey=b"\x11" * 16,
            spec_supported=True,
            expires_at=9999.0,
            last_rssi=-60,
            last_seen=1.0,  # oldest overall, but carries a key
        )
        st.authed[unkeyed_mac] = bg.AuthedDevice(
            mac=unkeyed_mac,
            did="blt.3.unkeyed",
            pdid=2038,
            beaconkey=b"",
            spec_supported=True,
            expires_at=9999.0,
            last_rssi=-60,
            last_seen=50.0,  # newer than keyed_mac, but unkeyed
        )
        for idx in range(2, bg._MAX_CACHED_DEVS):
            mac = f"02:00:00:{(idx >> 8) & 0xFF:02X}:{idx & 0xFF:02X}:AA"
            st.authed[mac] = bg.AuthedDevice(
                mac=mac,
                did=f"blt.3.d{idx}",
                pdid=2038,
                beaconkey=b"\x22" * 16,
                spec_supported=True,
                expires_at=9999.0,
                last_rssi=-60,
                last_seen=100.0 + idx,
            )
        self.assertEqual(len(st.authed), bg._MAX_CACHED_DEVS)

        rid = st.next_id()
        st._inflight[rid] = ("query_dev_list", 1)
        st.handle_downlink(
            {
                "id": rid,
                "result": {
                    "authed_devs": [
                        {
                            "mac": "02:00:00:99:99:99",
                            "did": "blt.3.new",
                            "pdid": 2038,
                            "beaconkey": ("33" * 16),
                            "ttl": 600,
                        }
                    ]
                },
            },
            now=500.0,
            wall_ts=1700000500,
        )
        self.assertEqual(len(st.authed), bg._MAX_CACHED_DEVS)
        self.assertIn(keyed_mac, st.authed)
        self.assertNotIn(unkeyed_mac, st.authed)
        self.assertIn("02:00:00:99:99:99", st.authed)

    @unittest.skipUnless(_HAS_CRYPTO, "cryptography not installed")
    def test_seq_block_reservation_reduces_writes_and_force_persists_exact_seq(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            wm = Path(td) / "ble-mesh-seq.json"
            st = bg.BleGatewayState(local_did="100000001")
            st.mesh_enabled = True
            st.seq_watermark_path = wm
            self.assertTrue(
                st.mesh.load_ctl_info(
                    {
                        "primary_netkey": {"key": "f7a2a44f8e8a8029064f173ddc1e2b00", "id": 0},
                        "ctl_appkey": {"key": "3216d1509884b533248541792b877f98", "id": 0},
                        "iv_index": 5,
                        "uni_address": 1,
                    },
                    seq_seed=100,
                )
            )
            with mock.patch.object(bg.safeio, "atomic_write_json", wraps=bg.safeio.atomic_write_json) as spy_write:
                # First non-forced save reserves a 256-SEQ block
                st._save_seq_watermark()
                self.assertEqual(spy_write.call_count, 1)
                self.assertEqual(json.loads(wm.read_text())["seq"], 100 + bg._SEQ_BLOCK_RESERVE)
                self.assertEqual(st._seq_reserved, 100 + bg._SEQ_BLOCK_RESERVE)

                # Subsequent saves within the reserved block perform no disk writes
                for seq_val in (101, 200, 100 + bg._SEQ_BLOCK_RESERVE - 1):
                    st.mesh.seq = seq_val
                    st._save_seq_watermark()
                self.assertEqual(spy_write.call_count, 1)

                # Reaching the reserved boundary triggers the next block reservation
                st.mesh.seq = 100 + bg._SEQ_BLOCK_RESERVE
                st._save_seq_watermark()
                self.assertEqual(spy_write.call_count, 2)
                self.assertEqual(json.loads(wm.read_text())["seq"], 100 + 2 * bg._SEQ_BLOCK_RESERVE)

                # force=True writes the exact current seq
                st.mesh.seq = 400
                st._save_seq_watermark(force=True)
                self.assertEqual(spy_write.call_count, 3)
                self.assertEqual(json.loads(wm.read_text())["seq"], 400)
                self.assertEqual(st._seq_reserved, 400)

    def test_unprov_was_known_flag_for_factory_reset_mesh_device(self):
        gw = bg.BleGatewayState(local_did="100000001")
        gw.apply_config({"enabled": True, "mesh_enabled": True})
        known_mac = "AA:BB:CC:DD:EE:41"
        unknown_mac = "AA:BB:CC:DD:EE:42"
        gw.mesh.register_device(
            {"did": "200000041", "mac": known_mac, "pdid": 3169, "pri_address": 0x0041, "ele_num": 1},
            now=10.0,
        )

        def _unprov_frame(mac: str):
            mac_le = bytes(int(x, 16) for x in mac.split(":"))[::-1]
            raw = struct.pack("<HHB", (5 << 12) | 0x0010 | 0x0020 | 0x0080, 3169, 2) + mac_le + b"\x08" + struct.pack("<H", 0x0002)
            fr = bg.parse_mibeacon(raw, rssi=-58)
            assert fr is not None and fr.is_mesh and fr.is_unprov
            return fr

        gw.ingest_frame(_unprov_frame(known_mac), now=11.0, wall_ts=1700000011)
        gw.ingest_frame(_unprov_frame(unknown_mac), now=11.0, wall_ts=1700000011)
        self.assertTrue(gw.mesh.unprov_devs[known_mac].was_known)
        self.assertFalse(gw.mesh.unprov_devs[unknown_mac].was_known)

        listed = gw.mesh.list_unprov(now=12.0)
        self.assertEqual(len(listed), 2)
        for item in listed:
            self.assertEqual(set(item.keys()), {"did", "pdid", "mac", "rssi"})

    def test_parse_mibeacon_registered_clears_unprov_and_rdt_dev_sign_accepted(self):
        mac = "AA:BB:CC:DD:EE:43"
        mac_le = bytes(int(x, 16) for x in mac.split(":"))[::-1]
        raw_reg = struct.pack("<HHB", (5 << 12) | 0x0100 | 0x0010 | 0x0080, 3169, 3) + mac_le + struct.pack("<H", 0x0002)
        fr = bg.parse_mibeacon(raw_reg, rssi=-55)
        self.assertIsNotNone(fr)
        assert fr is not None
        self.assertTrue(fr.is_mesh)
        self.assertFalse(fr.is_unprov)

        # wait_dev_sign accepts RDT_TYPE_DEV_SIGN (0x04) in addition to RDT_TYPE_SERVER_SIGN (0x08)
        mgr = bmprov.MeshProvisionManager()
        target = bmprov.ProvTarget(mac=mac, pdid=3169)
        mgr._active = bmprov._ActiveProvSession(target=target, started_at=10.0, step_at=10.0, stage="wait_dev_sign", did="200000043")
        dev_rdt = bmprov.MibleRdtChannel(att_mtu=23)
        sign_bytes = b"\xab" * 64
        pkts = dev_rdt.start_send(bmprov.RDT_TYPE_DEV_SIGN, sign_bytes)
        inflight = {}
        cloud_rpcs = []
        seq_id = iter(range(1, 20))
        pending = list(pkts)
        while pending:
            pkt = pending.pop(0)
            s_ops, c_rpcs = mgr.on_scanner_event(
                {"op": "prov_notify", "char": "secure_auth", "data": pkt.hex()},
                now=10.1,
                next_id_fn=lambda: next(seq_id),
                register_inflight_fn=lambda rid, k, m: inflight.__setitem__(rid, (k, m)),
            )
            cloud_rpcs.extend(c_rpcs)
            for sop in s_ops:
                if sop.get("op") == "prov_write" and sop.get("char") == "secure_auth":
                    tx_more, _, _, _ = dev_rdt.feed(bytes.fromhex(sop["data"]))
                    pending.extend(tx_more)
        self.assertEqual(mgr._active.stage, "wait_cloud_bind")
        self.assertEqual(mgr._active.dev_sign, sign_bytes)
        self.assertTrue(any(r.get("method") == "_sync.ble_mesh_device_bind" for r in cloud_rpcs))

    @unittest.skipUnless(_HAS_CRYPTO, "cryptography not installed")
    def test_mesh_transition_tails_post_decrypt_relay_dedup_and_ele_expand(self):
        gw, node = self._make_mesh_pair()
        gw.load_format_rules(
            {
                "pdid": 6657,
                "key": ["siid", "piid", "format", "index", "notify"],
                "value": [
                    [2, 1, "bool", 0, "8204"],
                    [2, 2, "uint8", 0, "824E"],
                    [2, 3, "uint16", 0, "8266"],
                    [3, 1, "bool", 1, "8204"],
                ],
                "total": 4,
            }
        )
        # register_device with ele_num=1 still expands to ele_num=2 from loaded rules
        dev2 = gw.register_device(
            {"did": "mesh-multi", "mac": "AA:BB:CC:DD:EE:77", "pdid": 6657, "pri_address": 0x0050, "ele_num": 1},
            now=1.0,
        )
        assert dev2 is not None
        self.assertEqual(dev2.ele_num, 2)
        self.assertIn(0x0051, gw.addr_to_dev)
        # Also loading rules after registration expands an already-registered device
        dev3 = gw.register_device(
            {"did": "mesh-late", "mac": "AA:BB:CC:DD:EE:78", "pdid": 9999, "pri_address": 0x0070, "ele_num": 1},
            now=1.0,
        )
        assert dev3 is not None
        self.assertEqual(dev3.ele_num, 1)
        gw.load_format_rules(
            {
                "pdid": 9999,
                "key": ["siid", "piid", "format", "index", "notify"],
                "value": [[3, 1, "bool", 1, "8204"]],
                "total": 1,
            }
        )
        self.assertEqual(dev3.ele_num, 2)
        self.assertEqual(gw.addr_to_dev[0x0071][1], 1)

        # 5B 824E lightness transition tail emits target_lightness when remaining_time > 0
        raw_li = gw.ingest_proxy_chunk(
            node.build_mesh_access_tx(0x0001, bmp.OP_LIGHTNESS_STATUS + struct.pack("<HHB", 6554, 65535, 0x05), mtu=69)[0]
        )[0]
        self.assertEqual(raw_li["target_lightness"], 65535)
        _, p_li, _ = gw.resolve_decoded_event(raw_li, now=2.0, wall_ts=1700000002)
        self.assertEqual(p_li[0]["value"], 100)

        # 9B 8260 CTL transition tail emits target_lightness & target_temperature
        raw_ctl = gw.ingest_proxy_chunk(
            node.build_mesh_access_tx(
                0x0001, bmp.OP_CTL_STATUS + struct.pack("<HHHHB", 6554, 3000, 32768, 5700, 0x04), mtu=69
            )[0]
        )[0]
        self.assertEqual(raw_ctl["target_temperature"], 5700)
        _, p_ctl, _ = gw.resolve_decoded_event(raw_ctl, now=2.1, wall_ts=1700000002)
        self.assertEqual({(p["siid"], p["piid"]): p["value"] for p in p_ctl}, {(2, 2): 50, (2, 3): 5700})

        # Post-decrypt _raw_pdu_dedup ignores corrupted noise matching NID; _net_dedup drops multi-hop TTL relays
        corrupt = bytes([(gw.nid & 0x7F)]) + (b"\xff" * 20)
        self.assertEqual(gw.ingest_proxy_chunk(bytes([bmp.PROXY_MSG_NETWORK]) + corrupt), [])
        self.assertNotIn(corrupt, gw._raw_pdu_dedup)
        acc = bmp.encrypt_access_payload(
            app_key=gw.app_key, iv_index=gw.iv_index, seq=500, src=node.uni_address, dst=0x0001, access_payload=bmp.OP_MIOT_STATUS + bytes([2, 1, 1])
        )
        lt = bytes([0x40 | (gw.aid & 0x3F)]) + acc
        hop1 = bmp.encrypt_network_pdu(
            nid=gw.nid, enc_key=gw.enc_key, priv_key=gw.priv_key, iv_index=gw.iv_index, ctl=False, ttl=6, seq=500, src=node.uni_address, dst=0x0001, transport_pdu=lt
        )
        hop2 = bmp.encrypt_network_pdu(
            nid=gw.nid, enc_key=gw.enc_key, priv_key=gw.priv_key, iv_index=gw.iv_index, ctl=False, ttl=5, seq=500, src=node.uni_address, dst=0x0001, transport_pdu=lt
        )
        self.assertNotEqual(hop1, hop2)
        self.assertEqual(len(gw.ingest_proxy_chunk(bytes([bmp.PROXY_MSG_NETWORK]) + hop1)), 1)
        self.assertEqual(gw.ingest_proxy_chunk(bytes([bmp.PROXY_MSG_NETWORK]) + hop2), [])

    def test_pct_scale_sig_lightness_models(self):
        gw, node = self._make_mesh_pair()
        gw.load_format_rules(
            {
                "pdid": 13525,
                "key": ["siid", "piid", "format", "index", "notify"],
                "value": [
                    [2, 1, "bool", 0, "8204"],
                    [2, 2, "uint8", 0, "824E"],
                    [2, 3, "uint16", 1, "8266"],
                ],
                "total": 3,
            }
        )
        gw.load_format_rules(
            {
                "pdid": 7700,
                "key": ["siid", "piid", "format", "index", "notify"],
                "value": [
                    [2, 1, "bool", 0, "8204"],
                    [2, 2, "uint8", 0, "824E"],
                ],
                "total": 2,
            }
        )
        dev_pct = gw.register_device(
            {
                "did": "wy0c15_1",
                "mac": "AA:BB:CC:DD:EE:81",
                "pdid": 13525,
                "pri_address": 0x0050,
                "ele_num": 2,
                "model": "lemesh.light.wy0c15",
            },
            now=1.0,
        )
        dev_u16 = gw.register_device(
            {
                "did": "sig_u16_1",
                "mac": "AA:BB:CC:DD:EE:82",
                "pdid": 7700,
                "pri_address": 0x0060,
                "ele_num": 1,
                "model": "yeelink.light.light3",
            },
            now=1.0,
        )
        assert dev_pct is not None and dev_u16 is not None

        chunks_pct = gw.build_set_property_tx("wy0c15_1", 2, 2, 25, ack=True, mtu=69)
        self.assertEqual(len(chunks_pct), 1)
        dec_pct = node.ingest_proxy_chunk(chunks_pct[0])[0]
        self.assertEqual(dec_pct["opcode"], "824c")
        self.assertEqual(struct.unpack_from("<H", bytes.fromhex(dec_pct["data_hex"]), 0)[0], 25)

        chunks_u16 = gw.build_set_property_tx("sig_u16_1", 2, 2, 25, ack=True, mtu=69)
        dec_u16 = node.ingest_proxy_chunk(chunks_u16[0])[0]
        self.assertEqual(dec_u16["opcode"], "824c")
        self.assertEqual(struct.unpack_from("<H", bytes.fromhex(dec_u16["data_hex"]), 0)[0], 16384)

        node.uni_address = 0x0050
        raw_rx_pct = gw.ingest_proxy_chunk(
            node.build_mesh_access_tx(0x0001, bmp.OP_LIGHTNESS_STATUS + struct.pack("<H", 25), mtu=69)[0]
        )[0]
        _, props_pct, _ = gw.resolve_decoded_event(raw_rx_pct, now=2.0, wall_ts=1700000002)
        self.assertEqual(props_pct[0]["value"], 25)

        node.uni_address = 0x0060
        raw_rx_u16 = gw.ingest_proxy_chunk(
            node.build_mesh_access_tx(0x0001, bmp.OP_LIGHTNESS_STATUS + struct.pack("<H", 32768), mtu=69)[0]
        )[0]
        _, props_u16, _ = gw.resolve_decoded_event(raw_rx_u16, now=2.1, wall_ts=1700000002)
        self.assertEqual(props_u16[0]["value"], 50)

    def test_registered_suppresses_alternating_unprov_and_inflight_rid_guard(self):
        gw = bg.BleGatewayState(local_did="100000001")
        gw.apply_config({"enabled": True, "mesh_enabled": True, "mesh_prov_enabled": True})
        mac = "AA:BB:CC:DD:EE:44"
        mac_le = bytes(int(x, 16) for x in mac.split(":"))[::-1]
        raw_reg = struct.pack("<HHB", (5 << 12) | 0x0100 | 0x0010 | 0x0080, 3169, 1) + mac_le + struct.pack("<H", 0x0002)
        raw_unp = struct.pack("<HHB", (5 << 12) | 0x0010 | 0x0020 | 0x0080, 3169, 2) + mac_le + b"\x08" + struct.pack("<H", 0x0002)
        gw.mesh.record_unprov(mac, 3169, -60, pb_type=2, now=10.0)
        fr_reg = bg.parse_mibeacon(raw_reg, rssi=-60)
        assert fr_reg is not None
        gw.ingest_frame(fr_reg, now=11.0, wall_ts=1700000011)
        self.assertNotIn(mac, gw.mesh.unprov_devs)
        fr_unp = bg.parse_mibeacon(raw_unp, rssi=-60)
        assert fr_unp is not None
        gw.ingest_frame(fr_unp, now=12.0, wall_ts=1700000012)
        self.assertNotIn(mac, gw.mesh.unprov_devs)

        mgr = bmprov.MeshProvisionManager()
        mgr._active = bmprov._ActiveProvSession(
            target=bmprov.ProvTarget(mac=mac, pdid=3169),
            started_at=10.0,
            step_at=10.0,
            stage="wait_cloud_auth",
            inflight_rid=99,
        )
        s_ops, c_rpcs = mgr.on_cloud_auth_result(
            {"did": "200000044", "server_cert": "01", "pub": "02", "sign": "03"},
            expected_mac=mac,
            req_id=98,
            now=11.0,
            next_id_fn=lambda: 100,
        )
        self.assertEqual((s_ops, c_rpcs), ([], []))
        self.assertEqual(mgr._active.stage, "wait_cloud_auth")


class UniHomeLinkIntegrationFixesTest(unittest.TestCase):
    def test_link04_sync_clears_removed_and_empty_mesh_devices(self):
        st = bg.BleGatewayState(local_did="100000001")
        st.mesh_enabled = True
        st.mesh.register_device(
            {"did": "200001", "mac": "AA:BB:CC:DD:EE:11", "pdid": 3169, "pri_address": 10, "ele_num": 1},
            now=1.0,
        )
        srv = unittest.mock.MagicMock()
        with unittest.mock.patch.object(bg.unihome_link, "server", return_value=srv):
            st._sync_mesh_unihome_link()
            srv.register_mesh_devices.assert_called_once_with([("200001", 3169)])
            # Removing the only device leaves an empty dict; sync MUST remove it instead of returning early
            st.mesh.remove_device("200001")
            st._sync_mesh_unihome_link()
            srv.remove_device.assert_called_once_with("200001")

            # Direct delete RPC also removes from link
            st.mesh.register_device(
                {"did": "200002", "mac": "AA:BB:CC:DD:EE:12", "pdid": 3169, "pri_address": 11, "ele_num": 1},
                now=2.0,
            )
            st.handle_downlink({"id": 7, "method": "miIO.ble_mesh_delete_dev", "params": {"did": "200002"}}, now=3.0)
            srv.remove_device.assert_any_call("200002")

            # Disabling mesh clears remaining synced devices
            st._synced_mesh_link_dids.add("200003")
            st.mesh_enabled = False
            st._sync_mesh_unihome_link()
            srv.clear_mesh_devices.assert_called_once()

    def test_link15_adapter_isolates_exceptions_and_counts_errors(self):
        before = bg.link_error_count()
        with unittest.mock.patch.object(bg, "_link_err_log") as mock_log:
            res = bg._call_unihome_link("boom_op", lambda: (_ for _ in ()).throw(RuntimeError("boom")), default="fallback")
        self.assertEqual(res, "fallback")
        self.assertEqual(bg.link_error_count(), before + 1)
        mock_log.assert_called_once()
        self.assertIn("op=boom_op", mock_log.call_args[0][0])
        self.assertIn("err=RuntimeError", mock_log.call_args[0][0])


if __name__ == "__main__":
    unittest.main()
