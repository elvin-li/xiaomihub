"""Offline unit tests for lib/offline/, offline BLE/Mesh mode, QR key extractor, and Geek UI auto-login."""
from __future__ import annotations

import base64
import http.client
import json
import os
import socket
import sqlite3
import struct
import sys
import tempfile
import threading
import unittest
import zlib
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT / "ot", ROOT / "luci", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ble_config  # noqa: E402
import ble_gateway as bg  # noqa: E402
import geek_ui as gu  # noqa: E402
import ha_mqtt  # noqa: E402
import offline  # noqa: E402
from offline import store as offline_store  # noqa: E402
from offline import xiaomi_cloud as xc  # noqa: E402
from wire import mqtt as mqtt_wire  # noqa: E402
from wire.mips import pack_mips_message  # noqa: E402


def _make_png(rows: list[str], *, color_type: int = 0) -> bytes:
    """Build a minimal uncompressed-filter PNG from '0'/'1' bitmatrix rows."""
    h = len(rows)
    w = len(rows[0])
    scanlines = bytearray()
    for line in rows:
        scanlines.append(0)  # filter 0
        for ch in line:
            px = 0 if ch == "1" else 255
            if color_type == 0:
                scanlines.append(px)
            else:
                scanlines.extend((px, px, px))

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack("!I4s", len(data), ctype) + data + struct.pack("!I", crc)

    ihdr = struct.pack("!IIBBBBB", w, h, 8, color_type, 0, 0, 0)
    idat = zlib.compress(bytes(scanlines))
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _mibeacon_v5_encrypted(mac_le_bytes: bytes, pdid: int, frm_cnt: int, beaconkey16: bytes, eid: int, edata: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM

    ext_cnt = struct.pack("<I", frm_cnt)[1:4]
    nonce = mac_le_bytes + struct.pack("<HB", pdid, frm_cnt & 0xFF) + ext_cnt
    plain = struct.pack("<HB", eid, len(edata)) + edata
    ct_tag = AESCCM(beaconkey16, tag_length=4).encrypt(nonce, plain, b"\x11")
    ct, tag = ct_tag[:-4], ct_tag[-4:]
    fctrl = 0x0058  # mesh=0, enc=1(0x08), mac=1(0x10), cap=0, obj=1(0x40), ver=5(0x5000)?
    fctrl = (5 << 12) | 0x0040 | 0x0010 | 0x0008
    return struct.pack("<HHB", fctrl, pdid, frm_cnt & 0xFF) + mac_le_bytes + ct + ext_cnt + tag


class OfflineStoreAndPreloadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmp.name) / "data"
        (self.data_dir / "local").mkdir(parents=True)
        self.env = mock.patch.dict(
            os.environ,
            {
                "XH_DATA_DIR": str(self.data_dir),
                "XH_BLE_CONFIG_PATH": str(self.data_dir / "local" / "ble-gateway.json"),
                "XH_BT_RPC_DB_PATH": str(self.data_dir / "bt_service_rpc.db"),
                "XH_DEVINFO_DB_PATH": str(self.data_dir / "devInfo.db"),
            },
            clear=False,
        )
        self.env.start()
        with offline_store._LOCK:
            offline_store._BUNDLE_CACHE = None
            offline_store._DB_CACHE = None

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_imports_json_esphome_yaml_direct_and_redacts_summary(self):
        net_hex = "00112233445566778899aabbccddeeff"
        app_hex = "ffeeddccbbaa99887766554433221100"
        bkey_ble = "0102030405060708090a0b0c0d0e0f10"
        bkey_yaml = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0"

        # 1) Direct Mesh keys + Xiaomi-cloud-tokens-extractor list
        stats = offline.import_key_payload(
            {
                "net_key": net_hex,
                "app_key": app_hex,
                "iv_index": "0x00000005",
                "uni_address": 2,
                "devices": [
                    {
                        "did": "blt.3.abc",
                        "mac": "11:22:33:44:55:66",
                        "pdid": 1001,
                        "beaconkey": bkey_ble,
                        "name": "客厅温湿度",
                        "room": "客厅",
                    },
                    {
                        "did": "1040001",
                        "mac": "AA:BB:CC:DD:EE:01",
                        "pdid": 2002,
                        "pri_address": 0x0012,
                        "name": "主灯",
                        "room": "卧室",
                    },
                ],
            }
        )
        self.assertTrue(stats["has_mesh_keys"])
        self.assertEqual(stats["ble_key_count"], 1)
        self.assertEqual(stats["mesh_dev_count"], 1)

        # Verify file permissions are 0600 on POSIX
        bpath = offline_store.bundle_path()
        self.assertEqual(bpath.stat().st_mode & 0o777, 0o600)

        # 2) Flattened ESPHome YAML (like pasted into <input type="text">) + multi-line
        flat_yaml = f"- platform: xiaomi_lywsd03mmc mac_address: 66:55:44:33:22:11 bindkey: {bkey_yaml} name: 卧室传感器"
        stats2 = offline.import_key_payload({"import_json": flat_yaml})
        self.assertEqual(stats2["ble_key_count"], 2)

        # Public summary never contains raw secret hex strings
        summary = offline.public_offline_summary()
        dumped = json.dumps(summary)
        self.assertNotIn(net_hex, dumped)
        self.assertNotIn(app_hex, dumped)
        self.assertNotIn(bkey_ble, dumped)
        self.assertNotIn(bkey_yaml, dumped)
        self.assertEqual(summary["mesh_keys_source"], "offline-keys")

        # Catalog merges into ha_mqtt.load_devinfo_catalog cleanly
        _, cat = ha_mqtt.load_devinfo_catalog()
        self.assertEqual(cat["blt.3.abc"]["name"], "客厅温湿度")
        self.assertEqual(cat["blt.3.abc"]["room"], "客厅")

    def test_symlink_target_refused_on_read_and_write(self):
        real = Path(self.tmp.name) / "real.json"
        real.write_text('{"mesh_ctl":{}}\n', encoding="utf-8")
        offline_store.bundle_path().symlink_to(real)
        with self.assertRaises(OSError):
            offline.import_key_payload({"net_key": "00" * 16, "app_key": "11" * 16})

    def test_5_table_bt_db_preload_decrypts_mibeacon_and_builds_mesh_pdu_without_cloud(self):
        # Populate sqlite bt_service_rpc.db with all 5 tables
        dbp = self.data_dir / "bt_service_rpc.db"
        net_hex = "0123456789abcdef0123456789abcdef"
        app_hex = "fedcba9876543210fedcba9876543210"
        bkey_hex = "0a0b0c0d0e0f10111213141516171819"
        conn = sqlite3.connect(str(dbp))
        try:
            for tbl in (
                "_sync_ble_mesh_ctl_info",
                "_sync_ble_query_dev_list",
                "_sync_ble_query_prod",
                "_sync_ble_mesh_query_dev",
                "_sync_ble_mesh_format_rules",
            ):
                conn.execute(f"CREATE TABLE {tbl} (req TEXT, ack TEXT)")
            conn.execute(
                "INSERT INTO _sync_ble_mesh_ctl_info VALUES (?, ?)",
                (
                    "{}",
                    json.dumps(
                        {
                            "result": {
                                "primary_netkey": {"id": "0", "key": net_hex},
                                "ctl_appkey": {"id": "0", "key": app_hex, "bind_id": "0"},
                                "iv_index": "00000002",
                                "uni_address": 1,
                            }
                        }
                    ),
                ),
            )
            conn.execute(
                "INSERT INTO _sync_ble_query_dev_list VALUES (?, ?)",
                (
                    "{}",
                    json.dumps(
                        {
                            "mac": "AA:BB:CC:11:22:33",
                            "pdid": 0,  # verify dynamic pdid learning from live advertisement!
                            "did": "blt.3.off1",
                            "beaconkey": bkey_hex,
                            "spec_supported": 1,
                        }
                    ),
                ),
            )
            conn.execute(
                "INSERT INTO _sync_ble_query_prod VALUES (?, ?)",
                ("{}", json.dumps({"result": {"pdid": 152, "thr": -95, "upRule": [{"eid": 4100, "intvl": 1, "delta": 1}]}})),
            )
            conn.execute(
                "INSERT INTO _sync_ble_mesh_query_dev VALUES (?, ?)",
                (
                    "{}",
                    json.dumps(
                        {
                            "result": {
                                "did": "mesh.dev.1",
                                "mac": "DD:EE:FF:00:11:22",
                                "pdid": 2350,
                                "pri_address": 16,
                                "ele_num": 1,
                                "mesh_type": 0,
                            }
                        }
                    ),
                ),
            )
            conn.execute(
                "INSERT INTO _sync_ble_mesh_format_rules VALUES (?, ?)",
                (
                    "{}",
                    json.dumps(
                        {
                            "result": {
                                "pdid": 2350,
                                "total": 1,
                                "key": ["2_1"],
                                "value": [{"key": "2_1", "siid": 2, "piid": 1, "type": "bool", "sig": 1}],
                            }
                        }
                    ),
                ),
            )
            conn.commit()
        finally:
            conn.close()

        ble_config.save_config({"enabled": True, "mesh_enabled": True, "offline_mode": True})
        st = bg.BleGatewayState(local_did="999001")
        st.apply_config(ble_config.load_config())
        ble_n, mesh_n = st.preload_offline_state(100.0)
        self.assertEqual(ble_n, 1)
        self.assertEqual(mesh_n, 1)
        self.assertTrue(st.mesh.keys_ready)
        self.assertEqual(st.mesh_keys_source, "bt_service_rpc.db")

        # Encrypted MiBeacon v5 decrypts locally & suppresses all cloud RPCs while forwarding to ha_mqtt
        mac_le = bytes.fromhex("332211ccbbAA")
        svc = _mibeacon_v5_encrypted(mac_le, 152, 7, bytes.fromhex(bkey_hex), 0x1004, struct.pack("<H", 245))
        frame = bg.parse_mibeacon(svc, rssi=-55, fallback_mac="AA:BB:CC:11:22:33")
        self.assertIsNotNone(frame)
        with mock.patch.object(ha_mqtt.bridge(), "is_active", return_value=True), mock.patch.object(
            ha_mqtt.bridge(), "publish_mibeacon"
        ) as m_pub:
            rpcs = st.ingest_frame(frame, 101.0, 1700000001)
            self.assertEqual(rpcs, [])  # offline_mode suppresses all _sync/_async cloud RPCs!
            m_pub.assert_called_once()
            self.assertEqual(st.authed["AA:BB:CC:11:22:33"].pdid, 152)  # pdid=0 learned dynamically!

        # Offline tick also emits zero cloud RPCs
        self.assertEqual(st.tick(200.0, 1700000100), [])

        # Local Mesh command generates encrypted GATT Proxy PDU directly in RAM
        st.mesh.proxy_connected = True
        local_cmd = {
            "id": 77,
            "method": "set_properties",
            "params": [{"did": "mesh.dev.1", "siid": 2, "piid": 1, "value": True}],
            "_local_only": True,
        }
        st.handle_downlink(local_cmd, 201.0, wall_ts=1700000101)
        self.assertGreaterEqual(len(st.pending_proxy_tx), 1)

    def test_online_mode_zero_regression_and_offline_to_online_transition(self):
        net_hex = "0123456789abcdef0123456789abcdef"
        app_hex = "fedcba9876543210fedcba9876543210"
        bkey_hex = "0a0b0c0d0e0f10111213141516171819"
        offline.import_key_payload(
            {
                "net_key": net_hex,
                "app_key": app_hex,
                "devices": [{"did": "blt.3.online1", "mac": "AA:BB:CC:22:33:44", "pdid": 152, "beaconkey": bkey_hex}],
            }
        )

        # 1) Default online mode (offline_mode=False) never preloads offline auth or offline Mesh keys
        ble_config.save_config({"enabled": True, "mesh_enabled": True, "offline_mode": False})
        st_on = bg.BleGatewayState(local_did="999002")
        st_on.apply_config(ble_config.load_config())
        ble_n, mesh_n = st_on.preload_offline_state(100.0)
        self.assertEqual(ble_n, 0)
        self.assertEqual(mesh_n, 0)
        self.assertFalse(st_on.mesh.keys_ready)
        self.assertNotIn("AA:BB:CC:22:33:44", st_on.authed)
        online_rpcs = st_on.tick(200.0, 1700000100)
        self.assertTrue(any(r.get("method") == "_sync.ble_mesh_ctl_info" for r in online_rpcs))

        # 2) Transitioning Offline -> Online expires inf TTLs and resets cloud ctl_info_acked
        st_off = bg.BleGatewayState(local_did="999003")
        st_off.apply_config({**ble_config.load_config(), "offline_mode": True})
        st_off.preload_offline_state(100.0)
        self.assertTrue(st_off.ctl_info_acked)
        self.assertIn("AA:BB:CC:22:33:44", st_off.authed)
        st_off.apply_config({**ble_config.load_config(), "offline_mode": False})
        self.assertFalse(st_off.ctl_info_acked)
        self.assertEqual(st_off.authed["AA:BB:CC:22:33:44"].expires_at, 0.0)
        self.assertEqual(st_off.authed["AA:BB:CC:22:33:44"].last_keepalive, 0.0)


class XiaomiCloudAndPasscodeTests(unittest.TestCase):
    def test_rc4_rfc6229_and_png_decoder_and_ssrf_guard(self):
        # RFC 6229 test vector (key=0102030405, 8 zero bytes)
        self.assertEqual(xc.rc4(bytes.fromhex("0102030405"), b"\x00" * 8), bytes.fromhex("b2396305f03dc027"))
        plain = b"hello xiaomi hub"
        key = b"secret-nonce"
        self.assertEqual(xc.rc4(key, xc.rc4(key, plain)), plain)

        # PNG decoder (8-bit gray & RGB)
        qr = ["11101", "10100", "11111", "00101", "10110"]
        for ctype in (0, 2):
            rows = xc.decode_png_to_qr_rows(_make_png(qr, color_type=ctype))
            self.assertEqual(rows, qr)

        # Strict HTTPS + Xiaomi host allowlist
        for ok in (
            "https://account.xiaomi.com/pass/qr/login",
            "https://lp.account.xiaomi.com/lp/s",
            "https://c3.lp.account.xiaomi.com/lp/s?id=1",
            "https://c3.account.xiaomi.com/longPolling/login",
            "https://c.id.mi.com/auth",
            "https://de.sts.api.io.mi.com/sts",
            "https://cnbj1.fds.api.xiaomi.com/qr.png",
        ):
            with self.subTest(ok=ok):
                self.assertTrue(xc.validate_cloud_url(ok).startswith("https://"))

        for bad in (
            "http://account.xiaomi.com/longPolling/loginUrl",
            "https://evil.example/steal",
            "https://evilaccount.xiaomi.com/x",
            "https://account.xiaomi.com.evil.com/x",
            "https://.account.xiaomi.com/x",
            "https://c3..account.xiaomi.com/x",
            "https://-c3.lp.account.xiaomi.com/x",
            "https://account.xiaomi.com./x",
            "https://c3.lp.account.xiaomi.com:8443/lp",
            "https://127.0.0.1/ssrf",
            "https://user:pass@account.xiaomi.com/x",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    xc.validate_cloud_url(bad)

        with mock.patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            with self.assertRaises(ValueError):
                xc.start_qr_login("cn")

    def test_rc4_drop1024_parity_fallback_and_streaming_hashes(self):
        import hashlib

        # Parity across standard ARC4 key sizes (5, 16, 32 B) and non-ARC4 fallback size (12 B)
        plain = b'{"did":"blt.3.demo","name":"\xe7\x81\xaf"}' * 20
        for klen in (5, 12, 16, 32):
            key = bytes((i * 17 + 3) & 0xFF for i in range(klen))
            r = xc.RC4(key)
            r.drop(1024)
            expected = r.crypt(plain)
            self.assertEqual(xc._rc4_drop1024_crypt(key, plain), expected)
            self.assertEqual(xc._rc4_drop1024_crypt(key, expected), plain)
            self.assertEqual(xc._rc4_drop1024_crypt(key, b""), b"")

        # Pure-Python fallback produces identical output when cryptography ARC4 is unavailable
        key32 = hashlib.sha256(b"test-snonce").digest()
        with mock.patch.object(xc, "_ARC4", None), mock.patch.object(xc, "_Cipher", None):
            ct_py = xc._rc4_drop1024_crypt(key32, plain)
        self.assertEqual(ct_py, xc._rc4_drop1024_crypt(key32, plain))

        # _signed_nonce and _rc4_params_signature match reference concatenated digests
        ssec = base64.b64encode(b"0123456789abcdef").decode("ascii")
        nonce = base64.b64encode(b"\x11\x22\x33\x44\x55\x66\x77\x88\x00\x01\x02\x03").decode("ascii")
        expected_sn = base64.b64encode(
            hashlib.sha256(base64.b64decode(ssec) + base64.b64decode(nonce)).digest()
        ).decode("ascii")
        self.assertEqual(xc._signed_nonce(ssec, nonce), expected_sn)

        params = {"data": '{"a":1}', "rc4_hash__": "abc=="}
        expected_sig = base64.b64encode(
            hashlib.sha1(
                f"POST&/v2/test&data={params['data']}&rc4_hash__=abc==&{expected_sn}".encode("utf-8")
            ).digest()
        ).decode("ascii")
        self.assertEqual(xc._rc4_params_signature("post", "/v2/test", params, expected_sn), expected_sig)
        self.assertEqual(
            xc._rc4_params_signature("GET", "/v2/empty", {}, expected_sn),
            base64.b64encode(hashlib.sha1(f"GET&/v2/empty&{expected_sn}".encode("utf-8")).digest()).decode("ascii"),
        )

    def test_mocked_qr_login_and_sync_saves_keys(self):
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / "offline-keys.json"
            ssecurity = base64.b64encode(b"0123456789abcdef").decode("ascii")
            png = _make_png(["11101", "10101", "11111", "00100", "10111"])

            import urllib.parse

            outer = self

            class _FakeOpener:
                def _enc(self, form_bytes: bytes, obj: dict) -> bytes:
                    qs = urllib.parse.parse_qs(form_bytes.decode("utf-8"))
                    outer.assertIn("ssecurity", qs)
                    nonce = qs["_nonce"][0]
                    sn = xc._signed_nonce(ssecurity, nonce)
                    ct = xc._rc4_stream(sn).crypt(json.dumps(obj, ensure_ascii=False).encode("utf-8"))
                    return base64.b64encode(ct)

                def fetch(self, url, *, data=None, headers=None, timeout=10.0):
                    if "loginUrl" in url:
                        payload = b"&&&START&&&" + json.dumps(
                            {
                                "qr": "https://account.xiaomi.com/qr.png",
                                "lp": "https://lp.account.xiaomi.com/lp/1",
                            }
                        ).encode("utf-8")
                        return 200, {}, payload, {}
                    if url.endswith("/qr.png"):
                        return 200, {"content-type": "image/png"}, png, {}
                    if "lp.account.xiaomi.com" in url:
                        return (
                            200,
                            {},
                            b"&&&START&&&"
                            + json.dumps(
                                {
                                    "code": 0,
                                    "ssecurity": ssecurity,
                                    "userId": "424242",
                                    "location": "https://sts.api.io.mi.com/sts?ticket=ok",
                                }
                            ).encode("utf-8"),
                            {},
                        )
                    if "sts.api.io.mi.com" in url:
                        return 200, {}, b"ok", {"serviceToken": "tok_tmp_123"}
                    if "/home/device_list" in url:
                        return 200, {}, self._enc(data, {
                            "result": {
                                "list": [
                                    {
                                        "did": "blt.3.qr1",
                                        "mac": "AA:BB:CC:DD:EE:12",
                                        "pid": 6,
                                        "pdid": 152,
                                        "name": "玄关温度计",
                                    }
                                ]
                            }
                        }), {}
                    if "/v2/device/blt_get_beaconkey" in url:
                        return 200, {}, self._enc(data, {"result": {"beaconkey": "11223344556677889900aabbccddeeff"}}), {}
                    if "/v2/blemesh/ctl_info" in url:
                        return 200, {}, self._enc(data, {
                            "result": {
                                "primary_netkey": {"id": "0", "key": "aa" * 16},
                                "ctl_appkey": {"id": "0", "key": "bb" * 16, "bind_id": "0"},
                                "iv_index": "00000001",
                                "uni_address": 1,
                            }
                        }), {}
                    return 200, {}, self._enc(data, {"result": {}}), {}

            op = _FakeOpener()
            started = xc.start_qr_login("cn", opener=op)
            self.assertEqual(started["code"], 0)
            self.assertEqual(len(started["qr_rows"]), 5)

            polled = xc.poll_qr_and_sync(started["session_id"], opener=op, bundle_path=bundle)
            self.assertEqual(polled["status"], "synced", polled)
            self.assertTrue(polled["has_mesh_keys"])
            self.assertEqual(polled["ble_key_count"], 1)
            raw_saved = bundle.read_text(encoding="utf-8")
            self.assertNotIn("tok_tmp_123", raw_saved)
            self.assertNotIn(ssecurity, raw_saved)

    def test_request_geek_passcode_over_local_mqtt_mock(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        port = srv.getsockname()[1]

        seen_topics: list[str] = []

        def _broker():
            conn = None
            try:
                conn, _ = srv.accept()
                buf = bytearray()
                conn.settimeout(2.0)
                while True:
                    pkt = mqtt_wire.read_packet_buffered(conn, buf, timeout=2.0)
                    if not pkt:
                        break
                    ptype = (pkt[0] >> 4) & 0x0F
                    if ptype == 1:  # CONNECT -> CONNACK
                        conn.sendall(b"\x20\x02\x00\x00")
                    elif ptype == 8:  # SUBSCRIBE -> SUBACK
                        pid = struct.unpack("!H", pkt[2:4])[0]
                        conn.sendall(struct.pack("!BBHB", 0x90, 3, pid, 0))
                    elif ptype == 3:  # PUBLISH
                        topic, payload = mqtt_wire.parse_publish(pkt)
                        if topic == "local/autoWebConfig/getCentralLinkInfo":
                            from wire.mips import unpack_mips_message

                            req_msg = unpack_mips_message(payload)
                            assert req_msg is not None
                            seen_topics.append(req_msg.reply_topic)
                            # 1) Unrelated msg_id must be ignored
                            bad_id = json.dumps({"result": {"passcode": "000000", "url": "http://bad"}})
                            conn.sendall(mqtt_wire.build_publish(req_msg.reply_topic, pack_mips_message(99, bad_id)))
                            # 2) Raw unframed JSON must be ignored
                            raw_bad = json.dumps({"result": {"passcode": "111111", "url": "http://raw"}}).encode("utf-8")
                            conn.sendall(mqtt_wire.build_publish(req_msg.reply_topic, raw_bad))
                            # 3) Matching req msg_id + nonce reply_topic accepted
                            body = json.dumps({"result": {"passcode": "654321", "url": "http://127.0.0.1:18086"}})
                            conn.sendall(mqtt_wire.build_publish(req_msg.reply_topic, pack_mips_message(req_msg.msg_id, body)))
                            # Wait for client's second publish / DISCONNECT so close() does not RST buffered replies
                            for _ in range(4):
                                extra = mqtt_wire.read_packet_buffered(conn, buf, timeout=0.5)
                                if not extra or ((extra[0] >> 4) & 0x0F) == 14:
                                    break
                            break
            finally:
                if conn is not None:
                    conn.close()
                srv.close()

        t = threading.Thread(target=_broker, daemon=True)
        t.start()
        try:
            res = offline.request_geek_passcode(rootfs=Path("/nonexistent"), tcp_endpoint=("127.0.0.1", port), timeout=2.0)
            self.assertEqual(res["code"], 0)
            self.assertEqual(res["passcode"], "654321")
            self.assertEqual(len(seen_topics), 1)
            self.assertNotEqual(seen_topics[0], f"local/xh_passcode_{os.getpid()}/rpcReply")
            self.assertTrue(seen_topics[0].startswith("local/xh_passcode_"))
        finally:
            t.join(timeout=2)

    def test_merge_by_key_bundle_priority_on_saturation(self):
        db_items = [{"mac": f"AA:00:00:00:00:{i:02X}", "source": "db"} for i in range(3)]
        bnd_items = [
            {"mac": "BB:00:00:00:00:01", "source": "bundle"},
            {"mac": "AA:00:00:00:00:02", "source": "bundle-override"},
        ]
        merged = offline_store._merge_by_key(db_items, bnd_items, "mac", limit=3)
        self.assertEqual(len(merged), 3)
        by_mac = {item["mac"]: item["source"] for item in merged}
        self.assertEqual(by_mac["BB:00:00:00:00:01"], "bundle")
        self.assertEqual(by_mac["AA:00:00:00:00:02"], "bundle-override")
        self.assertIn("AA:00:00:00:00:00", by_mac)

    def test_find_staged_ota_checks_share_dir_when_data_dir_given(self):
        from offline import ota_helper

        with tempfile.TemporaryDirectory() as td:
            data_dir = Path(td) / "data"
            data_dir.mkdir()
            share_dir = Path(td) / "share"
            pkg_dir = share_dir / "xiaomihub"
            pkg_dir.mkdir(parents=True)
            pkg = pkg_dir / "ota_package.tar.xz"
            pkg.write_bytes(b"\xfd7zXZ\x00" + b"\x00" * 128)
            with mock.patch.dict(os.environ, {"XH_SHARE_DIR": str(share_dir)}, clear=False):
                found = ota_helper.find_staged_ota(data_dir)
                self.assertEqual(found, pkg)


class GeekUiAutoLoginAndLuciApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmp.name) / "data"
        (self.data_dir / "local").mkdir(parents=True)
        self.env = mock.patch.dict(
            os.environ,
            {
                "XH_DATA_DIR": str(self.data_dir),
                "XH_BLE_CONFIG_PATH": str(self.data_dir / "local" / "ble-gateway.json"),
                "XH_GEEK_ROLE": "primary",
            },
            clear=False,
        )
        self.env.start()
        with gu._CACHE_LOCK:
            gu._ASSET_CACHE.clear()
            gu._CACHE_BYTES = 0

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_geek_ui_auto_login_injection_and_disk_cache_offline_fallback(self):
        srv = gu.GeekServer(("127.0.0.1", 0), gu.GeekHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            # 1) Disabled -> /__xh_geek_passcode returns 403 and index.html stays untouched
            ble_config.save_config({"geek_auto_login": False, "offline_mode": False})
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            c.request("GET", "/__xh_geek_passcode")
            r = c.getresponse()
            r.read()
            self.assertEqual(r.status, 403)
            c.close()

            # Seed cache via upstream mock & check disk fallback when offline_mode turns True
            with mock.patch.object(gu, "fetch_upstream", wraps=gu.fetch_upstream):
                gu._disk_cache_put("/mijia-tob/prod/ai-config/ai-config-v5/index.html", "text/html; charset=utf-8", b"<html><body>OK</body></html>")
            ble_config.save_config({"offline_mode": True, "geek_auto_login": True})
            c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            c2.request("GET", "/")
            r2 = c2.getresponse()
            html_body = r2.read()
            self.assertEqual(r2.status, 200)
            self.assertIn(b"/__xh_geek_passcode", html_body)
            c2.close()

            # 2) Enabled -> anonymous denied, valid authenticated LuCI session returns 200
            with mock.patch.object(gu.geek_passcode, "request_geek_passcode", return_value={"code": 0, "passcode": "112233", "url": ""}):
                c_anon = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                c_anon.request("GET", "/__xh_geek_passcode", headers={"X-Requested-With": "xiaomihub-geek"})
                r_anon = c_anon.getresponse()
                r_anon.read()
                self.assertEqual(r_anon.status, 401)
                c_anon.close()

                with mock.patch.object(gu, "_verify_luci_session", return_value=True):
                    c3 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                    c3.request(
                        "GET",
                        "/__xh_geek_passcode",
                        headers={"X-Requested-With": "xiaomihub-geek", "X-Luci-Stok": "b" * 32},
                    )
                    r3 = c3.getresponse()
                    doc = json.loads(r3.read().decode("utf-8"))
                    self.assertEqual(r3.status, 200)
                    self.assertEqual(doc["passcode"], "112233")
                    c3.close()
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)

    def test_luci_shim_offline_routes_and_stok_protection(self):
        import importlib.util

        id_dir = Path(self.tmp.name) / "id"
        id_dir.mkdir(parents=True)
        root_dir = Path(self.tmp.name) / "root"
        (root_dir / "data" / "local").mkdir(parents=True)
        for fname in ("hub.yaml", "platform.conf"):
            (root_dir / fname).write_bytes((ROOT / fname).read_bytes())

        with mock.patch.dict(
            os.environ,
            {
                "IDENTITY_DIR": str(id_dir),
                "XIAOMIHUB_ROOT": str(root_dir),
                "XH_DATA_DIR": str(root_dir / "data"),
                "XH_BLE_CONFIG_PATH": str(root_dir / "data" / "local" / "ble-gateway.json"),
                "XH_OFFLINE": "1",
            },
            clear=False,
        ):
            spec = importlib.util.spec_from_file_location("luci_shim_off_test", ROOT / "luci" / "luci_shim.py")
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            srv = mod.BoundedHTTPServer(("127.0.0.1", 0), mod.Handler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t.start()
            try:
                # 1) Unauthenticated POST rejected (code=401); cross-origin POST with stok rejected (403)
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                c.request(
                    "POST",
                    "/api/offline-keys",
                    body=b'{"offline_mode":true}',
                    headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
                )
                r1 = c.getresponse()
                d1 = json.loads(r1.read().decode("utf-8"))
                self.assertEqual(d1.get("code"), 401)
                c.close()

                stok = mod.new_stok()
                c1b = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                c1b.request(
                    "POST",
                    f"/;stok={stok}/api/offline-keys",
                    body=b'{"offline_mode":true}',
                    headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
                )
                self.assertEqual(c1b.getresponse().status, 403)
                c1b.close()

                # 2) Authenticated loopback POST saves flags + net/app key and redacts secrets in GET/POST reply
                net_hex = "ab" * 16
                app_hex = "cd" * 16
                body = json.dumps(
                    {
                        "offline_mode": True,
                        "offline_standalone_primary": True,
                        "geek_auto_login": True,
                        "net_key": net_hex,
                        "app_key": app_hex,
                    }
                ).encode("utf-8")
                c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                c2.request(
                    "POST",
                    f"/;stok={stok}/api/offline-keys",
                    body=body,
                    headers={"Content-Type": "application/json"},
                )
                r2 = c2.getresponse()
                raw2 = r2.read().decode("utf-8")
                self.assertEqual(r2.status, 200)
                doc2 = json.loads(raw2)
                self.assertTrue(doc2["offline_mode"])
                self.assertTrue(doc2["geek_auto_login"])
                self.assertTrue(doc2["has_mesh_keys"])
                self.assertNotIn(net_hex, raw2)
                self.assertNotIn(app_hex, raw2)
                c2.close()

                # 3) GET /api/offline-keys returns public summary without secrets
                c3 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                c3.request("GET", "/api/offline-keys")
                r3 = c3.getresponse()
                raw3 = r3.read().decode("utf-8")
                self.assertEqual(r3.status, 200)
                self.assertNotIn(net_hex, raw3)
                c3.close()

                # 4) POST /api/geek-passcode relays offline.request_geek_passcode
                with mock.patch.object(mod.offline, "request_geek_passcode", return_value={"code": 0, "passcode": "987654", "url": ""}):
                    c4 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                    c4.request("POST", f"/;stok={stok}/api/geek-passcode", body=b"{}", headers={"Content-Type": "application/json"})
                    r4 = c4.getresponse()
                    self.assertEqual(r4.status, 200)
                    self.assertEqual(json.loads(r4.read())["passcode"], "987654")
                    c4.close()

                # 5) POST /api/offline-ota returns 400 when absent, 200 + ota-apply.request when staged
                c5 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                c5.request("POST", f"/;stok={stok}/api/offline-ota", body=b"{}", headers={"Content-Type": "application/json"})
                r5 = c5.getresponse()
                r5.read()
                self.assertEqual(r5.status, 400)
                c5.close()

                pkg = root_dir / "data" / "ota_package.tar.xz"
                pkg.write_bytes(b"\xfd7zXZ\x00" + b"\x00" * 128)
                c6 = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                c6.request("POST", f"/;stok={stok}/api/offline-ota", body=b"{}", headers={"Content-Type": "application/json"})
                r6 = c6.getresponse()
                doc6 = json.loads(r6.read().decode("utf-8"))
                self.assertEqual(r6.status, 200)
                self.assertEqual(doc6["status"], "scheduled")
                req_file = root_dir / "data" / "external" / "ota-apply.request"
                self.assertTrue(req_file.is_file())
                self.assertIn("/data/ota_package.tar.xz", req_file.read_text(encoding="utf-8"))
                c6.close()
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=2)

    def test_concurrent_persist_learned_batch_loses_zero_updates(self):
        with tempfile.TemporaryDirectory() as td:
            bpath = Path(td) / "offline-keys.json"
            n_threads = 12
            barrier = threading.Barrier(n_threads)
            results: list[bool] = [False] * n_threads

            def _writer(idx: int) -> None:
                barrier.wait(timeout=5.0)
                results[idx] = offline_store.persist_learned_ble_devs(
                    [
                        {
                            "mac": f"AA:BB:CC:DD:EE:{idx:02X}",
                            "did": f"blt.3.concurrent{idx:02d}",
                            "pdid": 2038,
                            "beaconkey": f"{idx:032x}",
                        }
                    ],
                    path=bpath,
                )

            threads = [threading.Thread(target=_writer, args=(i,)) for i in range(n_threads)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=5.0)

            self.assertEqual(results, [True] * n_threads)
            loaded = offline_store.load_offline_bundle(bpath)
            saved_macs = {d["mac"] for d in loaded["ble_devices"]}
            self.assertEqual(saved_macs, {f"AA:BB:CC:DD:EE:{i:02X}" for i in range(n_threads)})


if __name__ == "__main__":
    unittest.main()
