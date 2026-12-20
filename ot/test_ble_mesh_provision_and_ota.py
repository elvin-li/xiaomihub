"""Offline unit tests for ot/ble_mesh_proxy.py, ot/ble_mesh_provision.py, and ot/ota_common.py."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ble_mesh_provision as bmprov  # noqa: E402
import ble_mesh_proxy as bmp  # noqa: E402
import ota_common  # noqa: E402


class ProxySarAssemblerTests(unittest.TestCase):
    def test_complete_single_pdu(self) -> None:
        sar = bmp.ProxySarAssembler()
        self.assertIsNone(sar.feed(b""))
        pkt = bytes((bmp.PROXY_MSG_NETWORK,)) + b"\x01\x02\x03"
        self.assertEqual(sar.feed(pkt), (bmp.PROXY_MSG_NETWORK, b"\x01\x02\x03"))

    def test_multi_segment_roundtrip_with_sar_encode(self) -> None:
        payload = bytes(range(60))
        chunks = bmp.sar_encode(bmp.PROXY_MSG_CONFIG, payload, mtu=23)
        self.assertGreater(len(chunks), 2)
        sar = bmp.ProxySarAssembler()
        out = None
        for idx, ch in enumerate(chunks):
            out = sar.feed(ch)
            if idx < len(chunks) - 1:
                self.assertIsNone(out)
        self.assertEqual(out, (bmp.PROXY_MSG_CONFIG, payload))

    def test_mismatched_msg_type_resets(self) -> None:
        sar = bmp.ProxySarAssembler()
        first = bytes((0x40 | bmp.PROXY_MSG_NETWORK,)) + b"abc"
        wrong_last = bytes((0xC0 | bmp.PROXY_MSG_CONFIG,)) + b"def"
        self.assertIsNone(sar.feed(first))
        self.assertIsNone(sar.feed(wrong_last))
        # Subsequent complete PDU works after reset.
        self.assertEqual(sar.feed(bytes((bmp.PROXY_MSG_BEACON,)) + b"ok"), (bmp.PROXY_MSG_BEACON, b"ok"))

    def test_oversize_sar_payload_resets_and_drops(self) -> None:
        sar = bmp.ProxySarAssembler()
        self.assertIsNone(sar.feed(bytes((0x40,)) + b"a" * (bmp._MAX_SAR_BYTES + 1)))
        self.assertIsNone(sar.feed(bytes((0x40,)) + b"a" * bmp._MAX_SAR_BYTES))
        self.assertIsNone(sar.feed(bytes((0xC0,)) + b"b"))

    def test_reset_clears_partial_buffer(self) -> None:
        sar = bmp.ProxySarAssembler()
        self.assertIsNone(sar.feed(bytes((0x40 | bmp.PROXY_MSG_NETWORK,)) + b"part"))
        sar.reset()
        self.assertIsNone(sar.feed(bytes((0xC0 | bmp.PROXY_MSG_NETWORK,)) + b"tail"))


@unittest.skipUnless(bmp.has_crypto(), "cryptography package unavailable")
class MeshKeyDerivationTests(unittest.TestCase):
    def test_k1_matches_cmac_chain(self) -> None:
        from cryptography.hazmat.primitives import cmac
        from cryptography.hazmat.primitives.ciphers import algorithms

        def ref_cmac(key: bytes, msg: bytes) -> bytes:
            c = cmac.CMAC(algorithms.AES(key))
            c.update(msg)
            return c.finalize()

        n = bytes.fromhex("3216d1509884b533248541792b877f98")
        salt = bytes.fromhex("2ba14ffa0df8cfa59a50e0e0b2e1d523")
        p = b"prck"
        expected = ref_cmac(ref_cmac(salt, n), p)
        self.assertEqual(bmp.k1(n, salt, p), expected)

    def test_k2_k3_k4_outputs_and_bounds(self) -> None:
        from cryptography.hazmat.primitives import cmac
        from cryptography.hazmat.primitives.ciphers import algorithms

        def ref_cmac(key: bytes, msg: bytes) -> bytes:
            c = cmac.CMAC(algorithms.AES(key))
            c.update(msg)
            return c.finalize()

        def ref_s1(m: bytes) -> bytes:
            return ref_cmac(b"\x00" * 16, m)

        net_key = bytes.fromhex("f7a2a44f8e8a8029064f173ddc1e2b00")
        t_k2 = ref_cmac(ref_s1(b"smk2"), net_key)
        t1 = ref_cmac(t_k2, b"\x00\x01")
        t2 = ref_cmac(t_k2, t1 + b"\x00\x02")
        t3 = ref_cmac(t_k2, t2 + b"\x00\x03")

        nid, enc_key, priv_key = bmp.k2(net_key, b"\x00")
        self.assertEqual(nid, t1[15] & 0x7F)
        self.assertEqual(enc_key, t2)
        self.assertEqual(priv_key, t3)
        self.assertEqual(len(enc_key), 16)
        self.assertEqual(len(priv_key), 16)

        net_id = bmp.k3(net_key)
        self.assertEqual(net_id, ref_cmac(ref_cmac(ref_s1(b"smk3"), net_key), b"id64\x01")[-8:])
        self.assertEqual(len(net_id), 8)

        app_key = bytes.fromhex("63964771734fbd76e3b40519d1d94a48")
        aid = bmp.k4(app_key)
        self.assertEqual(aid, ref_cmac(ref_cmac(ref_s1(b"smk4"), app_key), b"id6\x01")[15] & 0x3F)
        self.assertTrue(0 <= aid <= 0x3F)


class BleMeshProvisionSmokeTests(unittest.TestCase):
    def test_rdt_ack_fixed_wire_vectors(self) -> None:
        # Independent fixed wire bytes (match UniHome / miio_bt):
        # SUCCESS = 0x00, READY = 0x01
        self.assertEqual(bmprov.RDT_ACK_SUCCESS, 0x00)
        self.assertEqual(bmprov.RDT_ACK_READY, 0x01)

        # RX side: feeding literal CMD(type=0x07, total=3) must emit literal READY ACK 00000101
        rx = bmprov.MibleRdtChannel(att_mtu=23)
        cmd_bytes = bytes.fromhex("000000070300")
        acks, rx_done, tx_done, err = rx.feed(cmd_bytes)
        self.assertEqual((acks, rx_done, tx_done, err), ([bytes.fromhex("00000101")], None, False, ""))

        # Feed 3 literal segments -> final segment must emit literal SUCCESS ACK 00000100
        self.assertEqual(rx.feed(bytes.fromhex("0100") + b"A" * 18)[0], [])
        self.assertEqual(rx.feed(bytes.fromhex("0200") + b"B" * 18)[0], [])
        final_acks, rx_done, tx_done, err = rx.feed(bytes.fromhex("0300") + b"C" * 14)
        self.assertEqual(final_acks, [bytes.fromhex("00000100")])
        self.assertEqual(rx_done, (0x07, b"A" * 18 + b"B" * 18 + b"C" * 14))
        self.assertFalse(tx_done)
        self.assertEqual(err, "")

        # TX side: feeding literal READY (00000101) emits segments, NOT tx_done!
        tx = bmprov.MibleRdtChannel(att_mtu=23)
        payload = bytes(range(50))
        start_pkts = tx.start_send(0x07, payload)
        self.assertEqual(start_pkts, [bytes.fromhex("000000070300")])
        segs, _, tx_done, err = tx.feed(bytes.fromhex("00000101"))
        self.assertEqual(err, "")
        self.assertFalse(tx_done)
        self.assertEqual(
            segs,
            [
                bytes.fromhex("0100") + payload[0:18],
                bytes.fromhex("0200") + payload[18:36],
                bytes.fromhex("0300") + payload[36:50],
            ],
        )
        # Feeding literal LOST(sn=2) retransmits only segment 2
        retrans, _, tx_done, err = tx.feed(bytes.fromhex("000001050200"))
        self.assertEqual((retrans, tx_done, err), ([segs[1]], False, ""))
        # Feeding literal SUCCESS (00000100) marks tx_done=True
        out, _, tx_done, err = tx.feed(bytes.fromhex("00000100"))
        self.assertEqual((out, tx_done, err), ([], True, ""))

    def test_split_dev_mesh_pub_and_b64url_contract(self) -> None:
        raw_blob = bytes.fromhex("00112233445566778899aabb") + bytes.fromhex("0102030405060708") + b"\xfb\xff\xfe\x00"
        dev_info, manu_cert_id, dev_mesh_pub = bmprov.split_dev_mesh_pub(raw_blob)
        self.assertEqual(dev_info, "00112233445566778899aabb")
        self.assertEqual(manu_cert_id, "0807060504030201")
        self.assertEqual(dev_mesh_pub, "-__-AA==")
        self.assertEqual(bmprov.b64url_decode(dev_mesh_pub), b"\xfb\xff\xfe\x00")
        self.assertEqual(bmprov.b64url_decode("-__-AA"), b"\xfb\xff\xfe\x00")
        with self.assertRaises(ValueError):
            bmprov.split_dev_mesh_pub(b"\x01" * 20)

    def test_pack_model_bind_list_8byte_layout_and_cap(self) -> None:
        import struct

        packed = bmprov.pack_model_bind_list(
            [{"num": 0, "model_id": ["1000", "038f0000", "038f0002"]}, {"num": 1, "model_id": ["1303"]}],
            app_key_index=2,
        )
        self.assertEqual(
            packed,
            struct.pack("<HHHH", 0, 0x0000, 0x1000, 2)
            + struct.pack("<HHHH", 0, 0x038F, 0x0000, 2)
            + struct.pack("<HHHH", 0, 0x038F, 0x0002, 2)
            + struct.pack("<HHHH", 1, 0x0000, 0x1303, 2),
        )
        many = [
            {"num": 0, "model_id": [f"{i:04x}" for i in range(32)]},
            {"num": 1, "model_id": [f"{i:04x}" for i in range(20)]},
        ]
        capped = bmprov.pack_model_bind_list(many)
        self.assertEqual(len(capped), 248)
        self.assertEqual(len(capped) % 8, 0)

    def test_compute_provision_auth_and_derive_device_key(self) -> None:
        import hashlib

        static_oob = bytes.fromhex("5566778899aabbccddeeff0011223344")
        seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        self.assertEqual(bmprov.compute_provision_auth(static_oob), hashlib.sha256(static_oob).digest()[:16].hex())
        with self.assertRaises(ValueError):
            bmprov.compute_provision_auth(b"\x01\x02")
        digest = hashlib.sha256(seed + static_oob).digest()
        expected_dk = bytes(digest[i] ^ digest[31 - i] for i in range(16))
        self.assertEqual(bmprov.derive_device_key(static_oob, seed=seed), expected_dk)
        self.assertEqual(len(bmprov.derive_device_key(static_oob)), 16)

    @unittest.skipUnless(bmp.has_crypto(), "cryptography package unavailable")
    def test_provision_manager_cloud_rpc_contract_and_pending_done(self) -> None:
        import struct

        dev_cert = b"DEV_CERT_\xfb\xff"
        raw_pub = bytes.fromhex("000102030405060708090a0b") + bytes.fromhex("1122334455667788") + (b"\xfe\xff" * 16)
        dev_sign = b"DEV_SIGN_\xfb\xff"
        static_oob = bytes.fromhex("5566778899aabbccddeeff0011223344")
        net_key = bytes.fromhex("00112233445566778899aabbccddeeff")
        app_key = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
        mac = "AA:BB:CC:DD:EE:02"
        rid_counter = [0]
        inflight: dict[int, tuple[str, str]] = {}

        def next_id() -> int:
            rid_counter[0] += 1
            return rid_counter[0]

        def reg_inflight(rid: int, kind: str, meta: str) -> None:
            inflight[rid] = (kind, meta)

        def feed_rdt_from_peer(mgr: bmprov.MeshProvisionManager, rtype: int, payload: bytes, now: float):
            # Build literal peer packets (1-segment) without instantiating MibleRdtChannel on peer side.
            cmd = struct.pack("<HBBH", 0, 0x00, rtype, 1)
            ops1, rpcs1 = mgr.on_scanner_event(
                {"op": "prov_notify", "char": "secure_auth", "data": cmd.hex()},
                now=now,
                next_id_fn=next_id,
                register_inflight_fn=reg_inflight,
            )
            self.assertEqual(ops1, [{"op": "prov_write", "char": "secure_auth", "data": "00000101"}])
            self.assertEqual(rpcs1, [])
            seg = struct.pack("<H", 1) + payload
            return mgr.on_scanner_event(
                {"op": "prov_notify", "char": "secure_auth", "data": seg.hex()},
                now=now,
                next_id_fn=next_id,
                register_inflight_fn=reg_inflight,
            )

        with tempfile.TemporaryDirectory() as td:
            done_path = Path(td) / "pending_done.json"
            mgr = bmprov.MeshProvisionManager(pending_done_path=done_path)
            self.assertEqual(mgr.enqueue(mac, 12261), (True, "queued"))
            ops, _ = mgr.tick(1.0, next_id_fn=next_id)
            self.assertEqual(ops[0]["op"], "prov_connect")
            mgr.on_scanner_event(
                {"op": "prov_connected", "ok": True, "mtu": 247},
                now=1.1,
                next_id_fn=next_id,
                register_inflight_fn=reg_inflight,
            )

            feed_rdt_from_peer(mgr, bmprov.RDT_TYPE_DEV_CERT, dev_cert, 1.2)
            _ops, rpcs = feed_rdt_from_peer(mgr, bmprov.RDT_TYPE_PUBKEY, raw_pub, 1.3)
            self.assertEqual(len(rpcs), 1)
            self.assertEqual(rpcs[0]["method"], "_sync.ble_mesh_device_auth")
            auth_p = rpcs[0]["params"]
            self.assertEqual(auth_p["dev_info"], "000102030405060708090a0b")
            self.assertEqual(auth_p["manu_cert_id"], "8877665544332211")
            self.assertEqual(bmprov.b64url_decode(auth_p["dev_mesh_pub"]), b"\xfe\xff" * 16)
            self.assertEqual(bmprov.b64url_decode(auth_p["dev_cert"]), dev_cert)
            self.assertEqual(auth_p["oob"], 0)
            self.assertEqual(auth_p["code"], "")

            # Cloud auth returns Base64URL payloads
            mgr.on_cloud_auth_result(
                {
                    "did": "990001234",
                    "server_cert": bmprov.b64url_encode(b"SCERT\xfb\xff"),
                    "pub": bmprov.b64url_encode(b"CPUB\xfb\xff"),
                    "sign": bmprov.b64url_encode(b"CSIGN\xfb\xff"),
                },
                expected_mac=mac,
                req_id=rpcs[0]["id"],
                now=1.4,
                next_id_fn=next_id,
            )
            # Complete 3 outbound RDT transfers using literal READY/SUCCESS bytes
            for _ in range(3):
                mgr.on_scanner_event(
                    {"op": "prov_notify", "char": "secure_auth", "data": "00000101"},
                    now=1.5,
                    next_id_fn=next_id,
                    register_inflight_fn=reg_inflight,
                )
                mgr.on_scanner_event(
                    {"op": "prov_notify", "char": "secure_auth", "data": "00000100"},
                    now=1.5,
                    next_id_fn=next_id,
                    register_inflight_fn=reg_inflight,
                )

            _ops, bind_rpcs = feed_rdt_from_peer(mgr, bmprov.RDT_TYPE_DEV_SIGN, dev_sign, 1.6)
            self.assertEqual(len(bind_rpcs), 1)
            self.assertEqual(bind_rpcs[0]["method"], "_sync.ble_mesh_device_bind")
            self.assertIs(bind_rpcs[0]["params"]["auth_only"], False)
            self.assertEqual(bmprov.b64url_decode(bind_rpcs[0]["params"]["sign"]), dev_sign)

            bind_ops, _ = mgr.on_cloud_bind_result(
                {
                    "static_oob": static_oob.hex(),
                    "address": 0x00A8,
                    "appkey": {"id": 2, "key": app_key.hex(), "bind_id": 3},
                    "elements": [{"num": 0, "model_id": ["1000", "038f0000"]}],
                },
                expected_mac=mac,
                req_id=bind_rpcs[0]["id"],
                net_key=net_key,
                default_net_key_index=0,
                iv_index=7,
                default_app_key=app_key,
                default_app_key_index=0,
                now=1.7,
                next_id_fn=next_id,
            )
            self.assertTrue(any(o.get("char") == "control" for o in bind_ops))
            # Acknowledge provision data RDT and emit literal CTRL_PROV_SUCCESS (0x00000041 LE)
            mgr.on_scanner_event(
                {"op": "prov_notify", "char": "secure_auth", "data": "00000101"},
                now=1.8,
                next_id_fn=next_id,
                register_inflight_fn=reg_inflight,
            )
            mgr.on_scanner_event(
                {"op": "prov_notify", "char": "secure_auth", "data": "00000100"},
                now=1.8,
                next_id_fn=next_id,
                register_inflight_fn=reg_inflight,
            )
            _end_ops, done_rpcs = mgr.on_scanner_event(
                {"op": "prov_notify", "char": "control", "data": "41000000"},
                now=1.9,
                next_id_fn=next_id,
                register_inflight_fn=reg_inflight,
            )
            self.assertEqual(len(done_rpcs), 1)
            done_rpc = done_rpcs[0]
            self.assertEqual(done_rpc["method"], "_sync.ble_mesh_provision_done")
            self.assertEqual(done_rpc["params"]["result"], 0)
            self.assertEqual(done_rpc["params"]["from"], 1)
            self.assertEqual(done_rpc["params"]["auth"], bmprov.compute_provision_auth(static_oob))
            self.assertEqual(len(done_rpc["params"]["device_key"]), 32)
            self.assertEqual(inflight[done_rpc["id"]], ("prov_done", mac))

            # Cloud provision_done failure persists retryable record and blocks re-provisioning!
            rec = mgr.mark_cloud_done_failed(req_id=done_rpc["id"], error="cloud timeout", now=2.0)
            self.assertIsNotNone(rec)
            self.assertTrue(done_path.is_file())
            self.assertEqual(mgr.enqueue(mac, 12261)[0], False)

            # Reloading into a new manager preserves pending_cloud_done and emits retry RPC
            mgr2 = bmprov.MeshProvisionManager(pending_done_path=done_path)
            self.assertEqual(mgr2.enqueue(mac, 12261)[0], False)
            retries = mgr2.pending_cloud_done_rpcs(now=30.0, next_id_fn=next_id)
            self.assertEqual(len(retries), 1)
            self.assertEqual(retries[0]["params"]["did"], "990001234")
            self.assertEqual(retries[0]["params"]["result"], 0)
            self.assertEqual(retries[0]["params"]["auth"], bmprov.compute_provision_auth(static_oob))
            self.assertTrue(mgr2.confirm_cloud_done(req_id=retries[0]["id"]))
            self.assertFalse(done_path.exists())
            self.assertEqual(mgr2.enqueue(mac, 12261), (True, "queued"))

    @unittest.skipUnless(bmp.has_crypto(), "cryptography package unavailable")
    def test_provision_tlv_encrypt_decrypt_roundtrip(self) -> None:
        dev_key = bytes(range(16))
        net_key = bytes(range(16, 32))
        app_key = bytes(range(32, 48))
        oob = bytes(range(48, 64))
        bind = bmprov.pack_model_bind_list([{"num": 0, "model_id": ["1000", "038f0000"]}], app_key_index=2)
        tlv = bmprov.compose_provision_tlv(
            device_key=dev_key,
            net_key=net_key,
            net_key_index=0,
            flags=0,
            iv_index=1,
            pri_address=0x0010,
            app_key=app_key,
            app_key_index=2,
            model_bind_bytes=bind,
        )
        cipher = bmprov.encrypt_provision_data(oob, tlv)
        plain = bmprov.decrypt_provision_data(oob, cipher)
        self.assertEqual(plain, tlv)
        parsed = bmprov.parse_provision_tlv(plain or b"")
        self.assertEqual(parsed[bmprov.TLV_DEVICE_KEY], dev_key)
        self.assertEqual(parsed[bmprov.TLV_MODEL_BIND], bind)


class OtaCommonTests(unittest.TestCase):
    def test_request_retry_tracker_quarantines_and_resets(self) -> None:
        tracker = ota_common.RequestRetryTracker(max_attempts=2)
        self.assertEqual(tracker.should_skip(None), (True, ""))
        with tempfile.TemporaryDirectory() as td:
            req = Path(td) / "ota.req"
            payload = {"version": "1.0.0", "package": "/data/ota.bin"}
            req.write_text(json.dumps(payload), encoding="utf-8")
            logs: list[str] = []

            def read_fn(p: Path):
                return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None

            skip, key = tracker.should_skip(payload)
            self.assertFalse(skip)
            tracker.note_failure(req, key, read_fn, rejected_name="ota.req.rejected", log_fn=logs.append)
            self.assertTrue(req.exists())
            skip, key = tracker.should_skip(payload)
            self.assertFalse(skip)
            tracker.note_failure(req, key, read_fn, rejected_name="ota.req.rejected", log_fn=logs.append)
            self.assertFalse(req.exists())
            self.assertTrue((Path(td) / "ota.req.rejected").is_file())
            self.assertEqual(len(logs), 1)

            # If os.replace fails on a new stuck payload, given_up latches skipping.
            req.write_text(json.dumps(payload), encoding="utf-8")
            with mock.patch.object(ota_common.os, "replace", side_effect=OSError("ro")):
                for _ in range(2):
                    skip, key = tracker.should_skip(payload)
                    self.assertFalse(skip)
                    tracker.note_failure(req, key, read_fn, rejected_name="ota.req.rejected", log_fn=logs.append)
            self.assertEqual(tracker.should_skip(payload)[0], True)
            tracker.note_success()
            self.assertEqual(tracker.should_skip(payload)[0], False)

    def test_resolve_data_package_confinement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            data_root = root / "data"
            data_root.mkdir()
            pkg = data_root / "sub" / "fw.bin"
            pkg.parent.mkdir()
            pkg.write_bytes(b"fw")

            resolved = ota_common.resolve_data_package("/data/sub/fw.bin", data_root)
            self.assertEqual(resolved, pkg.resolve())

            for bad in ("", "   ", "/tmp/fw.bin", "/data/", "/data/.", "/data/../etc/passwd", "/data/sub", "/data/missing.bin"):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        ota_common.resolve_data_package(bad, data_root)

            with self.assertRaises(ValueError):
                ota_common.resolve_data_package(123, data_root)  # type: ignore[arg-type]

            in_link = data_root / "in_link.bin"
            in_link.symlink_to(pkg)
            with self.assertRaises(ValueError):
                ota_common.resolve_data_package("/data/in_link.bin", data_root, allow_symlinks=False)
            self.assertEqual(
                ota_common.resolve_data_package("/data/in_link.bin", data_root, allow_symlinks=True),
                pkg.resolve(),
            )

            outside = root / "secret.bin"
            outside.write_bytes(b"secret")
            out_link = data_root / "out_link.bin"
            out_link.symlink_to(outside)
            with self.assertRaises(ValueError):
                ota_common.resolve_data_package("/data/out_link.bin", data_root, allow_symlinks=True)


if __name__ == "__main__":
    unittest.main()
