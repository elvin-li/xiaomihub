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
    def test_rdt_channel_multi_segment_roundtrip_and_cancel(self) -> None:
        tx = bmprov.MibleRdtChannel(att_mtu=23)
        rx = bmprov.MibleRdtChannel(att_mtu=23)
        payload = bytes(range(50))
        out_pkts = tx.start_send(bmprov.RDT_TYPE_CLOUD_CERT, payload)
        self.assertEqual(len(out_pkts), 1)
        ack_ready, rx_done, tx_done, err = rx.feed(out_pkts[0])
        self.assertEqual((rx_done, tx_done, err), (None, False, ""))
        segs, _, _, err = tx.feed(ack_ready[0])
        self.assertEqual(err, "")
        self.assertGreater(len(segs), 1)
        got = None
        last_ack = []
        for seg in segs:
            last_ack, got, _, err = rx.feed(seg)
            self.assertEqual(err, "")
        self.assertEqual(got, (bmprov.RDT_TYPE_CLOUD_CERT, payload))
        _, _, tx_done, err = tx.feed(last_ack[0])
        self.assertTrue(tx_done)
        self.assertEqual(err, "")

    @unittest.skipUnless(bmp.has_crypto(), "cryptography package unavailable")
    def test_provision_tlv_encrypt_decrypt_roundtrip(self) -> None:
        dev_key = bytes(range(16))
        net_key = bytes(range(16, 32))
        app_key = bytes(range(32, 48))
        oob = bytes(range(48, 64))
        bind = bmprov.pack_model_bind_list([{"num": 0, "model_id": ["1000", "038f0000"]}])
        tlv = bmprov.compose_provision_tlv(
            device_key=dev_key,
            net_key=net_key,
            net_key_index=0,
            flags=0,
            iv_index=1,
            pri_address=0x0010,
            app_key=app_key,
            app_key_index=0,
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
