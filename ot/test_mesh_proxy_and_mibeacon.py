"""Unit tests for BLE-05..10 in ot/ble/mesh_proxy.py and ot/ble/mibeacon.py."""
from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from ot.ble import mesh_proxy as bmp  # noqa: E402
from ot.ble import mibeacon as mb  # noqa: E402
from ot.ble import protocol_core as pc  # noqa: E402

_NET_KEY = bytes.fromhex("f7a2a44f8e8a8029064f173ddc1e2b00")
_APP_KEY = bytes.fromhex("63964771734fbd76e3b40519d1d94a48")


def _make_state(*, iv_index: int = 5, uni_addr: int = 0x0001, seq_seed: int = 10) -> bmp.BleMeshProxyState:
    st = bmp.BleMeshProxyState()
    ok = st.load_ctl_info(
        {
            "primary_netkey": {"id": 0, "key": _NET_KEY.hex()},
            "ctl_appkey": {"id": 0, "key": _APP_KEY.hex()},
            "iv_index": iv_index,
            "uni_address": uni_addr,
        },
        seq_seed=seq_seed,
    )
    assert ok
    return st


def _make_beacon(iv_index: int, *, iv_update: bool = False, key_refresh: bool = False) -> bytes:
    net_id = pc.k3(_NET_KEY)
    bkey = pc.derive_beacon_key(_NET_KEY)
    flags = (0x01 if key_refresh else 0) | (0x02 if iv_update else 0)
    body = bytes((flags,)) + net_id + struct.pack(">I", iv_index)
    auth = pc.aes_cmac(bkey, body)[:8]
    return b"\x01" + body + auth


def _make_unseg_status(
    *,
    iv_index: int,
    seq: int,
    src: int,
    dst: int,
    access: bytes,
    app_key: bytes = _APP_KEY,
) -> bytes:
    nid, enc_k, priv_k = pc.k2(_NET_KEY, b"\x00")
    aid = pc.k4(app_key)
    enc_acc = bmp.encrypt_access_payload(
        app_key=app_key, iv_index=iv_index, seq=seq, src=src, dst=dst, access_payload=access
    )
    lt = bytes((0x40 | aid,)) + enc_acc
    return bmp.encrypt_network_pdu(
        nid=nid,
        enc_key=enc_k,
        priv_key=priv_k,
        iv_index=iv_index,
        ctl=False,
        ttl=7,
        seq=seq,
        src=src,
        dst=dst,
        transport_pdu=lt,
    )


def _make_seg_pdus(
    *,
    iv_index: int,
    seq0: int,
    src: int,
    dst: int,
    access: bytes,
    app_key: bytes = _APP_KEY,
) -> list[bytes]:
    nid, enc_k, priv_k = pc.k2(_NET_KEY, b"\x00")
    aid = pc.k4(app_key)
    enc_acc = bmp.encrypt_access_payload(
        app_key=app_key, iv_index=iv_index, seq=seq0, src=src, dst=dst, access_payload=access
    )
    segs = [enc_acc[i : i + 12] for i in range(0, len(enc_acc), 12)]
    seg_n = len(segs) - 1
    seq_zero = seq0 & 0x1FFF
    out: list[bytes] = []
    for seg_o, body in enumerate(segs):
        hdr24 = (0 << 23) | (seq_zero << 10) | ((seg_o & 0x1F) << 5) | (seg_n & 0x1F)
        lt = struct.pack(">I", ((0xC0 | aid) << 24) | hdr24) + body
        out.append(
            bmp.encrypt_network_pdu(
                nid=nid,
                enc_key=enc_k,
                priv_key=priv_k,
                iv_index=iv_index,
                ctl=False,
                ttl=7,
                seq=seq0 + seg_o,
                src=src,
                dst=dst,
                transport_pdu=lt,
            )
        )
    return out


def _reassemble_all(chunks: list[bytes]) -> list[tuple[int, bytes]]:
    sar = bmp.ProxySarAssembler()
    out: list[tuple[int, bytes]] = []
    for ch in chunks:
        res = sar.feed(ch)
        if res is not None:
            out.append(res)
    return out


@unittest.skipUnless(bmp.has_crypto(), "cryptography package unavailable")
class MeshProxyReliabilityTests(unittest.TestCase):
    def test_ble05_decrypt_skip_ctl_keeps_opcode_zero_and_drops_others(self) -> None:
        nid, enc_k, priv_k = pc.k2(_NET_KEY, b"\x00")
        ack_net = bmp.build_segment_ack_pdu(
            nid=nid,
            enc_key=enc_k,
            priv_key=priv_k,
            iv_index=5,
            seq=11,
            src=0x0010,
            dst=0x0001,
            seq_zero=0x123,
            block_ack=0b101,
            obo=True,
        )
        dec = bmp.decrypt_network_pdu(
            ack_net,
            nid=nid,
            enc_key=enc_k,
            priv_key=priv_k,
            iv_index=5,
            skip_ctl=True,
        )
        self.assertIsNotNone(dec)
        assert dec is not None
        self.assertTrue(dec.ctl)
        self.assertEqual(bmp.parse_segment_ack(dec.transport_pdu), (True, 0x123, 0b101))

        # Non-zero CTL opcode (e.g. Friend Poll 0x01) must still be dropped with skip_ctl=True.
        other_ctl = bmp.encrypt_network_pdu(
            nid=nid,
            enc_key=enc_k,
            priv_key=priv_k,
            iv_index=5,
            ctl=True,
            ttl=0,
            seq=12,
            src=0x0010,
            dst=0x0001,
            transport_pdu=b"\x01\x00\x00\x00\x00\x00\x00",
        )
        self.assertIsNone(
            bmp.decrypt_network_pdu(
                other_ctl,
                nid=nid,
                enc_key=enc_k,
                priv_key=priv_k,
                iv_index=5,
                skip_ctl=True,
            )
        )

    def test_ble05_rx_full_and_partial_block_ack_and_tx_selective_retransmit(self) -> None:
        st = _make_state(iv_index=5, uni_addr=0x0001, seq_seed=100)
        nid, enc_k, priv_k = pc.k2(_NET_KEY, b"\x00")
        # 20-byte access payload -> encrypted 24B -> 2 segments
        long_access = bmp.OP_MIOT_STATUS + bytes((2, 1)) + b"0123456789abcde"
        seg_pdus = _make_seg_pdus(iv_index=5, seq0=50, src=0x0020, dst=0x0001, access=long_access)
        self.assertEqual(len(seg_pdus), 2)

        # Feed only segment 0 -> no event yet, no ACK yet
        for ch in bmp.sar_encode(bmp.PROXY_MSG_NETWORK, seg_pdus[0]):
            self.assertEqual(st.ingest_proxy_chunk(ch), [])
        self.assertEqual(st.drain_pending_tx_frames(mtu=23, now=0.0), [])

        # Advance past 1.2s -> delayed partial BlockAck with bit 0 set
        partial_chunks = st.drain_pending_tx_frames(mtu=23, now=st._segs[(0x0020, 50)].created_at + 1.5)
        partial_pdus = _reassemble_all(partial_chunks)
        self.assertEqual(len(partial_pdus), 1)
        p_dec = bmp.decrypt_network_pdu(
            partial_pdus[0][1], nid=nid, enc_key=enc_k, priv_key=priv_k, iv_index=5
        )
        self.assertIsNotNone(p_dec)
        assert p_dec is not None
        self.assertEqual(bmp.parse_segment_ack(p_dec.transport_pdu), (False, 50, 0b01))

        # Feed segment 1 -> completes and queues full BlockAck (0b11)
        evts = []
        for ch in bmp.sar_encode(bmp.PROXY_MSG_NETWORK, seg_pdus[1]):
            evts.extend(st.ingest_proxy_chunk(ch))
        self.assertEqual(len(evts), 1)
        self.assertEqual(evts[0]["kind"], "miot_status")
        full_pdus = _reassemble_all(st.drain_pending_tx_frames(mtu=23))
        self.assertEqual(len(full_pdus), 1)
        f_dec = bmp.decrypt_network_pdu(
            full_pdus[0][1], nid=nid, enc_key=enc_k, priv_key=priv_k, iv_index=5
        )
        assert f_dec is not None
        self.assertEqual(bmp.parse_segment_ack(f_dec.transport_pdu), (False, 50, 0b11))

        # Duplicate raw PDU triggers cached full BlockAck re-send
        for ch in bmp.sar_encode(bmp.PROXY_MSG_NETWORK, seg_pdus[0]):
            self.assertEqual(st.ingest_proxy_chunk(ch), [])
        dup_pdus = _reassemble_all(st.drain_pending_tx_frames(mtu=23))
        self.assertEqual(len(dup_pdus), 1)
        self.assertEqual(dup_pdus[0][1], full_pdus[0][1])

        # TX segment cache + bounded selective retransmit on partial BlockAck
        seq_before = st.seq
        tx_chunks = st.build_mesh_access_tx(0x0020, bmp.OP_MIOT_ACTION + b"\x02\x01" + bytes(range(20)))
        tx_pdus = [p for _t, p in _reassemble_all(tx_chunks)]
        self.assertEqual(len(tx_pdus), 3)
        seq_zero = seq_before & 0x1FFF

        # Partial BlockAck missing segment 1 (mask = 0b101)
        ack_partial = bmp.build_segment_ack_pdu(
            nid=nid,
            enc_key=enc_k,
            priv_key=priv_k,
            iv_index=5,
            seq=200,
            src=0x0020,
            dst=0x0001,
            seq_zero=seq_zero,
            block_ack=0b101,
        )
        for ch in bmp.sar_encode(bmp.PROXY_MSG_NETWORK, ack_partial):
            self.assertEqual(st.ingest_proxy_chunk(ch), [])
        retx1 = [p for _t, p in _reassemble_all(st.drain_pending_tx_frames(mtu=23))]
        self.assertEqual(retx1, [tx_pdus[1]])

        # Second partial ACK (retry 2 allowed)
        ack_partial2 = bmp.build_segment_ack_pdu(
            nid=nid,
            enc_key=enc_k,
            priv_key=priv_k,
            iv_index=5,
            seq=201,
            src=0x0020,
            dst=0x0001,
            seq_zero=seq_zero,
            block_ack=0b101,
        )
        for ch in bmp.sar_encode(bmp.PROXY_MSG_NETWORK, ack_partial2):
            st.ingest_proxy_chunk(ch)
        retx2 = [p for _t, p in _reassemble_all(st.drain_pending_tx_frames(mtu=23))]
        self.assertEqual(retx2, [tx_pdus[1]])

        # Third partial ACK exceeds retry cap (2) -> no retransmit
        ack_partial3 = bmp.build_segment_ack_pdu(
            nid=nid,
            enc_key=enc_k,
            priv_key=priv_k,
            iv_index=5,
            seq=202,
            src=0x0020,
            dst=0x0001,
            seq_zero=seq_zero,
            block_ack=0b101,
        )
        for ch in bmp.sar_encode(bmp.PROXY_MSG_NETWORK, ack_partial3):
            st.ingest_proxy_chunk(ch)
        self.assertEqual(st.drain_pending_tx_frames(mtu=23), [])

        # Full BlockAck clears TX cache
        ack_full = bmp.build_segment_ack_pdu(
            nid=nid,
            enc_key=enc_k,
            priv_key=priv_k,
            iv_index=5,
            seq=203,
            src=0x0020,
            dst=0x0001,
            seq_zero=seq_zero,
            block_ack=0b111,
        )
        for ch in bmp.sar_encode(bmp.PROXY_MSG_NETWORK, ack_full):
            st.ingest_proxy_chunk(ch)
        self.assertNotIn((0x0020, seq_zero), st._tx_segs)

    def test_ble06_rpl_blocks_replay_after_dedup_eviction_and_checks_seq_auth(self) -> None:
        st = _make_state(iv_index=5, uni_addr=0x0001, seq_seed=10)
        old_pdu = _make_unseg_status(iv_index=5, seq=1, src=0x0020, dst=0x0001, access=bmp.OP_GEN_ONOFF_STATUS + b"\x01")
        evts = []
        for ch in bmp.sar_encode(bmp.PROXY_MSG_NETWORK, old_pdu):
            evts.extend(st.ingest_proxy_chunk(ch))
        self.assertEqual(len(evts), 1)

        # Evict the 512-entry raw dedup and net dedup caches using newer PDUs from the same source.
        for s in range(2, 520):
            p = _make_unseg_status(iv_index=5, seq=s, src=0x0020, dst=0x0001, access=bmp.OP_GEN_ONOFF_STATUS + b"\x00")
            for ch in bmp.sar_encode(bmp.PROXY_MSG_NETWORK, p):
                st.ingest_proxy_chunk(ch)
        self.assertNotIn(old_pdu, st._raw_pdu_dedup)

        # Replaying old_pdu MUST still be rejected by RPL!
        replayed = []
        for ch in bmp.sar_encode(bmp.PROXY_MSG_NETWORK, old_pdu):
            replayed.extend(st.ingest_proxy_chunk(ch))
        self.assertEqual(replayed, [])

        # Forged Upper Transport MIC at higher seq must NOT advance RPL!
        bad_key = bytes(range(16))
        forged = _make_unseg_status(
            iv_index=5, seq=900, src=0x0020, dst=0x0001, access=bmp.OP_GEN_ONOFF_STATUS + b"\x01", app_key=bad_key
        )
        for ch in bmp.sar_encode(bmp.PROXY_MSG_NETWORK, forged):
            self.assertEqual(st.ingest_proxy_chunk(ch), [])
        # Legit frame at seq=600 (< 900) must still be accepted!
        legit = _make_unseg_status(iv_index=5, seq=600, src=0x0020, dst=0x0001, access=bmp.OP_GEN_ONOFF_STATUS + b"\x01")
        got = []
        for ch in bmp.sar_encode(bmp.PROXY_MSG_NETWORK, legit):
            got.extend(st.ingest_proxy_chunk(ch))
        self.assertEqual(len(got), 1)

        # Segmented replay with old SeqAuth (even wrapped in a higher transport seq) must be rejected.
        long_access = bmp.OP_MIOT_STATUS + bytes((2, 1)) + b"abcdefghijklmno"
        old_segs = _make_seg_pdus(iv_index=5, seq0=100, src=0x0020, dst=0x0001, access=long_access)
        for p in old_segs:
            for ch in bmp.sar_encode(bmp.PROXY_MSG_NETWORK, p):
                self.assertEqual(st.ingest_proxy_chunk(ch), [])

    def test_ble07_iv_update_uses_previous_iv_for_tx(self) -> None:
        st = _make_state(iv_index=5, uni_addr=0x0001, seq_seed=42)
        nid, enc_k, priv_k = pc.k2(_NET_KEY, b"\x00")
        bcn_upd = _make_beacon(6, iv_update=True)
        evts = []
        for ch in bmp.sar_encode(bmp.PROXY_MSG_BEACON, bcn_upd):
            evts.extend(st.ingest_proxy_chunk(ch))
        self.assertEqual(evts, [{"kind": "mesh_beacon", "iv_index": 6, "iv_update": True}])
        self.assertEqual(st.iv_index, 6)
        self.assertTrue(st.iv_update_in_progress)
        self.assertEqual(st.tx_iv_index, 5)
        # Entering IV Update MUST NOT reset seq while still transmitting with IV 5.
        self.assertEqual(st.seq, 42)

        # Access TX must encrypt with IV 5 (IVI bit = 1)
        tx_pdus = [p for _t, p in _reassemble_all(st.build_mesh_access_tx(0x0020, bmp.OP_GEN_ONOFF_GET))]
        self.assertEqual(len(tx_pdus), 1)
        self.assertEqual((tx_pdus[0][0] >> 7) & 1, 1)
        dec = bmp.decrypt_network_pdu(tx_pdus[0], nid=nid, enc_key=enc_k, priv_key=priv_k, iv_index=6)
        self.assertIsNotNone(dec)
        assert dec is not None
        self.assertEqual(dec.iv_index, 5)

        # Proxy Config TX must also use IV 5
        cfg_pdus = [p for _t, p in _reassemble_all(st.build_proxy_set_filter_blacklist())]
        self.assertEqual((cfg_pdus[0][0] >> 7) & 1, 1)

        # Leaving IV Update -> Normal Operation switches TX to IV 6 (IVI bit = 0) and resets seq to 1
        bcn_norm = _make_beacon(6, iv_update=False)
        evts2 = []
        for ch in bmp.sar_encode(bmp.PROXY_MSG_BEACON, bcn_norm):
            evts2.extend(st.ingest_proxy_chunk(ch))
        self.assertEqual(evts2, [{"kind": "mesh_beacon", "iv_index": 6, "iv_update": False}])
        self.assertFalse(st.iv_update_in_progress)
        self.assertEqual(st.tx_iv_index, 6)
        self.assertEqual(st.seq, 1)
        tx_pdus2 = [p for _t, p in _reassemble_all(st.build_mesh_access_tx(0x0020, bmp.OP_GEN_ONOFF_GET))]
        self.assertEqual((tx_pdus2[0][0] >> 7) & 1, 0)

    def test_ble08_build_action_tx_tid_after(self) -> None:
        st = _make_state(iv_index=5, uni_addr=0x0001, seq_seed=10)
        st.register_device(
            {"did": "1001", "mac": "AA:BB:CC:DD:EE:11", "pdid": 123, "pri_address": 0x0020},
            now=1.0,
        )
        nid, enc_k, priv_k = pc.k2(_NET_KEY, b"\x00")
        for in_params, exp_in_hex in (
            ([], ""),
            ([{"piid": 1, "value": 10}], "010a000000"),
            ([{"piid": 1, "value": 1}, {"piid": 2, "value": 2}], "01010000000202000000"),
        ):
            tid = st._tid
            chunks = st.build_action_tx("1001", 2, 1, in_params)
            net_pdu = _reassemble_all(chunks)[0][1]
            dec = bmp.decrypt_network_pdu(net_pdu, nid=nid, enc_key=enc_k, priv_key=priv_k, iv_index=5)
            assert dec is not None
            lt0 = dec.transport_pdu[0]
            if not (lt0 & 0x80):
                acc = bmp.decrypt_access_payload(
                    app_key=_APP_KEY,
                    iv_index=dec.iv_index,
                    seq=dec.seq,
                    src=dec.src,
                    dst=dec.dst,
                    enc_access=dec.transport_pdu[1:],
                )
                assert acc is not None
                self.assertEqual(acc, bytes.fromhex(f"ca8f030201{exp_in_hex}{tid:02x}"))
            else:
                # Reassemble multi-segment TX via a receiver state
                rx = _make_state(iv_index=5, uni_addr=0x0020, seq_seed=1)
                evts = []
                for ch in chunks:
                    evts.extend(rx.ingest_proxy_chunk(ch))
                self.assertEqual(len(evts), 1)
                self.assertEqual(evts[0]["opcode"], "ca8f03")
                self.assertEqual(evts[0]["data_hex"], f"0201{exp_in_hex}{tid:02x}")


class MiBeaconFixesTests(unittest.TestCase):
    def test_ble09_v2_v3_skips_1byte_io_cap_and_v4_skips_2bytes(self) -> None:
        mac_le = bytes.fromhex("665544332211")
        # v2 with has_mac(0x10) | has_cap(0x20) | has_obj(0x40), cap=0x20 (IO cap 1 byte)
        fctrl_v2 = (2 << 12) | 0x0010 | 0x0020 | 0x0040
        obj = b"\x0a\x10\x01\x64"
        raw_v2 = struct.pack("<HHB", fctrl_v2, 0x1234, 7) + mac_le + bytes((0x20, 0xAA)) + obj
        frame_v2 = mb.parse_mibeacon(raw_v2)
        self.assertIsNotNone(frame_v2)
        assert frame_v2 is not None
        self.assertEqual(frame_v2.payload, obj)
        # Truncated v2 IO cap byte returns None
        raw_v2_trunc = struct.pack("<HHB", fctrl_v2, 0x1234, 7) + mac_le + bytes((0x20,))
        self.assertIsNone(mb.parse_mibeacon(raw_v2_trunc))

        # v3 also skips 1 byte
        fctrl_v3 = (3 << 12) | 0x0010 | 0x0020 | 0x0040
        raw_v3 = struct.pack("<HHB", fctrl_v3, 0x1234, 8) + mac_le + bytes((0x20, 0xBB)) + obj
        frame_v3 = mb.parse_mibeacon(raw_v3)
        assert frame_v3 is not None
        self.assertEqual(frame_v3.payload, obj)

        # v4 skips 2 bytes
        fctrl_v4 = (4 << 12) | 0x0010 | 0x0020 | 0x0040
        raw_v4 = struct.pack("<HHB", fctrl_v4, 0x1234, 9) + mac_le + bytes((0x20, 0xCC, 0xDD)) + obj
        frame_v4 = mb.parse_mibeacon(raw_v4)
        assert frame_v4 is not None
        self.assertEqual(frame_v4.payload, obj)
        raw_v4_trunc = struct.pack("<HHB", fctrl_v4, 0x1234, 9) + mac_le + bytes((0x20, 0xCC))
        self.assertIsNone(mb.parse_mibeacon(raw_v4_trunc))

    def test_ble10_unprov_mesh_with_nonzero_mesh_ver_bits(self) -> None:
        mac_le = bytes.fromhex("665544332211")
        # v5, has_mac | is_mesh, unregistered, unencrypted, mesh_ver=2 (0x0020), pb_type=2 (0x0002), state=0
        fctrl_unprov = (5 << 12) | 0x0010 | 0x0080
        raw = struct.pack("<HHB", fctrl_unprov, 0x1234, 1) + mac_le + struct.pack("<H", 0x0022)
        f = mb.parse_mibeacon(raw)
        assert f is not None
        self.assertEqual(f.mesh_ver, 2)
        self.assertEqual(f.pb_type, 2)
        self.assertTrue(f.is_unprov)

        # Encrypted with non-zero mesh_ver -> NOT unprovisioned
        f_enc = mb.parse_mibeacon(
            struct.pack("<HHB", fctrl_unprov | 0x0008, 0x1234, 1) + mac_le + struct.pack("<H", 0x0020)
        )
        assert f_enc is not None
        self.assertFalse(f_enc.is_unprov)

        # Registered -> NOT unprovisioned
        f_reg = mb.parse_mibeacon(
            struct.pack("<HHB", fctrl_unprov | 0x0100, 0x1234, 1) + mac_le + struct.pack("<H", 0x0022)
        )
        assert f_reg is not None
        self.assertFalse(f_reg.is_unprov)

        # Zero high bits compatibility path (mesh_info=0x0000) -> unprovisioned
        f_zero = mb.parse_mibeacon(struct.pack("<HHB", fctrl_unprov, 0x1234, 1) + mac_le + struct.pack("<H", 0x0000))
        assert f_zero is not None
        self.assertTrue(f_zero.is_unprov)


if __name__ == "__main__":
    unittest.main()
