"""Offline unit tests for lan/linux_mdns.py (pure-Python Linux mDNS negotiator)."""
from __future__ import annotations

import base64
import socket
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import linux_mdns  # noqa: E402


def _make_profile(role_byte: int, did: int, mid_hex: str, prio: tuple[int, int, int]) -> str:
    mid = bytes.fromhex(mid_hex)
    blob = bytes([role_byte, 0, 0, 0, 0]) + struct.pack(">I", did) + mid + bytes(prio) + b"\x00\x00\x00"
    return base64.b64encode(blob).decode("ascii")


def _make_central_announcement(
    inst: str,
    host: str,
    port: int,
    ip: str,
    profile_b64: str,
    ttl: int = 120,
) -> bytes:
    svc = linux_mdns.CENTRAL_SERVICE
    full_inst = f"{inst}.{svc}"
    ptr_rdata = linux_mdns.encode_name(full_inst)
    srv_rdata = struct.pack("!HHH", 0, 0, port) + linux_mdns.encode_name(host)
    txt_item = f"profile={profile_b64}".encode("ascii")
    txt_rdata = bytes([len(txt_item)]) + txt_item
    a_rdata = socket.inet_aton(ip)
    rrs = (
        linux_mdns._rr(svc, linux_mdns.TYPE_PTR, linux_mdns.CLASS_IN, ttl, ptr_rdata)
        + linux_mdns._rr(full_inst, linux_mdns.TYPE_SRV, linux_mdns.CLASS_FLUSH, ttl, srv_rdata)
        + linux_mdns._rr(full_inst, linux_mdns.TYPE_TXT, linux_mdns.CLASS_FLUSH, ttl, txt_rdata)
        + linux_mdns._rr(host, linux_mdns.TYPE_A, linux_mdns.CLASS_FLUSH, ttl, a_rdata)
    )
    return struct.pack("!HHHHHH", 0, 0x8400, 0, 4, 0, 0) + rrs


class LinuxMdnsWireTests(unittest.TestCase):
    def test_encode_decode_roundtrip_and_pointer_loop_guard(self):
        wire = linux_mdns.encode_name("_miot-central._tcp.local")
        name, end = linux_mdns.decode_name(wire, 0)
        self.assertEqual(name, "_miot-central._tcp.local")
        self.assertEqual(end, len(wire))

        # Malicious self-pointing compression loop must raise ValueError cleanly.
        loop_pkt = b"\x00" * 12 + b"\xc0\x0c"
        with self.assertRaises(ValueError):
            linux_mdns.decode_name(loop_pkt, 12)
        q, r = linux_mdns.parse_packet(loop_pkt)
        self.assertEqual(q, [])
        self.assertEqual(r, [])

    def test_miwifi_response_parses_cleanly(self):
        pkt = linux_mdns.build_miwifi_response("MiWiFi-RD08-0000", "192.0.2.50")
        questions, records = linux_mdns.parse_packet(pkt)
        self.assertEqual(questions, [])
        types = [rtype for _, rtype, _, _ in records]
        self.assertEqual(types, [linux_mdns.TYPE_PTR, linux_mdns.TYPE_SRV, linux_mdns.TYPE_TXT, linux_mdns.TYPE_A])
        a_recs = [socket.inet_ntoa(rdata) for name, rtype, _, rdata in records if rtype == linux_mdns.TYPE_A]
        self.assertEqual(a_recs, ["192.0.2.50"])

    def test_negotiator_selects_same_family_primary_over_backup_and_ignores_self(self):
        mid = "0102030405060708"
        state = linux_mdns.NegotiatorState(
            own_mid=bytes.fromhex(mid),
            own_inst="xiaomi-gateway-hub1-0001",
            self_ip="192.0.2.50",
        )
        # Backup hub announcement
        p_backup = _make_central_announcement(
            "xiaomi-gateway-hub1-0002",
            "XiaoQiang-b.local",
            18883,
            "192.0.2.20",
            _make_profile(0x04, 200000002, mid, (192, 0, 0)),
        )
        # Primary hub announcement (higher role 0x14 + priority 209)
        p_primary = _make_central_announcement(
            "xiaomi-gateway-hub1-0003",
            "XiaoQiang.local",
            18883,
            "192.0.2.10",
            _make_profile(0x14, 200000003, mid, (209, 0, 0)),
        )
        # Self announcement (must be ignored)
        p_self = _make_central_announcement(
            "xiaomi-gateway-hub1-0001",
            "MiWiFi-RD08-0000.local",
            18883,
            "192.0.2.50",
            _make_profile(0x14, 200000001, mid, (255, 0, 0)),
        )
        for pkt in (p_backup, p_self, p_primary):
            _, recs = linux_mdns.parse_packet(pkt)
            state.ingest_records(recs, now=100.0)

        chosen = state.select_primary()
        self.assertIsNotNone(chosen)
        assert chosen is not None
        self.assertEqual(chosen.ip, "192.0.2.10")
        self.assertEqual(chosen.did, 200000003)
        self.assertEqual(chosen.role_name, "primary")

    def test_ttl_zero_goodbye_evicts_peer_and_leaves_no_primary(self):
        mid = "0102030405060708"
        state = linux_mdns.NegotiatorState(
            own_mid=bytes.fromhex(mid),
            own_inst="xiaomi-gateway-hub1-0001",
            self_ip="192.0.2.50",
        )
        for inst, ip, did, role, prio in (
            ("xiaomi-gateway-hub1-0002", "192.0.2.20", 200000002, 0x04, (192, 0, 0)),
            ("xiaomi-gateway-hub1-0003", "192.0.2.10", 200000003, 0x14, (209, 0, 0)),
        ):
            _, recs = linux_mdns.parse_packet(
                _make_central_announcement(inst, f"h-{did}.local", 18883, ip, _make_profile(role, did, mid, prio))
            )
            state.ingest_records(recs, now=100.0)
        self.assertEqual(state.select_primary().ip, "192.0.2.10")

        # Goodbye packet for primary
        _, goodbye = linux_mdns.parse_packet(
            _make_central_announcement(
                "xiaomi-gateway-hub1-0003",
                "h-200000003.local",
                18883,
                "192.0.2.10",
                _make_profile(0x14, 200000003, mid, (209, 0, 0)),
                ttl=0,
            )
        )
        state.ingest_records(goodbye, now=105.0)
        # The backup stays a peer, but a backup is never the negotiated
        # primary: the vendor follows only same-family 0x14 hubs.
        self.assertIsNone(state.select_primary())
        self.assertEqual([p.ip for p in state.peers().values()], ["192.0.2.20"])

    def test_shared_xiaoqiang_hostname_uses_sender_src_ip(self):
        mid = "0102030405060708"
        state = linux_mdns.NegotiatorState(
            own_mid=bytes.fromhex(mid),
            own_inst="xiaomi-gateway-hub1-0001",
            self_ip="192.0.2.50",
        )
        _, recs_a = linux_mdns.parse_packet(
            _make_central_announcement(
                "xiaomi-gateway-hub1-0003",
                "XiaoQiang.local",
                18883,
                "192.0.2.10",
                _make_profile(0x14, 200000003, mid, (209, 0, 0)),
            )
        )
        _, recs_b = linux_mdns.parse_packet(
            _make_central_announcement(
                "xiaomi-gateway-hub1-0002",
                "XiaoQiang.local",
                18883,
                "192.0.2.20",
                _make_profile(0x14, 200000002, mid, (192, 0, 0)),
            )
        )
        state.ingest_records(recs_a, now=100.0, src_ip="192.0.2.10")
        state.ingest_records(recs_b, now=101.0, src_ip="192.0.2.20")
        peers = state.peers()
        self.assertEqual(peers["xiaomi-gateway-hub1-0003"].ip, "192.0.2.10")
        self.assertEqual(peers["xiaomi-gateway-hub1-0002"].ip, "192.0.2.20")

    def test_help_and_bad_arg(self):
        self.assertEqual(linux_mdns.main(["--help"]), 0)
        self.assertEqual(linux_mdns.main(["--bogus"]), 2)


if __name__ == "__main__":
    unittest.main()
