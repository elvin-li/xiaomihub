"""Offline unit tests for ot/mips_bt_bridge.py (HyperConnect Secondary & Primary MIPS BT bridge)."""
from __future__ import annotations

import json
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ble_gateway as bg  # noqa: E402
import mips_bt_bridge as mbb  # noqa: E402
import mips_http_service as mhs  # noqa: E402


def _parse_mqtt_packets(buf: bytearray) -> list[tuple[int, str, mhs.MipsMessage | None]]:
    """Decode MQTT packets from a fake broker socket buffer into `(pkt_type, topic, mips_msg)`."""
    out: list[tuple[int, str, mhs.MipsMessage | None]] = []
    while len(buf) >= 2:
        dec = mhs._mqtt_decode_len(buf, 1)
        if dec is None:
            break
        rem_len, hdr_end = dec
        total = hdr_end + rem_len
        if len(buf) < total:
            break
        pkt_type = buf[0] >> 4
        body = bytes(buf[hdr_end:total])
        del buf[:total]
        if pkt_type == 3 and len(body) >= 2:
            tlen = struct.unpack_from("!H", body, 0)[0]
            topic = body[2 : 2 + tlen].decode("utf-8", "replace")
            msg = mhs.unpack_mips_message(body[2 + tlen :])
            out.append((pkt_type, topic, msg))
        else:
            out.append((pkt_type, "", None))
    return out


class _SocketPairBroker:
    """Deterministic zero-thread fake MQTT broker backed by `socket.socketpair()`."""

    def __init__(self, state: bg.BleGatewayState) -> None:
        self.srv_sock, self.cli_sock = socket.socketpair()
        self.srv_sock.setblocking(False)
        self.cli_sock.setblocking(False)
        self.buf = bytearray()
        self.bridge = mbb.MipsBtBridge(
            state,
            unix_sock=Path("/nonexistent/mosquitto.sock"),
            started_at=10.0,
        )
        self.bridge._sock = self.cli_sock
        self.bridge._connect_started_at = 10.0
        self.bridge._last_rx_at = 10.0
        self.bridge._last_ping_at = 10.0

    def close(self) -> None:
        self.bridge.close()
        try:
            self.srv_sock.close()
        except OSError:
            pass

    def send_from_broker(self, raw: bytes, *, now: float = 10.0, wall_ts: int = 1700000010) -> list[dict]:
        self.srv_sock.sendall(raw)
        return self.bridge.on_readable(now=now, wall_ts=wall_ts)

    def publish_mips(
        self,
        topic: str,
        payload: dict | bytes,
        *,
        msg_id: int = 1,
        reply_topic: str | None = None,
        version: str = "local",
        now: float = 10.0,
        wall_ts: int = 1700000010,
    ) -> list[dict]:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8") if isinstance(payload, dict) else payload
        wire = mhs.pack_mips_message(msg_id, body, reply_topic=reply_topic, version=version)
        return self.send_from_broker(mhs._mqtt_publish_pkt(topic, wire), now=now, wall_ts=wall_ts)

    def drain_client(self) -> list[tuple[int, str, mhs.MipsMessage | None]]:
        while True:
            try:
                chunk = self.srv_sock.recv(65536)
                if not chunk:
                    break
                self.buf.extend(chunk)
            except BlockingIOError:
                break
        return _parse_mqtt_packets(self.buf)

    def complete_handshake(self, *, now: float = 10.0, wall_ts: int = 1700000010) -> list[tuple[int, str, mhs.MipsMessage | None]]:
        self.send_from_broker(b"\x20\x02\x00\x00", now=now, wall_ts=wall_ts)  # CONNACK
        pkts = self.drain_client()
        assert any(t == 8 for t, _, _ in pkts), "expected SUBSCRIBE after CONNACK"
        self.send_from_broker(b"\x90\x03\x00\x01\x00", now=now, wall_ts=wall_ts)  # SUBACK
        return self.drain_client()


class MipsBtBridgeTests(unittest.TestCase):
    def _make_state_with_ble_child(self) -> bg.BleGatewayState:
        st = bg.BleGatewayState(local_did="300000003")
        st.authed["02:00:00:00:AA:01"] = bg.AuthedDevice(
            mac="02:00:00:00:AA:01",
            did="blt.3.sensor01",
            pdid=2038,
            beaconkey=b"",
            spec_supported=False,
            expires_at=9999.0,
            last_rssi=-66,
            last_seen=10.0,
            last_keepalive=10.0,
        )
        return st

    def test_missing_unix_sock_idles_silently_in_native_sidecar_mode(self) -> None:
        st = bg.BleGatewayState(local_did="300000003")
        with tempfile.TemporaryDirectory() as td:
            br = mbb.MipsBtBridge(st, unix_sock=Path(td) / "missing.sock")
            self.assertEqual(br.tick(now=1.0, wall_ts=1700000001), [])
            self.assertIsNone(br.fileno_sock())
            self.assertFalse(br.connected)
            br.close()

    def test_secondary_registration_snapshot_forwarding_and_filter_ack(self) -> None:
        st = self._make_state_with_ble_child()
        hk = _SocketPairBroker(st)
        try:
            init_pkts = hk.complete_handshake(now=12.0, wall_ts=1700000012)
            # Expect getGwInfo + getRole queries
            by_topic = {topic: msg for _, topic, msg in init_pkts if msg is not None}
            self.assertIn("local/baseGw/getGwInfo", by_topic)
            self.assertIn("local/central/getRole", by_topic)
            role_q = by_topic["local/central/getRole"]
            self.assertEqual(json.loads(role_q.payload), {"did": "300000003"})

            # Reply getGwInfo + getRole=2 (Secondary)
            gw_q = by_topic["local/baseGw/getGwInfo"]
            hk.publish_mips(
                "local/bt/initAck",
                {"result": {"did": "300000003", "model": "xiaomi.router.rd08"}},
                msg_id=gw_q.msg_id,
                now=12.1,
                wall_ts=1700000012,
            )
            hk.drain_client()
            cloud_rpcs = hk.publish_mips(
                "local/bt/initAck",
                {"result": 2},
                msg_id=role_q.msg_id,
                now=12.2,
                wall_ts=1700000012,
            )
            # Cloud receives _sync.bt_gateway_changed (role=2) matching official bt_service
            self.assertEqual([r["method"] for r in cloud_rpcs], ["_sync.bt_gateway_changed"])
            self.assertEqual(cloud_rpcs[0]["params"]["type"], "gateway_role_changed")
            self.assertEqual(cloud_rpcs[0]["params"]["arguments"], {"role": 2})
            # Cloud ACK marks bt_role_acked=2
            st.handle_downlink({"id": cloud_rpcs[0]["id"], "result": {}}, now=12.5)
            self.assertEqual(st.bt_role_acked, 2)
            sent = hk.drain_client()
            master_msgs = [(msg, json.loads(msg.payload)) for _, topic, msg in sent if topic == "master/bt/rpcReq" and msg]
            methods = [body["method"] for _, body in master_msgs]
            self.assertEqual(
                methods,
                ["local.gateway_info_report", "_sync.ble_mesh_ctl_info", "_sync.ble_keep_alive"],
            )

            # Verify gateway_flag is integer 1 (NOT bool!) and pdid=78860 matching official RD08
            reg_msg, reg_body = master_msgs[0]
            self.assertIs(type(reg_body["params"]["gateway_flag"]), int)
            self.assertEqual(reg_body["params"]["gateway_flag"], 1)
            self.assertEqual(reg_body["params"]["role"], 2)
            self.assertEqual(reg_body["params"]["model"], "xiaomi.router.rd08")
            self.assertEqual(reg_body["params"]["pdid"], 78860)
            self.assertEqual(reg_msg.reply_topic, "local/bt/rpcAckGw")

            ctl_msg, ctl_body = master_msgs[1]
            self.assertEqual(ctl_body["params"]["did"], "300000003")
            self.assertEqual(ctl_body["params"]["uni_address"], -1)
            self.assertEqual(ctl_body["params"]["cm_version"], "4.0.11_0000")

            # Verify snapshot keepalive uses uptype=3
            ka_msg, ka_body = master_msgs[2]
            self.assertEqual(ka_body["uptype"], 3)
            self.assertEqual(ka_body["params"][0]["did"], "blt.3.sensor01")

            # Primary ACKs registration, ctl_info, and returns a multi-gateway filter on keepalive ACK
            hk.publish_mips("local/bt/rpcAckGw", {"id": reg_body["id"], "result": ["ok"]}, msg_id=reg_msg.msg_id, now=13.0)
            self.assertTrue(hk.bridge.master_registered)
            hk.publish_mips(
                "local/bt/rpcAckGw",
                {"id": ctl_body["id"], "result": {"uni_address": 163, "iv_index": "00000000"}},
                msg_id=ctl_msg.msg_id,
                now=13.2,
            )
            self.assertEqual(st.ctl_uni_address, 163)
            hk.publish_mips(
                "local/bt/rpcAckGw",
                {"id": ka_body["id"], "result": {"intvl": 1200, "filter": [{"did": "blt.3.sensor01", "ttl": 600}]}},
                msg_id=ka_msg.msg_id,
                now=13.5,
            )
            self.assertIn("02:00:00:00:AA:01", st.authed)
            self.assertNotIn("02:00:00:00:AA:01", st.denied)
            self.assertGreater(st.authed["02:00:00:00:AA:01"].filter_until, 600.0)

            # Live outbound keepalive + event are mirrored to master/bt/rpcReq, while cloud-only queries are NOT
            hk.bridge.forward_outbound_rpcs(
                [
                    {"id": 10, "method": "props", "params": {"ble_mesh_switch": "enable"}},
                    {"id": 11, "method": "_sync.ble_query_dev_list", "params": {"devices": []}},
                    {"id": 12, "method": "_sync.ble_keep_alive", "uptype": 2, "params": [{"did": "blt.3.sensor01", "rssi": -65, "ts": 1700000100}]},
                    {"id": 13, "method": "_async.ble_event", "params": {"dev": {"did": "blt.3.sensor01"}, "evt": []}},
                ],
                now=20.0,
                wall_ts=1700000100,
            )
            fwd = hk.drain_client()
            fwd_methods = [json.loads(msg.payload)["method"] for _, topic, msg in fwd if topic == "master/bt/rpcReq" and msg]
            self.assertEqual(fwd_methods, ["_sync.ble_keep_alive", "_async.ble_event"])
        finally:
            hk.close()

    def test_secondary_handles_primary_downlinks_on_btGw_rpcReq(self) -> None:
        st = self._make_state_with_ble_child()
        hk = _SocketPairBroker(st)
        try:
            hk.complete_handshake(now=15.0, wall_ts=1700000015)
            hk.bridge.role = 2
            hk.drain_client()

            # 1. local.bt_gateway_status with did -> replies with gateway_info params
            hk.publish_mips(
                "local/btGw/rpcReq",
                {"id": 501, "method": "local.bt_gateway_status", "params": {"did": "300000003"}},
                msg_id=77,
                reply_topic="local/btGw/ack77",
                now=25.0,
                wall_ts=1700000025,
            )
            rep_pkts = hk.drain_client()
            ack77 = [json.loads(m.payload) for _, t, m in rep_pkts if t == "local/btGw/ack77" and m][0]
            self.assertEqual(ack77["id"], 501)
            self.assertEqual(ack77["result"]["gateway_flag"], 1)
            self.assertEqual(ack77["result"]["role"], 2)

            # 2. miIO.get_subdev_list -> flat DID map returned on reply_topic
            hk.publish_mips(
                "local/btGw/rpcReq",
                {"id": 502, "method": "miIO.get_subdev_list", "params": {"offset": 0}},
                msg_id=78,
                reply_topic="local/btGw/ack78",
                now=26.0,
                wall_ts=1700000026,
            )
            rep_pkts = hk.drain_client()
            ack78 = [json.loads(m.payload) for _, t, m in rep_pkts if t == "local/btGw/ack78" and m][0]
            self.assertEqual(ack78["result"], {"next_offset": 0, "blt.3.sensor01": {"rssi": -66}})

            # 3. local.bt_ble_demote -> demotes without denying
            hk.publish_mips(
                "local/btGw/rpcReq",
                {"id": 503, "method": "local.bt_ble_demote", "params": [{"did": "blt.3.sensor01", "ttl": 300}]},
                msg_id=79,
                reply_topic="local/btGw/ack79",
                now=27.0,
                wall_ts=1700000027,
            )
            rep_pkts = hk.drain_client()
            ack79 = [json.loads(m.payload) for _, t, m in rep_pkts if t == "local/btGw/ack79" and m][0]
            self.assertEqual(ack79, {"id": 503, "result": ["ok"]})
            self.assertGreater(st.authed["02:00:00:00:AA:01"].filter_until, 300.0)

            # 4. local.ble_mesh_ascribe from Primary -> replies ok & syncs snapshot
            hk.publish_mips(
                "local/btGw/rpcReq",
                {"id": 504, "method": "local.ble_mesh_ascribe", "params": {}},
                msg_id=80,
                reply_topic="local/btGw/ack80",
                now=35.0,
                wall_ts=1700000035,
            )
            rep_pkts = hk.drain_client()
            ack80 = [json.loads(m.payload) for _, t, m in rep_pkts if t == "local/btGw/ack80" and m][0]
            self.assertEqual(ack80, {"id": 504, "result": ["ok"]})
            self.assertTrue(any(t == "master/bt/rpcReq" for _, t, _ in rep_pkts))
        finally:
            hk.close()

    def test_primary_mode_serves_appMsg_and_tracks_secondary_devices(self) -> None:
        st = self._make_state_with_ble_child()
        hk = _SocketPairBroker(st)
        try:
            hk.complete_handshake(now=15.0, wall_ts=1700000015)
            hk.drain_client()

            # Promote to Primary via selfRoleChange broadcast
            hk.publish_mips(
                "local/central/selfRoleChange",
                {"did": "300000003", "params": {"oldRole": 2, "newRole": 1}},
                now=16.0,
                wall_ts=1700000016,
            )
            pub = hk.drain_client()
            topics = [t for _, t, _ in pub]
            self.assertIn("local/bt/serviceReady", topics)
            self.assertIn("local/bt/devOnline", topics)

            # Secondary hub registers and reports a remote BLE device on local/bt/rpcReq
            hk.publish_mips(
                "local/bt/rpcReq",
                {
                    "id": 901,
                    "method": "local.gateway_info_report",
                    "params": {"model": "xiaomi.router.rn01", "version": "4.0.11_0000", "gateway_flag": 1, "role": 2},
                },
                msg_id=91,
                reply_topic="local/bt/r91",
                version="400000004",
                now=17.0,
                wall_ts=1700000017,
            )
            hk.publish_mips(
                "local/bt/rpcReq",
                {"id": 902, "method": "_sync.ble_keep_alive", "uptype": 3, "params": [{"did": "blt.3.remote02", "rssi": -58, "ts": 1700000017}]},
                msg_id=92,
                reply_topic="local/bt/r92",
                version="400000004",
                now=17.5,
                wall_ts=1700000017,
            )
            hk.drain_client()

            # appMsg_service BTGWClient queries getServiceReady & getDevList
            hk.publish_mips("local/bt/getServiceReady", {}, msg_id=101, reply_topic="local/app/r101", now=18.0)
            hk.publish_mips("local/bt/getDevList", {}, msg_id=102, reply_topic="local/app/r102", now=18.0)
            reps = {t: json.loads(m.payload) for _, t, m in hk.drain_client() if m is not None}
            self.assertEqual(reps["local/app/r101"], {"result": True})
            self.assertEqual(
                reps["local/app/r102"]["devices"],
                {"blt.3.sensor01": {"online": True}, "blt.3.remote02": {"online": True}},
            )
        finally:
            hk.close()


if __name__ == "__main__":
    unittest.main()
