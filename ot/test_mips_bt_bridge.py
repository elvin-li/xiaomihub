"""Offline unit tests for ot/mips_bt_bridge.py (HyperConnect Secondary & Primary MIPS BT bridge)."""
from __future__ import annotations

import json
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT / "ot", ROOT):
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

            # Verify snapshot keepalive uses uptype=1
            ka_msg, ka_body = master_msgs[2]
            self.assertEqual(ka_body["uptype"], 1)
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


class RoleFollowsVendorTests(unittest.TestCase):
    """P1d F6: the cloud hears role=1 only while the vendor itself says primary."""

    def test_cloud_role_report_follows_the_vendor_role(self) -> None:
        hk = _SocketPairBroker(bg.BleGatewayState(local_did="300000003"))
        hk.complete_handshake()
        try:
            br = hk.bridge
            out: list = []
            br._apply_role(0, 10.0, 1700000010, cloud_out=out)
            self.assertEqual(out, [], "unknown role: nothing reported")
            br._apply_role(2, 11.0, 1700000011, cloud_out=out)
            self.assertEqual([r["params"]["arguments"] for r in out], [{"role": 2}])
            br._apply_role(1, 12.0, 1700000012, force_sync=True, cloud_out=out)
            self.assertEqual(out[-1]["params"]["arguments"], {"role": 1})
            br._apply_role(2, 13.0, 1700000013, force_sync=True, cloud_out=out)
            self.assertEqual(out[-1]["params"]["arguments"], {"role": 2})
            self.assertEqual([r["params"]["arguments"]["role"] for r in out], [2, 1, 2])
            br._apply_role(7, 14.0, 1700000014, cloud_out=out)  # not a vendor role
            self.assertEqual(len(out), 3)
            self.assertEqual(br.role, 2)
        finally:
            hk.close()


class MipsMalformedInputTests(unittest.TestCase):
    """P1b F7: one bad bus message must not raise out of on_readable and end the worker."""

    def _bridge(self, role: int) -> _SocketPairBroker:
        hk = _SocketPairBroker(bg.BleGatewayState(local_did="300000003"))
        hk.complete_handshake()
        hk.bridge.role = role
        return hk

    @staticmethod
    def _publish_big(hk: _SocketPairBroker, topic: str, payload: bytes, **kw) -> None:
        """publish_mips for a payload bigger than the socketpair buffer: feed it in slices."""
        raw = mhs._mqtt_publish_pkt(topic, mhs.pack_mips_message(kw.get("msg_id", 1), payload, reply_topic=kw.get("reply_topic"), version=kw.get("version", "local")))
        for i in range(0, len(raw), 4096):
            hk.send_from_broker(raw[i : i + 4096])

    def test_deeply_nested_payload_on_every_json_topic_is_dropped(self) -> None:
        hk = self._bridge(1)
        try:
            hk.bridge._init_inflight[7] = "get_role"
            hk.bridge._master_inflight[8] = ("local.gateway_info_report", 1)
            for topic, mid in (
                ("local/btGw/rpcReq", 1),
                ("local/bt/rpcReq", 2),
                ("local/bt/initAck", 7),
                ("local/bt/rpcAckGw", 8),
                ("local/central/selfRoleChange", 3),
            ):
                with self.subTest(topic=topic):
                    self._publish_big(hk, topic, b"[" * 20000, msg_id=mid, reply_topic="local/app/r", version="400000004")
                    self.assertTrue(hk.bridge.connected)
                    hk.drain_client()
            # the request topic still gets its invalid-JSON reply
            self._publish_big(hk, "local/btGw/rpcReq", b"[" * 20000, msg_id=1, reply_topic="local/app/r")
            replies = [m for _, t, m in hk.drain_client() if t == "local/app/r" and m is not None]
            self.assertTrue(replies)
            self.assertIn(b"Invalid JSON", replies[0].payload)
        finally:
            hk.close()

    def test_non_finite_numbers_from_a_remote_gateway_are_not_relayed(self) -> None:
        hk = self._bridge(1)
        try:
            for body in (
                b'{"id":1,"method":"_async.ble_event","params":{"dev":{"did":"400000009"},"evt":[{"eid":4100,"edata":NaN}]}}',
                b'{"id":2,"method":"properties_changed","params":[{"did":"400000009","siid":2,"piid":1,"value":Infinity}]}',
                b'{"id":3,"method":"properties_changed","params":[{"did":"400000009","siid":2,"piid":1,"value":1e999}]}',
            ):
                hk.publish_mips("local/bt/rpcReq", body, msg_id=5, version="400000009")
                self.assertTrue(hk.bridge.connected)
            self.assertEqual([t for _, t, _ in hk.drain_client() if t == "local/bt/devMsg"], [])
            # a finite one still goes through
            hk.publish_mips(
                "local/bt/rpcReq",
                b'{"id":4,"method":"properties_changed","params":[{"did":"400000009","siid":2,"piid":1,"value":1.5}]}',
                msg_id=6,
                version="400000009",
            )
            self.assertEqual([t for _, t, _ in hk.drain_client() if t == "local/bt/devMsg"], ["local/bt/devMsg"])
        finally:
            hk.close()

    def test_unencodable_publish_is_dropped_not_raised(self) -> None:
        hk = self._bridge(1)
        try:
            self.assertEqual(hk.bridge._publish_mips("local/bt/devMsg", {"v": float("nan")}), 0)
            self.assertTrue(hk.bridge.connected)
        finally:
            hk.close()

    def test_delegated_handler_error_is_dropped_and_session_stays_up(self) -> None:
        hk = self._bridge(2)
        try:
            from unittest import mock

            with mock.patch.object(hk.bridge.state, "handle_downlink", side_effect=OverflowError("x")):
                hk.publish_mips(
                    "local/btGw/rpcReq",
                    {"id": 1, "method": "get_properties", "params": []},
                    msg_id=9,
                    reply_topic="local/app/r",
                )
            self.assertTrue(hk.bridge.connected)
        finally:
            hk.close()


class MipsRemoteDeviceBoundsTests(unittest.TestCase):
    """P1b F8: remote sub-device maps stay within the gateway cap and expire."""

    def _hk(self, role: int = 1) -> _SocketPairBroker:
        hk = _SocketPairBroker(bg.BleGatewayState(local_did="300000003"))
        hk.complete_handshake()
        hk.bridge.role = role
        return hk

    @staticmethod
    def _keepalive(hk: _SocketPairBroker, gw: str, did: str, now: float = 10.0) -> None:
        hk.publish_mips(
            "local/bt/rpcReq",
            {"id": 1, "method": "_sync.ble_keep_alive", "params": [{"did": did, "rssi": -60}]},
            msg_id=1,
            version=gw,
            now=now,
        )
        hk.drain_client()

    def test_flood_of_distinct_gateway_versions_is_capped(self) -> None:
        hk = self._hk()
        try:
            for i in range(100):
                self._keepalive(hk, f"gw{i:06d}", f"d{i}")
            self.assertLessEqual(len(hk.bridge._remote_devs), mbb._MAX_REMOTE_GWS)
            # newest wins over oldest among unregistered senders
            self.assertIn("gw000099", hk.bridge._remote_devs)
            self.assertNotIn("gw000000", hk.bridge._remote_devs)
        finally:
            hk.close()

    def test_registered_gateways_are_not_evicted_by_unregistered_ones(self) -> None:
        hk = self._hk()
        try:
            for i in range(mbb._MAX_REMOTE_GWS):
                gw = f"4000000{i:02d}"
                hk.publish_mips(
                    "local/bt/rpcReq",
                    {"id": 1, "method": "local.gateway_info_report", "params": {"model": "m", "version": "v", "role": 2}},
                    msg_id=1,
                    version=gw,
                )
                self._keepalive(hk, gw, f"d{i}")
            self.assertEqual(len(hk.bridge._remote_devs), mbb._MAX_REMOTE_GWS)
            self._keepalive(hk, "stranger", "dX")
            self.assertNotIn("stranger", hk.bridge._remote_devs)
            self.assertEqual(len(hk.bridge._remote_devs), mbb._MAX_REMOTE_GWS)
            self.assertIn("400000000", hk.bridge._remote_devs)
        finally:
            hk.close()

    def test_oversized_gateway_version_is_not_tracked(self) -> None:
        hk = self._hk()
        try:
            self._keepalive(hk, "g" * 4000, "dA")
            self.assertEqual(hk.bridge._remote_devs, {})
        finally:
            hk.close()

    def test_stale_remote_devices_expire_and_go_offline_on_primary(self) -> None:
        hk = self._hk(1)
        try:
            self._keepalive(hk, "400000004", "blt.3.old", now=1000.0)
            self._keepalive(hk, "400000005", "blt.3.new", now=1000.0 + mbb._REMOTE_DEV_TTL_S)
            hk.drain_client()
            # a wall-clock step (NTP at boot) must not age anything out
            hk.bridge.tick(1000.0 + mbb._REMOTE_DEV_TTL_S + 1, 1_764_000_000)
            self.assertNotIn("400000004", hk.bridge._remote_devs)
            self.assertIn("400000005", hk.bridge._remote_devs)
            offline = [json.loads(m.payload) for _, t, m in hk.drain_client() if t == "local/bt/devOffline" and m]
            self.assertEqual(offline, [{"did": "blt.3.old"}])
        finally:
            hk.close()

    def test_stale_remote_device_on_multiple_gateways_goes_offline_once(self) -> None:
        hk = self._hk(1)
        try:
            self._keepalive(hk, "400000004", "blt.3.shared", now=1000.0)
            self._keepalive(hk, "400000005", "blt.3.shared", now=1000.0)
            hk.drain_client()
            hk.bridge.tick(1000.0 + mbb._REMOTE_DEV_TTL_S + 1, 1_764_000_000)
            offline = [json.loads(m.payload) for _, t, m in hk.drain_client() if t == "local/bt/devOffline" and m]
            self.assertEqual(offline, [{"did": "blt.3.shared"}])
        finally:
            hk.close()

    def test_mips_mesh_rpc_replies_route_to_reply_topic_even_when_parked_or_disabled(self) -> None:
        st = bg.BleGatewayState(local_did="300000003")
        hk = _SocketPairBroker(st)
        try:
            hk.complete_handshake(now=10.0, wall_ts=1700000010)
            hk.bridge.role = 1
            hk.drain_client()

            # 1. Mesh disabled -> immediate JSON-RPC error on reply_topic (never hangs)
            cloud_out = hk.publish_mips(
                "local/bt/rpcReq",
                {"id": 601, "method": "get_properties", "params": [{"did": "200000901", "siid": 2, "piid": 1}]},
                msg_id=91,
                reply_topic="local/app/ack601",
                now=11.0,
                wall_ts=1700000011,
            )
            self.assertEqual(cloud_out, [])
            pkts = hk.drain_client()
            ack601 = [(m.msg_id, json.loads(m.payload)) for _, t, m in pkts if t == "local/app/ack601" and m]
            self.assertEqual(len(ack601), 1)
            self.assertEqual(ack601[0][0], 91)
            self.assertEqual(ack601[0][1]["id"], 601)
            self.assertIn("error", ack601[0][1])

            # Enable mesh + load ctl_info + mark proxy connected
            st.mesh_enabled = True
            self.assertTrue(
                st.mesh.load_ctl_info(
                    {
                        "primary_netkey": {"key": "00112233445566778899aabbccddeeff", "index": 0},
                        "ctl_appkey": {"key": "112233445566778899aabbccddeeff00", "index": 0},
                        "iv_index": 0,
                        "uni_address": 1,
                    },
                    seq_seed=1,
                )
            )
            st.mesh.proxy_connected = True

            # 2. Parked set_properties waiting on mesh_query_dev -> reply routes to reply_topic, NOT miio_client
            cloud_out = hk.publish_mips(
                "local/bt/rpcReq",
                {
                    "id": 602,
                    "method": "set_properties",
                    "params": [{"did": "200000901", "siid": 2, "piid": 1, "value": True}],
                },
                msg_id=92,
                reply_topic="local/app/ack602",
                now=12.0,
                wall_ts=1700000012,
            )
            self.assertTrue(any(m.get("method") == "_sync.ble_mesh_query_dev" for m in cloud_out))
            q_id = next(m["id"] for m in cloud_out if m.get("method") == "_sync.ble_mesh_query_dev")

            # Resolve mesh_query_dev + format_rules -> reply must go to pending_mips_replies, not after_rules
            after_q = st.handle_downlink(
                {
                    "id": q_id,
                    "result": {
                        "did": "200000901",
                        "pdid": 4101,
                        "mac": "AA:BB:CC:DD:EE:01",
                        "dev_key": "2233445566778899aabbccddeeff0011",
                        "pri_address": 0x0010,
                        "ele_num": 1,
                        "mesh_type": 0,
                    },
                },
                now=12.1,
                wall_ts=1700000012,
            )
            f_id = next(m["id"] for m in after_q if m.get("method") == "_sync.ble_mesh_format_rules")
            after_f = st.handle_downlink(
                {
                    "id": f_id,
                    "result": {
                        "pdid": 4101,
                        "rule": [{"siid": 2, "piid": 1, "fmt": "bool", "ele_idx": 0}],
                    },
                },
                now=12.2,
                wall_ts=1700000012,
            )
            self.assertFalse(any(m.get("id") == 602 for m in after_f))
            hk.bridge.flush_pending_replies()
            pkts = hk.drain_client()
            ack602 = [(m.msg_id, json.loads(m.payload)) for _, t, m in pkts if t == "local/app/ack602" and m]
            self.assertEqual(len(ack602), 1)
            self.assertEqual(ack602[0][0], 92)
            self.assertEqual(ack602[0][1]["id"], 602)
            self.assertEqual(ack602[0][1]["result"][0]["code"], 0)

            # 3. Parked get_properties when proxy_connected=True -> timeout in tick() routes to reply_topic
            cloud_out = hk.publish_mips(
                "local/bt/rpcReq",
                {"id": 603, "method": "get_properties", "params": [{"did": "200000901", "siid": 2, "piid": 1}]},
                msg_id=93,
                reply_topic="local/app/ack603",
                now=13.0,
                wall_ts=1700000013,
            )
            self.assertEqual(cloud_out, [])
            tick_out = st.tick(13.0 + bg._MESH_GET_TIMEOUT_S + 0.1, 1700000020)
            self.assertFalse(any(m.get("id") == 603 for m in tick_out))
            self.assertEqual(st.pending_cloud_rpcs, [])
            hk.bridge.flush_pending_replies()
            pkts = hk.drain_client()
            ack603 = [(m.msg_id, json.loads(m.payload)) for _, t, m in pkts if t == "local/app/ack603" and m]
            self.assertEqual(len(ack603), 1)
            self.assertEqual(ack603[0][0], 93)
            self.assertEqual(ack603[0][1]["id"], 603)
            self.assertEqual(ack603[0][1]["result"][0]["value"], True)
        finally:
            hk.close()


class ModeDetachAndRelayTests(unittest.TestCase):
    def test_set_enabled_false_unregisters_with_gateway_flag_zero_and_uses_relay_fallback(self) -> None:
        hk = _SocketPairBroker(bg.BleGatewayState(local_did="300000003"))
        try:
            hk.complete_handshake()
            br = hk.bridge
            br._apply_role(2, 11.0, 1700000011)
            hk.drain_client()
            br.set_enabled(False, 12.0, 1700000012)
            pkts = hk.drain_client()
            reqs = [json.loads(m.payload) for _, t, m in pkts if t == "master/bt/rpcReq" and m]
            self.assertTrue(any(r.get("method") == "local.gateway_info_report" and r["params"]["gateway_flag"] == 0 for r in reqs))
            self.assertEqual(br.role, 0)
            self.assertFalse(br.connected)
            self.assertEqual(br.tick(13.0, 1700000013), [])

            # Relay fallback used when unix socket is absent
            br.set_enabled(True, 14.0, 1700000014)
            s_a, s_b = socket.socketpair()
            try:
                with mock.patch("central_secondary.open_mips_relay_sock", return_value=s_a):
                    br.unix_sock = Path("/nonexistent/mosquitto.sock")
                    br._last_attempt_at = -999.0
                    self.assertTrue(br._try_connect(15.0))
                    self.assertIsNotNone(br.fileno_sock())
            finally:
                br.close()
                s_b.close()
        finally:
            hk.close()

    def test_mips_push_forwards_to_unihome_link_server(self) -> None:
        calls: list[dict] = []

        class _FakeSrv:
            def publish_mips_props(self, *, did, props, events=None, protocol=""):
                calls.append({"did": did, "props": props, "events": events, "protocol": protocol})

        with mock.patch.object(mbb.unihome_link, "server", return_value=_FakeSrv()):
            mbb._forward_mips_to_unihome_link(
                "200001234",
                "properties_changed",
                [{"did": "200001234", "siid": 2, "piid": 1, "value": True}],
            )
            mbb._forward_mips_to_unihome_link(
                "200001234",
                "event_occured",
                {"did": "200001234", "siid": 4, "eiid": 1, "arguments": [{"piid": 1, "value": 9}]},
            )
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0]["did"], "200001234")
        self.assertEqual(calls[0]["props"], [{"siid": 2, "piid": 1, "value": True}])
        self.assertEqual(calls[1]["events"], [{"siid": 4, "eiid": 1, "arguments": [{"piid": 1, "value": 9}]}])

    def test_link12_primary_local_outbound_does_not_double_forward_to_unihome_link(self) -> None:
        hk = _SocketPairBroker(bg.BleGatewayState(local_did="300000010"))
        try:
            hk.complete_handshake()
            br = hk.bridge
            br._apply_role(1, 10.0, 1700000010)
            hk.drain_client()
            with mock.patch.object(mbb, "_forward_mips_to_unihome_link") as mock_fwd:
                br.forward_outbound_rpcs(
                    [{"id": 1, "method": "event_occured", "params": {"did": "200001234", "siid": 4, "eiid": 1}}],
                    11.0,
                    1700000011,
                )
            mock_fwd.assert_not_called()
            pkts = hk.drain_client()
            self.assertTrue(any(t == "local/bt/devMsg" for _, t, _ in pkts))
        finally:
            hk.close()

    def test_link13_and_14_remote_ble_event_and_true_protocol(self) -> None:
        beacons: list[dict] = []
        props_calls: list[dict] = []

        class _FakeSrv:
            def publish_mibeacon(self, *, did, pdid, rssi, objs):
                beacons.append({"did": did, "pdid": pdid, "rssi": rssi, "objs": objs})

            def publish_mips_props(self, *, did, props, events=None, protocol=""):
                props_calls.append({"did": did, "props": props, "events": events, "protocol": protocol})

        hk = _SocketPairBroker(bg.BleGatewayState(local_did="300000011"))
        try:
            hk.complete_handshake()
            br = hk.bridge
            br._apply_role(1, 10.0, 1700000010)
            with mock.patch.object(mbb.unihome_link, "server", return_value=_FakeSrv()):
                # Remote _async.ble_event reaches publish_mibeacon
                m_ble = mbb.MipsMessage(
                    version="remote_gw_1",
                    msg_id=101,
                    reply_topic="",
                    payload=json.dumps({
                        "id": 101,
                        "method": "_async.ble_event",
                        "params": {
                            "dev": {"did": "blt.3.rem1", "pdid": 1371},
                            "rssi": -55,
                            "evt": [{"eid": 0x1004, "edata": "d700"}],
                        },
                    }).encode("utf-8"),
                )
                br._handle_primary_bt_rpc(m_ble, 11.0, 1700000011, [])
                self.assertEqual(len(beacons), 1)
                self.assertEqual(beacons[0]["did"], "blt.3.rem1")
                self.assertEqual(beacons[0]["pdid"], 1371)
                self.assertEqual(beacons[0]["objs"], [(0x1004, b"\xd7\x00")])

                # Remote mesh event gets protocol="mesh" (not "mips") so clear_mesh_devices() cleans it
                br._remote_devs["remote_gw_1"] = {"200009999": (16, -60, 11)}
                m_ev = mbb.MipsMessage(
                    version="remote_gw_1",
                    msg_id=102,
                    reply_topic="",
                    payload=json.dumps({
                        "id": 102,
                        "method": "event_occured",
                        "params": {"did": "200009999", "siid": 4, "eiid": 1, "arguments": []},
                    }).encode("utf-8"),
                )
                br._handle_primary_bt_rpc(m_ev, 11.0, 1700000011, [])
                self.assertEqual(len(props_calls), 1)
                self.assertEqual(props_calls[0]["protocol"], "mesh")
        finally:
            hk.close()


if __name__ == "__main__":
    unittest.main()
