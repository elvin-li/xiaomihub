"""Offline unit tests for lib/ha_mqtt.py (Home Assistant MQTT Auto-Discovery & Mesh control)."""
from __future__ import annotations

import json
import os
import socket
import sqlite3
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "lib") not in sys.path:
    sys.path.insert(0, str(ROOT / "lib"))

import ha_mqtt  # noqa: E402


class HaMqttTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg_path = Path(self.tmp.name) / "ha-mqtt.json"
        self.env_patch = mock.patch.dict(
            os.environ,
            {"XH_HA_MQTT_CONFIG_PATH": str(self.cfg_path), "XH_DEVINFO_DB_PATH": ""},
            clear=False,
        )
        self.env_patch.start()

    def tearDown(self):
        ha_mqtt.close()
        self.env_patch.stop()
        self.tmp.cleanup()

    def test_defaults_and_password_redaction(self):
        st = ha_mqtt.public_payload()
        self.assertFalse(st["enabled"])
        self.assertEqual(st["port"], 1883)
        self.assertFalse(st["has_password"])
        self.assertNotIn("password", st)

        saved = ha_mqtt.save_config(
            {
                "enabled": False,
                "host": "127.0.0.1",
                "port": 1884,
                "username": "ha_user",
                "password": "secret_value_123",
                "discovery_prefix": "homeassistant",
                "topic_prefix": "xiaomihub",
            }
        )
        self.assertTrue(saved["has_password"])
        self.assertNotIn("password", saved)
        self.assertEqual(self.cfg_path.stat().st_mode & 0o777, 0o600)

        # Empty password preserves stored secret
        saved2 = ha_mqtt.save_config({"password": ""})
        self.assertTrue(saved2["has_password"])

        # Explicit clear_password erases it
        saved3 = ha_mqtt.save_config({"clear_password": True})
        self.assertFalse(saved3["has_password"])

    def test_validation_rejects_bad_hosts_ports_and_prefixes(self):
        for bad in (
            {"enabled": True, "host": ""},
            {"host": "http://evil.example"},
            {"host": "-flag"},
            {"host": "a..b"},
            {"host": ".example.com"},
            {"host": "example.com."},
            {"host": ("a" * 64) + ".local"},
            {"port": 0},
            {"port": 70000},
            {"discovery_prefix": "bad/slash"},
            {"topic_prefix": "bad space"},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ha_mqtt.validate_and_merge(bad)

    def test_decode_mibeacon_eid_sensors_and_buttons(self):
        # Temperature + Humidity combined (0x100D: 25.4 C, 48.2 %)
        th = ha_mqtt.decode_mibeacon_eid(0x100D, struct.pack("<hH", 254, 482))
        self.assertEqual([(k, v, c) for k, v, c, _ in th], [("temperature", 25.4, "sensor"), ("humidity", 48.2, "sensor")])

        # Door sensor (0x1019: 0=open -> ON, 1=closed -> OFF)
        self.assertEqual(ha_mqtt.decode_mibeacon_eid(0x1019, b"\x00")[0][:3], ("opening", "ON", "binary_sensor"))
        self.assertEqual(ha_mqtt.decode_mibeacon_eid(0x1019, b"\x01")[0][:3], ("opening", "OFF", "binary_sensor"))

        # Battery (0x100A: 93%)
        self.assertEqual(ha_mqtt.decode_mibeacon_eid(0x100A, b"\x5d")[0][:3], ("battery", 93, "sensor"))

        # MIoT BLE Float32 temperature (0x4C01) & double-click button (0x4E0D)
        t_f = ha_mqtt.decode_mibeacon_eid(0x4C01, struct.pack("<f", 23.5))
        self.assertEqual(t_f[0][:3], ("temperature", 23.5, "sensor"))
        btn = ha_mqtt.decode_mibeacon_eid(0x4E0D, b"\x01")
        self.assertEqual(btn[0][:3], ("action", "double", "sensor"))

    def test_live_loopback_mqtt_discovery_and_mesh_downlink_command(self):
        # Minimal fake MQTT 3.1.1 broker on 127.0.0.1:0
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        bport = srv.getsockname()[1]

        received_pubs: list[tuple[str, bytes]] = []
        pub_event = threading.Event()
        cmd_event = threading.Event()
        dispatched_rpcs: list[dict] = []

        nid = ha_mqtt.node_id_for_did("200000101")

        def run_broker():
            conn = None
            try:
                srv.settimeout(3.0)
                conn, _ = srv.accept()
                conn.settimeout(3.0)
                buf = bytearray()
                sent_cmd = False
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    try:
                        chunk = conn.recv(4096)
                    except TimeoutError:
                        break
                    if not chunk:
                        break
                    buf.extend(chunk)
                    for ptype, _flags, body in ha_mqtt._parse_mqtt_packets(buf):
                        if ptype == 1:  # CONNECT -> CONNACK 0
                            conn.sendall(b"\x20\x02\x00\x00")
                        elif ptype == 8:  # SUBSCRIBE -> SUBACK + send Mesh ON command
                            pkt_id = body[:2]
                            conn.sendall(b"\x90\x03" + pkt_id + b"\x00")
                            if not sent_cmd:
                                sent_cmd = True
                                conn.sendall(ha_mqtt.build_mqtt_publish(f"xiaomihub/mesh/{nid}/set", b"ON"))
                        elif ptype == 3:  # PUBLISH
                            tlen = struct.unpack_from(">H", body, 0)[0]
                            topic = body[2 : 2 + tlen].decode("utf-8")
                            payload = body[2 + tlen :]
                            received_pubs.append((topic, payload))
                            if topic == f"xiaomihub/{nid}/state":
                                pub_event.set()
            finally:
                if conn is not None:
                    conn.close()
                srv.close()

        bt = threading.Thread(target=run_broker, daemon=True)
        bt.start()

        b = ha_mqtt.HaMqttBridge()
        b.set_mesh_command_handler(lambda rpc: (dispatched_rpcs.append(rpc), cmd_event.set(), True)[2])
        try:
            ha_mqtt._atomic_write_0600(
                self.cfg_path,
                {
                    "enabled": True,
                    "host": "127.0.0.1",
                    "port": bport,
                    "tls": False,
                    "username": "ha",
                    "password": "pw",
                    "discovery_prefix": "homeassistant",
                    "topic_prefix": "xiaomihub",
                },
            )
            b.reload_config()
            b.publish_mibeacon(
                did="200000101",
                pdid=2038,
                rssi=-61,
                objs=[(0x1004, struct.pack("<h", 246)), (0x100A, b"\x58")],
            )
            self.assertTrue(pub_event.wait(timeout=2.5))
            self.assertTrue(cmd_event.wait(timeout=2.5))

            topics = [t for t, _ in received_pubs]
            self.assertIn("xiaomihub/bridge/availability", topics)
            self.assertIn(f"homeassistant/sensor/{nid}/temperature/config", topics)
            self.assertIn(f"homeassistant/sensor/{nid}/battery/config", topics)
            self.assertIn(f"xiaomihub/{nid}/state", topics)

            state_payloads = [json.loads(p.decode("utf-8")) for t, p in received_pubs if t == f"xiaomihub/{nid}/state"]
            self.assertEqual(state_payloads[-1]["temperature"], 24.6)
            self.assertEqual(state_payloads[-1]["battery"], 88)

            self.assertEqual(len(dispatched_rpcs), 1)
            self.assertEqual(dispatched_rpcs[0]["method"], "set_properties")
            self.assertEqual(dispatched_rpcs[0]["params"][0], {"did": "200000101", "siid": 2, "piid": 1, "value": True})
        finally:
            b.stop_worker()
            bt.join(timeout=2.0)

    def test_devinfo_catalog_enriches_mqtt_discovery(self):
        db_path = Path(self.tmp.name) / "devInfo.db"
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                "CREATE TABLE device_v4("
                "did TEXT NOT NULL PRIMARY KEY, dev_name TEXT, room_name TEXT, "
                "model TEXT, pdid TEXT, urn TEXT, connect_type TEXT, online TEXT)"
            )
            conn.execute(
                "INSERT INTO device_v4 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ('"blt.3.demo"', '"走廊夜灯"', '"走廊"', '"yeelink.light.nl1"', '"2038"', '""', "6", "true"),
            )
            conn.commit()
        finally:
            conn.close()
        with mock.patch.dict(os.environ, {"XH_DEVINFO_DB_PATH": str(db_path)}):
            b = ha_mqtt.HaMqttBridge()
            b._ensure_discovery(
                cfg=ha_mqtt.default_config(),
                node_id="xh_deadbeef01",
                pdid=2038,
                key="illuminance",
                component="sensor",
                meta={},
                did="blt.3.demo",
            )
            self.assertEqual(len(b._queue), 1)
            payload = json.loads(b._queue[0][1].decode("utf-8"))
            self.assertEqual(payload["device"]["name"], "走廊夜灯")
            self.assertEqual(payload["device"]["model"], "yeelink.light.nl1")
            self.assertEqual(payload["device"]["suggested_area"], "走廊")

    def test_dispatch_mesh_command_rejects_bool_ids_and_unknown_method(self):
        b = ha_mqtt.HaMqttBridge()
        b.set_mesh_command_handler(lambda rpc: True)
        self.assertEqual(b.dispatch_mesh_command({"did": "200000101", "siid": True, "piid": 1, "value": 1}), (False, "invalid set_properties siid/piid/value"))
        self.assertEqual(b.dispatch_mesh_command({"did": "200000101", "siid": 2, "piid": False, "value": 1}), (False, "invalid set_properties siid/piid/value"))
        self.assertEqual(b.dispatch_mesh_command({"did": "200000101", "method": "action", "siid": True, "aiid": 1}), (False, "invalid action siid/aiid/in"))
        self.assertEqual(b.dispatch_mesh_command({"did": "200000101", "method": "delete_all"}), (False, "unsupported method"))

    def test_qos1_publish_dispatches_and_emits_puback_and_bad_len_raises(self):
        dispatched: list[dict] = []
        b = ha_mqtt.HaMqttBridge()
        b.register_node_dids(["200000101"])
        b.set_mesh_command_handler(lambda rpc: (dispatched.append(rpc), True)[1])

        # Build QoS 1 PUBLISH body manually (2B topic len + topic + 2B pkt_id + payload)
        nid = ha_mqtt.node_id_for_did("200000101")
        topic_b = f"xiaomihub/mesh/{nid}/set".encode("utf-8")
        pbody = struct.pack(">H", len(topic_b)) + topic_b + struct.pack(">H", 0x1234) + b"ON"

        sent_chunks: list[bytes] = []

        class _FakeSock:
            def setblocking(self, _flag):
                return None

            def settimeout(self, _t):
                return None

            def sendall(self, data: bytes):
                sent_chunks.append(data)

        pubacks = b._dispatch_publishes([(3, 0x02, pbody)], "xiaomihub", log_errors=True, sock=_FakeSock())
        self.assertEqual(dispatched[0]["params"][0]["value"], True)
        self.assertEqual(len(pubacks), 1)
        self.assertEqual(pubacks[0], ha_mqtt.mqtt_wire.build_puback(0x1234))
        self.assertEqual(b"".join(sent_chunks), pubacks[0])

        # Malformed >4-byte remaining length raises ConnectionError instead of clearing buffer
        bad_buf = bytearray(b"\x30\x80\x80\x80\x80\x01")
        with self.assertRaises(ConnectionError):
            ha_mqtt._parse_mqtt_packets(bad_buf, raise_on_error=True)

    def test_devinfo_wal_invalidation_and_is_active(self):
        db_path = Path(self.tmp.name) / "devInfo_wal.db"
        wal_path = Path(f"{db_path}-wal")
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                "CREATE TABLE device_v4("
                "did TEXT NOT NULL PRIMARY KEY, dev_name TEXT, room_name TEXT, "
                "model TEXT, pdid TEXT, urn TEXT, connect_type TEXT, online TEXT)"
            )
            conn.execute(
                "INSERT INTO device_v4 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ('"blt.3.w1"', '"WalLight"', '""', '"yeelink.light.nl1"', '"2038"', '""', "6", "true"),
            )
            conn.commit()
        finally:
            conn.close()

        sig1, _cat1 = ha_mqtt.load_devinfo_catalog(db_path)
        wal_path.write_bytes(b"wal-bytes")
        sig2, _cat2 = ha_mqtt.load_devinfo_catalog(db_path)
        self.assertIsNotNone(sig1)
        self.assertNotEqual(sig1, sig2)

        b = ha_mqtt.HaMqttBridge()
        self.assertFalse(b.is_active())
        self.assertFalse(ha_mqtt.is_active())

    def test_node_id_for_did_lru_cache(self):
        ha_mqtt._node_id_for_did_clean.cache_clear()
        nid1 = ha_mqtt.node_id_for_did(" 200000101 ")
        nid2 = ha_mqtt.node_id_for_did("200000101")
        self.assertEqual(nid1, nid2)
        self.assertTrue(nid1.startswith("xh_"))
        self.assertEqual(len(nid1), 13)
        self.assertGreaterEqual(ha_mqtt._node_id_for_did_clean.cache_info().hits, 1)

    def test_shared_tls_context_is_initialized_once_under_lock(self):
        import ssl

        saved = ha_mqtt._SHARED_TLS_CTX
        ha_mqtt._SHARED_TLS_CTX = None
        try:
            barrier = threading.Barrier(6)
            results: list[ssl.SSLContext] = []
            lock = threading.Lock()
            with mock.patch.object(ssl, "create_default_context", wraps=ssl.create_default_context) as m_ctx:
                def _worker() -> None:
                    barrier.wait()
                    ctx = ha_mqtt._shared_tls_context()
                    with lock:
                        results.append(ctx)

                threads = [threading.Thread(target=_worker) for _ in range(6)]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join(timeout=3.0)
                self.assertEqual(m_ctx.call_count, 1)
                self.assertEqual(len(results), 6)
                self.assertTrue(all(c is results[0] for c in results))
        finally:
            ha_mqtt._SHARED_TLS_CTX = saved

    def test_requeue_front_preserves_order_and_flags_resync_on_overflow(self):
        bridge = ha_mqtt.HaMqttBridge()
        # Normal requeue prepends failed batch before newly enqueued items
        bridge._queue.append(("new/1", b"n1", False))
        bridge._requeue_front([("old/1", b"o1", False), ("old/2", b"o2", True)])
        self.assertEqual(
            list(bridge._queue),
            [("old/1", b"o1", False), ("old/2", b"o2", True), ("new/1", b"n1", False)],
        )
        self.assertFalse(bridge._needs_resync)
        # Overflow sets _needs_resync and clears _discovered while respecting maxlen
        bridge._queue.clear()
        bridge._discovered[("xh_1", "switch")] = None
        for i in range(1020):
            bridge._queue.append((f"new/{i}", b"x", False))
        bridge._requeue_front([(f"old/{i}", b"y", False) for i in range(10)])
        self.assertEqual(len(bridge._queue), 1024)
        self.assertTrue(bridge._needs_resync)
        self.assertEqual(len(bridge._discovered), 0)


if __name__ == "__main__":
    unittest.main()
