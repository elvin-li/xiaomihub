"""C22: a bad incoming command must not end the Home Assistant MQTT bridge thread."""
from __future__ import annotations

import json
import os
import socket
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

NID = "abcd1234"


class _Broker:
    """Loopback MQTT 3.1.1 broker: acks CONNECT/SUBSCRIBE, then pushes `payloads` to the bridge."""

    def __init__(self, tc: unittest.TestCase, payloads: list[bytes]) -> None:
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(4)
        self.port = self.srv.getsockname()[1]
        self.payloads = payloads
        self.accepts = 0
        self.subscribed = threading.Event()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        tc.addCleanup(self.close)
        self.thread.start()

    def _run(self) -> None:
        self.srv.settimeout(0.2)
        conns: list[socket.socket] = []
        try:
            while not self.stop.is_set():
                try:
                    conn, _ = self.srv.accept()
                except (socket.timeout, TimeoutError):
                    continue
                except OSError:
                    return
                self.accepts += 1
                conns.append(conn)
                threading.Thread(target=self._serve, args=(conn,), daemon=True).start()
        finally:
            for c in conns:
                try:
                    c.close()
                except OSError:
                    pass

    def _serve(self, conn: socket.socket) -> None:
        conn.settimeout(0.2)
        buf = bytearray()
        while not self.stop.is_set():
            try:
                chunk = conn.recv(65536)
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                return
            if not chunk:
                return
            buf.extend(chunk)
            for ptype, _flags, body in ha_mqtt._parse_mqtt_packets(buf):
                if ptype == 1:
                    conn.sendall(b"\x20\x02\x00\x00")
                elif ptype == 8:
                    conn.sendall(b"\x90\x03" + body[:2] + b"\x00")
                    self.subscribed.set()
                    for p in self.payloads:
                        conn.sendall(ha_mqtt.build_mqtt_publish(f"xiaomihub/mesh/{NID}/set", p))

    def close(self) -> None:
        self.stop.set()
        try:
            self.srv.close()
        except OSError:
            pass
        self.thread.join(2.0)


class BadIncomingCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg_path = Path(self.tmp.name) / "ha-mqtt.json"
        env = mock.patch.dict(os.environ, {"XH_HA_MQTT_CONFIG_PATH": str(self.cfg_path)}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        logs = mock.patch.object(ha_mqtt, "_bridge_log", lambda _m: None)
        logs.start()
        self.addCleanup(logs.stop)
        self.addCleanup(ha_mqtt.close)

    def _start(self, payloads: list[bytes], handler) -> tuple[ha_mqtt.HaMqttBridge, _Broker]:
        broker = _Broker(self, payloads)
        b = ha_mqtt.HaMqttBridge()
        b.set_mesh_command_handler(handler)
        b._node_to_did[NID] = "100000001"  # what a discovered node would have registered
        self.addCleanup(b.stop_worker)
        ha_mqtt._atomic_write_0600(
            self.cfg_path,
            {"enabled": True, "host": "127.0.0.1", "port": broker.port, "tls": False, "username": "",
             "password": "", "discovery_prefix": "homeassistant", "topic_prefix": "xiaomihub"},
        )
        b.reload_config()
        return b, broker

    def test_hostile_payloads_are_dropped_and_the_bridge_thread_keeps_running(self) -> None:
        done = threading.Event()
        seen: list[dict] = []

        def handler(rpc: dict) -> bool:
            seen.append(rpc)
            if len(seen) == 1:
                raise RuntimeError("handler blew up")  # not an OSError
            if rpc["params"][0]["value"] is True:
                done.set()
            return True

        payloads = [
            b"[" * 12000,  # RecursionError out of json.loads
            b'{"a":' * 12000,  # same, nested objects
            b"NaN", b"Infinity", b"-Infinity", b"1e999",
            b'{"value": NaN}', b'{"value": Infinity}', b'{"value": 1e999}',
            b"\xff\xfe not utf-8 \x00",
            b"ON",
        ]
        b, broker = self._start(payloads, handler)
        self.assertTrue(broker.subscribed.wait(5.0))
        self.assertTrue(done.wait(5.0), f"final command never arrived, handler saw {len(seen)} rpcs")
        thread = b._thread
        self.assertIsNotNone(thread)
        self.assertTrue(thread.is_alive(), "bridge thread ended")
        self.assertEqual(broker.accepts, 1, "bridge reconnected, so its session loop had ended")
        # The three non-finite dict payloads reached the handler (first one raised), then ON.
        self.assertEqual([r["params"][0]["value"] for r in seen[1:]][-1], True)
        self.assertEqual(len(seen), 4)

    def test_handle_incoming_publish_swallows_deep_json(self) -> None:
        b = ha_mqtt.HaMqttBridge()
        called: list[dict] = []
        b.set_mesh_command_handler(lambda rpc: (called.append(rpc), True)[1])
        b._node_to_did[NID] = "100000001"
        for payload in (b"[" * 12000, b'{"a":' * 12000, b"NaN", b"1e999"):
            b._handle_incoming_publish(f"xiaomihub/mesh/{NID}/set", payload, "xiaomihub")
        self.assertEqual(called, [])


if __name__ == "__main__":
    unittest.main()
