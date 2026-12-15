"""Unit tests for ot/mips/broker.py (in-process LocalMipsBroker)."""
from __future__ import annotations

import contextlib
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from ot.mips.broker import LocalMipsBroker, start_inprocess_mips_broker  # noqa: E402
from ot.mips.bus import MipsBusClient  # noqa: E402
from wire import mips as mips_wire  # noqa: E402
from wire import mqtt as mqtt_wire  # noqa: E402


def _recv_pkt(sock: socket.socket, rx: bytearray, timeout: float = 3.0) -> tuple[int, int, bytes]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        pkt = mqtt_wire.pop_buffered_packet(rx, max_packet=1024 * 1024)
        if pkt is not None:
            res = mqtt_wire.decode_remaining_length(pkt, 1, max_packet=1024 * 1024)
            assert res is not None
            _, hdr_end = res
            first = pkt[0]
            return (first >> 4) & 0x0F, first & 0x0F, pkt[hdr_end:]
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        chunk = sock.recv(65536)
        if not chunk:
            raise EOFError("broker closed connection")
        rx.extend(chunk)
    raise TimeoutError("timed out waiting for mqtt packet")


class LocalMipsBrokerTests(unittest.TestCase):
    def test_pubsub_wildcards_qos1_retain_and_lwt(self):
        with tempfile.TemporaryDirectory() as td:
            sock_path = Path(td) / "mosquitto.sock"
            broker = LocalMipsBroker(unix_sock=sock_path, tcp_port=0, max_out_buf=8192)
            broker.start()
            stop = threading.Event()
            th = threading.Thread(target=broker.serve_forever, args=(stop,), daemon=True)
            th.start()
            try:
                self.assertIsNotNone(broker.bound_tcp_port)
                assert broker.bound_tcp_port is not None

                c1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.addCleanup(c1.close)
                c1.connect(str(sock_path))
                rx1 = bytearray()
                c1.sendall(mqtt_wire.build_connect("sub-1", keepalive=30))
                pt, _fl, body = _recv_pkt(c1, rx1)
                self.assertEqual((pt & 0x0F) << 4, mqtt_wire.CONNACK)
                self.assertEqual(body, b"\x00\x00")

                c1.sendall(mqtt_wire.build_subscribe(1, ["local/central/#", "local/+/ping"], qos=1))
                pt, _fl, body = _recv_pkt(c1, rx1)
                self.assertEqual((pt & 0x0F) << 4, mqtt_wire.SUBACK)
                self.assertEqual(body[2:], b"\x01\x01")

                # Client 2 via TCP with LWT
                c2 = socket.create_connection(("127.0.0.1", broker.bound_tcp_port), timeout=3.0)
                self.addCleanup(c2.close)
                rx2 = bytearray()
                c2.sendall(
                    mqtt_wire.build_connect(
                        "pub-2",
                        will_topic="local/central/lwt",
                        will_payload=b"gone",
                        keepalive=30,
                    )
                )
                pt, _fl, _body = _recv_pkt(c2, rx2)
                self.assertEqual((pt & 0x0F) << 4, mqtt_wire.CONNACK)

                # Retained QoS 1 publish -> PUBACK + forwarded to Client 1
                c2.sendall(mqtt_wire.build_publish_qos1("local/central/role", 42, b"secondary", retain=True))
                pt, _fl, body = _recv_pkt(c2, rx2)
                self.assertEqual((pt & 0x0F) << 4, mqtt_wire.PUBACK)
                self.assertEqual(int.from_bytes(body, "big"), 42)

                pt, fl, body = _recv_pkt(c1, rx1)
                self.assertEqual((pt & 0x0F) << 4, mqtt_wire.PUBLISH)
                topic, pkt_id, payload = mqtt_wire.parse_publish_body(((pt & 0x0F) << 4) | fl, body)  # type: ignore[misc]
                self.assertEqual(topic, "local/central/role")
                self.assertIsNotNone(pkt_id)
                self.assertEqual(payload, b"secondary")

                # PINGREQ / PINGRESP
                c2.sendall(mqtt_wire.encode_pingreq())
                pt, _fl, _body = _recv_pkt(c2, rx2)
                self.assertEqual((pt & 0x0F) << 4, mqtt_wire.PINGRESP)

                # Unclean drop triggers LWT on local/central/lwt
                c2.close()
                pt, fl, body = _recv_pkt(c1, rx1)
                topic, _pkt_id, payload = mqtt_wire.parse_publish_body(((pt & 0x0F) << 4) | fl, body)  # type: ignore[misc]
                self.assertEqual((topic, payload), ("local/central/lwt", b"gone"))

                # New client receives retained message upon SUBSCRIBE
                c3 = socket.create_connection(("127.0.0.1", broker.bound_tcp_port), timeout=3.0)
                self.addCleanup(c3.close)
                rx3 = bytearray()
                c3.sendall(mqtt_wire.build_connect("late-sub"))
                _recv_pkt(c3, rx3)
                c3.sendall(mqtt_wire.build_subscribe(2, "local/central/role", qos=0))
                pt, _fl, _ = _recv_pkt(c3, rx3)
                self.assertEqual((pt & 0x0F) << 4, mqtt_wire.SUBACK)
                pt, fl, body = _recv_pkt(c3, rx3)
                topic, _pkt_id, payload = mqtt_wire.parse_publish_body(((pt & 0x0F) << 4) | fl, body)  # type: ignore[misc]
                self.assertEqual((topic, payload), ("local/central/role", b"secondary"))

                c3.sendall(mqtt_wire.encode_disconnect())
                c3.close()
                c1.close()
            finally:
                stop.set()
                broker.close()
                th.join(timeout=3.0)
            self.assertFalse(sock_path.exists())

    def test_slow_subscriber_dropped_and_mips_bus_rpc_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td)
            (rfs / "tmp").mkdir(parents=True)
            handle = start_inprocess_mips_broker(rfs, tcp_port=0)
            self.addCleanup(lambda: (handle.terminate(), handle.wait(3.0)))
            sock_path = rfs / "tmp" / "mosquitto.sock"
            self.assertTrue(sock_path.exists())
            self.assertEqual(handle.backend, "in-process")
            self.assertIsNone(handle.poll())

            # Tune small max_out_buf test for slow reader isolation directly
            handle.broker.max_out_buf = 2048

            # Start MipsBusClient responder over Unix socket
            stop = threading.Event()
            bus = MipsBusClient(client_id="rpc-svc", unix_sock=sock_path, tcp_endpoint=None)
            ready = threading.Event()

            def on_msg(_topic: str, msg: mips_wire.MipsMessage) -> None:
                bus.reply(msg, json.dumps({"echo": msg.payload.decode("utf-8")}))

            bus.register_topic("local/test/echo", on_msg)
            bus.register_on_connect(lambda _s: ready.set())
            bus_th = threading.Thread(target=bus.serve_forever, args=(stop,), daemon=True)
            bus_th.start()
            self.addCleanup(lambda: (stop.set(), bus.close(), bus_th.join(3.0)))
            self.assertTrue(ready.wait(3.0))

            # Slow subscriber that never drains its receive buffer
            slow = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.addCleanup(slow.close)
            slow.connect(str(sock_path))
            slow_rx = bytearray()
            slow.sendall(mqtt_wire.build_connect("slow-cli"))
            _recv_pkt(slow, slow_rx)
            slow.sendall(mqtt_wire.build_subscribe(1, "local/flood/#"))
            _recv_pkt(slow, slow_rx)

            # Fast caller runs normal MIPS RPC while flooding slow client
            caller = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.addCleanup(caller.close)
            caller.connect(str(sock_path))
            cal_rx = bytearray()
            caller.sendall(mqtt_wire.build_connect("rpc-caller"))
            _recv_pkt(caller, cal_rx)
            caller.sendall(mqtt_wire.build_subscribe(2, "local/caller/reply"))
            _recv_pkt(caller, cal_rx)

            for i in range(40):
                caller.sendall(mqtt_wire.build_publish(f"local/flood/{i}", b"x" * 256))

            req_pkt = mips_wire.pack_mips_message(101, "hello-broker", reply_topic="local/caller/reply", version="local")
            caller.sendall(mqtt_wire.build_publish("local/test/echo", req_pkt))
            pt, fl, body = _recv_pkt(caller, cal_rx, timeout=3.0)
            topic, _pid, payload = mqtt_wire.parse_publish_body(((pt & 0x0F) << 4) | fl, body)  # type: ignore[misc]
            self.assertEqual(topic, "local/caller/reply")
            reply_msg = mips_wire.unpack_mips_message(payload)
            self.assertEqual(reply_msg.msg_id, 101)
            self.assertEqual(json.loads(reply_msg.payload.decode("utf-8")), {"echo": "hello-broker"})

            with contextlib.suppress(OSError):
                caller.close()
                slow.close()


if __name__ == "__main__":
    unittest.main()
