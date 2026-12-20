"""Unit tests for ot/mips/broker.py (in-process LocalMipsBroker)."""
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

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

    def test_unix_mode_tcp_opt_in_peercred_and_acls(self):
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td)
            (rfs / "tmp").mkdir(parents=True)
            with mock.patch.dict(os.environ, {"XH_MIPS_BROKER_TCP": "0"}, clear=False):
                handle = start_inprocess_mips_broker(rfs, tcp_port=0)
            try:
                sock_path = rfs / "tmp" / "mosquitto.sock"
                self.assertEqual(sock_path.stat().st_mode & 0o777, 0o600)
                self.assertIsNone(handle.broker.bound_tcp_port)
            finally:
                handle.terminate()
                handle.wait(3.0)

            sock_path = Path(td) / "acl.sock"
            denied_pubs: list[str] = []

            def connect_acl(cid: str, _uid: int | None, _kind: str) -> bool:
                return cid != "blocked"

            def publish_acl(cid: str, topic: str, _uid: int | None, _kind: str) -> bool:
                if cid == "limited" and topic.startswith("local/centralCtl/"):
                    denied_pubs.append(topic)
                    return False
                return True

            def subscribe_acl(cid: str, flt: str, _uid: int | None, _kind: str) -> bool:
                return not (cid == "limited" and flt.startswith("local/fileSync/"))

            broker = LocalMipsBroker(
                unix_sock=sock_path,
                tcp_port=None,
                connect_acl=connect_acl,
                publish_acl=publish_acl,
                subscribe_acl=subscribe_acl,
            )
            broker.start()
            stop = threading.Event()
            th = threading.Thread(target=broker.serve_forever, args=(stop,), daemon=True)
            th.start()
            try:
                # Unauthorized client_id rejected with CONNACK rc=5
                bad = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.addCleanup(bad.close)
                bad.connect(str(sock_path))
                bad_rx = bytearray()
                bad.sendall(mqtt_wire.build_connect("blocked"))
                pt, _fl, body = _recv_pkt(bad, bad_rx)
                self.assertEqual((pt & 0x0F) << 4, mqtt_wire.CONNACK)
                self.assertEqual(body[1], 5)
                bad.close()

                # Authorized watcher subscribes to privileged topic
                watch = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.addCleanup(watch.close)
                watch.connect(str(sock_path))
                wrx = bytearray()
                watch.sendall(mqtt_wire.build_connect("watch"))
                _recv_pkt(watch, wrx)
                watch.sendall(mqtt_wire.build_subscribe(1, ["local/centralCtl/update", "local/ok"]))
                pt, _fl, body = _recv_pkt(watch, wrx)
                self.assertEqual(body[2:], b"\x00\x00")

                # Limited client denied subscribe to fileSync and publish to centralCtl
                lim = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.addCleanup(lim.close)
                lim.connect(str(sock_path))
                lrx = bytearray()
                lim.sendall(mqtt_wire.build_connect("limited"))
                _recv_pkt(lim, lrx)
                lim.sendall(mqtt_wire.build_subscribe(2, ["local/fileSync/getDevicePSK", "local/ok"]))
                pt, _fl, body = _recv_pkt(lim, lrx)
                self.assertEqual(body[2:], b"\x80\x00")
                lim.sendall(mqtt_wire.build_publish("local/centralCtl/update", b'{"package":"evil"}'))
                lim.sendall(mqtt_wire.build_publish("local/ok", b"allowed"))
                pt, fl, body = _recv_pkt(watch, wrx)
                topic, _pid, payload = mqtt_wire.parse_publish_body(((pt & 0x0F) << 4) | fl, body)  # type: ignore[misc]
                self.assertEqual((topic, payload), ("local/ok", b"allowed"))
                self.assertEqual(denied_pubs, ["local/centralCtl/update"])
                lim.close()
                watch.close()
            finally:
                stop.set()
                broker.close()
                th.join(3.0)

        # SO_PEERCRED rejection when UID is not allowed
        with tempfile.TemporaryDirectory() as td:
            sock_path = Path(td) / "cred.sock"
            broker = LocalMipsBroker(unix_sock=sock_path, tcp_port=None, allowed_uids=frozenset({99999}))
            broker.start()
            stop = threading.Event()
            th = threading.Thread(target=broker.serve_forever, args=(stop,), daemon=True)
            th.start()
            try:
                with mock.patch("ot.mips.broker._get_peer_uid", return_value=(True, 12345)):
                    cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    self.addCleanup(cli.close)
                    cli.connect(str(sock_path))
                    cli.settimeout(1.0)
                    try:
                        cli.sendall(mqtt_wire.build_connect("spoof"))
                        data = cli.recv(64)
                    except (BrokenPipeError, ConnectionResetError):
                        data = b""
                    self.assertEqual(data, b"")
            finally:
                stop.set()
                broker.close()
                th.join(3.0)

    def test_subscribe_cap_duplicates_invalid_and_packet_limit(self):
        with tempfile.TemporaryDirectory() as td:
            sock_path = Path(td) / "subcap.sock"
            broker = LocalMipsBroker(
                unix_sock=sock_path,
                tcp_port=None,
                max_subs_per_client=2,
                max_filters_per_subscribe=4,
                max_topic_filter_len=16,
            )
            broker.start()
            stop = threading.Event()
            th = threading.Thread(target=broker.serve_forever, args=(stop,), daemon=True)
            th.start()
            try:
                c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.addCleanup(c.close)
                c.connect(str(sock_path))
                rx = bytearray()
                c.sendall(mqtt_wire.build_connect("cap-cli"))
                _recv_pkt(c, rx)

                # Single packet with 3 unique filters cannot bypass max_subs_per_client=2
                c.sendall(mqtt_wire.build_subscribe(1, ["a/1", "a/2", "a/3"], qos=0))
                pt, _fl, body = _recv_pkt(c, rx)
                self.assertEqual((pt & 0x0F) << 4, mqtt_wire.SUBACK)
                self.assertEqual(body[2:], b"\x00\x00\x80")

                # Duplicate, invalid wildcard, and oversized filters get 0x80
                c.sendall(mqtt_wire.build_subscribe(2, ["a/1", "a/1", "bad/#/x", "x" * 20], qos=0))
                pt, _fl, body = _recv_pkt(c, rx)
                self.assertEqual(body[2:], b"\x00\x80\x80\x80")

                # Exceeding max_filters_per_subscribe (4) drops the client
                c.sendall(mqtt_wire.build_subscribe(3, ["t/1", "t/2", "t/3", "t/4", "t/5"], qos=0))
                c.settimeout(1.0)
                with self.assertRaises((EOFError, OSError)):
                    _recv_pkt(c, rx)
            finally:
                stop.set()
                broker.close()
                th.join(3.0)

    def test_bus_suback_tracks_granted_and_retries_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            sock_path = Path(td) / "suback.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(2)
            srv.settimeout(3.0)
            self.addCleanup(srv.close)

            sub_pkts: list[tuple[int, list[str]]] = []
            stop = threading.Event()
            rejected: list[tuple[str, int]] = []
            done = threading.Event()

            def broker_loop() -> None:
                conn, _ = srv.accept()
                conn.settimeout(3.0)
                rx = bytearray()
                attempt = 0
                try:
                    while not stop.is_set():
                        pt, _fl, body = _recv_pkt(conn, rx, timeout=2.0)
                        hdr = (pt & 0x0F) << 4
                        if hdr == mqtt_wire.CONNECT:
                            conn.sendall(mqtt_wire.build_connack(0))
                        elif hdr == (mqtt_wire.SUBSCRIBE & 0xF0):
                            pkt_id = struct.unpack_from("!H", body, 0)[0]
                            pos = 2
                            topics: list[str] = []
                            while pos < len(body):
                                n = struct.unpack_from("!H", body, pos)[0]
                                pos += 2
                                topics.append(body[pos : pos + n].decode("utf-8"))
                                pos += n + 1
                            sub_pkts.append((pkt_id, topics))
                            attempt += 1
                            if attempt == 1:
                                # Grant first topic, reject second (0x80)
                                conn.sendall(mqtt_wire.build_suback(pkt_id, [0x00, 0x80]))
                            else:
                                # Grant retried second topic
                                conn.sendall(mqtt_wire.build_suback(pkt_id, [0x00]))
                                done.set()
                        elif hdr == mqtt_wire.PINGREQ:
                            conn.sendall(mqtt_wire.encode_pingresp())
                except (EOFError, OSError, TimeoutError):
                    pass
                finally:
                    conn.close()

            bth = threading.Thread(target=broker_loop, daemon=True)
            bth.start()

            bus = MipsBusClient(client_id="bus-sub", unix_sock=sock_path, tcp_endpoint=None)
            bus.register_topic("t/ok", lambda *_: None)
            bus.register_topic("t/retry", lambda *_: None)
            bus.register_on_sub_reject(lambda t, rc: rejected.append((t, rc)))
            with mock.patch("ot.mips.bus._SUB_RETRY_BASE_S", 0.05):
                cth = threading.Thread(target=bus.serve_forever, args=(stop,), daemon=True)
                cth.start()
                try:
                    self.assertTrue(done.wait(3.0))
                    deadline = time.monotonic() + 2.0
                    while bus.wire_subs != frozenset({"t/ok", "t/retry"}) and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertEqual(bus.wire_subs, frozenset({"t/ok", "t/retry"}))
                    self.assertEqual(bus.rejected_subs, frozenset())
                    self.assertEqual(rejected, [("t/retry", 0x80)])
                    self.assertEqual(sub_pkts[1][1], ["t/retry"])
                finally:
                    stop.set()
                    bus.close()
                    cth.join(3.0)
                    bth.join(3.0)


if __name__ == "__main__":
    unittest.main()
