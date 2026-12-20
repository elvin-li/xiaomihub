"""Offline unit tests for ot/mips_glue_services.py (`centralCtl`, `othook`, `fileSync`)."""
from __future__ import annotations

import json
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import mips_glue_services as mgs  # noqa: E402
import mips_http_service as mhs  # noqa: E402
from wire import mips as mips_wire  # noqa: E402
from wire import mqtt as mqtt_wire  # noqa: E402


class _MiniMqttBroker:
    """In-memory MQTT v3.1.1 TCP broker tracking subscriptions and publishes."""

    def __init__(self) -> None:
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(8)
        self.port = self._srv.getsockname()[1]
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._clients: dict[socket.socket, set[str]] = {}
        self.subscribed_topics: list[str] = []
        self.unsubscribed_topics: list[str] = []
        self.published: list[tuple[str, bytes]] = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        with self._lock:
            for c in list(self._clients):
                try:
                    c.close()
                except OSError:
                    pass
            self._clients.clear()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except OSError:
                break
            with self._lock:
                self._clients[conn] = set()
            threading.Thread(target=self._client_loop, args=(conn,), daemon=True).start()

    @staticmethod
    def _topic_matches(filt: str, topic: str) -> bool:
        if filt == topic:
            return True
        if filt.endswith("/#"):
            prefix = filt[:-1]
            return topic.startswith(prefix)
        return False

    def _broadcast(self, topic: str, raw_pkt: bytes) -> None:
        with self._lock:
            peers = [
                c for c, subs in self._clients.items()
                if any(self._topic_matches(f, topic) for f in subs)
            ]
        for p in peers:
            try:
                p.sendall(raw_pkt)
            except OSError:
                pass

    @staticmethod
    def _decode_topic_list(body: bytes, *, has_qos: bool) -> list[str]:
        topics: list[str] = []
        idx = 2
        while idx + 2 <= len(body):
            tlen = struct.unpack_from("!H", body, idx)[0]
            idx += 2
            if idx + tlen > len(body):
                break
            topics.append(body[idx : idx + tlen].decode("utf-8", "replace"))
            idx += tlen + (1 if has_qos else 0)
        return topics

    def _client_loop(self, conn: socket.socket) -> None:
        buf = bytearray()
        try:
            while not self._stop.is_set():
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf.extend(chunk)
                while len(buf) >= 2:
                    dec = mqtt_wire.decode_remaining_length(buf, 1)
                    if dec is None:
                        break
                    rem_len, hdr_end = dec
                    pkt_end = hdr_end + rem_len
                    if len(buf) < pkt_end:
                        break
                    raw_pkt = bytes(buf[:pkt_end])
                    first_byte = buf[0]
                    first = first_byte & 0xF0
                    body = bytes(buf[hdr_end:pkt_end])
                    del buf[:pkt_end]
                    if first == 0x10:
                        conn.sendall(b"\x20\x02\x00\x00")
                    elif first == 0x80:
                        pkt_id = struct.unpack_from("!H", body, 0)[0]
                        topics = self._decode_topic_list(body, has_qos=True)
                        with self._lock:
                            self.subscribed_topics.extend(topics)
                            if conn in self._clients:
                                self._clients[conn].update(topics)
                        rc = b"\x00" * max(1, len(topics))
                        conn.sendall(b"\x90" + mqtt_wire.encode_remaining_length(2 + len(rc)) + struct.pack("!H", pkt_id) + rc)
                    elif first == 0xA0:
                        pkt_id = struct.unpack_from("!H", body, 0)[0]
                        topics = self._decode_topic_list(body, has_qos=False)
                        with self._lock:
                            self.unsubscribed_topics.extend(topics)
                            if conn in self._clients:
                                self._clients[conn].difference_update(topics)
                        conn.sendall(b"\xb0\x02" + struct.pack("!H", pkt_id))
                    elif first == 0xC0:
                        conn.sendall(b"\xd0\x00")
                    elif first == 0x30:
                        parsed = mqtt_wire.parse_publish_body(first_byte, body)
                        if parsed is not None:
                            with self._lock:
                                self.published.append((parsed[0], parsed[2]))
                            self._broadcast(parsed[0], raw_pkt)
        except OSError:
            pass


def _read_mips_replies(
    peer: socket.socket,
    buf: bytearray,
    count: int,
    timeout_s: float = 3.0,
) -> list[tuple[str, mips_wire.MipsMessage]]:
    peer.settimeout(timeout_s)
    out: list[tuple[str, mips_wire.MipsMessage]] = []
    deadline = time.monotonic() + timeout_s
    while len(out) < count and time.monotonic() < deadline:
        for ptype, flags, body in mqtt_wire.drain_packets(buf):
            if ptype == 3:
                parsed = mqtt_wire.parse_publish_body((ptype << 4) | flags, body)
                if parsed is not None:
                    msg = mips_wire.unpack_mips_message(parsed[2])
                    if msg is not None:
                        out.append((parsed[0], msg))
        if len(out) >= count:
            break
        chunk = peer.recv(65536)
        if not chunk:
            break
        buf.extend(chunk)
    return out


class MipsGlueServicesTests(unittest.TestCase):
    def test_centralctl_othook_and_filesync_handoff(self) -> None:
        broker = _MiniMqttBroker()
        stop = threading.Event()
        hook_calls: list[tuple[str, list[str]]] = []
        hook_evt = threading.Event()
        online_evt = threading.Event()

        def fake_hook(cmd: str, args: list[str], _timeout: float) -> int:
            hook_calls.append((cmd, args))
            if cmd == "/usr/bin/miio_ota_on_online.sh":
                online_evt.set()
            else:
                hook_evt.set()
            return 0

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            rootfs = base / "rootfs"
            data_dir = base / "data"
            (rootfs / "etc").mkdir(parents=True, exist_ok=True)
            (rootfs / "etc" / "othook_config.json").write_text(
                json.dumps({
                    "message_hooks": [
                        {"method": "miIO.ota_central", "cmd": "miio_ota.sh"},
                        {"method": "bad.traversal", "cmd": "../../etc/passwd"},
                    ],
                    "online_hooks": [
                        {"cmd": "miio_ota_on_online.sh", "only_once": True},
                    ],
                }),
                encoding="utf-8",
            )
            svc = mgs.MipsGlueService(
                rootfs=rootfs,
                data_dir=data_dir,
                unix_sock=base / "missing.sock",
                tcp_endpoint=("127.0.0.1", broker.port),
                ot_endpoint=None,
                hook_runner=fake_hook,
            )
            t = threading.Thread(target=svc.serve_forever, args=(stop,), daemon=True)

            peer = socket.create_connection(("127.0.0.1", broker.port), timeout=3.0)
            try:
                peer.sendall(mqtt_wire.build_connect("test_peer", keepalive=30))
                self.assertEqual(peer.recv(4), b"\x20\x02\x00\x00")
                peer.sendall(
                    mqtt_wire.build_subscribe(
                        1,
                        [
                            "local/peer/rpcReply",
                            "local/centralCtl/serviceReady",
                            "local/othook/serviceReady",
                            "local/fileSync/serviceReady",
                            "master/fileSync/slaveReady",
                        ],
                    )
                )
                peer.recv(64)
                peer_buf = bytearray()

                t.start()
                # Wait for initial ready announcements (2 services: centralCtl + othook)
                ready = _read_mips_replies(peer, peer_buf, 2)
                self.assertEqual(
                    {top for top, _ in ready},
                    {"local/centralCtl/serviceReady", "local/othook/serviceReady"},
                )
                # fileSync topics are not subscribed before secondary role activates
                self.assertNotIn("local/fileSync/getDevicePSK", broker.subscribed_topics)

                def rpc(topic: str, payload: str, msg_id: int) -> dict:
                    packed = mips_wire.pack_mips_message(
                        msg_id,
                        payload,
                        reply_topic="local/peer/rpcReply",
                    )
                    peer.sendall(mqtt_wire.build_publish(topic, packed))
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline:
                        batch = _read_mips_replies(peer, peer_buf, 1, timeout_s=max(0.1, deadline - time.monotonic()))
                        if not batch:
                            break
                        for top, msg in batch:
                            if top == "local/peer/rpcReply" and msg.msg_id == msg_id:
                                return json.loads(msg.payload.decode("utf-8"))
                    self.fail(f"missing reply for {topic} msg_id={msg_id}")

                # 1. centralCtl status + update + invalid package + non-destructive ignore
                self.assertEqual(rpc("local/centralCtl/getServiceReady", "{}", 101), {"result": True})
                st_ctl = rpc("local/centralCtl/getServiceStatus", "{}", 102)
                self.assertEqual(st_ctl["version"], "v0.0.5")

                pkg_path = data_dir / "ota_package.tar.xz"
                data_dir.mkdir(parents=True, exist_ok=True)
                pkg_path.write_bytes(b"dummy-ota-package")
                upd = rpc("local/centralCtl/update", '{"package":"/data/ota_package.tar.xz"}', 103)
                self.assertEqual(upd, {"leftTime": 2000})
                req_file = data_dir / "external" / "ota-apply.request"
                self.assertTrue(req_file.is_file())
                self.assertEqual(json.loads(req_file.read_text())["package"], "/data/ota_package.tar.xz")

                bad = rpc("local/centralCtl/update", '{"package":"  "}', 104)
                self.assertIn("error", bad)
                self.assertIn("Invalid package", bad["error"]["message"])
                self.assertEqual(rpc("local/centralCtl/doRestore", "{}", 105), {"result": {}})

                # 2. othook status + dynamic hook dispatch + traversal rejection + only_once online
                self.assertEqual(rpc("local/othook/getServiceReady", "{}", 201), {"result": True})
                st_hook = rpc("local/othook/getServiceStatus", "{}", 202)
                self.assertEqual(st_hook["version"], "0.0.8")

                ota_pkt = mips_wire.pack_mips_message(203, '{"params":{"ver":"2.0.0"}}', reply_topic="local/ot/rpcReply")
                peer.sendall(mqtt_wire.build_publish("local/ot/rpcDown/miIO.ota_central", ota_pkt))
                self.assertTrue(hook_evt.wait(2.0))
                self.assertEqual(hook_calls[0][0], "/usr/bin/miio_ota.sh")
                self.assertEqual(hook_calls[0][1][1:], ["203", "local/ot/rpcReply"])

                # Path traversal cmd must be dropped cleanly
                bad_pkt = mips_wire.pack_mips_message(204, "{}", reply_topic="")
                peer.sendall(mqtt_wire.build_publish("local/ot/rpcDown/bad.traversal", bad_pkt))

                # Online hook only_once fires once even if cloud_connected arrives twice
                on_pkt = mips_wire.pack_mips_message(205, '{"params":"cloud_connected"}', reply_topic="")
                peer.sendall(mqtt_wire.build_publish("local/ot/rpcDown/local.status", on_pkt))
                self.assertTrue(online_evt.wait(2.0))
                peer.sendall(mqtt_wire.build_publish("local/ot/rpcDown/local.status", on_pkt))
                time.sleep(0.1)
                online_runs = [c for c, _ in hook_calls if c == "/usr/bin/miio_ota_on_online.sh"]
                self.assertEqual(len(online_runs), 1)
                # Dynamic reload picks up new script without restarting MipsGlueService
                (rootfs / "etc" / "othook_config.json").write_text(
                    json.dumps({"message_hooks": [{"method": "csp_diag_info", "cmd": "diag_info.sh"}], "online_hooks": []}),
                    encoding="utf-8",
                )
                hook_evt.clear()
                peer.sendall(mqtt_wire.build_publish("local/ot/rpcDown/csp_diag_info", mips_wire.pack_mips_message(206, "{}")))
                self.assertTrue(hook_evt.wait(2.0))
                self.assertEqual(hook_calls[-1][0], "/usr/bin/diag_info.sh")

                # 3. fileSync secondary enable -> missing PSK error -> valid PSK -> disable unsubscribes
                psk_dir = rootfs / "tmp" / "stunnel" / "PSK"
                psk_dir.mkdir(parents=True, exist_ok=True)
                svc.set_filesync_secondary(True, did="99887766", port=18873)
                time.sleep(0.1)
                self.assertIn("local/fileSync/getDevicePSK", broker.subscribed_topics)
                no_psk = rpc("local/fileSync/getDevicePSK", "{}", 301)
                self.assertEqual(no_psk["error"]["message"], "Can not get psk")

                (psk_dir / "serverpsk.txt").write_text("99887766:secPSKbase64==\n", encoding="utf-8")
                svc.set_filesync_secondary(True, did="99887766", port=18873)
                ready_fs = _read_mips_replies(peer, peer_buf, 2)
                slave_msgs = [
                    json.loads(m.payload.decode("utf-8"))
                    for top, m in ready_fs
                    if top == "master/fileSync/slaveReady"
                ]
                self.assertEqual(slave_msgs, [{"did": "99887766", "psk": "secPSKbase64==", "port": 18873}])

                self.assertEqual(rpc("local/fileSync/getServiceReady", "{}", 302), {"result": True})
                self.assertEqual(rpc("local/fileSync/getServiceStatus", "{}", 303)["version"], "v0.0.10")
                self.assertEqual(
                    rpc("local/fileSync/getDevicePSK", "{}", 304),
                    {"psk": "secPSKbase64==", "port": 18873},
                )

                # Transition out of secondary cleanly unsubscribes local/fileSync/*
                svc.set_filesync_secondary(False)
                time.sleep(0.1)
                self.assertIn("local/fileSync/getDevicePSK", broker.unsubscribed_topics)
            finally:
                stop.set()
                svc.close()
                t.join(timeout=2.0)
                peer.close()
                broker.close()
            self.assertFalse(t.is_alive())

    def test_resolve_hook_cmd_rejects_traversal_and_unsafe_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            svc = mgs.MipsGlueService(rootfs=Path(td), ot_endpoint=None, hook_runner=lambda *_: 0)
            self.assertEqual(svc._resolve_hook_cmd("miio_ota.sh"), "/usr/bin/miio_ota.sh")
            self.assertEqual(svc._resolve_hook_cmd("/usr/bin/miio_ota.sh"), "/usr/bin/miio_ota.sh")
            self.assertIsNone(svc._resolve_hook_cmd("/"))
            self.assertIsNone(svc._resolve_hook_cmd("../bin/sh"))
            self.assertIsNone(svc._resolve_hook_cmd("/usr/bin/../../etc/shadow"))
            self.assertIsNone(svc._resolve_hook_cmd("-evil"))
            self.assertIsNone(svc._resolve_hook_cmd("sub/script.sh"))
            self.assertIsNone(svc._resolve_hook_cmd("bad\x00cmd"))

    def test_ota_lock_skips_duplicate_ota_invocation(self) -> None:
        called = 0

        def fake_hook(_cmd: str, _args: list[str], _timeout: float) -> int:
            nonlocal called
            called += 1
            return 0

        with tempfile.TemporaryDirectory() as td:
            svc = mgs.MipsGlueService(rootfs=Path(td), ot_endpoint=None, hook_runner=fake_hook)
            fake_lock = threading.Lock()
            fake_lock.acquire()
            try:
                with mock.patch.object(mgs, "_get_ota_lock", return_value=fake_lock):
                    self.assertTrue(svc._hook_sem.acquire(blocking=False))
                    svc._run_hook_worker("/usr/bin/miio_ota.sh", ["{}", "1", "local/r"], is_ota=True)
                self.assertEqual(called, 0)
            finally:
                fake_lock.release()

    def test_ot_bridge_rpc_roundtrip_downlink_and_reconnect(self) -> None:
        broker = _MiniMqttBroker()
        stop = threading.Event()
        ot_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ot_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ot_srv.bind(("127.0.0.1", 0))
        ot_srv.listen(4)
        ot_port = ot_srv.getsockname()[1]

        ot_received: list[dict] = []
        ot_conn_box: list[socket.socket] = []
        ot_connected = threading.Event()
        ot_req_seen = threading.Event()
        ot_resp_seen = threading.Event()

        def ot_server_loop() -> None:
            while not stop.is_set():
                try:
                    ot_srv.settimeout(0.2)
                    conn, _ = ot_srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                ot_conn_box.append(conn)
                ot_connected.set()
                buf = b""
                while not stop.is_set():
                    try:
                        conn.settimeout(0.2)
                        chunk = conn.recv(4096)
                    except TimeoutError:
                        continue
                    except OSError:
                        break
                    if not chunk:
                        break
                    objs, buf = mips_wire.extract_json_objects(buf + chunk)
                    for obj in objs:
                        ot_received.append(obj)
                        if obj.get("method") == "_sync.test":
                            ot_req_seen.set()
                            conn.sendall((json.dumps({"id": obj["id"], "result": {"val": 42}}) + "\n").encode())
                        elif obj.get("id") == 555:
                            ot_resp_seen.set()

        ot_th = threading.Thread(target=ot_server_loop, daemon=True)
        ot_th.start()

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            svc = mgs.MipsGlueService(
                rootfs=base / "rootfs",
                data_dir=base / "data",
                unix_sock=base / "missing.sock",
                tcp_endpoint=("127.0.0.1", broker.port),
                ot_endpoint=("127.0.0.1", ot_port),
            )
            t = threading.Thread(target=svc.serve_forever, args=(stop,), daemon=True)
            peer = socket.create_connection(("127.0.0.1", broker.port), timeout=3.0)
            try:
                peer.sendall(mqtt_wire.build_connect("peer_ot", keepalive=30))
                self.assertEqual(peer.recv(4), b"\x20\x02\x00\x00")
                peer.sendall(mqtt_wire.build_subscribe(1, ["local/peer/rpcReply", "local/ot/serviceReady", "local/ot/rpcDown/#"]))
                peer.recv(64)
                peer_buf = bytearray()

                t.start()
                ready = _read_mips_replies(peer, peer_buf, 1)
                self.assertEqual(ready[0][0], "local/ot/serviceReady")
                self.assertTrue(ot_connected.wait(3.0))

                # RPC request id=77 -> remapped to positive 31-bit ot_id, restored on reply
                req_pkt = mips_wire.pack_mips_message(991, '{"id":77,"method":"_sync.test","params":{}}', reply_topic="local/peer/rpcReply")
                peer.sendall(mqtt_wire.build_publish("local/ot/rpcReq", req_pkt))
                self.assertTrue(ot_req_seen.wait(3.0))
                self.assertNotEqual(ot_received[0]["id"], 77)

                deadline = time.monotonic() + 3.0
                got_reply = None
                while time.monotonic() < deadline and got_reply is None:
                    for top, msg in _read_mips_replies(peer, peer_buf, 1, timeout_s=1.0):
                        if top == "local/peer/rpcReply" and msg.msg_id == 991:
                            got_reply = json.loads(msg.payload.decode("utf-8"))
                self.assertEqual(got_reply, {"id": 77, "result": {"val": 42}})

                # Downlink cloud vs local miio_client_from mapping + rpcResponse passthrough
                ot_conn_box[-1].sendall(b'{"id":555,"method":"miIO.test","miio_client_from":"cloud","params":{}}\n')
                down = None
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline and down is None:
                    for top, msg in _read_mips_replies(peer, peer_buf, 1, timeout_s=1.0):
                        if top == "local/ot/rpcDown/miIO.test":
                            down = msg
                assert down is not None
                self.assertEqual(down.version, "cloud")
                self.assertEqual(down.msg_id, 555)
                self.assertEqual(down.reply_topic, "local/ot/rpcResponse")

                peer.sendall(mqtt_wire.build_publish("local/ot/rpcResponse", mips_wire.pack_mips_message(555, '{"id":555,"result":["ok"]}')))
                self.assertTrue(ot_resp_seen.wait(3.0))
                self.assertEqual(ot_received[-1], {"id": 555, "result": ["ok"]})

                # Status + ready RPCs
                peer.sendall(mqtt_wire.build_publish("local/ot/getServiceStatus", mips_wire.pack_mips_message(992, "{}", reply_topic="local/peer/rpcReply")))
                st = [json.loads(m.payload.decode()) for top, m in _read_mips_replies(peer, peer_buf, 1) if top == "local/peer/rpcReply"]
                self.assertEqual(st, [{"version": "v0.0.9"}])
            finally:
                stop.set()
                svc.close()
                t.join(timeout=2.0)
                peer.close()
                for c in ot_conn_box:
                    with mock.patch("builtins.print"):
                        try:
                            c.close()
                        except OSError:
                            pass
                ot_srv.close()
                broker.close()

    def test_basegw_info_status_role_changes_and_shared_bus(self) -> None:
        broker = _MiniMqttBroker()
        stop = threading.Event()
        roles: list[str] = []
        written_props: list[dict[str, str]] = []

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            rootfs = base / "rootfs"
            data_dir = base / "data"
            (rootfs / "etc").mkdir(parents=True, exist_ok=True)
            (rootfs / "etc" / "platform.conf").write_text(
                'ro.sys.model=xiaomi.router.rd08\n'
                'ro.sys.priority=160.0.0\n'
                'ro.sys.phylist=[{"name":"eth0","type":"ethernet"}]\n'
                'ro.sys.loopback=[]\n'
                'ro.sys.veventsiid=7\n'
                'ro.sys.lanip=10.0.0.9\n',
                encoding="utf-8",
            )
            svc = mgs.MipsGlueService(
                rootfs=rootfs,
                data_dir=data_dir,
                unix_sock=base / "missing.sock",
                tcp_endpoint=("127.0.0.1", broker.port),
                ot_endpoint=None,
                did="729061043",
                lan_ip="192.168.1.206",
                on_role_change=roles.append,
                prop_reader=lambda: {"uid": "1039821910", "homeid": "782001005070"},
                prop_writer=written_props.append,
            )
            http_svc = mhs.MipsHttpService(
                unix_sock=base / "missing.sock",
                tcp_endpoint=("127.0.0.1", broker.port),
                rootfs=rootfs,
                data_dir=data_dir,
                https_requester=lambda *_a: (200, b'{"code":0,"result":{}}'),
            )
            http_svc.attach(svc.bus, stop)

            t = threading.Thread(target=svc.serve_forever, args=(stop,), daemon=True)
            peer = socket.create_connection(("127.0.0.1", broker.port), timeout=3.0)
            try:
                peer.sendall(mqtt_wire.build_connect("peer_gw", keepalive=30))
                self.assertEqual(peer.recv(4), b"\x20\x02\x00\x00")
                peer.sendall(
                    mqtt_wire.build_subscribe(
                        1,
                        [
                            "local/peer/rpcReply",
                            "local/baseGw/serviceReady",
                            "local/baseGw/statusChange",
                            "local/ot/rpcReq",
                            "local/ot/rpcResponse",
                        ],
                    )
                )
                peer.recv(64)
                peer_buf = bytearray()

                t.start()
                ready = _read_mips_replies(peer, peer_buf, 1)
                self.assertEqual(ready[0][0], "local/baseGw/serviceReady")

                def rpc(topic: str, payload: str, msg_id: int) -> dict:
                    peer.sendall(mqtt_wire.build_publish(topic, mips_wire.pack_mips_message(msg_id, payload, reply_topic="local/peer/rpcReply")))
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline:
                        batch = _read_mips_replies(peer, peer_buf, 1, timeout_s=max(0.1, deadline - time.monotonic()))
                        if not batch:
                            break
                        for top, msg in batch:
                            if top == "local/peer/rpcReply" and msg.msg_id == msg_id:
                                return json.loads(msg.payload.decode("utf-8"))
                    self.fail(f"missing reply for {topic} msg_id={msg_id}")

                # Both BaseGw and HttpService serve on the single shared MQTT client
                info = rpc("local/baseGw/getGwInfo", "{}", 401)["result"]
                self.assertEqual(info["did"], "729061043")
                self.assertEqual(info["uid"], "1039821910")
                self.assertEqual(rpc("local/http/getServiceStatus", "{}", 402)["version"], "v0.0.8")
                self.assertEqual(rpc("local/centralCtl/getServiceStatus", "{}", 403)["version"], "v0.0.5")
                self.assertEqual(rpc("local/baseGw/reboot", "{}", 404), {"leftTime": 1000})

                # Downlink cloud_connected updates online=true & homeid update persists
                peer.sendall(mqtt_wire.build_publish("local/ot/rpcDown/local.status", mips_wire.pack_mips_message(405, '{"params":"cloud_connected"}')))
                peer.sendall(mqtt_wire.build_publish("local/ot/rpcDown/miIO.update_homeid", mips_wire.pack_mips_message(406, '{"params":{"homeid":"9990001"}}')))
                time.sleep(0.1)
                st = rpc("local/baseGw/getGwStatus", "{}", 407)["result"]
                self.assertTrue(st["bindStatus"])
                self.assertTrue(st["online"])
                self.assertEqual(st["homeid"], "9990001")
                self.assertEqual(st["ip"], "192.168.1.206")
                self.assertTrue(any(w.get("homeid") == "9990001" for w in written_props))
                self.assertTrue((data_dir / "local" / "basegw_state.json").is_file())

                # selfRoleChange drives primary/secondary/bind role callbacks
                peer.sendall(mqtt_wire.build_publish("local/central/selfRoleChange", mips_wire.pack_mips_message(408, '{"params":{"newRole":2}}')))
                peer.sendall(mqtt_wire.build_publish("local/central/selfRoleChange", mips_wire.pack_mips_message(409, '{"params":{"newRole":1}}')))
                peer.sendall(mqtt_wire.build_publish("local/central/selfRoleChange", mips_wire.pack_mips_message(410, '{"params":{"newRole":0}}')))
                time.sleep(0.1)
                self.assertEqual(roles[-3:], ["secondary", "primary", "bind"])

                # Virtual event siid=7 replies ok and publishes event_occured on local/ot/rpcReq
                peer.sendall(mqtt_wire.build_publish("local/ot/rpcDown/action", mips_wire.pack_mips_message(411, '{"id":411,"method":"action","params":[{"siid":7,"aiid":1}]}', reply_topic="local/peer/rpcReply")))
                seen_act = False
                seen_ev = False
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline and not (seen_act and seen_ev):
                    for top, msg in _read_mips_replies(peer, peer_buf, 1, timeout_s=1.0):
                        if top == "local/peer/rpcReply" and msg.msg_id == 411:
                            self.assertEqual(json.loads(msg.payload.decode()), {"id": 411, "result": ["ok"]})
                            seen_act = True
                        elif top == "local/ot/rpcReq":
                            body = json.loads(msg.payload.decode())
                            if body.get("method") == "event_occured":
                                seen_ev = True
                self.assertTrue(seen_act and seen_ev)
            finally:
                stop.set()
                svc.close()
                http_svc.close()
                t.join(timeout=2.0)
                peer.close()
                broker.close()

    def test_glue_auth_hooks_deny_unauthorized_privileged_actions(self) -> None:
        replies: list[tuple[str, int, str]] = []
        errors: list[tuple[int, int, str]] = []
        hooks_called: list[str] = []

        class _StubBus:
            def reply(self, msg, payload, **_kw):
                replies.append((msg.reply_topic or "", msg.msg_id, payload))
                return True

            def reply_error(self, msg, code, message):
                errors.append((msg.msg_id, code, message))
                return True

            def publish_mips(self, topic, payload, msg_id=None, **_kw):
                replies.append((topic, msg_id or 0, payload))
                return True

            def subscribe_dynamic(self, _topics):
                return True

            def unsubscribe_dynamic(self, _topics):
                return True

            def is_connected(self):
                return True

        stub = _StubBus()
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            deny = lambda _t, _m: False  # noqa: E731
            ctl = mgs.CentralCtlHandler(stub, base, auth_check=deny)  # type: ignore[arg-type]
            ctl.handle(
                "local/centralCtl/update",
                mips_wire.MipsMessage(msg_id=1, version="evil", reply_topic="r/1", payload=b'{"package":"/x"}'),
            )
            fs = mgs.FileSyncSecondaryHandler(stub, base, auth_check=deny)  # type: ignore[arg-type]
            fs.set_enabled(True, did="123")
            fs.handle(
                "local/fileSync/getDevicePSK",
                mips_wire.MipsMessage(msg_id=2, version="evil", reply_topic="r/2", payload=b"{}"),
            )
            oh = mgs.OtHookHandler(stub, base, {}, hook_runner=lambda c, *_: hooks_called.append(c) or 0, auth_check=deny)  # type: ignore[arg-type]
            oh.handle(
                "local/ot/rpcDown/miIO.ota_central",
                mips_wire.MipsMessage(msg_id=3, version="evil", reply_topic="r/3", payload=b"{}"),
            )
            oh.shutdown()

        self.assertEqual([(m, c) for m, c, _ in errors], [(1, -10005), (2, -10005)])
        self.assertEqual(hooks_called, [])

    def test_ot_bridge_structured_errors_on_full_send_fail_expiry_and_shutdown(self) -> None:
        published: list[tuple[str, int, dict]] = []

        class _StubBus:
            def publish_mips(self, topic, payload, msg_id=None, **_kw):
                published.append((topic, msg_id or 0, json.loads(payload)))
                return True

            def poke(self):
                pass

            def alloc_msg_id(self):
                return 999

        ot = mgs.OtBridgeHandler(_StubBus(), None)  # type: ignore[arg-type]

        # 1. Send failure sends structured error
        ot.handle(
            "local/ot/rpcReq",
            mips_wire.MipsMessage(msg_id=10, version="local", reply_topic="local/r/10", payload=b'{"id":1,"method":"ping"}'),
        )
        self.assertEqual(published[-1][0], "local/r/10")
        self.assertEqual(published[-1][1], 10)
        self.assertEqual(published[-1][2]["id"], 1)
        self.assertEqual(published[-1][2]["error"]["code"], mgs._ERR_UNAVAILABLE)

        # 2. Full pending queue rejects NEW request without evicting existing ones
        with mock.patch.object(ot, "_send_ot_json", return_value=True):
            for i in range(mgs._OT_MAX_PENDING):
                ot.handle(
                    "local/ot/rpcReq",
                    mips_wire.MipsMessage(msg_id=1000 + i, version="local", reply_topic=f"local/r/{i}", payload=f'{{"id":{i}}}'.encode()),
                )
            existing_keys = set(ot._pending.keys())
            ot.handle(
                "local/ot/rpcReq",
                mips_wire.MipsMessage(msg_id=9999, version="local", reply_topic="local/r/new", payload=b'{"id":777}'),
            )
            self.assertEqual(set(ot._pending.keys()), existing_keys)
            self.assertEqual(published[-1], ("local/r/new", 9999, {"error": {"code": mgs._ERR_BUSY, "message": "OT bridge pending limit reached"}, "id": 777}))

        # 3. Expiry sends structured timeout error
        expired_mid = 1000
        with ot._lock:
            first_key = next(iter(ot._pending))
            orig = ot._pending[first_key]
            expired_mid = orig[2]
            ot._pending[first_key] = (orig[0], orig[1], orig[2], orig[3], 0.0)
        ot._sweep_expired(10.0)
        self.assertEqual(published[-1][1], expired_mid)
        self.assertEqual(published[-1][2]["error"]["code"], mgs._ERR_TIMEOUT)

        # 4. Shutdown drains all remaining pending requests with structured error
        rem_count = len(ot._pending)
        before = len(published)
        ot.close()
        self.assertEqual(len(published) - before, rem_count)
        self.assertEqual(published[-1][2]["error"]["code"], mgs._ERR_UNAVAILABLE)


if __name__ == "__main__":
    unittest.main()
