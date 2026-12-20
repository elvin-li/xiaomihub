"""Offline tests for mesh.tbus_apinfo.

Encodes the trafficd INVOKE locally and talks over socketpair. Never dials
192.168.1.202 and never binds production :784.
"""
from __future__ import annotations

import io
import json
import os
import socket
import tempfile
import threading
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from mesh.backends.tbus_ubus import (
    BLOBMSG_NAMED,
    BLOBMSG_TYPE_INT32,
    BLOBMSG_TYPE_STRING,
    BLOBMSG_TYPE_TABLE,
    MSG_HELLO,
    MSG_INVOKE,
    UBUS_ATTR_DATA,
    c_string,
    decode_blob_u32,
    decode_msg,
    encode_hello,
    iter_blob_attrs,
    read_message,
    split_blobmsg_name,
)
from mesh.mqtt_whc import CHANNEL, HARDWARE, VERSION
from mesh.tbus_apinfo import (
    AP_FLAGS,
    DEFAULT_HOST,
    DEFAULT_PERIOD_S,
    HOSTNAME,
    MAX_PERIOD_S,
    MIN_PERIOD_S,
    ROUTER_NAME,
    SEND_METHOD,
    SSID,
    TBUS_PORT,
    TRAFFICD_ID,
    TRAFFICD_OBJID,
    TRAFFICD_PEER,
    TRAFFICD_SEQ,
    _drain,
    apinfo_period,
    apinfo_timeout,
    connect_target,
    description_json,
    encode_trafficd_invoke,
    load_optional_did,
    report_did,
    run_loop,
    send_once,
)
from mesh.tbus_netapi import (
    DEFAULT_LOCALE,
    FALLBACK_MAC,
    TEST_DEVID,
    TEST_IP,
    NetapiIdentity,
    load_identity,
)

PROD_DID = "100000001"
FAKE_WIFI = "not-a-real-wifi-password"
TEST_IDENT = NetapiIdentity(
    wanmac=FALLBACK_MAC,
    ip=TEST_IP,
    devid=TEST_DEVID,
    locale="test",
)


def _no_network(*_a, **_k):
    raise AssertionError("tests must stay offline: create_connection was called")


def parse_blobmsgs(data: bytes) -> dict:
    out: dict = {}
    for attr_id, payload in iter_blob_attrs(data):
        if (attr_id & BLOBMSG_NAMED) == 0:
            continue
        typ = attr_id & 0x7F
        name, rest = split_blobmsg_name(payload)
        if not name:
            continue
        if typ == BLOBMSG_TYPE_STRING:
            out[name] = c_string(rest)
        elif typ == BLOBMSG_TYPE_INT32:
            out[name] = decode_blob_u32(rest)
        elif typ == BLOBMSG_TYPE_TABLE:
            out[name] = parse_blobmsgs(rest)
    return out


class EncodeInvokeTests(unittest.TestCase):
    def test_invoke_is_send_trafficd_ap_flags_8(self):
        err = io.StringIO()
        with redirect_stderr(err):
            with patch("socket.create_connection", side_effect=_no_network) as conn:
                frame = encode_trafficd_invoke(TEST_IDENT, sn="")
        conn.assert_not_called()
        msg = decode_msg(frame)
        self.assertEqual(msg.type, MSG_INVOKE)
        self.assertEqual(msg.seq, TRAFFICD_SEQ)
        self.assertEqual(msg.peer, TRAFFICD_PEER)
        self.assertEqual(msg.obj_id(), TRAFFICD_OBJID)
        self.assertEqual(msg.method(), SEND_METHOD)
        raw = msg.attr(UBUS_ATTR_DATA)
        self.assertIsNotNone(raw)
        table = parse_blobmsgs(raw)
        self.assertEqual(table["id"], TRAFFICD_ID)
        data = table["data"]
        self.assertEqual(data["hw"], FALLBACK_MAC.upper())
        self.assertEqual(data["ip"], TEST_IP)
        self.assertEqual(data["device_id"], TEST_DEVID)
        self.assertEqual(data["version"], VERSION)
        self.assertEqual(data["router_name"], ROUTER_NAME)
        self.assertEqual(data["router_name"], "rd08_minet_0206")
        self.assertNotEqual(data["router_name"], HARDWARE)
        self.assertEqual(data["hostname"], HOSTNAME)
        self.assertEqual(data["hostname"], "MiWiFi-RD08-0206")
        self.assertEqual(data["ap_flags"], AP_FLAGS)
        self.assertIsInstance(data["ap_flags"], int)
        self.assertEqual(data["ap_flags"], 8)
        self.assertIsInstance(data["description"], str)
        desc = json.loads(data["description"])
        self.assertEqual(desc["ssid"], SSID)
        self.assertEqual(desc["ssid"], "Wireless")
        self.assertEqual(desc["bind_status"], 1)
        self.assertEqual(desc["bind_record"], 1)
        self.assertEqual(desc["color"], 100)
        self.assertEqual(desc["locale"], "test")
        self.assertNotEqual(desc["locale"], "xiaomihub")
        self.assertEqual(desc["channel"], CHANNEL)
        self.assertEqual(desc["hardware"], HARDWARE)
        self.assertEqual(desc["ip"], TEST_IP)
        self.assertEqual(desc["bssid1"], FALLBACK_MAC.upper())
        self.assertEqual(desc["bssid2"], FALLBACK_MAC.upper())
        self.assertNotIn("sn", desc)
        dumped = json.dumps(table)
        self.assertNotIn(PROD_DID, dumped)
        self.assertNotIn(FAKE_WIFI, dumped)
        self.assertNotIn(PROD_DID, err.getvalue())
        self.assertNotIn(PROD_DID.encode("ascii"), frame)
        self.assertIn(b"send", frame)
        self.assertIn(b"trafficd", frame)

    def test_ap_flags_is_named_int32_not_string(self):
        frame = encode_trafficd_invoke(TEST_IDENT, sn="")
        msg = decode_msg(frame)
        table = parse_blobmsgs(msg.attr(UBUS_ATTR_DATA))
        data_raw = None
        for attr_id, payload in iter_blob_attrs(msg.attr(UBUS_ATTR_DATA)):
            if (attr_id & 0x7F) != BLOBMSG_TYPE_TABLE:
                continue
            name, rest = split_blobmsg_name(payload)
            if name == "data":
                data_raw = rest
                break
        self.assertIsNotNone(data_raw)
        found = False
        for attr_id, payload in iter_blob_attrs(data_raw):
            name, rest = split_blobmsg_name(payload)
            if name != "ap_flags":
                continue
            found = True
            self.assertEqual(attr_id & 0x7F, BLOBMSG_TYPE_INT32)
            self.assertEqual(decode_blob_u32(rest), 8)
            self.assertNotEqual(attr_id & 0x7F, BLOBMSG_TYPE_STRING)
        self.assertTrue(found)
        self.assertIsInstance(table["data"]["ap_flags"], int)

    def test_hw_is_wanmac_uppercased(self):
        ident = NetapiIdentity(
            wanmac="02:00:00:00:00:0a",
            ip=TEST_IP,
            devid=TEST_DEVID,
            locale="test",
        )
        table = parse_blobmsgs(
            decode_msg(encode_trafficd_invoke(ident, sn="")).attr(UBUS_ATTR_DATA)
        )
        self.assertEqual(table["data"]["hw"], "02:00:00:00:00:0A")

    def test_description_includes_sn_without_logging(self):
        err = io.StringIO()
        with redirect_stderr(err):
            text = description_json(TEST_IDENT, sn="UNITTESTSN")
            frame = encode_trafficd_invoke(TEST_IDENT, sn="UNITTESTSN")
        desc = json.loads(text)
        self.assertEqual(desc["sn"], "UNITTESTSN")
        self.assertEqual(desc["ssid"], "Wireless")
        table = parse_blobmsgs(decode_msg(frame).attr(UBUS_ATTR_DATA))
        inner = json.loads(table["data"]["description"])
        self.assertEqual(inner["sn"], "UNITTESTSN")
        logged = err.getvalue()
        self.assertNotIn("UNITTESTSN", logged)
        self.assertNotIn(PROD_DID, text)
        self.assertNotIn(PROD_DID.encode("ascii"), frame)

    def test_description_omits_sn_when_empty(self):
        desc = json.loads(description_json(TEST_IDENT, sn=""))
        self.assertNotIn("sn", desc)
        self.assertNotIn("password", desc)
        self.assertNotIn("token", desc)
        self.assertNotIn("did", desc)

    def test_description_includes_spare_did_and_lan_ip(self):
        lan = "192.168.1.206"
        spare = "1990000423"
        ident = NetapiIdentity(
            wanmac=FALLBACK_MAC,
            ip=lan,
            devid=TEST_DEVID,
            locale="test",
        )
        err = io.StringIO()
        with redirect_stderr(err):
            desc = json.loads(description_json(ident, sn="", did=spare))
            frame = encode_trafficd_invoke(ident, sn="", did=spare)
        self.assertEqual(desc["ip"], lan)
        self.assertIn(desc.get("did"), (spare, int(spare)))
        self.assertNotEqual(str(desc.get("did")), PROD_DID)
        dumped = json.dumps(desc)
        self.assertNotIn(PROD_DID, dumped)
        logged = err.getvalue()
        self.assertNotIn(spare, logged)
        self.assertNotIn(PROD_DID, logged)
        table = parse_blobmsgs(decode_msg(frame).attr(UBUS_ATTR_DATA))
        inner = json.loads(table["data"]["description"])
        self.assertEqual(inner["ip"], lan)
        self.assertIn(inner.get("did"), (spare, int(spare)))
        self.assertEqual(table["data"]["ip"], lan)
        self.assertEqual(table["data"]["ap_flags"], 8)
        self.assertNotIn(PROD_DID, json.dumps(table))
        self.assertNotIn(PROD_DID.encode("ascii"), frame)

    def test_description_omits_production_did(self):
        ident = NetapiIdentity(
            wanmac=FALLBACK_MAC,
            ip="192.168.1.206",
            devid=TEST_DEVID,
            locale="test",
        )
        for prod in (PROD_DID, int(PROD_DID)):
            with self.subTest(prod=prod):
                desc = json.loads(description_json(ident, sn="", did=prod))
                self.assertNotIn("did", desc)
                self.assertEqual(desc["ip"], "192.168.1.206")
                self.assertNotIn(PROD_DID, json.dumps(desc))
        self.assertEqual(report_did(PROD_DID), "")
        self.assertEqual(report_did("not-a-did"), "")

    def test_load_optional_did_spare_decimal_without_logging(self):
        spare = "1990000423"
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "dinfo.json"
            path.write_text(
                json.dumps({"did": spare, "sn": "UNITTESTSN"}),
                encoding="utf-8",
            )
            with redirect_stderr(err):
                got = load_optional_did(path)
            self.assertEqual(got, spare)
            self.assertNotIn(spare, err.getvalue())
            self.assertNotIn("UNITTESTSN", err.getvalue())
            path.write_text(json.dumps({"did": PROD_DID}), encoding="utf-8")
            self.assertEqual(load_optional_did(path), "")
            self.assertEqual(load_optional_did(Path(td) / "missing.json"), "")

    def test_description_bind_record_follows_bound(self):
        unbound = json.loads(description_json(TEST_IDENT, sn="", bound=False))
        self.assertEqual(unbound["bind_record"], 1)
        bound = json.loads(description_json(TEST_IDENT, sn="", bound=True))
        self.assertEqual(bound["bind_record"], 2)
        table = parse_blobmsgs(
            decode_msg(encode_trafficd_invoke(TEST_IDENT, sn="", bound=True)).attr(
                UBUS_ATTR_DATA
            )
        )
        inner = json.loads(table["data"]["description"])
        self.assertEqual(inner["bind_record"], 2)
        self.assertEqual(inner["locale"], "test")
        self.assertEqual(table["data"]["router_name"], "rd08_minet_0206")
        self.assertEqual(table["data"]["hostname"], "MiWiFi-RD08-0206")

    def test_default_locale_is_default(self):
        self.assertEqual(DEFAULT_LOCALE, "default")
        self.assertNotEqual(DEFAULT_LOCALE, "xiaomihub")

    def test_encode_does_not_dial(self):
        with patch("socket.create_connection", side_effect=_no_network) as conn:
            encode_trafficd_invoke(TEST_IDENT)
        conn.assert_not_called()

    def test_load_identity_ip_refuses_orbstack_vm(self):
        lan = "192.168.1.206"
        vm = "192.168.139.2"
        env = {
            "MIIO_ADVERTISE_IP": vm,
            "MDNS_IP": "",
            "XH_CAB_MAC": FALLBACK_MAC,
            "XH_MESH_LOCALE": "test",
        }
        with patch.dict(os.environ, env, clear=False):
            ident = load_identity()
            self.assertEqual(ident.ip, lan)
            self.assertNotEqual(ident.ip, vm)
            table = parse_blobmsgs(
                decode_msg(encode_trafficd_invoke(ident, sn="")).attr(UBUS_ATTR_DATA)
            )
            self.assertEqual(table["data"]["ip"], lan)
            self.assertNotEqual(table["data"]["ip"], vm)
            self.assertEqual(table["data"]["ap_flags"], AP_FLAGS)
            self.assertIsInstance(table["data"]["ap_flags"], int)
            self.assertEqual(table["data"]["ap_flags"], 8)
            self.assertNotIn(PROD_DID, json.dumps(table))
        env["MIIO_ADVERTISE_IP"] = lan
        with patch.dict(os.environ, env, clear=False):
            ident = load_identity()
            self.assertEqual(ident.ip, lan)
            table = parse_blobmsgs(
                decode_msg(encode_trafficd_invoke(ident, sn="")).attr(UBUS_ATTR_DATA)
            )
            self.assertEqual(table["data"]["ip"], lan)
            self.assertEqual(table["data"]["ap_flags"], 8)


class PeriodAndTimeoutTests(unittest.TestCase):
    def test_period_clamps_1_to_60(self):
        self.assertEqual(DEFAULT_PERIOD_S, 3.0)
        self.assertEqual(apinfo_period(DEFAULT_PERIOD_S), DEFAULT_PERIOD_S)
        self.assertEqual(apinfo_period(10), 10.0)
        self.assertEqual(apinfo_period(1), MIN_PERIOD_S)
        self.assertEqual(apinfo_period(60), MAX_PERIOD_S)
        self.assertEqual(apinfo_period(0), MIN_PERIOD_S)
        self.assertEqual(apinfo_period(-3), MIN_PERIOD_S)
        self.assertEqual(apinfo_period(99), MAX_PERIOD_S)
        self.assertEqual(apinfo_period("nope"), DEFAULT_PERIOD_S)
        self.assertEqual(apinfo_period(float("nan")), DEFAULT_PERIOD_S)

    def test_period_env(self):
        with patch.dict(os.environ, {"XH_TBUS_APINFO_S": "7"}, clear=False):
            self.assertEqual(apinfo_period(), 7.0)
        with patch.dict(os.environ, {"XH_TBUS_APINFO_S": "0"}, clear=False):
            self.assertEqual(apinfo_period(), MIN_PERIOD_S)
        with patch.dict(os.environ, {"XH_TBUS_APINFO_S": "61"}, clear=False):
            self.assertEqual(apinfo_period(), MAX_PERIOD_S)

    def test_timeout_zero_is_refused(self):
        self.assertGreater(apinfo_timeout(0), 0.0)
        self.assertGreater(apinfo_timeout(None), 0.0)


class GateTests(unittest.TestCase):
    def test_offline_refuses_non_loopback(self):
        with patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            with patch("mesh.tbus_apinfo.lanplane.open_gate", return_value=True):
                with patch("socket.create_connection", side_effect=_no_network) as conn:
                    with self.assertRaises(RuntimeError) as ctx:
                        connect_target("192.0.2.1", 784)
        conn.assert_not_called()
        self.assertIn("offline", str(ctx.exception).lower())
        self.assertIn("non-loopback", str(ctx.exception).lower())

    def test_mesh_offline_refuses_non_loopback(self):
        with patch.dict(os.environ, {"XH_MESH_OFFLINE": "1"}, clear=False):
            with patch("mesh.tbus_apinfo.lanplane.open_gate", return_value=True):
                with self.assertRaises(RuntimeError) as ctx:
                    connect_target("192.0.2.1", TBUS_PORT)
        self.assertIn("offline", str(ctx.exception).lower())

    def test_gate_closed_refuses_non_loopback(self):
        with patch("mesh.tbus_apinfo.lanplane.open_gate", return_value=False):
            with patch(
                "mesh.tbus_apinfo.lanplane.why_closed",
                return_value="lan_plane.cab_meshd_join is false in hub.yaml",
            ):
                with patch("mesh.tbus_apinfo.offline_mode", return_value=False):
                    with patch("socket.create_connection", side_effect=_no_network) as conn:
                        with self.assertRaises(RuntimeError) as ctx:
                            connect_target("192.0.2.1", 784)
        conn.assert_not_called()
        self.assertIn("cab_meshd_join", str(ctx.exception))

    def test_loopback_skips_gate_and_offline(self):
        with patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            with patch("mesh.tbus_apinfo.lanplane.open_gate", return_value=False):
                host, port = connect_target("127.0.0.1", 784)
        self.assertEqual((host, port), ("127.0.0.1", 784))

    def test_default_port_is_784(self):
        self.assertEqual(TBUS_PORT, 784)
        host, port = connect_target("127.0.0.1")
        self.assertEqual(host, "127.0.0.1")
        self.assertEqual(port, 784)
        self.assertEqual(DEFAULT_HOST, "192.168.1.202")


class SocketpairTests(unittest.TestCase):
    def _pair(self):
        a, b = socket.socketpair()
        a.settimeout(2.0)
        b.settimeout(2.0)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        return a, b

    def test_send_once_after_hello(self):
        client, server = self._pair()
        server.sendall(encode_hello(1))
        err = io.StringIO()
        with redirect_stderr(err):
            with patch("socket.create_connection", side_effect=_no_network) as conn:
                send_once(TEST_IDENT, sock=client, sn="")
        conn.assert_not_called()
        msg = read_message(server)
        self.assertEqual(msg.type, MSG_INVOKE)
        self.assertEqual(msg.method(), SEND_METHOD)
        self.assertEqual(msg.obj_id(), 1)
        self.assertEqual(msg.peer, 1)
        table = parse_blobmsgs(msg.attr(UBUS_ATTR_DATA))
        self.assertEqual(table["id"], TRAFFICD_ID)
        self.assertEqual(table["data"]["ap_flags"], 8)
        self.assertEqual(table["data"]["device_id"], TEST_DEVID)
        self.assertEqual(table["data"]["router_name"], ROUTER_NAME)
        self.assertEqual(table["data"]["hostname"], HOSTNAME)
        self.assertNotIn(PROD_DID, json.dumps(table))
        self.assertNotIn("UNITTESTSN", err.getvalue())
        self.assertNotIn(FAKE_WIFI, err.getvalue())

    def test_run_loop_once_does_not_dial(self):
        client, server = self._pair()
        server.sendall(encode_hello(TRAFFICD_PEER))
        stop = threading.Event()
        err = io.StringIO()
        with redirect_stderr(err):
            with patch("socket.create_connection", side_effect=_no_network) as conn:
                rc = run_loop(
                    stop,
                    TEST_IDENT,
                    once=True,
                    sock=client,
                    sn="",
                    bound=False,
                    did="",
                )
        conn.assert_not_called()
        self.assertEqual(rc, 0)
        msg = read_message(server)
        self.assertEqual(msg.type, MSG_INVOKE)
        self.assertEqual(msg.method(), "send")
        hello = decode_msg(encode_hello(1))
        self.assertEqual(hello.type, MSG_HELLO)

    def test_send_once_missing_hello_does_not_dial(self):
        client, server = self._pair()
        server.close()
        with patch("socket.create_connection", side_effect=_no_network) as conn:
            with self.assertRaises((RuntimeError, OSError)):
                send_once(TEST_IDENT, sock=client, sn="")
        conn.assert_not_called()

    def test_drain_bounds_frames_per_tick_and_raises_on_eof(self):
        class FloodConn:
            def __init__(self):
                self.recvs = 0
                self.blocking = True
                self.timeout = None

            def setblocking(self, flag):
                self.blocking = flag

            def settimeout(self, t):
                self.timeout = t

            def recv(self, _n):
                self.recvs += 1
                return b"x"

        fc = FloodConn()
        _drain(fc, max_frames=32, timeout=4.0)
        self.assertEqual(fc.recvs, 32)
        self.assertEqual(fc.timeout, 4.0)

        client, server = self._pair()
        server.close()
        with self.assertRaises(ConnectionResetError):
            _drain(client, max_frames=32, timeout=2.0)

    def test_run_loop_reconnects_immediately_on_eof_or_broken_pipe(self):
        stop = threading.Event()
        conns = []

        class FakeConn:
            def __init__(self, idx, fail_on_drain=False):
                self.idx = idx
                self.fail_on_drain = fail_on_drain
                self.sent = 0
                self.closed = False
                self.blocking = True
                self.timeout = 2.0

            def setblocking(self, flag):
                self.blocking = flag

            def settimeout(self, t):
                self.timeout = t

            def recv(self, _n):
                if self.fail_on_drain:
                    return b""  # EOF on reused connection
                raise BlockingIOError

            def sendall(self, data):
                self.sent += 1
                if self.idx == 2:
                    stop.set()

            def close(self):
                self.closed = True

        def fake_open(**_kw):
            idx = len(conns) + 1
            conn = FakeConn(idx, fail_on_drain=(idx == 1))
            conns.append(conn)
            return conn, True

        def fake_hello(conn, payload):
            conn.sendall(payload)

        with patch("mesh.tbus_apinfo.connect_target", return_value=("127.0.0.1", 784)):
            with patch("mesh.tbus_apinfo.open_connection", side_effect=fake_open):
                with patch("mesh.tbus_apinfo._send_after_hello", side_effect=fake_hello):
                    with patch("mesh.tbus_apinfo.apinfo_period", return_value=0.05):
                        with patch.object(stop, "wait", wraps=stop.wait) as wait_spy:
                            rc = run_loop(
                                stop,
                                TEST_IDENT,
                                once=False,
                                sn="",
                                bound=False,
                                did="",
                            )
        self.assertEqual(rc, 0)
        self.assertEqual(len(conns), 2)
        self.assertTrue(conns[0].closed)
        self.assertEqual(conns[1].sent, 1)
        # Reconnect happened in the same tick without waiting an extra failure backoff.
        self.assertEqual(wait_spy.call_count, 1)


    def test_run_loop_keeps_injected_socket_across_iterations(self):
        client, server = self._pair()
        server.sendall(encode_hello(TRAFFICD_PEER))
        stop = threading.Event()
        frames = []

        def reader():
            for _ in range(2):
                frames.append(read_message(server))
            stop.set()

        rt = threading.Thread(target=reader, daemon=True)
        rt.start()
        with patch("mesh.tbus_apinfo.connect_target", side_effect=_no_network) as ct:
            with patch("socket.create_connection", side_effect=_no_network) as conn:
                with patch("mesh.tbus_apinfo.apinfo_period", return_value=0.05):
                    rc = run_loop(
                        stop,
                        TEST_IDENT,
                        once=False,
                        sock=client,
                        sn="",
                        bound=False,
                        did="",
                    )
        rt.join(2.0)
        self.assertEqual(rc, 0)
        self.assertEqual(len(frames), 2)
        self.assertTrue(all(m.type == MSG_INVOKE for m in frames))
        ct.assert_not_called()
        conn.assert_not_called()


if __name__ == "__main__":
    unittest.main()
