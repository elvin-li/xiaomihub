"""Loopback / socketpair tests for mesh.mqtt_whc.

Never dials 192.168.1.202 and never binds 8883/18883. CONNECT decoder lives
here so a password is inspected in the packet, not on stderr.
"""
from __future__ import annotations

import base64
import io
import json
import os
import selectors
import socket
import ssl
import struct
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from mesh.mqtt_whc import (
    CAP_LAN_MAC_ENV,
    CHAN_2G,
    CHAN_5G,
    CONNACK,
    CONNECT,
    DEFAULT_HOST,
    KEEPALIVE_S,
    PING_INTERVAL_S,
    PINGREQ,
    PINGRESP,
    PUBACK,
    PUBLISH,
    PUBLISH_TOPICS,
    SUBACK,
    SUBSCRIBE,
    SUBSCRIBE_RE_PACKET_ID,
    SUBSCRIBE_TOPIC,
    WHC_MQTT_PORT,
    _DEFAULT_ETH_LINK_RATE,
    _read_eth_speed,
    client_id_from_mac,
    connect_target,
    decode_remaining_length,
    description_message,
    encode_connect,
    encode_publish,
    load_creds,
    load_optional_bound,
    load_optional_dinfo,
    load_optional_sn,
    main,
    mqtt_reconnect_s,
    mqtt_timeout,
    MissingCreds,
    open_connection,
    parse_suback,
    serve_in_thread,
    publish_topics,
    quire_response_message,
    re_identity_topic,
    read_packet,
    run_session,
    topo_info_response_message,
)
from mesh.tbus_netapi import (
    FALLBACK_MAC,
    TEST_DEVID,
    TEST_IP,
    NetapiIdentity,
)

PROD_DID = "100000001"
FAKE_USER = "XQTEST_a_b"
FAKE_SECRET = "not-a-real-mqtt-secret"
TEST_CAP_LAN_MAC = "0a:00:00:00:00:02"
TEST_CAP_LAN_MAC_UP = "0A:00:00:00:00:02"
TEST_IDENT = NetapiIdentity(
    wanmac=FALLBACK_MAC,
    ip=TEST_IP,
    devid=TEST_DEVID,
    locale="test",
)
_TOPO_INFO_KEYS = {
    "lan_mac",
    "link_type",
    "backhaul_ap_bssid_5g",
    "uplink_mac",
    "snr",
    "router_name",
    "supp_new_topo",
    "eth_link_rate",
    "bssid_2g",
    "ssid_2g",
    "width_2g",
    "channel_2g",
    "nss_2g",
    "phymode_2g",
    "bssid_5g",
    "ssid_5g",
    "width_5g",
    "channel_5g",
    "nss_5g",
    "phymode_5g",
}


def _decode_utf8(buf: bytes, offset: int) -> tuple[str, int]:
    n = struct.unpack_from("!H", buf, offset)[0]
    start = offset + 2
    end = start + n
    return buf[start:end].decode("utf-8"), end


def decode_connect(packet: bytes) -> dict:
    if not packet or packet[0] != CONNECT:
        raise AssertionError("not a CONNECT packet")
    remaining, hlen = decode_remaining_length(packet)
    buf = packet[hlen : hlen + remaining]
    proto, i = _decode_utf8(buf, 0)
    level = buf[i]
    flags = buf[i + 1]
    keepalive = struct.unpack_from("!H", buf, i + 2)[0]
    i = i + 4
    client_id, i = _decode_utf8(buf, i)
    username = password = ""
    if flags & 0x80:
        username, i = _decode_utf8(buf, i)
    if flags & 0x40:
        password, i = _decode_utf8(buf, i)
    return {
        "protocol": proto,
        "level": level,
        "clean_session": bool(flags & 0x02),
        "keepalive": keepalive,
        "client_id": client_id,
        "username": username,
        "password": password,
    }


def decode_subscribe(packet: bytes) -> dict:
    if not packet or packet[0] != SUBSCRIBE:
        raise AssertionError("not a SUBSCRIBE packet")
    remaining, hlen = decode_remaining_length(packet)
    buf = packet[hlen : hlen + remaining]
    packet_id = struct.unpack_from("!H", buf, 0)[0]
    topic, i = _decode_utf8(buf, 2)
    qos = buf[i]
    return {"packet_id": packet_id, "topic": topic, "qos": qos}


def decode_publish(packet: bytes) -> tuple[str, bytes]:
    if not packet or (packet[0] & 0xF0) != PUBLISH:
        raise AssertionError("not a PUBLISH packet")
    remaining, hlen = decode_remaining_length(packet)
    buf = packet[hlen : hlen + remaining]
    topic, i = _decode_utf8(buf, 0)
    return topic, buf[i:]


def encode_connack(code: int) -> bytes:
    return bytes([CONNACK, 0x02, 0x00, code & 0xFF])


def encode_suback(packet_id: int, code: int = 0) -> bytes:
    body = struct.pack("!H", packet_id) + bytes([code & 0xFF])
    return bytes([SUBACK, len(body)]) + body


def _no_network(*_a, **_k):
    raise AssertionError("tests must stay offline: create_connection was called")


class EncodeConnectTests(unittest.TestCase):
    def test_connect_carries_client_id_user_pass(self):
        cid = client_id_from_mac(FALLBACK_MAC)
        err = io.StringIO()
        with redirect_stderr(err):
            pkt = encode_connect(cid, FAKE_USER, FAKE_SECRET)
        fields = decode_connect(pkt)
        self.assertEqual(fields["protocol"], "MQTT")
        self.assertEqual(fields["level"], 4)
        self.assertTrue(fields["clean_session"])
        self.assertEqual(fields["keepalive"], KEEPALIVE_S)
        self.assertEqual(fields["client_id"], cid)
        self.assertTrue(fields["client_id"].startswith("xq_re_"))
        self.assertNotIn(":", fields["client_id"])
        self.assertEqual(fields["username"], FAKE_USER)
        self.assertEqual(fields["password"], FAKE_SECRET)
        self.assertNotIn(FAKE_SECRET, err.getvalue())
        self.assertNotIn(FAKE_USER, err.getvalue())

    def test_client_id_strips_colons_lowercase(self):
        self.assertEqual(
            client_id_from_mac("02:00:00:00:00:0A"), "xq_re_02000000000a"
        )
        self.assertEqual(
            client_id_from_mac(FALLBACK_MAC), "xq_re_02000000000a"
        )


def _inner_payload(body: dict) -> dict:
    payload = body["payload"]
    if isinstance(payload, str):
        payload = json.loads(payload)
    return payload


class PayloadTests(unittest.TestCase):
    def test_quire_response_has_ip_success_not_production_did(self):
        body = quire_response_message(TEST_IDENT)
        self.assertEqual(body["method"], "quire_response")
        self.assertIsInstance(body["payload"], str)
        payload = _inner_payload(body)
        self.assertEqual(payload["ip"], TEST_IP)
        self.assertEqual(payload["return"], "success")
        self.assertEqual(payload["wanmac"], FALLBACK_MAC)
        self.assertEqual(payload["devid"], TEST_DEVID)
        self.assertIn("backhauls", payload)
        self.assertIn("backhauls_qa", payload)
        dumped = json.dumps(body)
        self.assertNotIn(PROD_DID, dumped)
        self.assertNotIn(FAKE_SECRET, dumped)

    def test_description_has_hardware_no_sn_token(self):
        body = description_message(TEST_IDENT)
        self.assertEqual(body["method"], "description")
        self.assertIsInstance(body["payload"], str)
        payload = _inner_payload(body)
        self.assertEqual(payload["ip"], TEST_IP)
        self.assertEqual(payload["hardware"], "RD08")
        self.assertEqual(payload["channel"], "release")
        self.assertEqual(payload["local"], "test")
        self.assertNotEqual(payload["local"], "xiaomihub")
        self.assertEqual(payload["version"], "1.0.81")
        self.assertEqual(payload["bind_status"], 1)
        self.assertEqual(payload["bind_record"], 1)
        self.assertEqual(payload["color"], 100)
        self.assertEqual(payload["backhauls"], 8)
        self.assertEqual(payload["backhauls_qa"], 8)
        self.assertEqual(payload["mesh_version"], 4)
        self.assertEqual(payload["wifiaccess"], 1)
        self.assertEqual(payload["supportWifi"], 1)
        self.assertEqual(len(payload["wifi_md5"]), 31)
        self.assertEqual(len(payload["access_md5"]), 31)
        self.assertEqual(len(payload["backhaul_md5"]), 31)
        self.assertEqual(len(payload["wifictl_md5"]), 32)
        self.assertEqual(len(payload["smart_md5"]), 32)
        self.assertTrue(all(c in "0123456789abcdef" for c in payload["wifi_md5"]))
        self.assertNotIn("sn", payload)
        self.assertNotIn("token", payload)
        self.assertNotIn("locale", payload)
        self.assertNotIn(PROD_DID, json.dumps(body))

    def test_description_includes_sn_without_logging(self):
        err = io.StringIO()
        with redirect_stderr(err):
            body = description_message(TEST_IDENT, sn="UNITTESTSN")
        payload = _inner_payload(body)
        self.assertEqual(payload["sn"], "UNITTESTSN")
        self.assertNotIn("UNITTESTSN", err.getvalue())

    def test_description_includes_spare_did_and_rejects_production_did(self):
        spare = "1990000423"
        err = io.StringIO()
        with redirect_stderr(err):
            body = description_message(TEST_IDENT, did=spare)
            prod_body = description_message(TEST_IDENT, did=PROD_DID)
        payload = _inner_payload(body)
        self.assertEqual(payload["did"], int(spare))
        self.assertNotIn(spare, err.getvalue())
        prod_payload = _inner_payload(prod_body)
        self.assertNotIn("did", prod_payload)
        self.assertNotIn(PROD_DID, json.dumps(prod_body))

    def test_description_bind_record_2_when_bound(self):
        body = description_message(TEST_IDENT, bound=True)
        payload = _inner_payload(body)
        self.assertEqual(payload["bind_record"], 2)
        self.assertEqual(payload["local"], "test")
        unbound = _inner_payload(description_message(TEST_IDENT, bound=False))
        self.assertEqual(unbound["bind_record"], 1)

    def test_load_optional_bound_reads_true_without_logging_sn(self):
        err = io.StringIO()
        with TemporaryDirectory() as td:
            path = Path(td) / "dinfo.json"
            path.write_text(
                json.dumps({"sn": "UNITTESTSN", "bound": True, "did": "x"}),
                encoding="utf-8",
            )
            with redirect_stderr(err):
                self.assertTrue(load_optional_bound(path))
            path.write_text(json.dumps({"bound": False}), encoding="utf-8")
            self.assertFalse(load_optional_bound(path))
            self.assertFalse(load_optional_bound(Path(td) / "missing.json"))
            path.write_text(json.dumps({"bound": 1}), encoding="utf-8")
            self.assertFalse(load_optional_bound(path))
        self.assertNotIn("UNITTESTSN", err.getvalue())
        self.assertNotIn(PROD_DID, err.getvalue())

    def test_load_optional_sn_reads_string_without_logging(self):
        err = io.StringIO()
        with TemporaryDirectory() as td:
            path = Path(td) / "dinfo.json"
            path.write_text(json.dumps({"sn": "UNITTESTSN", "did": "x"}), encoding="utf-8")
            with redirect_stderr(err):
                got = load_optional_sn(path)
            self.assertEqual(got, "UNITTESTSN")
            self.assertEqual(load_optional_sn(Path(td) / "missing.json"), "")
            path.write_text(json.dumps({"sn": 12345}), encoding="utf-8")
            self.assertEqual(load_optional_sn(path), "")
        self.assertNotIn("UNITTESTSN", err.getvalue())

    def test_a_symlinked_dinfo_is_not_followed(self):
        # Path.is_file()/read_text() followed dinfo.json onto any file, so
        # a planted symlink published that file's sn/bound on CAP:8883.
        with TemporaryDirectory() as td:
            target = Path(td) / "outside.json"
            target.write_text(
                json.dumps({"sn": "UNITTESTSN", "bound": True}), encoding="utf-8"
            )
            path = Path(td) / "dinfo.json"
            path.symlink_to(target)
            self.assertEqual(load_optional_sn(path), "")
            self.assertFalse(load_optional_bound(path))
            self.assertTrue(target.is_file())

    def test_a_fifo_dinfo_does_not_block(self):
        with TemporaryDirectory() as td:
            path = Path(td) / "dinfo.json"
            os.mkfifo(path)
            self.assertEqual(load_optional_sn(path), "")
            self.assertFalse(load_optional_bound(path))

    def test_publish_topics_include_cap_ip_and_cap_all(self):
        self.assertIn("CAP/ALL", PUBLISH_TOPICS)
        self.assertEqual(
            publish_topics(cap_host="192.0.2.99"),
            ("CAP/192.0.2.99", "CAP/ALL"),
        )
        self.assertEqual(
            publish_topics(cap_host="192.0.2.99", cap_mac="02:00:00:00:00:0a"),
            ("CAP/192.0.2.99", "CAP/ALL", "CAP/02000000000a"),
        )
        with patch("mesh.mqtt_whc._hub_get", return_value="192.0.2.1"):
            self.assertEqual(publish_topics(), ("CAP/192.0.2.1", "CAP/ALL"))
        with patch("mesh.mqtt_whc._hub_get", return_value=""):
            self.assertEqual(
                publish_topics(), (f"CAP/{DEFAULT_HOST}", "CAP/ALL")
            )

    def test_topo_info_response_has_wired_uplink_and_magic(self):
        with patch.dict(
            os.environ,
            {CAP_LAN_MAC_ENV: TEST_CAP_LAN_MAC, "XH_ETH_SPEED_IFACE": "nonexistent0"},
            clear=False,
        ):
            body = topo_info_response_message(TEST_IDENT, magic=7)
        self.assertIsNotNone(body)
        self.assertEqual(body["method"], "topo_info_response")
        self.assertIsInstance(body["payload"], str)
        payload = _inner_payload(body)
        self.assertEqual(payload["ip"], TEST_IP)
        self.assertEqual(payload["magic"], 7)
        self.assertEqual(set(payload), {"ip", "magic", "topo_info"})
        self.assertIsInstance(payload["topo_info"], str)
        info = json.loads(payload["topo_info"])
        self.assertEqual(set(info), _TOPO_INFO_KEYS)
        lan = FALLBACK_MAC.upper()
        self.assertEqual(info["lan_mac"], lan)
        self.assertEqual(info["link_type"], "wired")
        self.assertEqual(info["uplink_mac"], TEST_CAP_LAN_MAC_UP)
        self.assertEqual(info["snr"], 0)
        self.assertEqual(info["supp_new_topo"], 1)
        self.assertEqual(info["eth_link_rate"], _DEFAULT_ETH_LINK_RATE)
        self.assertEqual(info["ssid_2g"], "V2lyZWxlc3M=")
        self.assertEqual(info["ssid_5g"], "V2lyZWxlc3M=")
        self.assertEqual(info["channel_2g"], CHAN_2G)
        self.assertEqual(info["channel_5g"], CHAN_5G)
        self.assertEqual(info["nss_2g"], 0)
        self.assertEqual(info["nss_5g"], 0)
        self.assertEqual(info["width_2g"], "")
        self.assertEqual(info["width_5g"], "")
        self.assertEqual(info["phymode_2g"], "")
        self.assertEqual(info["phymode_5g"], "")
        self.assertEqual(info["bssid_2g"], lan)
        self.assertEqual(info["bssid_5g"], lan)
        self.assertEqual(info["backhaul_ap_bssid_5g"], lan)
        self.assertEqual(
            info["router_name"],
            base64.b64encode(b"rd08_minet_0206").decode("ascii"),
        )
        dumped = json.dumps(body)
        self.assertNotIn(PROD_DID, dumped)
        self.assertNotIn(FAKE_SECRET, dumped)
        self.assertNotIn("02:00:00:00:02:02", dumped)
        with patch.dict(
            os.environ, {CAP_LAN_MAC_ENV: TEST_CAP_LAN_MAC}, clear=False
        ):
            omitted = topo_info_response_message(TEST_IDENT)
        self.assertNotIn("magic", _inner_payload(omitted))

    def test_topo_info_response_none_without_cap_lan_mac(self):
        with patch.dict(os.environ, clear=False):
            os.environ.pop(CAP_LAN_MAC_ENV, None)
            with patch("mesh.mqtt_whc._hub_get", return_value=""):
                self.assertIsNone(topo_info_response_message(TEST_IDENT, magic=7))
            os.environ[CAP_LAN_MAC_ENV] = "not-a-mac"
            with patch("mesh.mqtt_whc._hub_get", return_value=""):
                self.assertIsNone(topo_info_response_message(TEST_IDENT, magic=7))

    def test_topo_info_response_uses_hub_yaml_lan_mac_when_env_missing(self):
        with patch.dict(os.environ, clear=False):
            os.environ.pop(CAP_LAN_MAC_ENV, None)
            with patch(
                "mesh.mqtt_whc._hub_get", return_value=TEST_CAP_LAN_MAC
            ):
                body = topo_info_response_message(TEST_IDENT, magic=1)
        self.assertIsNotNone(body)
        info = json.loads(_inner_payload(body)["topo_info"])
        self.assertEqual(info["uplink_mac"], TEST_CAP_LAN_MAC_UP)


class CredsAndGateTests(unittest.TestCase):
    def test_missing_creds_gate_open_does_not_open_a_socket(self):
        env = {
            CRED_ENV: ""
            for CRED_ENV in ("XH_MQTT_USER", "XH_MQTT_SECRET")
        }
        with patch.dict(os.environ, env, clear=False):
            with patch("mesh.mqtt_whc.CabHandshakeProfile.load", side_effect=RuntimeError("no")):
                with patch("mesh.mqtt_whc.lanplane.open_gate", return_value=True):
                    with patch("socket.create_connection", side_effect=_no_network) as conn:
                        with patch("mesh.tbus_apinfo.start_apinfo_thread") as apinfo:
                            err = io.StringIO()
                            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                                rc = main([])
        self.assertEqual(rc, 2)
        conn.assert_not_called()
        apinfo.assert_not_called()
        logged = err.getvalue()
        self.assertIn("mqtt_username", logged)
        self.assertIn("mqtt_secret", logged)
        self.assertIn("XH_MQTT_USER", logged)
        self.assertIn("XH_MQTT_SECRET", logged)
        self.assertNotIn(FAKE_SECRET, logged)

    def test_incomplete_env_is_missing_not_mixed(self):
        env = {"XH_MQTT_USER": FAKE_USER, "XH_MQTT_SECRET": ""}
        with patch.dict(os.environ, env, clear=False):
            with patch(
                "mesh.mqtt_whc.CabHandshakeProfile.load",
                return_value=type("P", (), {"mqtt_username": "p", "mqtt_secret": "s"})(),
            ):
                self.assertIsNone(load_creds())

    def test_env_creds_win(self):
        env = {"XH_MQTT_USER": FAKE_USER, "XH_MQTT_SECRET": FAKE_SECRET}
        with patch.dict(os.environ, env, clear=False):
            self.assertEqual(load_creds(), (FAKE_USER, FAKE_SECRET))

    def test_offline_refuses_non_loopback_mqtt(self):
        env = {
            "XH_OFFLINE": "1",
            "XH_MQTT_USER": FAKE_USER,
            "XH_MQTT_SECRET": FAKE_SECRET,
        }
        with patch.dict(os.environ, env, clear=False):
            with patch("mesh.mqtt_whc.lanplane.open_gate", return_value=True):
                with patch("socket.create_connection", side_effect=_no_network) as conn:
                    with patch("mesh.tbus_apinfo.start_apinfo_thread") as apinfo:
                        err = io.StringIO()
                        with redirect_stdout(io.StringIO()), redirect_stderr(err):
                            rc = main([])
        self.assertEqual(rc, 2)
        conn.assert_not_called()
        apinfo.assert_called_once()
        self.assertIn("offline", err.getvalue().lower())
        self.assertNotIn(FAKE_SECRET, err.getvalue())

    def test_mesh_offline_refuses_connect_target(self):
        with patch.dict(os.environ, {"XH_MESH_OFFLINE": "1"}, clear=False):
            with patch("mesh.mqtt_whc.lanplane.open_gate", return_value=True):
                with self.assertRaises(RuntimeError) as ctx:
                    connect_target("192.0.2.1", 12345)
        self.assertIn("offline", str(ctx.exception).lower())
        self.assertIn("non-loopback", str(ctx.exception).lower())

    def test_gate_closed_refuses_non_loopback_mqtt(self):
        env = {"XH_MQTT_USER": FAKE_USER, "XH_MQTT_SECRET": FAKE_SECRET}
        with patch.dict(os.environ, env, clear=False):
            with patch("mesh.mqtt_whc.lanplane.open_gate", return_value=False):
                with patch(
                    "mesh.mqtt_whc.lanplane.why_closed",
                    return_value="lan_plane.cab_meshd_join is false in hub.yaml",
                ):
                    with patch("mesh.mqtt_whc.offline_mode", return_value=False):
                        with patch("socket.create_connection", side_effect=_no_network) as conn:
                            with patch("mesh.tbus_apinfo.start_apinfo_thread") as apinfo:
                                err = io.StringIO()
                                with redirect_stdout(io.StringIO()), redirect_stderr(err):
                                    rc = main([])
        self.assertEqual(rc, 2)
        conn.assert_not_called()
        apinfo.assert_called_once()
        self.assertIn("cab_meshd_join", err.getvalue())
        self.assertNotIn(FAKE_SECRET, err.getvalue())

    def test_loopback_skips_gate_and_offline(self):
        with patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            with patch("mesh.mqtt_whc.lanplane.open_gate", return_value=False):
                host, port = connect_target("127.0.0.1", 12345)
        self.assertEqual((host, port), ("127.0.0.1", 12345))

    def test_default_port_is_8883_not_cab_or_18883(self):
        self.assertEqual(WHC_MQTT_PORT, 8883)
        host, port = connect_target("127.0.0.1")
        self.assertEqual(host, "127.0.0.1")
        self.assertEqual(port, 8883)
        self.assertNotEqual(port, 18883)
        self.assertNotEqual(port, 19553)

    def test_timeout_zero_is_refused(self):
        self.assertGreater(mqtt_timeout(0), 0.0)
        self.assertGreater(mqtt_timeout(None), 0.0)

    def test_reconnect_backoff_is_bounded(self):
        self.assertEqual(mqtt_reconnect_s(5), 5.0)
        self.assertEqual(mqtt_reconnect_s(0), 0.0)
        self.assertEqual(mqtt_reconnect_s(-1), 0.0)
        self.assertEqual(mqtt_reconnect_s(999), 60.0)
        self.assertEqual(mqtt_reconnect_s("nope"), 5.0)

    def test_serve_in_thread_redials_after_session_ends(self):
        stop = threading.Event()
        n = {"open": 0, "run": 0}

        def fake_open(**_k):
            n["open"] += 1
            return MagicMock(), True

        def fake_run(*_a, **_k):
            n["run"] += 1
            if n["run"] >= 2:
                stop.set()
            return 0

        with patch.dict(os.environ, {"XH_MQTT_RECONNECT_S": "0"}, clear=False):
            with patch("mesh.mqtt_whc.open_connection", side_effect=fake_open):
                with patch("mesh.mqtt_whc.run_session", side_effect=fake_run):
                    with patch("mesh.mqtt_whc.load_identity", return_value=TEST_IDENT):
                        err = io.StringIO()
                        with redirect_stderr(err):
                            serve_in_thread(stop, (FAKE_USER, FAKE_SECRET))
        self.assertGreaterEqual(n["run"], 2)
        self.assertGreaterEqual(n["open"], 2)
        self.assertIn("redial", err.getvalue())
        self.assertNotIn(FAKE_SECRET, err.getvalue())

    def test_serve_in_thread_missing_creds_does_not_redial(self):
        stop = threading.Event()
        with patch(
            "mesh.mqtt_whc.open_connection",
            side_effect=MissingCreds(),
        ) as conn:
            err = io.StringIO()
            with redirect_stderr(err):
                serve_in_thread(stop, (FAKE_USER, FAKE_SECRET))
        conn.assert_called_once()
        self.assertFalse(stop.is_set())
        self.assertIn("missing credentials", err.getvalue().lower())
        self.assertNotIn(FAKE_SECRET, err.getvalue())

    def test_open_connection_without_creds_does_not_connect(self):
        with patch("socket.create_connection", side_effect=_no_network) as conn:
            with self.assertRaises(MissingCreds):
                open_connection(creds=None, host="127.0.0.1", port=12345, tls=False)
        conn.assert_not_called()


class SocketpairSessionTests(unittest.TestCase):
    def _pair(self):
        a, b = socket.socketpair()
        a.settimeout(2.0)
        b.settimeout(2.0)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        return a, b

    def _start_session(self, client, stop, *, once: bool, cap_host: str = "192.0.2.1"):
        result: dict = {}

        def run():
            try:
                result["rc"] = run_session(
                    client,
                    (FAKE_USER, FAKE_SECRET),
                    TEST_IDENT,
                    stop,
                    once=once,
                    cap_host=cap_host,
                    sn="",
                    bound=False,
                )
            except Exception as exc:  # noqa: BLE001 — captured for the test
                result["err"] = exc

        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t, result

    def _accept_connect(self, broker, code: int = 0) -> dict:
        pkt = read_packet(broker)
        fields = decode_connect(pkt)
        self.assertEqual(fields["client_id"], client_id_from_mac(FALLBACK_MAC))
        self.assertEqual(fields["username"], FAKE_USER)
        self.assertEqual(fields["password"], FAKE_SECRET)
        broker.sendall(encode_connack(code))
        sub = decode_subscribe(read_packet(broker))
        self.assertEqual(sub["topic"], SUBSCRIBE_TOPIC)
        self.assertEqual(sub["packet_id"], 1)
        broker.sendall(encode_suback(sub["packet_id"]))
        sub_re = decode_subscribe(read_packet(broker))
        self.assertEqual(sub_re["topic"], re_identity_topic(TEST_IDENT))
        self.assertEqual(sub_re["topic"], f"RE/{TEST_IP}")
        self.assertEqual(sub_re["packet_id"], SUBSCRIBE_RE_PACKET_ID)
        self.assertEqual(sub_re["packet_id"], 2)
        broker.sendall(encode_suback(sub_re["packet_id"]))
        return fields

    def _read_json_publish(self, broker):
        topic, payload = decode_publish(read_packet(broker))
        obj = json.loads(payload.decode("utf-8"))
        return topic, obj, _inner_payload(obj)

    def _drain_hello(self, broker, cap_host: str = "192.0.2.1"):
        seen = []
        for _ in range(4):
            topic, obj, inner = self._read_json_publish(broker)
            self.assertIsInstance(obj["payload"], str)
            seen.append((topic, obj["method"]))
            if obj["method"] == "quire_response":
                self.assertEqual(inner["ip"], TEST_IP)
                self.assertEqual(inner["return"], "success")
                self.assertNotIn(PROD_DID, json.dumps(obj))
            elif obj["method"] == "description":
                self.assertEqual(inner["hardware"], "RD08")
                self.assertEqual(inner["ip"], TEST_IP)
                self.assertEqual(inner["local"], "test")
                self.assertNotIn("token", inner)
            else:
                self.fail(f"unexpected method {obj['method']!r}")
        self.assertEqual(
            set(seen),
            {
                (f"CAP/{cap_host}", "quire_response"),
                ("CAP/ALL", "quire_response"),
                (f"CAP/{cap_host}", "description"),
                ("CAP/ALL", "description"),
            },
        )
        return seen

    def test_session_publishes_quire_on_cap_all(self):
        client, broker = self._pair()
        stop = threading.Event()
        t, result = self._start_session(client, stop, once=True)
        self._accept_connect(broker, 0)
        self._drain_hello(broker)
        t.join(2.0)
        self.assertFalse(t.is_alive())
        self.assertNotIn("err", result)
        self.assertEqual(result.get("rc"), 0)

    def test_session_publishes_quire_on_connack_6(self):
        """Xiaomi WHC :8883 sends CONNACK 6 (`20 02 00 06`) after auth_check."""
        client, broker = self._pair()
        stop = threading.Event()
        t, result = self._start_session(client, stop, once=True)
        connack6 = encode_connack(6)
        self.assertEqual(connack6, bytes([0x20, 0x02, 0x00, 0x06]))
        self._accept_connect(broker, 6)
        self._drain_hello(broker)
        t.join(2.0)
        self.assertFalse(t.is_alive())
        self.assertNotIn("err", result)
        self.assertEqual(result.get("rc"), 0)

    def test_whc_quire_on_re_all_republishes_quire_response(self):
        client, broker = self._pair()
        stop = threading.Event()
        cap_host = "192.0.2.1"
        t, result = self._start_session(
            client, stop, once=False, cap_host=cap_host
        )
        self._accept_connect(broker, 0)
        self._drain_hello(broker, cap_host=cap_host)
        body = json.dumps({"method": "whc_quire", "payload": "{}"}).encode("utf-8")
        broker.sendall(encode_publish(SUBSCRIBE_TOPIC, body))
        got = []
        for _ in range(2):
            topic, obj, inner = self._read_json_publish(broker)
            self.assertEqual(obj["method"], "quire_response")
            self.assertIsInstance(obj["payload"], str)
            self.assertEqual(inner["ip"], TEST_IP)
            self.assertEqual(inner["return"], "success")
            got.append(topic)
        self.assertEqual(set(got), {f"CAP/{cap_host}", "CAP/ALL"})
        req = json.dumps({"method": "quire_request", "payload": "{}"}).encode(
            "utf-8"
        )
        broker.sendall(encode_publish(SUBSCRIBE_TOPIC, req))
        got2 = []
        for _ in range(2):
            topic, obj, inner = self._read_json_publish(broker)
            self.assertEqual(obj["method"], "quire_response")
            got2.append(topic)
        self.assertEqual(set(got2), {f"CAP/{cap_host}", "CAP/ALL"})
        stop.set()
        t.join(3.0)
        self.assertFalse(t.is_alive())
        self.assertNotIn("err", result)
        self.assertEqual(result.get("rc"), 0)

    def test_session_subscribes_re_identity_ip(self):
        client, broker = self._pair()
        stop = threading.Event()
        t, result = self._start_session(client, stop, once=True)
        fields = self._accept_connect(broker, 0)
        self.assertEqual(fields["client_id"], client_id_from_mac(FALLBACK_MAC))
        self._drain_hello(broker)
        t.join(2.0)
        self.assertFalse(t.is_alive())
        self.assertNotIn("err", result)
        self.assertEqual(result.get("rc"), 0)

    def test_whc_sync_on_re_ip_is_ignored_without_logging_payload(self):
        client, broker = self._pair()
        stop = threading.Event()
        cap_host = "192.0.2.1"
        t, result = self._start_session(
            client, stop, once=False, cap_host=cap_host
        )
        self._accept_connect(broker, 0)
        self._drain_hello(broker, cap_host=cap_host)
        secret = "not-a-real-wifi-password"
        err = io.StringIO()
        with redirect_stderr(err):
            for method in (
                "whc_sync",
                "access",
                "smartcontroller",
                "wifictl_sync",
            ):
                body = json.dumps(
                    {"method": method, "payload": {"wifi_password": secret}}
                ).encode("utf-8")
                broker.sendall(
                    encode_publish(re_identity_topic(TEST_IDENT), body)
                )
            quire = json.dumps({"method": "whc_quire", "payload": "{}"}).encode(
                "utf-8"
            )
            broker.sendall(encode_publish(SUBSCRIBE_TOPIC, quire))
            got = []
            for _ in range(2):
                topic, obj, inner = self._read_json_publish(broker)
                self.assertEqual(obj["method"], "quire_response")
                self.assertEqual(inner["ip"], TEST_IP)
                got.append(topic)
        self.assertEqual(set(got), {f"CAP/{cap_host}", "CAP/ALL"})
        logged = err.getvalue()
        self.assertNotIn(secret, logged)
        self.assertNotIn("wifi_password", logged)
        self.assertNotIn(FAKE_SECRET, logged)
        stop.set()
        t.join(3.0)
        self.assertFalse(t.is_alive())
        self.assertNotIn("err", result)
        self.assertEqual(result.get("rc"), 0)

    def _assert_topo_pair(self, broker, cap_host, *, magic, uplink):
        got = []
        for _ in range(2):
            topic, obj, inner = self._read_json_publish(broker)
            self.assertEqual(obj["method"], "topo_info_response")
            self.assertIsInstance(obj["payload"], str)
            self.assertEqual(inner["ip"], TEST_IP)
            self.assertEqual(inner["magic"], magic)
            self.assertIsInstance(inner["topo_info"], str)
            info = json.loads(inner["topo_info"])
            self.assertEqual(info["link_type"], "wired")
            self.assertEqual(info["uplink_mac"], uplink)
            got.append(topic)
        self.assertEqual(set(got), {f"CAP/{cap_host}", "CAP/ALL"})

    def test_topo_info_request_on_re_all_publishes_response(self):
        client, broker = self._pair()
        stop = threading.Event()
        cap_host = "192.0.2.1"
        with patch.dict(
            os.environ, {CAP_LAN_MAC_ENV: TEST_CAP_LAN_MAC}, clear=False
        ):
            t, result = self._start_session(
                client, stop, once=False, cap_host=cap_host
            )
            self._accept_connect(broker, 0)
            self._drain_hello(broker, cap_host=cap_host)
            body = json.dumps(
                {"method": "topo_info_request", "payload": '{"magic": 7}'}
            ).encode("utf-8")
            broker.sendall(encode_publish(SUBSCRIBE_TOPIC, body))
            self._assert_topo_pair(
                broker,
                cap_host,
                magic=7,
                uplink=TEST_CAP_LAN_MAC_UP,
            )
            as_obj = json.dumps(
                {"method": "topo_info_request", "payload": {"magic": 7}}
            ).encode("utf-8")
            broker.sendall(
                encode_publish(re_identity_topic(TEST_IDENT), as_obj)
            )
            self._assert_topo_pair(
                broker,
                cap_host,
                magic=7,
                uplink=TEST_CAP_LAN_MAC_UP,
            )
        stop.set()
        t.join(3.0)
        self.assertFalse(t.is_alive())
        self.assertNotIn("err", result)
        self.assertEqual(result.get("rc"), 0)

    def test_topo_info_request_without_cap_lan_mac_does_not_publish(self):
        client, broker = self._pair()
        stop = threading.Event()
        cap_host = "192.0.2.1"
        with patch.dict(os.environ, clear=False):
            os.environ.pop(CAP_LAN_MAC_ENV, None)
            with patch("mesh.mqtt_whc._hub_get", return_value=""):
                t, result = self._start_session(
                    client, stop, once=False, cap_host=cap_host
                )
                self._accept_connect(broker, 0)
                self._drain_hello(broker, cap_host=cap_host)
                err = io.StringIO()
                with redirect_stderr(err):
                    topo = json.dumps(
                        {"method": "topo_info_request", "payload": '{"magic": 7}'}
                    ).encode("utf-8")
                    broker.sendall(encode_publish(SUBSCRIBE_TOPIC, topo))
                    quire = json.dumps(
                        {"method": "whc_quire", "payload": "{}"}
                    ).encode("utf-8")
                    broker.sendall(encode_publish(SUBSCRIBE_TOPIC, quire))
                    got = []
                    for _ in range(2):
                        topic, obj, inner = self._read_json_publish(broker)
                        self.assertEqual(obj["method"], "quire_response")
                        self.assertEqual(inner["ip"], TEST_IP)
                        got.append(topic)
                self.assertEqual(set(got), {f"CAP/{cap_host}", "CAP/ALL"})
                logged = err.getvalue()
                self.assertIn(CAP_LAN_MAC_ENV, logged)
                self.assertNotIn(FAKE_SECRET, logged)
                self.assertNotIn(FAKE_USER, logged)
                self.assertNotIn("wifi_password", logged)
        stop.set()
        t.join(3.0)
        self.assertFalse(t.is_alive())
        self.assertNotIn("err", result)
        self.assertEqual(result.get("rc"), 0)

    def test_connack_nonzero_exits_3_without_password_on_stderr(self):
        client, broker = self._pair()
        err = io.StringIO()

        def broker_reject():
            try:
                read_packet(broker)
                broker.sendall(encode_connack(5))
            except OSError:
                pass

        bt = threading.Thread(target=broker_reject, daemon=True)
        bt.start()
        with patch("mesh.mqtt_whc.load_creds", return_value=(FAKE_USER, FAKE_SECRET)):
            with patch(
                "mesh.mqtt_whc.open_connection",
                return_value=(client, False),
            ):
                with patch("mesh.mqtt_whc.load_identity", return_value=TEST_IDENT):
                    with patch("mesh.mqtt_whc.install_signal_handlers"):
                        with patch("mesh.tbus_apinfo.start_apinfo_thread"):
                            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                                rc = main([])
        self.assertEqual(rc, 3)
        logged = err.getvalue()
        self.assertIn("5", logged)
        self.assertIn("CONNACK", logged)
        self.assertNotIn(FAKE_SECRET, logged)
        self.assertNotIn(FAKE_USER, logged)


class ReadEthSpeedTests(unittest.TestCase):
    def _reset_cache(self):
        import mesh.mqtt_whc as mw

        mw._ETH_SPEED_CACHE = ("", -999.0, "")

    def test_fallback_when_sysfs_missing(self):
        self._reset_cache()
        with TemporaryDirectory() as td:
            with patch("mesh.mqtt_whc._SYSFS_NET_DIR", Path(td)):
                with patch.dict(os.environ, {"XH_ETH_SPEED_IFACE": "nonexistent0"}, clear=False):
                    self.assertEqual(_read_eth_speed(), _DEFAULT_ETH_LINK_RATE)

    def test_reads_real_speed_from_sysfs(self):
        self._reset_cache()
        with TemporaryDirectory() as td:
            iface_dir = Path(td) / "eth0"
            iface_dir.mkdir()
            (iface_dir / "speed").write_text("2500\n", encoding="utf-8")
            with patch("mesh.mqtt_whc._SYSFS_NET_DIR", Path(td)):
                with patch.dict(os.environ, {"XH_ETH_SPEED_IFACE": "eth0"}, clear=False):
                    self.assertEqual(_read_eth_speed(), "2500")

    def test_reads_1g_speed(self):
        self._reset_cache()
        with TemporaryDirectory() as td:
            iface_dir = Path(td) / "eth0"
            iface_dir.mkdir()
            (iface_dir / "speed").write_text("1000\n", encoding="utf-8")
            with patch("mesh.mqtt_whc._SYSFS_NET_DIR", Path(td)):
                with patch.dict(os.environ, {"XH_ETH_SPEED_IFACE": "eth0"}, clear=False):
                    self.assertEqual(_read_eth_speed(), "1000")

    def test_invalid_content_falls_back(self):
        self._reset_cache()
        with TemporaryDirectory() as td:
            iface_dir = Path(td) / "eth0"
            iface_dir.mkdir()
            (iface_dir / "speed").write_text("garbage\n", encoding="utf-8")
            with patch("mesh.mqtt_whc._SYSFS_NET_DIR", Path(td)):
                with patch.dict(os.environ, {"XH_ETH_SPEED_IFACE": "eth0"}, clear=False):
                    self.assertEqual(_read_eth_speed(), _DEFAULT_ETH_LINK_RATE)

    def test_negative_speed_falls_back(self):
        self._reset_cache()
        with TemporaryDirectory() as td:
            iface_dir = Path(td) / "eth0"
            iface_dir.mkdir()
            (iface_dir / "speed").write_text("-1\n", encoding="utf-8")
            with patch("mesh.mqtt_whc._SYSFS_NET_DIR", Path(td)):
                with patch.dict(os.environ, {"XH_ETH_SPEED_IFACE": "eth0"}, clear=False):
                    self.assertEqual(_read_eth_speed(), _DEFAULT_ETH_LINK_RATE)

    def test_sysfs_cache_hit_and_expiry(self):
        self._reset_cache()
        clock = [1000.0]
        with TemporaryDirectory() as td:
            iface_dir = Path(td) / "eth0"
            iface_dir.mkdir()
            speed_file = iface_dir / "speed"
            speed_file.write_text("1000\n", encoding="utf-8")
            with patch("mesh.mqtt_whc._SYSFS_NET_DIR", Path(td)):
                with patch("mesh.mqtt_whc.time.monotonic", side_effect=lambda: clock[0]):
                    with patch.dict(os.environ, {"XH_ETH_SPEED_IFACE": "eth0"}, clear=False):
                        self.assertEqual(_read_eth_speed(), "1000")
                        speed_file.write_text("2500\n", encoding="utf-8")
                        clock[0] += 30.0
                        self.assertEqual(_read_eth_speed(), "1000")  # cache hit
                        clock[0] += 31.0
                        self.assertEqual(_read_eth_speed(), "2500")  # expired & re-read


class HelpTests(unittest.TestCase):
    def test_mqtt_whc_help_exits_0(self):
        err = io.StringIO()
        out = io.StringIO()
        with patch("mesh.tbus_apinfo.start_apinfo_thread") as apinfo:
            with redirect_stdout(out), redirect_stderr(err):
                rc = main(["--help"])
        self.assertEqual(rc, 0)
        self.assertIn("8883", out.getvalue())
        self.assertEqual(err.getvalue(), "")
        apinfo.assert_not_called()


class ApinfoFromMainTests(unittest.TestCase):
    def test_main_starts_apinfo_with_the_session_stop(self):
        captured = {}

        def fake_session(_sock, _creds, _identity, stop, **_kw):
            captured["session_stop"] = stop
            return 0

        def fake_apinfo(stop, **_kw):
            captured["apinfo_stop"] = stop
            return MagicMock()

        err = io.StringIO()
        with patch("mesh.mqtt_whc.load_creds", return_value=(FAKE_USER, FAKE_SECRET)):
            with patch(
                "mesh.mqtt_whc.open_connection",
                return_value=(MagicMock(), False),
            ):
                with patch("mesh.mqtt_whc.load_identity", return_value=TEST_IDENT):
                    with patch("mesh.mqtt_whc.install_signal_handlers"):
                        with patch("mesh.mqtt_whc.run_session", side_effect=fake_session):
                            with patch(
                                "mesh.tbus_apinfo.start_apinfo_thread",
                                side_effect=fake_apinfo,
                            ) as apinfo:
                                with redirect_stdout(io.StringIO()), redirect_stderr(err):
                                    rc = main([])
        self.assertEqual(rc, 0)
        apinfo.assert_called_once()
        self.assertIs(captured["apinfo_stop"], captured["session_stop"])
        self.assertIsInstance(captured["session_stop"], threading.Event)
        self.assertNotIn(FAKE_SECRET, err.getvalue())
        self.assertNotIn(FAKE_USER, err.getvalue())

    def test_load_optional_dinfo_honors_identity_dir(self):
        with TemporaryDirectory() as td:
            (Path(td) / "dinfo.json").write_text(
                json.dumps({"sn": "50422/TESTSN01", "bound": True, "did": "200000099"}),
                encoding="utf-8",
            )
            with patch.dict(os.environ, {"IDENTITY_DIR": td}, clear=False):
                self.assertEqual(load_optional_dinfo(), ("50422/TESTSN01", True, "200000099"))


def _encode_qos1_publish(topic: str, packet_id: int, payload: bytes) -> bytes:
    topic_b = topic.encode("utf-8")
    body = struct.pack("!H", len(topic_b)) + topic_b + struct.pack("!H", packet_id) + payload
    return bytes([PUBLISH | 0x02, len(body)]) + body


class Lane4HardeningTests(unittest.TestCase):
    def _pair(self):
        a, b = socket.socketpair()
        a.settimeout(2.0)
        b.settimeout(2.0)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        return a, b

    def _handshake_broker(self, broker, suback_code: int = 0) -> None:
        read_packet(broker)
        broker.sendall(encode_connack(0))
        sub1 = decode_subscribe(read_packet(broker))
        broker.sendall(encode_suback(sub1["packet_id"], suback_code))
        if suback_code < 0x80:
            sub2 = decode_subscribe(read_packet(broker))
            broker.sendall(encode_suback(sub2["packet_id"], suback_code))

    def test_suback_failure_code_raises(self):
        with self.assertRaisesRegex(RuntimeError, "SUBACK failure"):
            parse_suback(encode_suback(1, 0x80))
        with self.assertRaisesRegex(RuntimeError, "SUBACK failure"):
            parse_suback(encode_suback(2, 0x83))
        self.assertEqual(parse_suback(encode_suback(1, 0x00)), 1)
        self.assertEqual(parse_suback(encode_suback(2, 0x01)), 2)

    def test_session_rejects_suback_0x80_and_closes(self):
        client, broker = self._pair()
        stop = threading.Event()
        bt = threading.Thread(target=self._handshake_broker, args=(broker, 0x80), daemon=True)
        bt.start()
        with self.assertRaisesRegex(RuntimeError, "SUBACK failure"):
            run_session(
                client,
                (FAKE_USER, FAKE_SECRET),
                TEST_IDENT,
                stop,
                once=False,
                cap_host="192.0.2.1",
                sn="",
                bound=False,
            )
        bt.join(2.0)

    def test_partial_tcp_packet_returns_to_select_without_timeout(self):
        client, broker = self._pair()
        stop = threading.Event()
        result: dict = {}

        def run():
            try:
                result["rc"] = run_session(
                    client,
                    (FAKE_USER, FAKE_SECRET),
                    TEST_IDENT,
                    stop,
                    once=False,
                    cap_host="192.0.2.1",
                    sn="",
                    bound=False,
                )
            except Exception as exc:
                result["err"] = exc

        with patch("mesh.mqtt_whc.POLL_S", 0.1):
            t = threading.Thread(target=run, daemon=True)
            t.start()
            self._handshake_broker(broker)
            for _ in range(4):
                read_packet(broker)
            quire = encode_publish(
                SUBSCRIBE_TOPIC,
                json.dumps({"method": "whc_quire", "payload": "{}"}).encode("utf-8"),
            )
            # Send only the first 5 bytes so an incomplete packet sits in rbuf longer than POLL_S.
            broker.sendall(quire[:5])
            time.sleep(0.2)
            broker.sendall(quire[5:])
            replies = []
            for _ in range(2):
                pkt = read_packet(broker)
                replies.append(decode_publish(pkt))
            self.assertEqual(len(replies), 2)
            stop.set()
            t.join(2.0)
        self.assertFalse(t.is_alive())
        self.assertNotIn("err", result)
        self.assertEqual(result.get("rc"), 0)

    def test_ping_interval_is_45s_and_sends_pingreq_and_puback_for_qos1(self):
        self.assertEqual(PING_INTERVAL_S, 45.0)
        self.assertEqual(KEEPALIVE_S, 60)
        client, broker = self._pair()
        stop = threading.Event()
        result: dict = {}

        def run():
            try:
                result["rc"] = run_session(
                    client,
                    (FAKE_USER, FAKE_SECRET),
                    TEST_IDENT,
                    stop,
                    once=False,
                    cap_host="192.0.2.1",
                    sn="",
                    bound=False,
                )
            except Exception as exc:
                result["err"] = exc

        with patch("mesh.mqtt_whc.PING_INTERVAL_S", 0.08):
            with patch("mesh.mqtt_whc.DESCRIPTION_INTERVAL_S", 60.0):
                t = threading.Thread(target=run, daemon=True)
                t.start()
                self._handshake_broker(broker)
                for _ in range(4):
                    read_packet(broker)
                # Send QoS-1 PUBLISH and check PUBACK before any reply is processed.
                qos1_pkt = _encode_qos1_publish(
                    re_identity_topic(TEST_IDENT),
                    0x1234,
                    json.dumps({"method": "whc_sync", "payload": {}}).encode("utf-8"),
                )
                broker.sendall(qos1_pkt)
                puback = read_packet(broker)
                self.assertEqual(puback, bytes([PUBACK, 0x02, 0x12, 0x34]))
                ping = read_packet(broker)
                self.assertEqual(ping, bytes([PINGREQ, 0x00]))
                broker.sendall(bytes([PINGRESP, 0x00]))
                stop.set()
                t.join(2.0)
        self.assertFalse(t.is_alive())
        self.assertNotIn("err", result)
        self.assertEqual(result.get("rc"), 0)

    def test_selector_register_and_unregister_catch_value_error(self):
        client, broker = self._pair()
        stop = threading.Event()
        result: dict = {}

        class ValueErrorSelector(selectors.DefaultSelector):
            def __init__(self):
                super().__init__()
                self.calls = 0

            def register(self, fileobj, events, data=None):
                self.calls += 1
                if self.calls == 1:
                    raise ValueError("Invalid file descriptor: -1")
                return super().register(fileobj, events, data)

        def run():
            try:
                result["rc"] = run_session(
                    client,
                    (FAKE_USER, FAKE_SECRET),
                    TEST_IDENT,
                    stop,
                    once=False,
                    cap_host="192.0.2.1",
                    sn="",
                    bound=False,
                )
            except Exception as exc:
                result["err"] = exc

        with patch("mesh.mqtt_whc.POLL_S", 0.05):
            with patch("mesh.mqtt_whc.selectors.DefaultSelector", ValueErrorSelector):
                t = threading.Thread(target=run, daemon=True)
                t.start()
                self._handshake_broker(broker)
                for _ in range(4):
                    read_packet(broker)
                stop.set()
                t.join(2.0)
        self.assertFalse(t.is_alive())
        self.assertNotIn("err", result)
        self.assertEqual(result.get("rc"), 0)

        # Also test unregister raising ValueError on teardown.
        client2, broker2 = self._pair()
        stop2 = threading.Event()
        result2: dict = {}

        class UnregisterValueErrorSelector(selectors.DefaultSelector):
            def unregister(self, fileobj):
                raise ValueError("Invalid file descriptor: -1")

        def run2():
            try:
                result2["rc"] = run_session(
                    client2,
                    (FAKE_USER, FAKE_SECRET),
                    TEST_IDENT,
                    stop2,
                    once=False,
                    cap_host="192.0.2.1",
                    sn="",
                    bound=False,
                )
            except Exception as exc:
                result2["err"] = exc

        with patch("mesh.mqtt_whc.POLL_S", 0.05):
            with patch("mesh.mqtt_whc.selectors.DefaultSelector", UnregisterValueErrorSelector):
                t2 = threading.Thread(target=run2, daemon=True)
                t2.start()
                self._handshake_broker(broker2)
                for _ in range(4):
                    read_packet(broker2)
                stop2.set()
                t2.join(2.0)
        self.assertFalse(t2.is_alive())
        self.assertNotIn("err", result2)
        self.assertEqual(result2.get("rc"), 0)

    def test_run_session_wakes_immediately_without_tls_wake_and_skips_ignored_inner_json(self):
        from mesh.mqtt_whc import _parse_incoming_method_magic
        from net import wake_loop

        # _parse_incoming_method_magic skips invalid/deep inner payload on ignored methods
        payload = json.dumps({"method": "whc_sync", "payload": "{not-valid-json"}).encode("utf-8")
        self.assertEqual(_parse_incoming_method_magic(payload), ("whc_sync", None))

        client, broker = self._pair()
        stop = wake_loop.WakeableEvent()
        result: dict = {}

        def run():
            try:
                result["rc"] = run_session(
                    client,
                    (FAKE_USER, FAKE_SECRET),
                    TEST_IDENT,
                    stop,
                    once=False,
                    cap_host="192.0.2.1",
                    sn="",
                    bound=False,
                )
            except Exception as exc:
                result["err"] = exc

        with patch("mesh.mqtt_whc.POLL_S", 5.0):
            t = threading.Thread(target=run, daemon=True)
            t.start()
            self._handshake_broker(broker)
            for _ in range(4):
                read_packet(broker)
            t0 = time.monotonic()
            stop.set()
            t.join(1.5)
            elapsed = time.monotonic() - t0
        self.assertFalse(t.is_alive())
        self.assertNotIn("err", result)
        self.assertEqual(result.get("rc"), 0)
        self.assertLess(elapsed, 0.5)


class MqttAuditHardeningTests(unittest.TestCase):
    def test_tls_defaults_to_cert_required_and_check_hostname(self):
        from mesh.mqtt_whc import mqtt_tls_context

        with patch.dict(os.environ, {"XH_MQTT_TLS_INSECURE": "", "XH_MQTT_CA_FILE": ""}, clear=False):
            ctx = mqtt_tls_context()
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def test_tls_insecure_requires_opt_in_and_warns(self):
        from mesh.mqtt_whc import mqtt_tls_context

        err = io.StringIO()
        with redirect_stderr(err):
            ctx = mqtt_tls_context(insecure=True)
        self.assertEqual(ctx.verify_mode, ssl.CERT_NONE)
        self.assertFalse(ctx.check_hostname)
        self.assertIn("WARNING", err.getvalue())
        self.assertIn("DISABLED", err.getvalue())

    def test_tls_missing_ca_file_raises(self):
        from mesh.mqtt_whc import mqtt_tls_context

        with self.assertRaisesRegex(RuntimeError, "CA file not found"):
            mqtt_tls_context(ca_file="/nonexistent/ca-bundle.pem")

    def test_ipv6_connect_url_and_topic_host_formatting(self):
        from mesh.mqtt_whc import format_connect_host, format_topic_host, format_url_host

        for raw in ("[fd00::1]", "fd00::1", "fd00:0000::1"):
            with self.subTest(raw=raw):
                self.assertEqual(format_connect_host(raw), "fd00::1")
                self.assertEqual(format_url_host(raw), "[fd00::1]")
                self.assertEqual(format_topic_host(raw), "fd00::1")
                self.assertEqual(publish_topics(cap_host=raw)[0], "CAP/fd00::1")

        ident_v6 = NetapiIdentity(
            wanmac=FALLBACK_MAC, ip="[fd00:0::2]", devid=TEST_DEVID, locale="test"
        )
        self.assertEqual(re_identity_topic(ident_v6), "RE/fd00::2")

    def test_absent_mac_generates_unique_client_ids(self):
        ids = {client_id_from_mac("") for _ in range(5)}
        self.assertEqual(len(ids), 5)
        for cid in ids:
            self.assertTrue(cid.startswith("xq_re_rnd_"))
            self.assertNotEqual(cid, "xq_re_02000000000a")

    def test_stop_aborts_blocking_handshake_read(self):
        from net import wake_loop

        client, broker = socket.socketpair()
        self.addCleanup(client.close)
        self.addCleanup(broker.close)
        stop = wake_loop.WakeableEvent()
        result: dict = {}

        def run():
            try:
                result["rc"] = run_session(
                    client, (FAKE_USER, FAKE_SECRET), TEST_IDENT, stop, cap_host="192.0.2.1", sn=""
                )
            except BaseException as exc:
                result["err"] = exc

        t = threading.Thread(target=run, daemon=True)
        t.start()
        # Wait until CONNECT arrives, then never reply CONNACK and trigger stop.
        read_packet(broker)
        t0 = time.monotonic()
        stop.set()
        t.join(1.5)
        elapsed = time.monotonic() - t0
        self.assertFalse(t.is_alive())
        self.assertLess(elapsed, 0.5)
        self.assertEqual(result.get("rc"), 0)

    def test_open_connection_bounds_hung_dns_without_dialling(self):
        unblock = threading.Event()
        self.addCleanup(unblock.set)

        def hung_lookup(*_a, **_k):
            unblock.wait(5.0)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.7", 8883))]

        t0 = time.monotonic()
        with patch("mesh.mqtt_whc.lanplane.open_gate", return_value=True):
            with patch("mesh.mqtt_whc.offline_mode", return_value=False):
                with patch("mesh.backends.xiaomi_cab.socket.getaddrinfo", side_effect=hung_lookup):
                    with patch("mesh.mqtt_whc.socket.create_connection", side_effect=_no_network) as conn:
                        with self.assertRaises(TimeoutError):
                            open_connection(
                                creds=(FAKE_USER, FAKE_SECRET),
                                host="slow.invalid",
                                port=8883,
                                timeout=0.15,
                            )
        self.assertLess(time.monotonic() - t0, 1.0)
        conn.assert_not_called()


if __name__ == "__main__":
    unittest.main()
