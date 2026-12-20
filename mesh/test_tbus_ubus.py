"""Offline tests for ubus-over-TCP netapi (tbus on tcp/784).

Captured CAP↔RP03 frames are fixtures. Live sockets bind 127.0.0.1
ephemeral or use socketpair; nothing dials 192.168.1.202.
"""
from __future__ import annotations

import io
import json
import os
import socket
import struct
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from mesh.backends.tbus_ubus import (
    BLOBMSG_TYPE_STRING,
    MAX_BLOB,
    MSG_DATA,
    MSG_HELLO,
    MSG_INVOKE,
    MSG_LOOKUP,
    MSG_STATUS,
    NETAPI_METHOD_INIT,
    NETAPI_PATH,
    UBUS_ATTR_DATA,
    UBUS_STATUS_NOT_FOUND,
    UBUS_STATUS_OK,
    _blobmsg_name_hdr,
    c_string,
    decode_msg,
    encode_hello,
    encode_invoke_data,
    encode_invoke_data_blob,
    encode_invoke_request,
    encode_lookup_reply,
    encode_lookup_reply_blob,
    encode_lookup_request,
    encode_msg_with_blob,
    encode_status,
    encode_status_blob,
    iter_blob_attrs,
    read_message,
    signature_methods,
    split_blobmsg_name,
)
from mesh.tbus_netapi import (
    FALLBACK_MAC,
    TEST_DEVID,
    TEST_IP,
    NetapiIdentity,
    NetapiServer,
    devid_from_mac,
    is_whc_quire,
    listen_target,
    load_identity,
)

# Must not appear in frames or identity JSON this server emits.
PROD_DID = "100000001"

# Captured 2026-08-27 CAP ↔ RP03:784. Object id 4a407d5b is a fixture.
HELLO = bytes.fromhex("00 00 00 00 7e 3e 2d e2 00 00 00 04")
LOOKUP_REQ = bytes.fromhex(
    "00 04 01 00 00 00 00 00 00 00 00 10 02 00 00 0b 6e 65 74 61 70 69 00 00"
)
# Brief dump omitted the INT32 value; length fields already include it.
LOOKUP_DATA = bytes.fromhex(
    "00 02 01 00 00 00 00 00 00 00 00 40"
    "02 00 00 0b 6e 65 74 61 70 69 00 00"
    "03 00 00 08 4a 40 7d 5b"
    "05 00 00 08 cd ed 3a fa"
    "06 00 00 20 82 00 00 1c 00 04 69 6e 69 74 00 00"
    "85 00 00 10 00 04 64 61 74 61 00 00 00 00 00 03"
)
STATUS_OK = bytes.fromhex("00 01 01 00 00 00 00 00 00 00 00 0c 01 00 00 08 00 00 00 00")
INVOKE_HI = bytes.fromhex(
    "00 05 02 00 5b 7d 40 4a 00 00 00 2c"
    "03 00 00 08 4a 40 7d 5b"
    "04 00 00 09 69 6e 69 74 00 00 00 00"
    "07 00 00 14 83 00 00 0f 00 04 64 61 74 61 00 00 68 69 00 00"
)
# Live RP03 INVOKE DATA (empty result) + STATUS. peer is obj_id, empty ATTR_DATA.
INVOKE_EMPTY_DATA = bytes.fromhex(
    "00 02 02 00 5b 7d 40 4a 00 00 00 10 03 00 00 08 4a 40 7d 5b 07 00 00 04"
)
INVOKE_EMPTY_STATUS = bytes.fromhex(
    "00 01 02 00 5b 7d 40 4a 00 00 00 14"
    "01 00 00 08 00 00 00 00"
    "03 00 00 08 4a 40 7d 5b"
)
OBJ_ID = 0x4A407D5B
OBJTYPE = 0xCDED3AFA
HELLO_PEER = 0xE22D3E7E

TEST_IDENT = NetapiIdentity(
    wanmac=FALLBACK_MAC,
    ip=TEST_IP,
    devid=TEST_DEVID,
    locale="test",
)


class DecodeCapturedTests(unittest.TestCase):
    def test_hello(self):
        msg = decode_msg(HELLO)
        self.assertEqual(msg.version, 0)
        self.assertEqual(msg.type, MSG_HELLO)
        self.assertEqual(msg.seq, 0)
        self.assertEqual(msg.peer, HELLO_PEER)
        self.assertEqual(msg.attrs, ())
        self.assertEqual(encode_hello(HELLO_PEER), HELLO)

    def test_lookup_request(self):
        msg = decode_msg(LOOKUP_REQ)
        self.assertEqual(msg.type, MSG_LOOKUP)
        self.assertEqual(msg.seq, 1)
        self.assertEqual(msg.path(), NETAPI_PATH)
        self.assertEqual(encode_lookup_request(NETAPI_PATH, seq=1), LOOKUP_REQ)

    def test_lookup_data(self):
        msg = decode_msg(LOOKUP_DATA)
        self.assertEqual(msg.type, MSG_DATA)
        self.assertEqual(msg.seq, 1)
        self.assertEqual(msg.path(), NETAPI_PATH)
        self.assertEqual(msg.obj_id(), OBJ_ID)
        self.assertEqual(msg.methods(), [NETAPI_METHOD_INIT])

    def test_lookup_data_roundtrip_encode(self):
        encoded = encode_lookup_reply(
            seq=1,
            path=NETAPI_PATH,
            obj_id=OBJ_ID,
            methods={NETAPI_METHOD_INIT: {"data": BLOBMSG_TYPE_STRING}},
            objtype=OBJTYPE,
        )
        self.assertEqual(encoded, LOOKUP_DATA)
        again = decode_msg(encoded)
        self.assertEqual(again.path(), NETAPI_PATH)
        self.assertEqual(again.methods(), [NETAPI_METHOD_INIT])

    def test_signature_names_init_without_the_int32_value(self):
        # Named table is enough; a truncated INT32 child must not hide "init".
        sig = bytes.fromhex(
            "82 00 00 1c 00 04 69 6e 69 74 00 00"
            "85 00 00 10 00 04 64 61 74 61 00 00"
        )
        self.assertEqual(signature_methods(sig), [NETAPI_METHOD_INIT])

    def test_status_ok(self):
        msg = decode_msg(STATUS_OK)
        self.assertEqual(msg.type, MSG_STATUS)
        self.assertEqual(msg.seq, 1)
        self.assertEqual(msg.status(), UBUS_STATUS_OK)
        self.assertEqual(encode_status(1), STATUS_OK)

    def test_invoke_data_hi(self):
        msg = decode_msg(INVOKE_HI)
        self.assertEqual(msg.type, MSG_INVOKE)
        self.assertEqual(msg.seq, 2)
        self.assertEqual(msg.peer, OBJ_ID)
        self.assertEqual(msg.obj_id(), OBJ_ID)
        self.assertEqual(msg.method(), NETAPI_METHOD_INIT)
        self.assertEqual(msg.invoke_data(), "hi")
        self.assertEqual(
            encode_invoke_request(OBJ_ID, NETAPI_METHOD_INIT, "hi", seq=2),
            INVOKE_HI,
        )

    def test_invoke_empty_data_peer_is_obj_id(self):
        encoded = encode_invoke_data(seq=2, obj_id=OBJ_ID, fields=None)
        self.assertEqual(encoded, INVOKE_EMPTY_DATA)
        self.assertIn(bytes.fromhex("07 00 00 04"), encoded)
        msg = decode_msg(encoded)
        self.assertEqual(msg.type, MSG_DATA)
        self.assertEqual(msg.seq, 2)
        self.assertEqual(msg.peer, OBJ_ID)
        self.assertEqual(msg.obj_id(), OBJ_ID)
        self.assertEqual(msg.attr(UBUS_ATTR_DATA), b"")
        self.assertEqual(msg.data_table(), {})

    def test_invoke_empty_status_peer_is_obj_id(self):
        encoded = encode_status(
            seq=2, status=UBUS_STATUS_OK, obj_id=OBJ_ID, peer=OBJ_ID
        )
        self.assertEqual(encoded, INVOKE_EMPTY_STATUS)
        msg = decode_msg(encoded)
        self.assertEqual(msg.type, MSG_STATUS)
        self.assertEqual(msg.seq, 2)
        self.assertEqual(msg.peer, OBJ_ID)
        self.assertEqual(msg.status(), UBUS_STATUS_OK)
        self.assertEqual(msg.obj_id(), OBJ_ID)


class BlobmsgNamePadTests(unittest.TestCase):
    def test_four_char_names_still_pad_to_eight(self):
        self.assertEqual(len(_blobmsg_name_hdr("data")), 8)
        self.assertEqual(len(_blobmsg_name_hdr("init")), 8)

    def test_wanmac_name_header_is_12_and_value_roundtrips(self):
        self.assertEqual(len(_blobmsg_name_hdr("wanmac")), 12)
        mac = "02:00:00:00:02:06"
        encoded = encode_invoke_data(seq=2, obj_id=OBJ_ID, fields={"wanmac": mac})
        msg = decode_msg(encoded)
        self.assertEqual(msg.data_table()["wanmac"], mac)
        raw = msg.attr(UBUS_ATTR_DATA)
        attrs = list(iter_blob_attrs(raw))
        self.assertEqual(len(attrs), 1)
        name, rest = split_blobmsg_name(attrs[0][1])
        self.assertEqual(name, "wanmac")
        self.assertEqual(c_string(rest), mac)

    def test_six_and_seven_char_names_roundtrip_full_strings(self):
        fields = {
            "wanmac": "02:00:00:00:02:06",
            "locale": "default",
            "return": "success",
            "ip": "192.168.1.206",
            "initted": "1",
        }
        encoded = encode_invoke_data(seq=2, obj_id=OBJ_ID, fields=fields)
        table = decode_msg(encoded).data_table()
        self.assertEqual(table["wanmac"], fields["wanmac"])
        self.assertEqual(table["locale"], "default")
        self.assertEqual(table["return"], "success")
        self.assertEqual(table["ip"], "192.168.1.206")
        self.assertEqual(table["initted"], "1")
        self.assertNotEqual(table["wanmac"], ":00:00:00:02:06")
        self.assertNotEqual(table["locale"], "fault")
        self.assertNotEqual(table["return"], "ccess")
        self.assertNotEqual(table["ip"], "2.168.1.206")
        self.assertNotEqual(table.get("initted"), "")


class QuireDetectTests(unittest.TestCase):
    def test_json_method(self):
        self.assertTrue(is_whc_quire('{"method":"whc_quire"}'))
        self.assertTrue(
            is_whc_quire('{"method": "whc_quire", "payload": {"cap_devid": ""}}')
        )
        self.assertFalse(is_whc_quire("hi"))
        self.assertFalse(is_whc_quire(""))
        self.assertFalse(is_whc_quire('{"method":"other"}'))

    def test_does_not_need_the_payload_object(self):
        self.assertTrue(is_whc_quire('{"method":"whc_quire","payload":{}}'))


class IdentityTests(unittest.TestCase):
    def test_quire_table_fields(self):
        table = TEST_IDENT.quire_table()
        self.assertEqual(table["ip"], TEST_IP)
        self.assertEqual(table["return"], "success")
        self.assertEqual(table["wanmac"], FALLBACK_MAC)
        self.assertEqual(table["devid"], TEST_DEVID)
        self.assertEqual(table["initted"], "1")
        self.assertEqual(table["backhauls"], "8")
        self.assertEqual(table["locale"], "test")
        self.assertNotIn(PROD_DID, json.dumps(table))

    def test_devid_from_mac_is_not_production_did(self):
        devid = devid_from_mac(FALLBACK_MAC)
        self.assertNotIn(PROD_DID, devid)
        self.assertEqual(devid, devid_from_mac(FALLBACK_MAC))

    def test_load_identity_prefers_xh_cab_mac(self):
        env = {
            "XH_CAB_MAC": FALLBACK_MAC,
            "XH_MESH_LOCALE": "test",
        }
        with patch.dict(os.environ, env, clear=False):
            with patch(
                "mesh.tbus_netapi.CabHandshakeProfile.load",
                side_effect=RuntimeError("no profile"),
            ):
                with patch("mesh.tbus_netapi._local_ip", return_value=TEST_IP):
                    ident = load_identity()
        self.assertEqual(ident.wanmac, FALLBACK_MAC)
        self.assertEqual(ident.ip, TEST_IP)
        self.assertNotIn(PROD_DID, ident.devid)
        frame = encode_invoke_data(1, 1, ident.quire_table())
        self.assertNotIn(PROD_DID.encode("ascii"), frame)


class ListenGateTests(unittest.TestCase):
    def test_default_is_loopback_784(self):
        env = {"XH_TBUS_BIND": "", "XH_TBUS_PORT": ""}
        with patch.dict(os.environ, env, clear=False):
            host, port = listen_target()
        self.assertEqual(host, "127.0.0.1")
        self.assertEqual(port, 784)

    def test_gate_closed_refuses_wildcard_and_does_not_listen(self):
        with patch("mesh.tbus_netapi.lanplane.open_gate", return_value=False):
            with patch(
                "mesh.tbus_netapi.lanplane.why_closed",
                return_value="lan_plane.cab_meshd_join is false in hub.yaml",
            ):
                with patch.object(socket.socket, "bind") as bound:
                    with patch.object(socket.socket, "listen") as listened:
                        with self.assertRaises(RuntimeError) as ctx:
                            listen_target("0.0.0.0", 784)
                        with self.assertRaises(RuntimeError):
                            NetapiServer(bind="0.0.0.0", port=784, identity=TEST_IDENT)
        self.assertIn("cab_meshd_join", str(ctx.exception))
        self.assertIn("refusing non-loopback", str(ctx.exception))
        bound.assert_not_called()
        listened.assert_not_called()

    def test_offline_refuses_non_loopback(self):
        with patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            with patch("mesh.tbus_netapi.lanplane.open_gate", return_value=True):
                with patch.object(socket.socket, "bind") as bound:
                    with self.assertRaises(RuntimeError) as ctx:
                        listen_target("192.0.2.1", 784)
                    with self.assertRaises(RuntimeError):
                        NetapiServer(
                            bind="192.0.2.1", port=784, identity=TEST_IDENT
                        )
        self.assertIn("offline", str(ctx.exception).lower())
        bound.assert_not_called()

    def test_mesh_offline_refuses_wildcard(self):
        with patch.dict(os.environ, {"XH_MESH_OFFLINE": "1"}, clear=False):
            with patch("mesh.tbus_netapi.lanplane.open_gate", return_value=True):
                with self.assertRaises(RuntimeError) as ctx:
                    listen_target("0.0.0.0", 784)
        self.assertIn("offline", str(ctx.exception).lower())

    def test_offline_still_allows_loopback(self):
        with patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            host, port = listen_target("127.0.0.1", 784)
        self.assertEqual((host, port), ("127.0.0.1", 784))

    def test_env_port_zero_is_refused(self):
        with patch.dict(os.environ, {"XH_TBUS_PORT": "0"}, clear=False):
            with self.assertRaises(RuntimeError):
                listen_target("127.0.0.1", None)

    def test_ephemeral_int_zero_on_loopback(self):
        host, port = listen_target("127.0.0.1", 0)
        self.assertEqual((host, port), ("127.0.0.1", 0))

    def test_production_cap_is_refused_even_with_the_gate_open(self):
        """XH_TBUS_BIND=192.168.1.202 would put :784 on 主."""
        with patch("mesh.tbus_netapi.lanplane.open_gate", return_value=True):
            with patch.object(socket.socket, "bind") as bound:
                with self.assertRaises(RuntimeError) as ctx:
                    listen_target("192.168.1.202", 784)
                with self.assertRaises(RuntimeError):
                    NetapiServer(
                        bind="192.168.1.202", port=784, identity=TEST_IDENT
                    )
        self.assertIn("production CAP", str(ctx.exception))
        bound.assert_not_called()


class LiveNetapiTests(unittest.TestCase):
    def setUp(self):
        self.srv = NetapiServer(
            bind="127.0.0.1",
            port=0,
            identity=TEST_IDENT,
            timeout=1.0,
            obj_id=OBJ_ID,
        )
        self.assertEqual(self.srv.bind_host, "127.0.0.1")
        self.assertGreater(self.srv.port, 0)
        t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(self.srv.close)

    def _connect(self):
        sock = socket.create_connection(("127.0.0.1", self.srv.port), 1.0)
        sock.settimeout(1.0)
        self.addCleanup(sock.close)
        hello = read_message(sock)
        self.assertEqual(hello.type, MSG_HELLO)
        return sock

    def test_lookup_netapi_then_whc_quire_table(self):
        sock = self._connect()
        sock.sendall(encode_lookup_request())
        data = read_message(sock)
        status = read_message(sock)
        self.assertEqual(data.type, MSG_DATA)
        self.assertEqual(data.path(), NETAPI_PATH)
        self.assertEqual(data.methods(), [NETAPI_METHOD_INIT])
        self.assertEqual(data.obj_id(), OBJ_ID)
        self.assertEqual(status.type, MSG_STATUS)
        self.assertEqual(status.status(), UBUS_STATUS_OK)

        sock.sendall(
            encode_invoke_request(
                data.obj_id(),
                NETAPI_METHOD_INIT,
                '{"method":"whc_quire"}',
                seq=2,
            )
        )
        reply = read_message(sock)
        done = read_message(sock)
        table = reply.data_table()
        self.assertEqual(reply.type, MSG_DATA)
        self.assertEqual(reply.peer, OBJ_ID)
        self.assertEqual(table["ip"], TEST_IP)
        self.assertEqual(table["return"], "success")
        self.assertEqual(table["wanmac"], FALLBACK_MAC)
        self.assertEqual(table["devid"], TEST_DEVID)
        self.assertEqual(table["locale"], "test")
        self.assertEqual(table["initted"], "1")
        self.assertNotIn(PROD_DID, json.dumps(table))
        self.assertEqual(done.type, MSG_STATUS)
        self.assertEqual(done.peer, OBJ_ID)
        self.assertEqual(done.status(), UBUS_STATUS_OK)
        self.assertEqual(done.obj_id(), OBJ_ID)

    def test_invoke_other_data_is_empty_success(self):
        sock = self._connect()
        sock.sendall(encode_lookup_request())
        data = read_message(sock)
        read_message(sock)
        sock.sendall(
            encode_invoke_request(data.obj_id(), NETAPI_METHOD_INIT, "hi", seq=2)
        )
        reply = read_message(sock)
        done = read_message(sock)
        self.assertEqual(reply.type, MSG_DATA)
        self.assertEqual(reply.data_table(), {})
        self.assertEqual(reply.obj_id(), OBJ_ID)
        self.assertEqual(reply.peer, OBJ_ID)
        self.assertEqual(reply.attr(UBUS_ATTR_DATA), b"")
        self.assertEqual(done.status(), UBUS_STATUS_OK)
        self.assertEqual(done.peer, OBJ_ID)

    def test_invoke_empty_data_does_not_crash(self):
        sock = self._connect()
        sock.sendall(encode_lookup_request())
        data = read_message(sock)
        read_message(sock)
        sock.sendall(
            encode_invoke_request(data.obj_id(), NETAPI_METHOD_INIT, "", seq=2)
        )
        reply = read_message(sock)
        done = read_message(sock)
        self.assertEqual(reply.type, MSG_DATA)
        self.assertEqual(reply.data_table(), {})
        self.assertEqual(done.status(), UBUS_STATUS_OK)

    def test_whc_quire_payload_is_not_logged(self):
        sock = self._connect()
        sock.sendall(encode_lookup_request())
        data = read_message(sock)
        read_message(sock)
        secret = '{"method":"whc_quire","payload":{"webpasswd":"not-a-real-secret"}}'
        err = io.StringIO()
        with redirect_stderr(err):
            sock.sendall(
                encode_invoke_request(
                    data.obj_id(), NETAPI_METHOD_INIT, secret, seq=2
                )
            )
            reply = read_message(sock)
            read_message(sock)
        self.assertEqual(reply.data_table()["return"], "success")
        logged = err.getvalue()
        self.assertNotIn("not-a-real-secret", logged)
        self.assertNotIn("webpasswd", logged)

    def test_timeout_zero_is_refused(self):
        srv = NetapiServer(
            bind="127.0.0.1",
            port=0,
            identity=TEST_IDENT,
            timeout=0,
        )
        self.addCleanup(srv.close)
        self.assertGreater(srv.timeout, 0.0)


class OversizedPeerTests(unittest.TestCase):
    def test_oversize_blob_is_dropped(self):
        srv = NetapiServer(
            bind="127.0.0.1",
            port=0,
            identity=TEST_IDENT,
            timeout=0.5,
        )
        self.addCleanup(srv.close)
        client, peer = socket.socketpair()
        self.addCleanup(client.close)
        self.addCleanup(peer.close)
        t = threading.Thread(target=srv.handle, args=(peer,), daemon=True)
        t.start()
        client.settimeout(1.0)
        hello = read_message(client)
        self.assertEqual(hello.type, MSG_HELLO)
        # Length field 70KiB: handler must drop without echoing a DATA reply.
        client.sendall(
            struct.pack("<BBHI", 0, MSG_LOOKUP, 1, 0)
            + struct.pack(">I", MAX_BLOB + 16)
        )
        t.join(2.0)
        with self.assertRaises((OSError, ValueError, TimeoutError)):
            client.settimeout(0.3)
            read_message(client)


class MeshctlServeTests(unittest.TestCase):
    def test_serve_help_exits_0(self):
        from mesh.meshctl import main

        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                main(["serve", "--help"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("netapi", out.getvalue().lower())
        self.assertEqual(err.getvalue(), "")

    def test_serve_dispatches_without_dialling_cap(self):
        from mesh.meshctl import main

        with patch("mesh.tbus_netapi.main", return_value=0) as serve:
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = main(["serve"])
        self.assertEqual(rc, 0)
        serve.assert_called_once()

    def test_join_xh_mesh_serve_starts_the_listener(self):
        from mesh.meshctl import main
        from unittest.mock import MagicMock

        fake = MagicMock()
        fake.join.return_value = None
        with patch.dict(os.environ, {"XH_MESH_SERVE": "1"}, clear=False):
            with patch("mesh.meshctl.lanplane.open_gate", return_value=True):
                with patch("mesh.meshctl._backend", return_value=fake):
                    with patch("mesh.mqtt_whc.load_creds", return_value=None):
                        with patch("mesh.tbus_netapi.main", return_value=0) as serve:
                            out, err = io.StringIO(), io.StringIO()
                            with redirect_stdout(out), redirect_stderr(err):
                                rc = main(
                                    [
                                        "--host",
                                        "192.0.2.1",
                                        "join",
                                        "--backend",
                                        "xiaomi_cab",
                                    ]
                                )
        self.assertEqual(rc, 0)
        serve.assert_called_once()
        self.assertIn("XH_MESH_SERVE", err.getvalue())


class DeadlineAndTemplateTests(unittest.TestCase):
    def test_read_message_uses_single_deadline_across_header_and_payload(self):
        client, peer = socket.socketpair()
        self.addCleanup(client.close)
        self.addCleanup(peer.close)
        frame = encode_lookup_request()
        half = 12  # HDR_LEN + BLOB_HDR_LEN

        def slow_sender():
            try:
                peer.sendall(frame[:6])
                time.sleep(0.08)
                peer.sendall(frame[6:half])
                time.sleep(0.16)
                peer.sendall(frame[half:])
            except OSError:
                pass

        st = threading.Thread(target=slow_sender, daemon=True)
        st.start()
        client.settimeout(0.15)
        t0 = time.monotonic()
        with self.assertRaises(TimeoutError):
            read_message(client)
        elapsed = time.monotonic() - t0
        # Total time must be bounded by one 0.15s budget, not 0.15s header + 0.15s payload.
        self.assertLess(elapsed, 0.28)
        self.assertAlmostEqual(client.gettimeout(), 0.15, places=3)
        st.join(2.0)

    def test_static_templates_match_wire_frames_and_identity_is_cached(self):
        self.assertEqual(
            encode_msg_with_blob(MSG_STATUS, 1, 0, encode_status_blob(UBUS_STATUS_OK)),
            encode_status(1, UBUS_STATUS_OK),
        )
        self.assertEqual(
            encode_msg_with_blob(MSG_DATA, 1, 0, encode_lookup_reply_blob(NETAPI_PATH, OBJ_ID, {NETAPI_METHOD_INIT: {"data": BLOBMSG_TYPE_STRING}}, objtype=OBJTYPE)),
            encode_lookup_reply(1, NETAPI_PATH, OBJ_ID, {NETAPI_METHOD_INIT: {"data": BLOBMSG_TYPE_STRING}}, objtype=OBJTYPE),
        )
        self.assertEqual(
            encode_msg_with_blob(MSG_DATA, 2, OBJ_ID, encode_invoke_data_blob(OBJ_ID)),
            encode_invoke_data(2, OBJ_ID, None),
        )
        t1 = TEST_IDENT.quire_table()
        t1["ip"] = "mutated"
        t2 = TEST_IDENT.quire_table()
        self.assertEqual(t2["ip"], TEST_IP)

    def test_invoke_data_direct_scan_and_recvn_chunking(self):
        from mesh.backends.tbus_ubus import (
            UBUS_ATTR_DATA,
            decode_msg,
            encode_blob_attr,
            encode_blobmsg_string,
            encode_blobmsg_u32,
            encode_msg,
        )

        inner = encode_blob_attr(
            UBUS_ATTR_DATA,
            encode_blobmsg_u32("seq", 7)
            + encode_blobmsg_string("other", "x")
            + encode_blobmsg_string("data", "first")
            + encode_blobmsg_string("data", "second"),
        )
        msg = decode_msg(encode_msg(MSG_DATA, 1, OBJ_ID, inner))
        self.assertEqual(msg.invoke_data(), "second")


class TbusAuditHardeningTests(unittest.TestCase):
    def test_ubus_rejects_unknown_version_and_non_unspec_wrapper(self):
        bad_ver = struct.pack("<BBHI", 1, MSG_LOOKUP, 1, 0) + struct.pack(">I", 4)
        with self.assertRaisesRegex(ValueError, "version"):
            decode_msg(bad_ver)
        bad_wrap = struct.pack("<BBHI", 0, MSG_LOOKUP, 1, 0) + struct.pack(">I", (2 << 24) | 4)
        with self.assertRaisesRegex(ValueError, "wrapper"):
            decode_msg(bad_wrap)
        # Also verify read_message() enforces both.
        for frame, pat in ((bad_ver, "version"), (bad_wrap, "wrapper")):
            a, b = socket.socketpair()
            self.addCleanup(a.close)
            self.addCleanup(b.close)
            a.sendall(frame)
            with self.assertRaisesRegex(ValueError, pat):
                read_message(b, timeout=1.0)

    def test_truncated_whc_quire_json_is_rejected(self):
        self.assertFalse(is_whc_quire('{"method":"whc_quire",'))
        self.assertFalse(is_whc_quire('{"method":"whc_quire","payload":123}'))
        self.assertFalse(is_whc_quire('{"method":"whc_quire"'))
        self.assertTrue(is_whc_quire('{"method":"whc_quire","payload":{}}'))

    def test_invoke_rejects_wrong_obj_id_and_wrong_method(self):
        srv = NetapiServer(bind="127.0.0.1", port=0, identity=TEST_IDENT, timeout=1.0)
        self.addCleanup(srv.close)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(t.join, 2.0)

        s = socket.create_connection(("127.0.0.1", srv.port), timeout=2.0)
        self.addCleanup(s.close)
        s.settimeout(2.0)
        self.assertEqual(read_message(s).type, MSG_HELLO)

        # Wrong object ID
        s.sendall(encode_invoke_request(0xDEADBEEF, NETAPI_METHOD_INIT, '{"method":"whc_quire"}', seq=1))
        st1 = read_message(s)
        self.assertEqual(st1.type, MSG_STATUS)
        self.assertEqual(st1.status(), UBUS_STATUS_NOT_FOUND)

        # Wrong method on valid object ID
        s.sendall(encode_invoke_request(srv.obj_id, "other_method", '{"method":"whc_quire"}', seq=2))
        st2 = read_message(s)
        self.assertEqual(st2.type, MSG_STATUS)
        self.assertNotEqual(st2.status(), UBUS_STATUS_OK)

    def test_eight_idle_clients_do_not_starve_active_client(self):
        srv = NetapiServer(bind="127.0.0.1", port=0, identity=TEST_IDENT, timeout=2.0)
        self.addCleanup(srv.close)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(t.join, 2.0)

        idle_clients = []
        for _ in range(8):
            c = socket.create_connection(("127.0.0.1", srv.port), timeout=2.0)
            self.addCleanup(c.close)
            c.settimeout(2.0)
            self.assertEqual(read_message(c).type, MSG_HELLO)
            idle_clients.append(c)

        # 9th active client must be served immediately without waiting for idle timeout.
        t0 = time.monotonic()
        active = socket.create_connection(("127.0.0.1", srv.port), timeout=1.0)
        self.addCleanup(active.close)
        active.settimeout(1.0)
        self.assertEqual(read_message(active).type, MSG_HELLO)
        active.sendall(encode_lookup_request(seq=1))
        reply = read_message(active)
        done = read_message(active)
        self.assertEqual(reply.type, MSG_DATA)
        self.assertEqual(done.status(), UBUS_STATUS_OK)
        self.assertLess(time.monotonic() - t0, 0.5)

    def test_listen_target_refuses_hostname_resolving_to_production_ip(self):
        import identity_store

        prod_infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.202", 784))]
        with patch("mesh.tbus_netapi.lanplane.open_gate", return_value=True):
            with patch("mesh.tbus_netapi.offline_mode", return_value=False):
                with patch("mesh.backends.xiaomi_cab.socket.getaddrinfo", return_value=prod_infos):
                    with self.assertRaisesRegex(RuntimeError, "production CAP"):
                        listen_target("alias.example", 784)
        with patch("socket.getaddrinfo", return_value=prod_infos):
            self.assertTrue(identity_store.is_production_host("alias.example", resolve=True))
            self.assertFalse(identity_store.is_production_host("alias.example", resolve=False))

    def test_load_identity_without_mac_uses_random_unique_mac(self):
        with tempfile.TemporaryDirectory() as td:
            env = {k: v for k, v in os.environ.items() if k != "XH_CAB_MAC"}
            env["IDENTITY_DIR"] = td
            env["XIAOMIHUB_ROOT"] = td
            with patch.dict(os.environ, env, clear=True):
                with patch("mesh.tbus_netapi._profile_mac", return_value=""):
                    macs = {load_identity().wanmac for _ in range(5)}
        self.assertEqual(len(macs), 5)
        self.assertNotIn(FALLBACK_MAC, macs)


if __name__ == "__main__":
    unittest.main()
