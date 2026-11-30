"""Offline tests for ot/helper_client.py. Never reach Xiaomi cloud."""
from __future__ import annotations

import contextlib
import io
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from identity_store import IdentityStore
from miio_info import advertise_ip

from ot import helper_client
from ot.helper_client import HelperSession, handle_connection

PROD_DID = "100000001"
SPARE_DID = "200000002"
TOKEN = "tokentoken123456"


def _store(did=SPARE_DID, extra_secret=None) -> tuple[IdentityStore, tempfile.TemporaryDirectory]:
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    store = IdentityStore(root)
    if did == PROD_DID:
        (root / "dinfo.json").write_text(
            json.dumps({"did": PROD_DID, "model": "xiaomi.router.rd08", "bound": False}),
            encoding="utf-8",
        )
        (root / "secrets.json").write_text(
            json.dumps({"token": TOKEN, "miot_key": "miotkeymiotkey12"}),
            encoding="utf-8",
        )
        return store, tmp
    body = {
        "did": did,
        "model": "xiaomi.router.rd08",
        "mac": "02:00:00:00:02:07",
        "token": TOKEN,
        "miot_key": "miotkeymiotkey12",
    }
    if extra_secret:
        body.update(extra_secret)
    store.save_public(body)
    return store, tmp


class ReplyTests(unittest.TestCase):
    def tearDown(self):
        self.tmp.cleanup()

    def test_request_dinfo_uses_local_identity(self):
        store, self.tmp = _store()
        session = HelperSession(store, bind=lambda _s: True)
        reply = session.reply_for({"method": "_internal.request_dinfo", "id": 3})
        self.assertEqual(reply["method"], "_internal.response_dinfo")
        self.assertEqual(reply["id"], 3)
        self.assertEqual(reply["params"]["did"], int(SPARE_DID))
        self.assertNotEqual(str(reply["params"]["did"]), PROD_DID)

    def test_ot_config_and_info_shapes(self):
        store, self.tmp = _store()
        session = HelperSession(store, bind=lambda _s: True)
        with contextlib.redirect_stdout(io.StringIO()):
            first = session.reply_for(
                {"method": "_internal.request_ot_config", "params": {"ntoken": "tok-1"}}
            )
        self.assertEqual(first["params"]["token"], TOKEN)  # store already had one
        env = {k: v for k, v in os.environ.items() if k != "MIIO_FW_VER"}
        with patch.dict(os.environ, env, clear=True):
            info = session.reply_for({"method": "_internal.info"})
        self.assertEqual(info["method"], "_internal.info")
        self.assertIn("netif", info["params"])
        self.assertEqual(info["params"]["fw_ver"], "1.1.96")
        self.assertNotEqual(info["params"]["fw_ver"], "local-sidecar")
        self.assertNotEqual(info["params"]["netif"]["localIp"], "192.168.139.2")

    def test_internal_info_local_ip_refuses_orbstack_vm(self):
        store, self.tmp = _store()
        session = HelperSession(store, bind=lambda _s: True)
        lan = "192.168.1.206"
        vm = "192.168.139.2"
        for sidecar in (vm, lan):
            with self.subTest(sidecar=sidecar):
                env = {
                    "SIDECAR_LAN_IP": sidecar,
                    "MIIO_ADVERTISE_IP": "",
                    "MDNS_IP": "",
                }
                with patch.dict(os.environ, env, clear=False):
                    info = session.reply_for({"method": "_internal.info"})
                    self.assertEqual(info["params"]["netif"]["localIp"], lan)
                    self.assertNotEqual(info["params"]["netif"]["localIp"], vm)
                    self.assertEqual(
                        info["params"]["netif"]["localIp"], advertise_ip()
                    )

    def test_internal_info_gw_from_sidecar_env(self):
        store, self.tmp = _store()
        session = HelperSession(store, bind=lambda _s: True)
        with patch.dict(os.environ, {"SIDECAR_LAN_GW": "192.168.1.202"}, clear=False):
            info = session.reply_for({"method": "_internal.info"})
        self.assertEqual(info["params"]["netif"]["gw"], "192.168.1.202")

    def test_internal_info_gw_falls_back_to_production_host(self):
        store, self.tmp = _store()
        session = HelperSession(store, bind=lambda _s: True)
        env = {k: v for k, v in os.environ.items() if k != "SIDECAR_LAN_GW"}
        with patch.dict(os.environ, env, clear=True):
            info = session.reply_for({"method": "_internal.info"})
        self.assertEqual(info["params"]["netif"]["gw"], "192.168.1.202")

    def test_internal_info_still_sends_bind_key_and_partner_id(self):
        store, self.tmp = _store(
            extra_secret={"bind_key": "bindkeybindkey12", "partner_id": "42424242"}
        )
        session = HelperSession(store, bind=lambda s: (_ for _ in ()).throw(AssertionError("bind")))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            info = session.reply_for({"method": "_internal.info"})
        self.assertNotIn("partner_id", info["params"])
        self.assertEqual(info["params"]["bind_key"], "bindkeybindkey12")
        self.assertFalse(store.dinfo().get("bound"))
        self.assertNotIn("42424242", buf.getvalue())
        self.assertNotIn("bindkeybindkey12", buf.getvalue())

    def test_internal_info_sends_partner_id_when_bound(self):
        store, self.tmp = _store(
            extra_secret={"bind_key": "bindkeybindkey12", "partner_id": "42424242"}
        )
        store.set_bound(True)
        session = HelperSession(store, bind=lambda s: (_ for _ in ()).throw(AssertionError("bind")))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            info = session.reply_for({"method": "_internal.info"})
        self.assertEqual(info["params"]["partner_id"], "miwifi.42424242")
        self.assertEqual(info["params"]["bind_key"], "bindkeybindkey12")
        self.assertTrue(store.dinfo().get("bound"))
        logged = buf.getvalue()
        self.assertNotIn("42424242", logged)
        self.assertNotIn("miwifi.42424242", logged)
        self.assertNotIn("bindkeybindkey12", logged)
        self.assertNotIn(TOKEN, logged)

    def test_internal_info_bound_digit_partner_id_is_miwifi_prefixed(self):
        store, self.tmp = _store(
            extra_secret={"bind_key": "bindkeybindkey12", "partner_id": "42424242"}
        )
        store.set_bound(True)
        session = HelperSession(store, bind=lambda s: (_ for _ in ()).throw(AssertionError("bind")))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            info = session.reply_for({"method": "_internal.info"})
        self.assertEqual(info["params"]["partner_id"], "miwifi.42424242")
        self.assertNotEqual(info["params"]["partner_id"], "42424242")
        logged = buf.getvalue()
        self.assertNotIn("42424242", logged)
        self.assertNotIn("miwifi.", logged)

    def test_internal_info_bound_non_digit_partner_id_unchanged(self):
        store, self.tmp = _store(
            extra_secret={"bind_key": "bindkeybindkey12", "partner_id": "cap-uuid-not-uid"}
        )
        store.set_bound(True)
        session = HelperSession(store, bind=lambda s: (_ for _ in ()).throw(AssertionError("bind")))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            info = session.reply_for({"method": "_internal.info"})
        self.assertEqual(info["params"]["partner_id"], "cap-uuid-not-uid")
        self.assertNotIn("miwifi.", info["params"]["partner_id"])
        self.assertNotIn("cap-uuid-not-uid", buf.getvalue())

    def test_internal_info_fw_ver_follows_valid_miio_fw_ver(self):
        store, self.tmp = _store(
            extra_secret={"bind_key": "bindkeybindkey12", "partner_id": "42424242"}
        )
        session = HelperSession(store, bind=lambda s: (_ for _ in ()).throw(AssertionError("bind")))
        buf = io.StringIO()
        with patch.dict(os.environ, {"MIIO_FW_VER": "  3.0.24  "}, clear=False):
            with contextlib.redirect_stdout(buf):
                info = session.reply_for({"method": "_internal.info"})
        self.assertEqual(info["params"]["fw_ver"], "3.0.24")
        self.assertNotIn("partner_id", info["params"])
        self.assertEqual(info["params"]["bind_key"], "bindkeybindkey12")
        self.assertFalse(store.dinfo().get("bound"))
        logged = buf.getvalue()
        self.assertNotIn("42424242", logged)
        self.assertNotIn("bindkeybindkey12", logged)
        self.assertNotIn(TOKEN, logged)

    def test_internal_info_fw_ver_invalid_env_falls_back(self):
        store, self.tmp = _store()
        session = HelperSession(store, bind=lambda _s: True)
        bad = (
            "",
            "   ",
            "1.1.96\nversion=evil",
            "1.1.96\r\n",
            'v"1"',
            "1.1.96 beta",
            "-leading-dash",
            "1.1.96;id",
            "版本一",
            "9" * 64,
        )
        for value in bad:
            with self.subTest(value=value):
                with patch.dict(os.environ, {"MIIO_FW_VER": value}, clear=False):
                    info = session.reply_for({"method": "_internal.info"})
                self.assertEqual(info["params"]["fw_ver"], "1.1.96")
                self.assertNotIn("\n", info["params"]["fw_ver"])

    def test_cloud_connected_invokes_try_bind_once(self):
        store, self.tmp = _store(
            extra_secret={"bind_key": "bindkeybindkey12", "partner_id": "42424242"}
        )
        calls = []
        session = HelperSession(store, bind=lambda s: calls.append(s) or True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            session.reply_for({"method": "local.status", "params": "cloud_connected"})
            session.reply_for({"method": "local.status", "params": "cloud_connected"})
        self.assertEqual(calls, [store])
        self.assertFalse(store.dinfo().get("bound"))
        logged = buf.getvalue()
        self.assertNotIn("skip device_bind rpc", logged)
        self.assertNotIn("42424242", logged)
        self.assertNotIn("bindkeybindkey12", logged)
        self.assertNotIn(TOKEN, logged)

    def test_query_country_returns_local_country_not_result_ok(self):
        store, self.tmp = _store(extra_secret={"country": "cn"})
        session = HelperSession(store, bind=lambda _s: True)
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            reply = session.reply_for({"method": "local.query_country", "id": 9, "params": {}})
        self.assertEqual(reply["method"], "local.country")
        self.assertEqual(reply["params"], "cn")
        self.assertEqual(reply["id"], 9)
        self.assertNotIn("result", reply)
        self.assertNotIn("cn", buf.getvalue())

    def test_query_country_falls_back_to_cn(self):
        store, self.tmp = _store(extra_secret={"country": "12"})
        session = HelperSession(store, bind=lambda _s: True)
        with contextlib.redirect_stdout(io.StringIO()):
            reply = session.reply_for({"method": "local.query_country", "id": 1})
        self.assertEqual(reply["method"], "local.country")
        self.assertEqual(reply["params"], "cn")

    def test_ot_config_includes_uid_int_and_country(self):
        store, self.tmp = _store(extra_secret={"partner_id": "42424242"})
        session = HelperSession(store, bind=lambda _s: True)
        with contextlib.redirect_stdout(io.StringIO()):
            reply = session.reply_for({"method": "_internal.request_ot_config"})
        self.assertEqual(reply["params"]["uid"], 42424242)
        self.assertIs(type(reply["params"]["uid"]), int)
        self.assertEqual(reply["params"]["country"], "cn")
        self.assertEqual(reply["params"]["token"], TOKEN)

    def test_cloud_connected_skips_bind_when_gate_closed(self):
        store, self.tmp = _store(
            extra_secret={"bind_key": "bindkeybindkey12", "partner_id": "42424242"}
        )
        calls = []
        session = HelperSession(store, bind=lambda s: calls.append(s))
        with patch.object(helper_client, "_gate_open", return_value=False):
            with contextlib.redirect_stdout(io.StringIO()):
                session.reply_for({"method": "local.status", "params": "cloud_connected"})
        self.assertEqual(calls, [])

    def test_production_did_does_not_invoke_bind(self):
        store, self.tmp = _store(did=PROD_DID)
        calls = []
        session = HelperSession(store, bind=lambda s: calls.append(s))
        buf = io.StringIO()
        with patch.object(helper_client, "_gate_open", return_value=True):
            with contextlib.redirect_stdout(buf):
                session.reply_for({"method": "local.status", "params": "cloud_connected"})
        self.assertEqual(calls, [])
        self.assertFalse(store.dinfo().get("bound"))
        self.assertNotIn(TOKEN, buf.getvalue())

    def test_local_bind_success_persists_bound(self):
        store, self.tmp = _store(
            extra_secret={"bind_key": "bindkeybindkey12", "partner_id": "42424242"}
        )
        calls = []
        session = HelperSession(store, bind=lambda s: calls.append(s) or True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            reply = session.reply_for({"method": "local.bind", "id": 8})
            info = session.reply_for({"method": "_internal.info"})
        self.assertEqual(reply["method"], "local.bind")
        self.assertEqual(reply["result"], "ok")
        self.assertEqual(reply["id"], 8)
        self.assertTrue(store.dinfo().get("bound"))
        self.assertEqual(info["params"]["partner_id"], "miwifi.42424242")
        self.assertEqual(info["params"]["bind_key"], "bindkeybindkey12")
        self.assertEqual(calls, [])
        logged = buf.getvalue()
        self.assertNotIn("42424242", logged)
        self.assertNotIn("bindkeybindkey12", logged)
        self.assertNotIn(TOKEN, logged)

    def test_local_bind_failed_does_not_set_bound(self):
        self.tmp = tempfile.TemporaryDirectory()
        store = IdentityStore(Path(self.tmp.name))
        calls = []
        session = HelperSession(store, bind=lambda s: calls.append(s) or True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            reply = session.reply_for({"method": "local.bind"})
        self.assertEqual(reply["method"], "local.bind")
        self.assertEqual(reply["result"], "failed")
        self.assertFalse(store.dinfo().get("bound"))
        self.assertEqual(calls, [])
        self.assertNotIn(TOKEN, buf.getvalue())

    def test_already_bound_does_not_invoke_bind(self):
        store, self.tmp = _store()
        store.set_bound(True)
        calls = []
        session = HelperSession(store, bind=lambda s: calls.append(s))
        with patch.object(helper_client, "_gate_open", return_value=True):
            session.reply_for({"method": "local.status", "params": "cloud_connected"})
        self.assertEqual(calls, [])

    def test_maybe_bind_invokes_try_bind_when_credentials_appear(self):
        store, self.tmp = _store()
        calls = []
        appeared = "bindkeybindkey12"
        session = HelperSession(store, bind=lambda s: calls.append(s) or True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            session.reply_for({"method": "local.status", "params": "cloud_connected"})
            self.assertEqual(calls, [])
            self.assertFalse(session._bind_attempted)
            store.save_public({"bind_key": appeared, "partner_id": "42424242"})
            session._maybe_bind()
        self.assertEqual(calls, [store])
        self.assertTrue(session._bind_attempted)
        self.assertFalse(store.dinfo().get("bound"))
        logged = buf.getvalue()
        self.assertNotIn("skip device_bind rpc", logged)
        self.assertNotIn(appeared, logged)
        self.assertNotIn("42424242", logged)
        self.assertNotIn(TOKEN, logged)

    def test_maybe_bind_calls_default_try_bind_once(self):
        store, self.tmp = _store(
            extra_secret={"bind_key": "bindkeybindkey12", "partner_id": "42424242"}
        )
        with patch.object(helper_client.cloud_bind, "try_bind") as tb:
            tb.return_value = True
            session = HelperSession(store)
            with contextlib.redirect_stdout(io.StringIO()):
                session._maybe_bind()
                session.reply_for({"method": "_internal.info"})
                session.reply_for({"method": "local.status", "params": "cloud_connected"})
            tb.assert_called_once_with(store)
        self.assertFalse(store.dinfo().get("bound"))

    def test_bind_timer_invokes_try_bind_once_after_cloud_connected(self):
        store, self.tmp = _store(
            extra_secret={"bind_key": "bindkeybindkey12", "partner_id": "42424242"}
        )
        calls = []
        stop = threading.Event()
        session = HelperSession(store, bind=lambda s: calls.append(s) or True)
        buf = io.StringIO()
        with patch.object(helper_client, "_bind_retry_s", return_value=0.05):
            with contextlib.redirect_stdout(buf):
                session.reply_for({"method": "local.status", "params": "cloud_connected"})
                helper_client._bind_timer(session, stop)
        self.assertEqual(calls, [store])
        self.assertTrue(session._bind_attempted)
        self.assertFalse(store.dinfo().get("bound"))
        logged = buf.getvalue()
        self.assertNotIn("skip device_bind rpc", logged)
        self.assertNotIn("bindkeybindkey12", logged)
        self.assertNotIn("42424242", logged)
        self.assertNotIn(TOKEN, logged)

    def test_bind_timer_does_not_bind_before_cloud_connected(self):
        store, self.tmp = _store(
            extra_secret={"bind_key": "bindkeybindkey12", "partner_id": "42424242"}
        )
        calls = []
        stop = threading.Event()

        def fail_safe():
            stop.wait(0.25)
            stop.set()

        threading.Thread(target=fail_safe, daemon=True).start()
        session = HelperSession(store, bind=lambda s: calls.append(s) or True)
        buf = io.StringIO()
        with patch.object(helper_client, "_bind_retry_s", return_value=0.05):
            with contextlib.redirect_stdout(buf):
                helper_client._bind_timer(session, stop)
        self.assertEqual(calls, [])
        self.assertFalse(session._bind_attempted)
        logged = buf.getvalue()
        self.assertNotIn("bindkeybindkey12", logged)
        self.assertNotIn("42424242", logged)
        self.assertNotIn(TOKEN, logged)

    def test_bind_timer_never_calls_bind_for_production_did(self):
        store, self.tmp = _store(did=PROD_DID)
        calls = []
        stop = threading.Event()
        called = threading.Event()

        def bind(s):
            calls.append(s)
            called.set()
            return True

        session = HelperSession(store, bind=bind)
        buf = io.StringIO()
        with patch.object(helper_client, "_gate_open", return_value=True):
            with patch.object(helper_client, "_bind_retry_s", return_value=0.05):
                with contextlib.redirect_stdout(buf):
                    thr = threading.Thread(
                        target=helper_client._bind_timer,
                        args=(session, stop),
                        daemon=True,
                    )
                    thr.start()
                    fired = called.wait(0.25)
                    stop.set()
                    thr.join(timeout=1)
        self.assertFalse(fired)
        self.assertEqual(calls, [])
        self.assertNotIn(TOKEN, buf.getvalue())


def _readline(sock: socket.socket) -> dict:
    buf = b""
    while b"\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    line = buf.split(b"\n", 1)[0]
    return json.loads(line.decode("utf-8")) if line.strip() else {}


class TcpHelperTests(unittest.TestCase):
    def tearDown(self):
        self.tmp.cleanup()

    def test_answers_helper_rpcs_from_a_mock_miio_client(self):
        store, self.tmp = _store()
        calls = []
        session = HelperSession(store, bind=lambda s: calls.append(1) or True)

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        self.addCleanup(srv.close)

        helper_sock = {}

        def helper_side():
            conn = socket.create_connection(("127.0.0.1", port), timeout=3)
            helper_sock["s"] = conn
            handle_connection(conn, session, timeout=2)

        thr = threading.Thread(target=helper_side, daemon=True)
        thr.start()
        cli, _ = srv.accept()
        self.addCleanup(cli.close)
        first = _readline(cli)
        self.assertEqual(first["method"], "_internal.hello")

        with contextlib.redirect_stdout(io.StringIO()):
            cli.sendall(
                (json.dumps({"method": "_internal.request_dinfo", "id": 7}) + "\n").encode()
            )
            dinfo = _readline(cli)
        self.assertEqual(dinfo["method"], "_internal.response_dinfo")
        self.assertEqual(dinfo["params"]["did"], int(SPARE_DID))

        try:
            helper_sock["s"].close()
        except (OSError, KeyError):
            pass
        cli.close()
        thr.join(timeout=2)

    def test_recv_line_send_line_loop_binds_once_on_cloud_connected(self):
        store, self.tmp = _store(
            extra_secret={"bind_key": "bindkeybindkey12", "partner_id": "42424242"}
        )
        calls = []
        stop = threading.Event()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        port = srv.getsockname()[1]
        self.addCleanup(srv.close)

        def fake_client():
            # announce: send_line `_internal.helper_ready`
            ready_conn, _ = srv.accept()
            ready = _readline(ready_conn)
            self.assertEqual(ready["method"], "_internal.helper_ready")
            ready_conn.close()
            # Cycle 1: hello -> request_dinfo; then accept the send_line reply.
            cli, _ = srv.accept()
            hello = _readline(cli)
            self.assertEqual(hello["method"], "_internal.hello")
            cli.sendall(b'{"method":"_internal.request_dinfo","id":1}\n')
            cli.close()
            reply_conn, _ = srv.accept()
            dinfo = _readline(reply_conn)
            self.assertEqual(dinfo["method"], "_internal.response_dinfo")
            reply_conn.close()
            # Cycle 2: hello -> cloud_connected.
            cli, _ = srv.accept()
            _readline(cli)
            cli.sendall(b'{"method":"local.status","params":"cloud_connected"}\n')
            cli.close()
            reply_conn, _ = srv.accept()
            _readline(reply_conn)
            reply_conn.close()
            stop.set()

        thr = threading.Thread(target=fake_client, daemon=True)
        thr.start()
        buf = io.StringIO()
        with patch.object(helper_client, "_gate_open", return_value=True):
            with contextlib.redirect_stdout(buf):
                helper_client.serve_forever(
                    store,
                    host="127.0.0.1",
                    port=port,
                    timeout=2,
                    shutdown=stop,
                    bind=lambda s: calls.append(1) or True,
                )
        thr.join(timeout=3)
        self.assertEqual(calls, [1])
        self.assertFalse(store.dinfo().get("bound"))
        logged = buf.getvalue()
        self.assertNotIn("skip device_bind rpc", logged)
        self.assertNotIn("42424242", logged)
        self.assertNotIn("bindkeybindkey12", logged)

    def test_serve_forever_timer_calls_try_bind_after_cloud_connected(self):
        store, self.tmp = _store(
            extra_secret={"bind_key": "bindkeybindkey12", "partner_id": "42424242"}
        )
        calls = []
        stop = threading.Event()
        reqs = [{"method": "local.status", "params": "cloud_connected"}]

        def recv(_host, _port, _timeout, shutdown=None):
            if reqs:
                return reqs.pop(0)
            stop.set()
            return None

        def fail_safe():
            stop.wait(2)
            stop.set()

        threading.Thread(target=fail_safe, daemon=True).start()
        buf = io.StringIO()
        with patch.object(helper_client, "_gate_open", return_value=True):
            with patch.object(helper_client, "recv_request", recv):
                with patch.object(helper_client, "send_reply", lambda *a, **k: None):
                    with patch.object(helper_client, "_bind_retry_s", return_value=0.05):
                        with patch.object(helper_client, "_RECONNECT_SLEEP", 0.01):
                            with contextlib.redirect_stdout(buf):
                                helper_client.serve_forever(
                                    store,
                                    host="127.0.0.1",
                                    port=1,
                                    timeout=0.05,
                                    shutdown=stop,
                                    bind=lambda s: calls.append(1) or True,
                                )
        self.assertEqual(calls, [1])
        self.assertFalse(store.dinfo().get("bound"))
        logged = buf.getvalue()
        self.assertNotIn("skip device_bind rpc", logged)
        self.assertNotIn("42424242", logged)
        self.assertNotIn("bindkeybindkey12", logged)

    def test_max_failed_hellos_keep_retrying(self):
        store, self.tmp = _store()
        stop = threading.Event()
        n = {"recv": 0}

        def recv(_host, _port, _timeout, shutdown=None):
            n["recv"] += 1
            if n["recv"] >= 8:
                stop.set()
            raise OSError("refused")

        def fail_safe():
            stop.wait(3)
            stop.set()

        threading.Thread(target=fail_safe, daemon=True).start()
        with patch.object(helper_client, "recv_request", recv):
            with patch.object(helper_client, "_MAX_CONNECTIONS", 3):
                with patch.object(helper_client, "_RECONNECT_SLEEP", 0.01):
                    with patch.object(
                        helper_client, "_idle_backoff_s", return_value=0.01
                    ):
                        with patch.object(
                            helper_client, "_bind_retry_s", return_value=60.0
                        ):
                            with contextlib.redirect_stdout(io.StringIO()):
                                helper_client.serve_forever(
                                    store,
                                    host="127.0.0.1",
                                    port=1,
                                    timeout=0.05,
                                    shutdown=stop,
                                    bind=lambda _s: False,
                                )
        self.assertGreaterEqual(n["recv"], 8)

    def test_late_info_on_same_hello_wait_does_not_resend_hello(self):
        store, self.tmp = _store()
        stop = threading.Event()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        port = srv.getsockname()[1]
        self.addCleanup(srv.close)
        extra_hellos = []
        info_reply = {}

        def fake_client():
            ready_conn, _ = srv.accept()
            ready = _readline(ready_conn)
            self.assertEqual(ready["method"], "_internal.helper_ready")
            ready_conn.close()
            cli, _ = srv.accept()
            hello = _readline(cli)
            self.assertEqual(hello["method"], "_internal.hello")
            cli.sendall(b'{"method":"_internal.request_dinfo","id":1}\n')
            cli.close()
            reply_conn, _ = srv.accept()
            dinfo = _readline(reply_conn)
            self.assertEqual(dinfo["method"], "_internal.response_dinfo")
            reply_conn.close()
            cli, _ = srv.accept()
            hello = _readline(cli)
            self.assertEqual(hello["method"], "_internal.hello")
            srv.settimeout(0.2)
            deadline = time.monotonic() + 2.5
            while time.monotonic() < deadline:
                try:
                    extra, _ = srv.accept()
                except socket.timeout:
                    continue
                try:
                    extra_hellos.append(_readline(extra))
                finally:
                    extra.close()
            srv.settimeout(3)
            cli.sendall(b'{"method":"_internal.info","id":2}\n')
            cli.close()
            reply_conn, _ = srv.accept()
            info_reply.update(_readline(reply_conn))
            reply_conn.close()
            stop.set()

        def fail_safe():
            stop.wait(8)
            stop.set()

        threading.Thread(target=fail_safe, daemon=True).start()
        thr = threading.Thread(target=fake_client, daemon=True)
        thr.start()
        buf = io.StringIO()
        with patch.object(helper_client, "_bind_retry_s", return_value=60.0):
            with patch.object(helper_client, "_STOP_CHECK", 0.1):
                with contextlib.redirect_stdout(buf):
                    helper_client.serve_forever(
                        store,
                        host="127.0.0.1",
                        port=port,
                        timeout=0.4,
                        shutdown=stop,
                        bind=lambda _s: False,
                    )
        thr.join(timeout=3)
        self.assertEqual(extra_hellos, [])
        self.assertEqual(info_reply.get("method"), "_internal.info")
        self.assertEqual(info_reply.get("id"), 2)
        self.assertNotIn("without a session; idle", buf.getvalue())

    def test_connected_session_does_not_idle_on_empty_reads(self):
        store, self.tmp = _store()
        stop = threading.Event()
        n = {"recv": 0}

        def recv(_host, _port, _timeout, shutdown=None):
            n["recv"] += 1
            if n["recv"] == 1:
                return {"method": "_internal.request_dinfo", "id": 1}
            if n["recv"] >= 40:
                stop.set()
            return None

        def fail_safe():
            stop.wait(3)
            stop.set()

        threading.Thread(target=fail_safe, daemon=True).start()
        buf = io.StringIO()
        with patch.object(helper_client, "recv_request", recv):
            with patch.object(helper_client, "send_reply", lambda *a, **k: None):
                with patch.object(helper_client, "_MAX_CONNECTIONS", 3):
                    with patch.object(helper_client, "_RECONNECT_SLEEP", 0.001):
                        with patch.object(
                            helper_client, "_bind_retry_s", return_value=60.0
                        ):
                            with contextlib.redirect_stdout(buf):
                                helper_client.serve_forever(
                                    store,
                                    host="127.0.0.1",
                                    port=1,
                                    timeout=0.05,
                                    shutdown=stop,
                                    bind=lambda _s: False,
                                )
        self.assertGreaterEqual(n["recv"], 40)
        self.assertNotIn("without a session; idle", buf.getvalue())


class ClientHostTests(unittest.TestCase):
    def test_default_is_loopback(self):
        env = {k: v for k, v in os.environ.items() if k != "MIIO_CLIENT_HOST"}
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(helper_client._client_host(), "127.0.0.1")

    def test_production_host_is_refused_even_with_cloud_ot_open(self):
        """MIIO_CLIENT_HOST=202 must not dial the live CAP's miio_client."""
        with patch.object(helper_client, "_gate_open", return_value=True):
            with patch.dict(os.environ, {"MIIO_CLIENT_HOST": "192.168.1.202"}):
                with contextlib.redirect_stdout(io.StringIO()) as buf:
                    self.assertEqual(helper_client._client_host(), "127.0.0.1")
                self.assertIn("production CAP", buf.getvalue())
            with patch.dict(os.environ, {"MIIO_CLIENT_HOST": "192.168.001.202"}):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(helper_client._client_host(), "127.0.0.1")
            with patch.dict(os.environ, {"MIIO_CLIENT_HOST": "192.168.1.206"}):
                self.assertEqual(helper_client._client_host(), "192.168.1.206")


class BindRetryConfigTests(unittest.TestCase):
    def test_bind_retry_s_default_and_clamps(self):
        env = {k: v for k, v in os.environ.items() if k != "XH_BIND_RETRY_S"}
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(helper_client._bind_retry_s(), 15.0)
        with patch.dict(os.environ, {"XH_BIND_RETRY_S": "7"}, clear=False):
            self.assertEqual(helper_client._bind_retry_s(), 7.0)
        with patch.dict(os.environ, {"XH_BIND_RETRY_S": "1"}, clear=False):
            self.assertEqual(helper_client._bind_retry_s(), 5.0)
        with patch.dict(os.environ, {"XH_BIND_RETRY_S": "90"}, clear=False):
            self.assertEqual(helper_client._bind_retry_s(), 60.0)
        with patch.dict(os.environ, {"XH_BIND_RETRY_S": "nope"}, clear=False):
            self.assertEqual(helper_client._bind_retry_s(), 15.0)
        with patch.dict(os.environ, {"XH_BIND_RETRY_S": "nan"}, clear=False):
            self.assertEqual(helper_client._bind_retry_s(), 15.0)


class ShutdownLeftoverTests(unittest.TestCase):
    """close() must stop the helper the way mock_ot.close stops mock_ot.

    ot/run.py's vendor branch had no closer for this worker, and main()
    used to _SHUTDOWN.clear() on the way in, so a supervisor stop that
    arrived before helper_client.main() started was forgotten and the
    helper kept dialling 54322 after SIGTERM.
    """

    def setUp(self):
        helper_client._SHUTDOWN.clear()
        self.addCleanup(helper_client._SHUTDOWN.clear)

    def test_close_sets_the_stop_event(self):
        helper_client.close()
        self.assertTrue(helper_client._SHUTDOWN.is_set())

    def test_a_stop_before_startup_does_not_connect(self):
        helper_client._SHUTDOWN.set()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ident = Path(tmp.name)
        ident.mkdir(exist_ok=True)
        (ident / "dinfo.json").write_text(
            json.dumps({"did": SPARE_DID, "model": "xiaomi.router.rd08", "bound": False}),
            encoding="utf-8",
        )
        with patch.dict(os.environ, {"IDENTITY_DIR": str(ident)}):
            with patch.object(helper_client, "serve_forever") as serve:
                helper_client.main()
        serve.assert_not_called()

    def test_close_unblocks_serve_forever(self):
        store, tmp = _store()
        self.addCleanup(tmp.cleanup)
        t = threading.Thread(
            target=lambda: helper_client.serve_forever(
                store, host="127.0.0.1", port=1, timeout=0.2
            ),
            name="helper_client",
            daemon=True,
        )
        t.start()
        time.sleep(0.05)
        helper_client.close()
        t.join(5.0)
        self.assertFalse(t.is_alive())


if __name__ == "__main__":
    unittest.main()
