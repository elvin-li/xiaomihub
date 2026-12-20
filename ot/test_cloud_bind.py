"""Offline tests for ot/cloud_bind.py. Never reach Xiaomi cloud."""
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
from mesh.tbus_netapi import devid_from_mac

from ot import cloud_bind

PROD_DID = "100000001"
SPARE_DID = "200000002"
PROD_CAP_DEVICE_ID = "00000000-0000-4000-8000-000000000202"
TOKEN = "tokentoken123456"  # 16 ASCII
BIND_KEY = "TestBindKey_9plus"
UID = 42424242
MAC = "02:00:00:00:02:07"
LAN_MAC = "02:00:00:00:02:06"
MESH_ID = "00000000-0000-4000-8000-000000000206"
OVERRIDE_UUID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
WAN_DEVICE_ID = devid_from_mac(MAC)
LAN_DEVICE_ID = devid_from_mac(LAN_MAC)
_UUID_RE = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"


def _store(dinfo=None, secrets=None) -> tuple[IdentityStore, tempfile.TemporaryDirectory]:
    tmp = tempfile.TemporaryDirectory()
    root = Path(tmp.name)
    store = IdentityStore(root)
    body = {
        "did": SPARE_DID,
        "model": "xiaomi.router.rd08",
        "mac": MAC,
        "token": TOKEN,
        "miot_key": "miotkeymiotkey12",
        **(dinfo or {}),
        **(secrets or {}),
    }
    # Plant production DID without save_public (which would refuse it).
    if str(body.get("did")) == PROD_DID or body.get("did") == int(PROD_DID):
        (root / "dinfo.json").write_text(
            json.dumps({
                "did": str(body.get("did")),
                "model": body.get("model") or "xiaomi.router.rd08",
                "mac": body.get("mac") or "",
                "bound": False,
            }),
            encoding="utf-8",
        )
        sec = {k: body[k] for k in ("token", "miot_key") if k in body}
        if sec:
            (root / "secrets.json").write_text(json.dumps(sec), encoding="utf-8")
        return store, tmp
    store.save_public(body)
    return store, tmp


class _BindServer:
    """One-shot TCP stand-in for miio_client. Never a real cloud."""

    def __init__(self, reply=None, hang: bool = False, hello_first: bool = False):
        self.reply = reply if reply is not None else {"id": 1, "result": "ok"}
        self.hang = hang
        self.hello_first = hello_first
        self.received: list[dict] = []
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(1)
        self.port = self._srv.getsockname()[1]
        self._thr = threading.Thread(target=self._run, daemon=True)
        self._thr.start()

    def _run(self) -> None:
        try:
            self._srv.settimeout(3)
            conn, _ = self._srv.accept()
        except OSError:
            return
        with conn:
            if self.hello_first:
                conn.sendall(b'{"method":"_internal.hello"}\n')
            if self.hang:
                time.sleep(5)
                return
            buf = b""
            conn.settimeout(2)
            while b"\n" not in buf:
                try:
                    chunk = conn.recv(4096)
                except OSError:
                    return
                if not chunk:
                    return
                buf += chunk
            raw, _ = buf.split(b"\n", 1)
            try:
                self.received.append(json.loads(raw.decode("utf-8")))
            except ValueError:
                return
            try:
                conn.sendall(
                    (json.dumps(self.reply, allow_nan=False) + "\n").encode("utf-8")
                )
            except OSError:
                return

    def close(self) -> None:
        try:
            self._srv.close()
        except OSError:
            pass


class PayloadTests(unittest.TestCase):
    def setUp(self):
        self._env_partner = os.environ.pop("XH_PARTNER_ID", None)
        self._env_mesh = os.environ.pop("XH_MESH_ID", None)

    def tearDown(self):
        if hasattr(self, "tmp"):
            self.tmp.cleanup()
        def _restore(name, prev):
            if prev is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = prev
        _restore("XH_PARTNER_ID", self._env_partner)
        _restore("XH_MESH_ID", self._env_mesh)

    def _assert_rpc_partner(self, value: str, expected: str) -> None:
        self.assertRegex(value, _UUID_RE)
        self.assertEqual(value, expected)
        self.assertNotEqual(value, SPARE_DID)
        self.assertNotEqual(value, PROD_DID)
        self.assertNotEqual(value.lower(), PROD_CAP_DEVICE_ID.lower())

    def test_token_is_hex_of_ascii_bytes(self):
        store, self.tmp = _store()
        payload = cloud_bind.build_payload(
            store, uid=UID, bind_key=BIND_KEY, mesh_id=MESH_ID, now=1700000000
        )
        self.assertEqual(payload["method"], "_sync.device_bind")
        params = payload["params"]
        self.assertEqual(params["token"], TOKEN.encode("ascii").hex())
        self.assertEqual(len(params["token"]), 32)
        self.assertNotEqual(params["token"], TOKEN)
        self.assertEqual(params["uid"], UID)
        self.assertEqual(params["did"], SPARE_DID)
        self.assertEqual(params["model"], "xiaomi.router.rd08")
        self.assertEqual(params["name"], "XiaomiHub_LAN")
        self.assertEqual(params["bindkey"], BIND_KEY)
        self.assertEqual(params["mac"], MAC)
        self.assertEqual(params["time"], 1700000000)
        self._assert_rpc_partner(params["partner_id"], WAN_DEVICE_ID)
        self.assertEqual(params["mesh_id"], MESH_ID)
        self.assertEqual(params["fw_ver"], "1.1.96")
        self.assertNotEqual(params["fw_ver"], "local-sidecar")
        self.assertEqual(params["hw_ver"], "Linux")
        self.assertEqual(params["ssid"], "Wireless")
        self.assertEqual(params["country"], "cn")
        self.assertNotIn("sn", params)
        self.assertNotIn("is_sync_to_third", params)
        self.assertNotIn("reg_info", params)
        ip = params.get("ip")
        if ip is not None:
            self.assertEqual(ip, cloud_bind._unicast_ipv4(ip))
            self.assertTrue(ip)

    def test_partner_id_from_planted_luci_router_id(self):
        store, self.tmp = _store()
        (store.root / "luci_profile.json").write_text(
            json.dumps({"routerId": LAN_DEVICE_ID, "routername": "rd08_minet_0206"}),
            encoding="utf-8",
        )
        payload = cloud_bind.build_payload(
            store, uid=UID, bind_key=BIND_KEY, mesh_id=MESH_ID
        )
        params = payload["params"]
        self._assert_rpc_partner(params["partner_id"], LAN_DEVICE_ID)
        self.assertEqual(params["name"], "rd08_minet_0206")

    def test_partner_id_from_mac_without_luci_profile(self):
        store, self.tmp = _store()
        self.assertFalse((store.root / "luci_profile.json").is_file())
        payload = cloud_bind.build_payload(
            store, uid=UID, bind_key=BIND_KEY, mesh_id=MESH_ID
        )
        self._assert_rpc_partner(payload["params"]["partner_id"], WAN_DEVICE_ID)

    def test_partner_id_prefers_mac_lan_from_dinfo_file(self):
        store, self.tmp = _store()
        path = store.dinfo_path
        data = json.loads(path.read_text(encoding="utf-8"))
        data["mac_lan"] = LAN_MAC
        path.write_text(json.dumps(data), encoding="utf-8")
        payload = cloud_bind.build_payload(
            store, uid=UID, bind_key=BIND_KEY, mesh_id=MESH_ID
        )
        self._assert_rpc_partner(payload["params"]["partner_id"], LAN_DEVICE_ID)
        self.assertEqual(LAN_DEVICE_ID, "51e909cd-ae7b-5d1c-b07b-4e1674580df8")

    def test_partner_id_xh_partner_id_overrides(self):
        store, self.tmp = _store()
        (store.root / "luci_profile.json").write_text(
            json.dumps({"routerId": LAN_DEVICE_ID}),
            encoding="utf-8",
        )
        os.environ["XH_PARTNER_ID"] = OVERRIDE_UUID
        payload = cloud_bind.build_payload(
            store, uid=UID, bind_key=BIND_KEY, mesh_id=MESH_ID
        )
        self._assert_rpc_partner(
            payload["params"]["partner_id"], OVERRIDE_UUID
        )

    def test_partner_id_skips_did_and_production_cap(self):
        store, self.tmp = _store()
        (store.root / "luci_profile.json").write_text(
            json.dumps({"routerId": PROD_CAP_DEVICE_ID}),
            encoding="utf-8",
        )
        os.environ["XH_PARTNER_ID"] = SPARE_DID
        payload = cloud_bind.build_payload(
            store, uid=UID, bind_key=BIND_KEY, mesh_id=MESH_ID
        )
        partner = payload["params"]["partner_id"]
        self._assert_rpc_partner(partner, WAN_DEVICE_ID)
        self.assertNotEqual(partner, SPARE_DID)
        self.assertNotEqual(partner, PROD_CAP_DEVICE_ID)

    def test_partner_id_missing_uuid_is_usage_error(self):
        store, self.tmp = _store(dinfo={"mac": ""})
        with self.assertRaises(cloud_bind.BindUsageError) as ctx:
            cloud_bind.build_payload(store, uid=UID, bind_key=BIND_KEY)
        self.assertIn("partner_id", str(ctx.exception).lower())
        self.assertNotIn(SPARE_DID, str(ctx.exception))
        self.assertFalse(store.dinfo().get("bound"))

    def test_explicit_empty_mesh_id_stays_empty(self):
        store, self.tmp = _store()
        payload = cloud_bind.build_payload(
            store, uid=UID, bind_key=BIND_KEY, mesh_id=""
        )
        self.assertEqual(payload["params"]["mesh_id"], "")
        self._assert_rpc_partner(payload["params"]["partner_id"], WAN_DEVICE_ID)

    def test_garbage_xh_mesh_id_falls_through_to_cap_uuid(self):
        store, self.tmp = _store()
        os.environ["XH_MESH_ID"] = "not-a-uuid"
        payload = cloud_bind.build_payload(
            store, uid=UID, bind_key=BIND_KEY
        )
        self.assertEqual(payload["params"]["mesh_id"], PROD_CAP_DEVICE_ID)
        self.assertNotEqual(payload["params"]["mesh_id"], "not-a-uuid")

    def test_xh_mesh_id_valid_uuid_wins(self):
        store, self.tmp = _store()
        os.environ["XH_MESH_ID"] = OVERRIDE_UUID
        payload = cloud_bind.build_payload(
            store, uid=UID, bind_key=BIND_KEY
        )
        self.assertEqual(payload["params"]["mesh_id"], OVERRIDE_UUID)

    def test_explicit_garbage_mesh_id_does_not_go_on_the_wire(self):
        store, self.tmp = _store()
        payload = cloud_bind.build_payload(
            store, uid=UID, bind_key=BIND_KEY, mesh_id="not-a-uuid"
        )
        self.assertEqual(payload["params"]["mesh_id"], "")

    def test_production_did_refused_before_payload(self):
        store, self.tmp = _store(dinfo={"did": PROD_DID})
        with self.assertRaises(cloud_bind.BindRefused):
            cloud_bind.build_payload(store, uid=UID, bind_key=BIND_KEY)
        self.assertFalse(store.dinfo().get("bound"))

    def test_missing_uid_and_bindkey_is_usage_error(self):
        store, self.tmp = _store()
        with self.assertRaises(cloud_bind.BindUsageError) as ctx:
            cloud_bind.build_payload(store)
        self.assertIn("uid", str(ctx.exception).lower())
        self.assertFalse(store.dinfo().get("bound"))

    def test_payload_sn_country_ip_when_known(self):
        store, self.tmp = _store(secrets={"country": "sg"})
        path = store.dinfo_path
        data = json.loads(path.read_text(encoding="utf-8"))
        data["sn"] = "UNITTESTSN01"
        path.write_text(json.dumps(data), encoding="utf-8")
        self.assertNotIn("sn", store.dinfo())
        with patch.object(cloud_bind, "_bind_ip", return_value="192.168.1.206"):
            payload = cloud_bind.build_payload(
                store, uid=UID, bind_key=BIND_KEY, mesh_id=MESH_ID, now=1700000000
            )
        params = payload["params"]
        self.assertEqual(params["sn"], "UNITTESTSN01")
        self.assertEqual(params["country"], "sg")
        self.assertEqual(params["ip"], "192.168.1.206")
        self.assertEqual(params["fw_ver"], "1.1.96")
        self.assertEqual(params["hw_ver"], "Linux")
        self.assertEqual(params["ssid"], "Wireless")
        self.assertNotIn("is_sync_to_third", params)
        self.assertNotIn("reg_info", params)

    def test_payload_omits_empty_sn_and_non_unicast_ip(self):
        store, self.tmp = _store()
        path = store.dinfo_path
        data = json.loads(path.read_text(encoding="utf-8"))
        data["sn"] = ""
        path.write_text(json.dumps(data), encoding="utf-8")
        with patch.object(cloud_bind, "_bind_ip", return_value=""):
            payload = cloud_bind.build_payload(
                store, uid=UID, bind_key=BIND_KEY, mesh_id=MESH_ID
            )
        params = payload["params"]
        self.assertNotIn("sn", params)
        self.assertNotIn("ip", params)
        self.assertEqual(params["country"], "cn")

    def test_fw_ver_never_local_sidecar(self):
        store, self.tmp = _store()
        with patch.dict(os.environ, {"MIIO_FW_VER": "local-sidecar"}, clear=False):
            payload = cloud_bind.build_payload(
                store, uid=UID, bind_key=BIND_KEY, mesh_id=MESH_ID
            )
        self.assertEqual(payload["params"]["fw_ver"], "1.1.96")
        self.assertNotEqual(payload["params"]["fw_ver"], "local-sidecar")

    def test_fw_ver_follows_valid_miio_fw_ver(self):
        store, self.tmp = _store()
        with patch.dict(os.environ, {"MIIO_FW_VER": "  3.0.24  "}, clear=False):
            payload = cloud_bind.build_payload(
                store, uid=UID, bind_key=BIND_KEY, mesh_id=MESH_ID
            )
        self.assertEqual(payload["params"]["fw_ver"], "3.0.24")


class RpcOkTests(unittest.TestCase):
    def test_accepted_results(self):
        self.assertTrue(cloud_bind.rpc_ok({"id": 1, "result": "ok"}))
        self.assertTrue(cloud_bind.rpc_ok({"id": 1, "result": 0}))
        self.assertTrue(cloud_bind.rpc_ok({"id": 1, "result": [0]}))
        self.assertTrue(cloud_bind.rpc_ok({"id": 1, "result": {"code": 0}}))

    def test_rejected_results(self):
        self.assertFalse(cloud_bind.rpc_ok(None))
        self.assertFalse(cloud_bind.rpc_ok({}))
        self.assertFalse(cloud_bind.rpc_ok({"id": 1}))
        self.assertFalse(cloud_bind.rpc_ok({"id": 1, "error": {"code": -1}}))
        self.assertFalse(cloud_bind.rpc_ok({"id": 1, "result": "failed"}))
        self.assertFalse(cloud_bind.rpc_ok({"id": 1, "result": "error"}))
        self.assertFalse(cloud_bind.rpc_ok({"id": 1, "result": False}))
        self.assertFalse(cloud_bind.rpc_ok({"id": 1, "result": {"code": 1}}))
        self.assertFalse(cloud_bind.rpc_ok({"id": 1, "result": {"code": -1}}))
        self.assertFalse(
            cloud_bind.rpc_ok({"id": 1, "error": {"code": -1}, "result": {"code": 0}})
        )

    def test_unicast_ipv4(self):
        self.assertEqual(cloud_bind._unicast_ipv4("192.168.1.206"), "192.168.1.206")
        self.assertEqual(cloud_bind._unicast_ipv4("0.0.0.0"), "")
        self.assertEqual(cloud_bind._unicast_ipv4("255.255.255.255"), "")
        self.assertEqual(cloud_bind._unicast_ipv4("224.0.0.1"), "")
        self.assertEqual(cloud_bind._unicast_ipv4("not-an-ip"), "")
        self.assertEqual(cloud_bind._unicast_ipv4(""), "")
        self.assertEqual(cloud_bind._unicast_ipv4(None), "")

    def test_bind_ip_refuses_production_host(self):
        import hubconf

        real = hubconf.get

        def with_local(value):
            def fake(key, default=""):
                if key == "local.host":
                    return value
                return real(key, default)
            return fake

        # A blanket hubconf.get mock would also rewrite production.host,
        # so 206 would then compare equal to "production" and be refused.
        with patch("hubconf.get", side_effect=with_local("192.168.1.202")):
            self.assertEqual(cloud_bind._bind_ip(), "")
        with patch("hubconf.get", side_effect=with_local("192.168.001.202")):
            self.assertEqual(cloud_bind._bind_ip(), "")
        with patch("hubconf.get", side_effect=with_local("192.168.1.206")):
            self.assertEqual(cloud_bind._bind_ip(), "192.168.1.206")


class TryBindTests(unittest.TestCase):
    def setUp(self):
        self._env_partner = os.environ.pop("XH_PARTNER_ID", None)
        self._env_mesh = os.environ.pop("XH_MESH_ID", None)

    def tearDown(self):
        if hasattr(self, "tmp"):
            self.tmp.cleanup()
        if hasattr(self, "srv"):
            self.srv.close()
        def _restore(name, prev):
            if prev is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = prev
        _restore("XH_PARTNER_ID", self._env_partner)
        _restore("XH_MESH_ID", self._env_mesh)

    def test_happy_path_persists_bound(self):
        store, self.tmp = _store()
        self.srv = _BindServer()
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs):
            ok = cloud_bind.try_bind(
                store,
                uid=UID,
                bind_key=BIND_KEY,
                mesh_id=MESH_ID,
                host="127.0.0.1",
                port=self.srv.port,
                timeout=2,
            )
        self.assertTrue(ok)
        info = store.dinfo()
        self.assertTrue(info["bound"])
        sec = store.secrets()
        self.assertEqual(sec.get("bind_key"), BIND_KEY)
        self.assertEqual(sec.get("partner_id"), str(UID))
        self.srv._thr.join(timeout=2)
        rpc = self.srv.received[0]
        self.assertEqual(rpc["method"], "_sync.device_bind")
        self.assertEqual(
            rpc["params"]["token"], TOKEN.encode("ascii").hex()
        )
        partner = rpc["params"]["partner_id"]
        self.assertEqual(partner, WAN_DEVICE_ID)
        self.assertNotEqual(partner, str(UID))
        self.assertNotEqual(partner, SPARE_DID)
        text = logs.getvalue()
        self.assertNotIn(BIND_KEY, text)
        self.assertNotIn(TOKEN, text)
        self.assertNotIn(str(UID), text)
        self.assertNotIn(partner, text)

    def test_production_did_refused_store_unchanged(self):
        store, self.tmp = _store(dinfo={"did": PROD_DID})
        before = store.dinfo()
        secrets_before = store.secrets()
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs):
            with self.assertRaises(cloud_bind.BindRefused):
                cloud_bind.try_bind(
                    store, uid=UID, bind_key=BIND_KEY, host="127.0.0.1", port=1
                )
        self.assertEqual(store.dinfo().get("bound"), before.get("bound"))
        self.assertFalse(store.dinfo().get("bound"))
        self.assertEqual(store.secrets().get("bind_key"), secrets_before.get("bind_key"))
        self.assertNotIn(BIND_KEY, logs.getvalue())

    def test_missing_uid_bindkey_is_usage_error(self):
        store, self.tmp = _store()
        with self.assertRaises(cloud_bind.BindUsageError):
            cloud_bind.try_bind(store, host="127.0.0.1", port=1)
        self.assertFalse(store.dinfo().get("bound"))

    def test_timeout_does_not_set_bound(self):
        store, self.tmp = _store()
        self.srv = _BindServer(hang=True)
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs):
            ok = cloud_bind.try_bind(
                store,
                uid=UID,
                bind_key=BIND_KEY,
                host="127.0.0.1",
                port=self.srv.port,
                timeout=0.3,
            )
        self.assertFalse(ok)
        self.assertFalse(store.dinfo().get("bound"))
        self.assertNotIn("bind_key", store.secrets())
        self.assertNotIn(BIND_KEY, logs.getvalue())

    def test_bind_key_never_appears_in_captured_logs(self):
        store, self.tmp = _store()
        self.srv = _BindServer(hello_first=True)
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs):
            cloud_bind.try_bind(
                store,
                uid=UID,
                bind_key=BIND_KEY,
                mesh_id=MESH_ID,
                host="127.0.0.1",
                port=self.srv.port,
                timeout=2,
            )
        text = logs.getvalue()
        self.assertNotIn(BIND_KEY, text)
        self.assertNotIn(TOKEN, text)
        self.assertNotIn("TestBindKey", text)

    def test_rpc_error_does_not_set_bound(self):
        store, self.tmp = _store()
        self.srv = _BindServer(reply={"id": 1, "error": {"code": -1}})
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs):
            ok = cloud_bind.try_bind(
            store,
            uid=UID,
            bind_key=BIND_KEY,
            host="127.0.0.1",
            port=self.srv.port,
            timeout=2,
        )
        self.assertFalse(ok)
        self.assertFalse(store.dinfo().get("bound"))
        self.assertNotIn(BIND_KEY, logs.getvalue())

    def test_result_code_zero_persists_bound(self):
        store, self.tmp = _store()
        self.srv = _BindServer(reply={"id": 1, "result": {"code": 0}})
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs):
            ok = cloud_bind.try_bind(
                store,
                uid=UID,
                bind_key=BIND_KEY,
                mesh_id=MESH_ID,
                host="127.0.0.1",
                port=self.srv.port,
                timeout=2,
            )
        self.assertTrue(ok)
        self.assertTrue(store.dinfo().get("bound"))
        self.srv._thr.join(timeout=2)
        self.assertEqual(len(self.srv.received), 1)
        self.assertEqual(self.srv.received[0]["method"], "_sync.device_bind")
        self.assertNotEqual(self.srv.received[0]["method"], "_internal.hello")
        text = logs.getvalue()
        self.assertNotIn(BIND_KEY, text)
        self.assertNotIn(TOKEN, text)
        self.assertNotIn(str(UID), text)

    def test_result_code_nonzero_does_not_persist(self):
        store, self.tmp = _store()
        self.srv = _BindServer(reply={"id": 1, "result": {"code": 1}})
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs):
            ok = cloud_bind.try_bind(
                store,
                uid=UID,
                bind_key=BIND_KEY,
                host="127.0.0.1",
                port=self.srv.port,
                timeout=2,
            )
        self.assertFalse(ok)
        self.assertFalse(store.dinfo().get("bound"))
        self.assertNotIn(BIND_KEY, logs.getvalue())

    def test_send_path_is_one_json_line_without_hello(self):
        store, self.tmp = _store()
        self.srv = _BindServer(reply={"id": 1, "result": {"code": 0}})
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs):
            ok = cloud_bind.try_bind(
                store,
                uid=UID,
                bind_key=BIND_KEY,
                mesh_id=MESH_ID,
                host="127.0.0.1",
                port=self.srv.port,
                timeout=2,
            )
        self.assertTrue(ok)
        self.srv._thr.join(timeout=2)
        self.assertEqual(len(self.srv.received), 1)
        rpc = self.srv.received[0]
        self.assertEqual(rpc["method"], "_sync.device_bind")
        self.assertEqual(rpc["id"], 1)
        self.assertNotIn("_internal.hello", json.dumps(rpc))
        self.assertNotIn(BIND_KEY, logs.getvalue())
        self.assertNotIn(TOKEN, logs.getvalue())

    def test_credentials_from_env(self):
        store, self.tmp = _store()
        self.srv = _BindServer()
        import os

        os.environ["XH_BIND_UID"] = str(UID)
        os.environ["XH_BIND_KEY"] = BIND_KEY
        self.addCleanup(lambda: os.environ.pop("XH_BIND_UID", None))
        self.addCleanup(lambda: os.environ.pop("XH_BIND_KEY", None))
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs):
            ok = cloud_bind.try_bind(
                store, host="127.0.0.1", port=self.srv.port, timeout=2
            )
        self.assertNotIn(BIND_KEY, logs.getvalue())
        self.assertTrue(ok)
        self.assertTrue(store.dinfo()["bound"])

    def test_already_bound_skips_rpc(self):
        store, self.tmp = _store()
        store.save_public({
            "bound": True, "bind_key": BIND_KEY, "partner_id": str(UID),
        })
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs):
            with patch.object(
                cloud_bind, "send_bind_rpc",
                side_effect=AssertionError("bind must not be sent"),
            ):
                ok = cloud_bind.try_bind(
                    store, uid=UID, bind_key=BIND_KEY
                )
        self.assertTrue(ok)
        self.assertIn("already bound", logs.getvalue())
        self.assertNotIn(BIND_KEY, logs.getvalue())

    def test_force_resends_rp02_re_bind_when_already_bound(self):
        store, self.tmp = _store({"model": "xiaomi.router.rp02"})
        store.save_public({
            "bound": True, "bind_key": BIND_KEY, "partner_id": str(UID),
        })
        self.srv = _BindServer(reply={"id": 1, "result": {"code": 0}})
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs):
            ok = cloud_bind.try_bind(
                store,
                uid=UID,
                bind_key=BIND_KEY,
                mesh_id=PROD_CAP_DEVICE_ID,
                host="127.0.0.1",
                port=self.srv.port,
                timeout=2,
                force=True,
            )
        self.assertTrue(ok)
        self.srv._thr.join(timeout=2)
        self.assertEqual(len(self.srv.received), 1)
        params = self.srv.received[0]["params"]
        self.assertEqual(params["model"], "xiaomi.router.rp02")
        self.assertEqual(params["mesh_id"], PROD_CAP_DEVICE_ID)
        self.assertNotEqual(params["partner_id"], PROD_CAP_DEVICE_ID)
        self.assertNotEqual(params["partner_id"], SPARE_DID)
        self.assertNotIn("is_sync_to_third", params)
        self.assertNotIn("reg_info", params)
        self.assertNotIn("already bound", logs.getvalue())
        self.assertNotIn(BIND_KEY, logs.getvalue())

    def test_xh_bind_force_env_resends(self):
        store, self.tmp = _store()
        store.save_public({
            "bound": True, "bind_key": BIND_KEY, "partner_id": str(UID),
        })
        self.srv = _BindServer(reply={"id": 1, "result": "ok"})
        os.environ["XH_BIND_FORCE"] = "1"
        self.addCleanup(lambda: os.environ.pop("XH_BIND_FORCE", None))
        logs = io.StringIO()
        with contextlib.redirect_stdout(logs):
            ok = cloud_bind.try_bind(
                store,
                uid=UID,
                bind_key=BIND_KEY,
                host="127.0.0.1",
                port=self.srv.port,
                timeout=2,
            )
        self.assertTrue(ok)
        self.srv._thr.join(timeout=2)
        self.assertEqual(len(self.srv.received), 1)
        self.assertEqual(self.srv.received[0]["method"], "_sync.device_bind")
        self.assertNotIn("already bound", logs.getvalue())

    def test_force_bind_without_reply_never_persists_bound(self):
        store, self.tmp = _store()
        # Server that accepts bytes without sending any RPC confirmation.
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def _accept_and_close():
            try:
                conn, _ = srv.accept()
                with conn:
                    conn.recv(4096)
            except OSError:
                pass
            finally:
                srv.close()

        thr = threading.Thread(target=_accept_and_close, daemon=True)
        thr.start()
        self.addCleanup(lambda: thr.join(timeout=2))
        ok = cloud_bind.try_bind(
            store,
            uid=UID,
            bind_key=BIND_KEY,
            host="127.0.0.1",
            port=port,
            timeout=0.5,
            force=True,
        )
        self.assertFalse(ok)
        self.assertFalse(store.dinfo().get("bound"))

    def test_send_bind_rpc_wait_reply_false_returns_pending_not_ok(self):
        srv = _BindServer(reply=None)
        self.addCleanup(srv.close)
        reply = cloud_bind.send_bind_rpc(
            {"id": 9, "method": "_sync.device_bind", "params": {}},
            "127.0.0.1",
            srv.port,
            1.0,
            wait_reply=False,
        )
        self.assertFalse(cloud_bind.rpc_ok(reply))
        self.assertTrue(reply.get("pending"))


if __name__ == "__main__":
    unittest.main()
