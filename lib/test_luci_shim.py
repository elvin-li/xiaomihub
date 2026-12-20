import ast
import contextlib
import importlib.util
import io
import json
import os
import signal
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path
from threading import Barrier, Event, Lock, Thread
from unittest.mock import patch

import hubconf
import miio_info

ROOT = Path(__file__).resolve().parents[1]
_ABSENT = object()
_FEATURE_KEYS = {"netmode", "hardware", "wifi", "apps", "apmode", "system"}
PROD_DID = "100000001"
_LOOPBACK = ("127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost")


def _load_shim(identity_dir: Path):
    os.environ["IDENTITY_DIR"] = str(identity_dir)
    os.environ.setdefault("XIAOMIHUB_ROOT", str(ROOT))
    spec = importlib.util.spec_from_file_location(
        "luci_shim_under_test", ROOT / "luci" / "luci_shim.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _restore_env(name: str, value: str | None) -> None:
    if value is None:
        os.environ.pop(name, None)
    else:
        os.environ[name] = value


def _count_reads(case, path: Path) -> list:
    """A list that grows by one each time the shim reads `path`.

    Patched at `_read_capped`, which is the shim's only reader of platform.conf
    and inventory.json. Three cache tests counted `Path.read_text` calls, and
    when the bound moved onto the read those calls stopped happening — so the
    counter went to zero for both a function that reads once and a function
    that reads on every request, and "the cache works" was being asserted by a
    patch on a call site that no longer exists.

    The patch stays live until the test ends, so a caller starts counting and
    then simply calls; `case` is the TestCase that owns the cleanup.
    """
    reads: list[str] = []
    real = case.mod._read_capped

    def counting(target, cap):
        if Path(target) == path:
            reads.append(str(target))
        return real(target, cap)

    patcher = patch.object(case.mod, "_read_capped", counting)
    patcher.start()
    case.addCleanup(patcher.stop)
    return reads


def _is_loopback_target(address) -> bool:
    host = address[0] if isinstance(address, tuple) else address
    host = str(host or "")
    return host in _LOOPBACK or host.startswith("127.")


@contextlib.contextmanager
def _loopback_only_sockets(seen: list):
    """Fail (and record) anything this process puts on the wire.

    The offline claim is asserted, not inferred: patching only
    `miio_discover.discover` would miss the CAP HTTP fetch, and patching
    only `urlopen` would miss the UDP hello. Every one of them ends in a
    TCP connect or a datagram send, so those are what this blocks.

    Connecting a *datagram* socket is allowed: it transmits nothing, it is
    how `miio_info` / `miio_discover` ask the kernel which local address a
    LAN send would use, and both do it on an offline box on purpose. A
    later send on such a socket is checked against its peer, so the
    exemption cannot smuggle a packet out. Loopback stays usable, so the
    test's own HTTP client is unaffected.
    """
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex
    real_send = socket.socket.send
    real_sendall = socket.socket.sendall
    real_sendto = socket.socket.sendto

    def _check(kind: str, address) -> None:
        if address is None or _is_loopback_target(address):
            return
        host = address[0] if isinstance(address, tuple) else address
        seen.append(f"{kind} {host}")
        raise OSError(f"blocked by the offline test tripwire: {kind} {host}")

    def _peer(sock):
        try:
            return sock.getpeername()
        except OSError:
            return None

    def connect(self, address):
        if self.type == socket.SOCK_STREAM:
            _check("connect", address)
        return real_connect(self, address)

    def connect_ex(self, address):
        if self.type == socket.SOCK_STREAM:
            _check("connect_ex", address)
        return real_connect_ex(self, address)

    def send(self, data, *args):
        _check("send", _peer(self))
        return real_send(self, data, *args)

    def sendall(self, data, *args):
        _check("sendall", _peer(self))
        return real_sendall(self, data, *args)

    def sendto(self, data, *args):
        if args:
            _check("sendto", args[-1])
        return real_sendto(self, data, *args)

    socket.socket.connect = connect
    socket.socket.connect_ex = connect_ex
    socket.socket.send = send
    socket.socket.sendall = sendall
    socket.socket.sendto = sendto
    try:
        yield
    finally:
        socket.socket.connect = real_connect
        socket.socket.connect_ex = real_connect_ex
        socket.socket.send = real_send
        socket.socket.sendall = real_sendall
        socket.socket.sendto = real_sendto


class LuciShimTests(unittest.TestCase):
    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        ident = Path(self.tmp.name)
        (ident / "dinfo.json").write_text(json.dumps({
            "did": "1990000423",
            "model": "xiaomi.router.rd08",
            "mac": "02:00:00:00:04:23",
            "bound": False,
        }))
        (ident / "secrets.json").write_text("{}\n")
        self.mod = _load_shim(ident)

    def tearDown(self):
        if self._ident_env is None:
            os.environ.pop("IDENTITY_DIR", None)
        else:
            os.environ["IDENTITY_DIR"] = self._ident_env
        self.tmp.cleanup()

    def test_init_info_features_and_local_did(self):
        payload = self.mod.init_info()
        self.assertIsInstance(payload.get("features"), dict)
        self.assertEqual(_FEATURE_KEYS, set(payload["features"]))
        self.assertEqual(payload.get("isSupportMesh"), 1)
        self.assertNotEqual(str(payload.get("miioDid")), PROD_DID)
        self.assertEqual(payload.get("model"), "xiaomi.router.rd08")
        dumped = json.dumps(payload)
        self.assertNotIn(PROD_DID, dumped)

    def test_init_info_bound_follows_identity_in_remode(self):
        self.mod.store_dinfo = lambda: {
            "did": "1990000423",
            "model": "xiaomi.router.rd08",
            "bound": True,
        }
        self.mod.current_mesh_role = lambda: {
            "role": "re",
            "reason": "join_ok",
            "cap_detected": True,
            "cap_address": "192.168.1.202:19553",
        }
        payload = self.mod.init_info()
        # WHC RE must not hide 米家 bind: bound=0 here was 盲网关.
        self.assertEqual(payload.get("bound"), 1)
        self.assertEqual(payload.get("connect"), 1)
        self.assertEqual(payload.get("wifi_ap"), 1)
        self.assertEqual(payload.get("features", {}).get("wifi", {}).get("wifi24"), "1")
        self.assertNotIn("mesh_nodes", payload)
        self.assertTrue(self.mod.store_dinfo()["bound"])
        self.assertTrue(self.mod.miio_ot_state()["bound"])

    def test_init_info_bound_follows_identity_when_not_re(self):
        self.mod.store_dinfo = lambda: {
            "did": "1990000423",
            "model": "xiaomi.router.rd08",
            "bound": True,
        }
        for role in ("cap", "alone"):
            with self.subTest(role=role):
                self.mod.current_mesh_role = lambda role=role: {
                    "role": role,
                    "reason": "no_cap",
                    "cap_detected": False,
                    "cap_address": "",
                }
                payload = self.mod.init_info()
                self.assertEqual(payload.get("bound"), 1)
                self.assertEqual(payload.get("connect"), 1)
                self.assertEqual(payload.get("mesh_nodes"), [])
                self.assertTrue(self.mod.store_dinfo()["bound"])

    def test_init_info_remode_uses_identity_display_name(self):
        self.mod.store_dinfo = lambda: {
            "did": "1990000423",
            "model": "xiaomi.router.rd08",
            "bound": True,
            "displayName": "Xiaomi BE6500 Pro",
            "routername": "rd08_minet_0206",
        }
        self.mod.current_mesh_role = lambda: {
            "role": "re",
            "reason": "join_ok",
            "cap_detected": True,
            "cap_address": "192.168.1.202:19553",
        }
        payload = self.mod.init_info()
        self.assertEqual(payload.get("displayName"), "Xiaomi BE6500 Pro")
        self.assertNotEqual(payload.get("displayName"), "XiaomiHub local")
        self.assertEqual(payload.get("bound"), 1)
        self.assertEqual(payload.get("isSupportMesh"), 1)
        self.assertNotEqual(str(payload.get("miioDid")), PROD_DID)
        self.assertNotIn("netmode", payload)
        self.assertNotIn("mesh_nodes", payload)
        dumped = json.dumps(payload)
        self.assertNotIn(PROD_DID, dumped)

    def test_init_info_remode_display_name_falls_back_to_routername(self):
        self.mod.store_dinfo = lambda: {
            "did": "1990000423",
            "model": "xiaomi.router.rd08",
            "bound": True,
            "routername": "rd08_minet_0206",
        }
        self.mod.current_mesh_role = lambda: {
            "role": "re",
            "reason": "join_ok",
            "cap_detected": True,
            "cap_address": "192.168.1.202:19553",
        }
        payload = self.mod.init_info()
        self.assertEqual(payload.get("displayName"), "rd08_minet_0206")
        self.assertNotEqual(payload.get("displayName"), "XiaomiHub local")
        self.assertEqual(payload.get("bound"), 1)
        self.assertEqual(payload.get("isSupportMesh"), 1)

    def test_public_pages_and_init_info_content_type(self):
        httpd = self.mod.BoundedHTTPServer(("127.0.0.1", 0), self.mod.Handler)
        thread = Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            conn = HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=2)
            conn.request("GET", "/")
            resp = conn.getresponse()
            body = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200)
            self.assertIn("text/html", resp.getheader("Content-Type") or "")
            self.assertIn("小米路由器", body)
            self.assertNotIn(PROD_DID, body)

            for path in ("/cgi-bin/luci", "/cgi-bin/luci/web",
                         "/cgi-bin/luci/web/home"):
                conn.request("GET", path)
                resp = conn.getresponse()
                page = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200, path)
                self.assertIn("小米路由器", page)

            conn.request("GET", "/cgi-bin/luci/api/xqsystem/init_info")
            resp = conn.getresponse()
            raw = resp.read()
            self.assertEqual(resp.status, 200)
            self.assertIn("text/html", resp.getheader("Content-Type") or "")
            data = json.loads(raw)
            self.assertIn("features", data)
            self.assertNotEqual(str(data.get("miioDid")), PROD_DID)

            conn.request("GET", "/cgi-bin/luci/api/xqsystem/no_such")
            resp = conn.getresponse()
            err = json.loads(resp.read())
            self.assertEqual(resp.status, 200)
            self.assertEqual(err.get("code"), 401)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_mesh_read_only_and_join_disabled(self):
        self.mod.live_devices = lambda timeout=0.6: []
        httpd = self.mod.BoundedHTTPServer(("127.0.0.1", 0), self.mod.Handler)
        thread = Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            conn = HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=3)
            tok = self.mod.new_stok()
            conn.request(
                "GET",
                f"/cgi-bin/luci/;stok={tok}/api/xqnetwork/scan_mesh_node",
            )
            resp = conn.getresponse()
            raw = resp.read()
            self.assertEqual(resp.status, 200)
            data = json.loads(raw)
            self.assertEqual(data.get("code"), 0)
            self.assertIn("list", data)

            conn.request(
                "POST",
                f"/cgi-bin/luci/;stok={tok}/api/xqnetwork/add_mesh_node",
            )
            resp = conn.getresponse()
            join = json.loads(resp.read())
            self.assertEqual(resp.status, 200)
            self.assertEqual(join.get("code"), 403)
            self.assertEqual(join.get("msg"), "mesh join disabled")

            conn.request("GET", "/cgi-bin/luci/api/xqnetwork/scan_mesh_node")
            resp = conn.getresponse()
            unauth = json.loads(resp.read())
            self.assertEqual(resp.status, 200)
            self.assertEqual(unauth.get("code"), 401)

            conn.request(
                "GET",
                f"/cgi-bin/luci/;stok={tok}/api/misystem/newstatus",
            )
            resp = conn.getresponse()
            ns = json.loads(resp.read())
            self.assertEqual(resp.status, 200)
            self.assertEqual(ns.get("code"), 0)
            dumped = json.dumps(ns)
            self.assertNotIn("passwd", dumped)
            self.assertNotIn("password", dumped.lower())
            self.assertEqual(ns.get("2g", {}).get("ssid"), "Wireless")

            conn.request(
                "GET",
                f"/cgi-bin/luci/;stok={tok}/api/xqnetwork/wifi_detail_all",
            )
            resp = conn.getresponse()
            wifi = json.loads(resp.read())
            self.assertEqual(resp.status, 200)
            self.assertEqual(wifi.get("code"), 0)
            self.assertEqual(wifi.get("info"), [])
            self.assertNotIn("password", json.dumps(wifi).lower())

            info = self.mod.init_info()
            self.assertNotEqual(str(info.get("miioDid")), PROD_DID)

            self.mod.lan_devicelist_payload = lambda: {
                "code": 0,
                "list": [
                    {
                        "mac": "",
                        "onip": "192.168.1.202",
                        "name": "Xiaomi_0001",
                        "hostname": "Xiaomi_0001",
                        "online": 1,
                        "isap": 1,
                        "parent": "",
                        "type": 0,
                        "ip": [{"ip": "192.168.1.202", "online": 1,
                                "downspeed": 0, "upspeed": 0}],
                        "did": "",
                        "model": "RD08",
                    },
                    {
                        "mac": "",
                        "onip": "",
                        "name": "测试灯带",
                        "hostname": "测试灯带",
                        "online": 1,
                        "isap": 0,
                        "parent": "",
                        "type": 0,
                        "ip": [],
                        "did": "200000102",
                        "model": "lemesh.light.wy0c15",
                    },
                ],
            }
            conn.request(
                "GET",
                f"/cgi-bin/luci/;stok={tok}/api/misystem/devicelist",
            )
            resp = conn.getresponse()
            listed = json.loads(resp.read())
            self.assertEqual(listed.get("code"), 0)
            dids = [item.get("did") for item in listed.get("list") or []]
            onips = [item.get("onip") for item in listed.get("list") or []]
            self.assertIn("192.168.1.202", onips)
            self.assertIn("200000102", dids)
            self.assertTrue(
                any("light" in str(item.get("model") or "") for item in listed["list"])
            )
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_lan_devicelist_uses_store_when_cap_present(self):
        called = []
        self.mod.load_device_list = lambda: {
            "devices": [
                {
                    "ip": "192.168.1.202",
                    "did": PROD_DID,
                    "name": "客厅路由器",
                    "model": "xiaomi.router.rd08",
                    "isap": 1,
                    "online": 1,
                }
            ]
        }
        self.mod.refresh_device_list = lambda **_k: called.append("refresh") or {"devices": []}
        self.mod.mesh_snapshot = lambda: called.append("snap") or {"rows": [], "local": {}}
        luci = self.mod.lan_devicelist_payload()
        self.assertEqual(called, [])
        hits = [x for x in luci["list"] if x.get("onip") == "192.168.1.202"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("did"), PROD_DID)
        self.assertEqual(int(hits[0].get("isap") or 0), 1)
        self.assertIsInstance(hits[0].get("onip"), str)

    def test_lan_devicelist_fallback_merges_mesh_snapshot(self):
        saved = []
        inv_only = {
            "ok": True,
            "devices": [
                {
                    "did": PROD_DID,
                    "name": "客厅路由器",
                    "model": "xiaomi.router.rd08",
                    "ip": "",
                    "isap": 1,
                    "source": "inventory",
                }
            ],
        }
        snap = {
            "local": {
                "did": "1990000423",
                "ip": "192.168.1.206",
                "mac": "02:00:00:00:04:23",
                "name": "XiaomiHub_Local",
                "model": "xiaomi.router.rd08",
            },
            "rows": [
                {
                    "did": PROD_DID,
                    "ip": "192.168.1.202",
                    "name": "客厅路由器",
                    "model": "xiaomi.router.rd08",
                }
            ],
        }
        self.mod.load_device_list = lambda: {}
        self.mod.refresh_device_list = lambda **_k: inv_only
        self.mod.mesh_snapshot = lambda: snap
        self.mod._inventory_payload = lambda: {
            "devices": [
                {
                    "id": PROD_DID,
                    "name": "客厅路由器",
                    "model": "xiaomi.router.rd08",
                    "online": True,
                }
            ]
        }
        self.mod.save_device_list = lambda payload, path=None: saved.append(payload)
        luci = self.mod.lan_devicelist_payload()
        hits = [x for x in luci["list"] if x.get("onip") == "192.168.1.202"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("did"), PROD_DID)
        self.assertEqual(int(hits[0].get("isap") or 0), 1)
        self.assertEqual(hits[0].get("model"), "xiaomi.router.rd08")
        self.assertTrue(saved)

    def test_identity_page_write_and_refuse_production(self):
        httpd = self.mod.BoundedHTTPServer(("127.0.0.1", 0), self.mod.Handler)
        thread = Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            conn = HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=2)
            conn.request("GET", "/identity")
            resp = conn.getresponse()
            page = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200)
            self.assertIn("text/html", resp.getheader("Content-Type") or "")
            self.assertIn("填写身份", page)
            self.assertIn("重置 Mesh", page)
            self.assertIn("identity/current", page)
            self.assertIn('name="did"', page)
            self.assertIn('name="luci_password"', page)
            self.assertIn("管理密码", page)
            self.assertNotIn(PROD_DID, page)
            self.assertNotIn('value="XiaomiHub"', page)

            conn.request("GET", "/cgi-bin/luci/identity")
            luci_page = conn.getresponse().read().decode("utf-8")
            self.assertIn("填写身份", luci_page)
            self.assertIn("重置 Mesh", luci_page)
            self.assertIn('name="luci_password"', luci_page)

            conn.request("GET", "/api/state")
            resp = conn.getresponse()
            state = json.loads(resp.read())
            self.assertEqual(resp.status, 200)
            self.assertEqual(state.get("did"), "1990000423")
            self.assertIn("mesh_role", state)
            self.assertIn("join_gate", state)
            self.assertIs(state.get("has_luci_password"), False)
            self.assertNotIn("luci_password", state)
            dumped = json.dumps(state)
            self.assertNotIn('"password"', dumped)
            generated_pw = self.mod.password()
            self.assertNotIn(generated_pw, page)
            self.assertNotIn(generated_pw, dumped)

            tok = self.mod.new_stok()
            payload = json.dumps({
                "did": "1990000999",
                "model": "xiaomi.router.rd08",
                "mac": "02:00:00:00:09:99",
            }).encode()
            conn.request(
                "POST",
                f"/;stok={tok}/identity",
                payload,
                {"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            saved = json.loads(resp.read())
            self.assertEqual(resp.status, 200)
            self.assertEqual(saved.get("did"), "1990000999")
            self.assertEqual(saved.get("mac"), "02:00:00:00:09:99")
            self.assertNotEqual(str(saved.get("did")), PROD_DID)

            refuse = json.dumps({"did": PROD_DID}).encode()
            conn.request(
                "POST",
                f"/;stok={tok}/identity",
                refuse,
                {"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            err = json.loads(resp.read())
            self.assertEqual(resp.status, 200)
            self.assertEqual(err.get("code"), 403)
            self.assertIn("production DID", err.get("msg") or "")

            conn.request(
                "POST",
                f"/;stok={tok}/api/save",
                json.dumps({"did": PROD_DID}).encode(),
                {"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            api_err = json.loads(resp.read())
            self.assertEqual(resp.status, 403)
            self.assertIn("production DID", api_err.get("error") or api_err.get("msg") or "")
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_identity_panel_saves_luci_password_and_empty_keeps_it(self):
        httpd = self.mod.BoundedHTTPServer(("127.0.0.1", 0), self.mod.Handler)
        thread = Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        secret = "panel-admin-pw-not-for-logs"
        try:
            conn = HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=2)
            tok = self.mod.new_stok()
            conn.request(
                "POST",
                f"/;stok={tok}/api/save",
                json.dumps({"did": "1990000999", "luci_password": secret}).encode(),
                {"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            saved = json.loads(resp.read())
            self.assertEqual(resp.status, 200)
            self.assertEqual(saved.get("did"), "1990000999")
            self.assertIs(saved.get("has_luci_password"), True)
            dumped = json.dumps(saved)
            self.assertNotIn(secret, dumped)
            self.assertNotIn("luci_password", saved)
            self.assertEqual(
                self.mod.PASSWORD_PATH.read_text(encoding="utf-8").strip(), secret
            )
            dinfo = json.loads((Path(self.tmp.name) / "dinfo.json").read_text())
            secrets = json.loads((Path(self.tmp.name) / "secrets.json").read_text())
            self.assertNotIn("luci_password", dinfo)
            self.assertNotIn("luci_password", secrets)
            self.assertNotIn(secret, json.dumps(dinfo))
            self.assertNotIn(secret, json.dumps(secrets))

            conn.request("GET", "/api/state")
            state = json.loads(conn.getresponse().read())
            self.assertIs(state.get("has_luci_password"), True)
            self.assertNotIn(secret, json.dumps(state))
            self.assertNotIn("luci_password", state)
            self.assertNotIn('"password"', json.dumps(state))

            conn.request("GET", "/identity")
            page = conn.getresponse().read().decode("utf-8")
            self.assertNotIn(secret, page)
            self.assertIn('name="luci_password"', page)

            conn.request(
                "POST",
                f"/;stok={tok}/api/save",
                json.dumps({"did": "1990000888", "luci_password": ""}).encode(),
                {"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            kept = json.loads(resp.read())
            self.assertEqual(resp.status, 200)
            self.assertEqual(kept.get("did"), "1990000888")
            self.assertIs(kept.get("has_luci_password"), True)
            self.assertEqual(
                self.mod.PASSWORD_PATH.read_text(encoding="utf-8").strip(), secret
            )

            conn.request(
                "POST",
                f"/;stok={tok}/identity",
                json.dumps({"did": "1990000777"}).encode(),
                {"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            omitted = json.loads(resp.read())
            self.assertEqual(resp.status, 200)
            self.assertEqual(omitted.get("did"), "1990000777")
            self.assertEqual(
                self.mod.PASSWORD_PATH.read_text(encoding="utf-8").strip(), secret
            )

            conn.request(
                "POST",
                f"/;stok={tok}/api/save",
                json.dumps({"did": PROD_DID, "luci_password": "should-not-land"}).encode(),
                {"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            refused = json.loads(resp.read())
            self.assertEqual(resp.status, 403)
            self.assertNotIn("should-not-land", json.dumps(refused))
            self.assertEqual(
                self.mod.PASSWORD_PATH.read_text(encoding="utf-8").strip(), secret
            )

            conn.request(
                "POST",
                f"/;stok={tok}/api/save",
                json.dumps({"luci_password": "bad\nline"}).encode(),
                {"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            bad = json.loads(resp.read())
            self.assertEqual(resp.status, 403)
            err = bad.get("error") or bad.get("msg") or ""
            self.assertIn("luci_password", err)
            self.assertNotIn("bad", err)
            self.assertEqual(
                self.mod.PASSWORD_PATH.read_text(encoding="utf-8").strip(), secret
            )
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_identity_save_rejects_bad_did_and_mac(self):
        httpd = self.mod.BoundedHTTPServer(("127.0.0.1", 0), self.mod.Handler)
        thread = Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            conn = HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=2)
            tok = self.mod.new_stok()
            for bad in (
                {"did": "not-a-did"},
                {"did": "123; rm -rf /"},
                {"mac": "zz:zz:zz:zz:zz:zz"},
                {"mac": "aa:bb:cc"},
            ):
                conn.request(
                    "POST",
                    f"/;stok={tok}/api/save",
                    json.dumps(bad).encode(),
                    {"Content-Type": "application/json"},
                )
                resp = conn.getresponse()
                err = json.loads(resp.read())
                self.assertEqual(resp.status, 403, bad)
                self.assertIn("invalid", (err.get("error") or "").lower(), bad)
            # identity on disk unchanged
            conn.request("GET", "/api/state")
            state = json.loads(conn.getresponse().read())
            self.assertEqual(state.get("did"), "1990000423")
            self.assertEqual(state.get("mac"), "02:00:00:00:04:23")
            # empty fields are still allowed (keep current values)
            conn.request(
                "POST",
                f"/;stok={tok}/api/save",
                json.dumps({"did": "", "mac": "", "model": "xiaomi.router.rd08"}).encode(),
                {"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            json.loads(resp.read())
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_validate_identity_helper(self):
        self.mod.validate_identity({"did": "1990000423", "mac": "aa:bb:cc:dd:ee:ff"})
        self.mod.validate_identity({})
        with self.assertRaises(ValueError):
            self.mod.validate_identity({"did": "0x123"})
        with self.assertRaises(ValueError):
            self.mod.validate_identity({"mac": "aabbccddeeff"})

    def test_validate_identity_did_is_ascii_digits(self):
        """`\\d` is the whole Nd category, and int() folds every spelling in it.

        A stored did of "１２３" was echoed verbatim by /api/state,
        get_miot_did and init_info while response_dinfo() and
        lan/miio_lan._did_bytes() put 123 on the wire.
        """
        for did in (
            "\uff11\uff12\uff13",              # fullwidth 123
            "\u0668\u0666\u0664",              # arabic-indic 864
            "\u09e7\u09e8\u09e9",              # bengali 123
            "1\uff123",                        # one folded digit in the middle
        ):
            with self.subTest(did=did):
                with self.assertRaises(ValueError):
                    self.mod.validate_identity({"did": did})
        # The ascii spellings int() also folds stay refused, and a plain
        # decimal did stays accepted.
        for did in ("+123", "1_23", " 12 3", "12.3"):
            with self.subTest(did=did):
                with self.assertRaises(ValueError):
                    self.mod.validate_identity({"did": did})
        for did in ("0", "123", "1990000423", "9" * 20):
            with self.subTest(did=did):
                self.mod.validate_identity({"did": did})

    def test_a_refused_did_or_mac_is_quoted_bounded(self):
        """The message is a reply, so its size is not the peer's to choose.

        Both refusals go out as the JSON `error`/`msg` on /api/save and
        miio_ot, and as the line the identity panel echoes into its page.
        Quoting the whole value made a MAX_BODY_BYTES field a
        MAX_BODY_BYTES answer — an HTML document's worth, on the panel route.
        """
        for key in ("did", "mac"):
            with self.subTest(key=key):
                with self.assertRaises(ValueError) as ctx:
                    self.mod.validate_identity({key: "9" * 40000 + "z"})
                msg = str(ctx.exception)
                self.assertLess(len(msg), 200, len(msg))
                self.assertIn("...", msg)
                self.assertIn(f"invalid {key}", msg)

    def test_a_short_refused_value_is_still_named_in_full(self):
        # The bound must not cost the operator the message: a did and a mac
        # are twenty digits and seventeen characters, so nothing legitimate
        # reaches the cut.
        with self.assertRaises(ValueError) as ctx:
            self.mod.validate_identity({"did": "0x123"})
        self.assertIn("'0x123'", str(ctx.exception))
        self.assertNotIn("...", str(ctx.exception))
        with self.assertRaises(ValueError) as ctx:
            self.mod.validate_identity({"mac": "aabbccddeeff"})
        self.assertIn("'aabbccddeeff'", str(ctx.exception))

    def test_a_refused_value_is_printable_in_the_message(self):
        # It is echoed into a reply and read off a terminal, so the quoting
        # is ascii()'s, not repr()'s: the fullwidth spelling of a did is
        # refused *because* of the characters it is made of, and a message
        # that renders them as digits says nothing about why.
        with self.assertRaises(ValueError) as ctx:
            self.mod.validate_identity({"did": "\uff11\uff12\uff13"})
        msg = str(ctx.exception)
        self.assertNotIn("\uff11", msg)
        self.assertIn("\\uff11", msg)
        with self.assertRaises(ValueError) as ctx:
            self.mod.validate_identity({"mac": "aa:bb:cc:dd:ee:\u2028f"})
        self.assertNotIn("\u2028", str(ctx.exception))

    def test_stok_store_thread_safety_smoke(self):
        errors: list[BaseException] = []

        def churn():
            try:
                for _ in range(200):
                    tok = self.mod.new_stok()
                    self.assertTrue(self.mod.stok_valid(tok))
            except BaseException as exc:  # noqa: BLE001 - surface in main thread
                errors.append(exc)

        threads = [Thread(target=churn) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

    def test_sigterm_handler_stops_serve_forever_then_close(self):
        httpd = self.mod.BoundedHTTPServer(("127.0.0.1", 0), self.mod.Handler)
        prev = self.mod.install_sigterm_handler(httpd)
        thread = Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            # Serving before the signal…
            conn = HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=2)
            conn.request("GET", "/api/state")
            self.assertEqual(conn.getresponse().status, 200)
            conn.close()
            # …then SIGTERM (handler runs on this main thread, like main()).
            signal.raise_signal(signal.SIGTERM)
            thread.join(timeout=5)
            self.assertFalse(thread.is_alive(), "serve_forever did not stop")
        finally:
            signal.signal(signal.SIGTERM, prev)
            httpd.server_close()
        # server_close released the listening socket.
        self.assertEqual(httpd.socket.fileno(), -1)

    def test_sigterm_handler_off_the_main_thread_is_a_case_not_an_error(self):
        """signal.signal() raises ValueError off the main thread.

        lan/run.py and ot/mock_ot.py both treat "not the main thread" as a
        case; this entrypoint raised out of it instead, and it raised *after*
        the listener was bound.
        """
        httpd = self.mod.BoundedHTTPServer(("127.0.0.1", 0), self.mod.Handler)
        result: list[object] = []

        def call():
            try:
                result.append(("ok", self.mod.install_sigterm_handler(httpd)))
            except BaseException as exc:  # noqa: BLE001 - surfaced below
                result.append(("raised", exc))

        thread = Thread(target=call)
        thread.start()
        thread.join(timeout=5)
        try:
            self.assertFalse(thread.is_alive())
            self.assertEqual([kind for kind, _ in result], ["ok"])
            self.assertIsNone(result[0][1])
        finally:
            httpd.server_close()

    def test_main_releases_the_listener_when_startup_fails_after_the_bind(self):
        """The bound socket is released on every way out of main().

        Between the bind and serve_forever() there were three statements with
        no finally over them, and install_sigterm_handler() was one of them: a
        raise there left the shim's port held by a process no longer serving on
        it, for as long as anything kept the traceback that kept the frame.
        Measured that way rather than through the thread, because a
        ValueError is only one of the things those three statements can raise
        and the missing finally is the defect.
        """
        created = []
        real_server = self.mod.BoundedHTTPServer

        class Recording(real_server):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                created.append(self)

        boom = RuntimeError("startup failed after the bind")
        with patch.object(self.mod, "BoundedHTTPServer", Recording), \
                patch.object(self.mod, "PORT", 0), \
                patch.object(self.mod, "install_sigterm_handler", side_effect=boom):
            with self.assertRaises(RuntimeError):
                self.mod.main([])
        self.assertEqual(len(created), 1, "main() did not build a server")
        # -1 is what socket.close() leaves behind: the listener is gone
        # rather than waiting on a garbage collection that may never run.
        self.assertEqual(created[0].socket.fileno(), -1)

    def test_sigterm_process_exits_cleanly_default_loopback(self):
        env = dict(os.environ)
        env["IDENTITY_DIR"] = self.tmp.name
        env["XIAOMIHUB_ROOT"] = str(ROOT)
        env["LUCI_PORT"] = "0"  # ephemeral port; nothing else may race for it
        env.pop("LUCI_BIND", None)  # default bind must stay loopback
        proc = subprocess.Popen(
            [sys.executable, str(ROOT / "luci" / "luci_shim.py")],
            env=env,
            stderr=subprocess.PIPE,
            text=True,
        )
        lines: list[str] = []
        started = Event()

        def _reader():
            for line in proc.stderr:
                lines.append(line)
                if "luci shim http://" in line:
                    started.set()

        reader = Thread(target=_reader, daemon=True)
        reader.start()
        try:
            if not started.wait(10):
                self.fail("shim did not start: " + "".join(lines))
            proc.send_signal(signal.SIGTERM)
            self.assertEqual(proc.wait(timeout=10), 0)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
            reader.join(timeout=5)
            proc.stderr.close()
        out = "".join(lines)
        self.assertIn("http://127.0.0.1:", out)  # loopback default kept
        self.assertIn("SIGTERM", out)
        self.assertIn("server closed", out)

    def test_sigterm_lets_a_request_already_in_flight_finish(self):
        """What BoundedHTTPServer.drain() is for, through a real signal.

        daemon_threads is what keeps a stuck handler from holding the process
        open, and it cuts both ways: main() returning used to take every
        handler thread with it, wherever it had got to. /api/save is the
        request that makes that visible — it is the route the operator's panel
        POSTs to, the write is atomic so there is nothing to repair, and a
        peer that gets a dropped connection has no way to tell whether it
        happened. Here the body is still arriving when the signal lands.
        """
        env = dict(os.environ)
        env["IDENTITY_DIR"] = self.tmp.name
        env["XIAOMIHUB_ROOT"] = str(ROOT)
        env["LUCI_PORT"] = "0"
        env["LUCI_PASSWORD"] = "sigterm-test-password"
        env.pop("LUCI_BIND", None)
        proc = subprocess.Popen(
            [sys.executable, str(ROOT / "luci" / "luci_shim.py")],
            env=env,
            stderr=subprocess.PIPE,
            text=True,
        )
        lines: list[str] = []
        started = Event()
        port: list[int] = []

        def _reader():
            for line in proc.stderr:
                lines.append(line)
                if "luci shim http://127.0.0.1:" in line and not port:
                    port.append(int(line.split("127.0.0.1:")[1].split("/")[0]))
                    started.set()

        reader = Thread(target=_reader, daemon=True)
        reader.start()
        raw = b""
        try:
            if not started.wait(10):
                self.fail("shim did not start: " + "".join(lines))
            conn = HTTPConnection("127.0.0.1", port[0], timeout=5)
            conn.request("GET", "/cgi-bin/luci/api/xqsystem/login_challenge")
            nonce = json.loads(conn.getresponse().read())["nonce"]
            conn.request(
                "POST",
                "/cgi-bin/luci/api/xqsystem/login",
                json.dumps({
                    "username": "admin",
                    "nonce": nonce,
                    "password": self.mod.hash_password(nonce, env["LUCI_PASSWORD"], 1),
                }),
                {"Content-Type": "application/json"},
            )
            tok = json.loads(conn.getresponse().read())["token"]
            conn.close()
            body = b'{"did": "1990000777"}'
            with socket.create_connection(("127.0.0.1", port[0]),
                                          timeout=10) as sock:
                sock.sendall(
                    f"POST /;stok={tok}/api/save HTTP/1.1\r\nHost: 127.0.0.1\r\n".encode()
                    + b"Content-Type: application/json\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode()
                    + body[:8]
                )
                time.sleep(0.3)  # the handler is now inside the body read
                proc.send_signal(signal.SIGTERM)
                time.sleep(0.3)  # …and the listener is gone by now
                sock.sendall(body[8:])
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
            self.assertEqual(proc.wait(timeout=10), 0)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
            reader.join(timeout=5)
            proc.stderr.close()
        out = "".join(lines)
        self.assertIn(b" 200 ", raw.split(b"\r\n", 1)[0], raw[:200])
        self.assertIn("SIGTERM", out)
        self.assertIn("server closed", out)
        # The reply is not the claim; the store is.
        written = json.loads((Path(self.tmp.name) / "dinfo.json").read_text())
        self.assertEqual(written.get("did"), "1990000777")

    def test_advertise_lan_ip_from_hub_and_env(self):
        saved = {
            k: os.environ.pop(k, None) for k in ("MIIO_ADVERTISE_IP", "MDNS_IP")
        }
        try:
            self.assertEqual(self.mod.advertise_lan_ip(), "192.168.1.206")
            os.environ["MIIO_ADVERTISE_IP"] = "192.168.1.206"
            self.assertEqual(self.mod.advertise_lan_ip(), "192.168.1.206")
            os.environ["MIIO_ADVERTISE_IP"] = "10.9.8.7"
            self.assertEqual(self.mod.advertise_lan_ip(), "10.9.8.7")
        finally:
            for key, val in saved.items():
                if val is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = val


    def test_stok_literal_and_percent_encoded_semicolon(self):
        httpd = self.mod.BoundedHTTPServer(("127.0.0.1", 0), self.mod.Handler)
        thread = Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            conn = HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=2)
            tok = self.mod.new_stok()
            for path in (
                f"/cgi-bin/luci/;stok={tok}/api/xqsystem/get_miot_did",
                f"/cgi-bin/luci/%3Bstok={tok}/api/xqsystem/get_miot_did",
                f"/cgi-bin/luci/%3bstok={tok}/api/xqsystem/get_miot_did",
            ):
                conn.request("GET", path)
                resp = conn.getresponse()
                data = json.loads(resp.read())
                self.assertEqual(resp.status, 200, path)
                self.assertEqual(data.get("code"), 0, path)
                self.assertEqual(data.get("did"), "1990000423", path)

            handler = object.__new__(self.mod.Handler)
            handler.path = f"/cgi-bin/luci/%3Bstok={tok}/api/misystem/status"
            split_tok, api, via_luci = handler._split()
            self.assertEqual(split_tok, tok)
            self.assertEqual(api, "api/misystem/status")
            self.assertTrue(via_luci)
            handler.path = f"/cgi-bin/luci/;stok={tok}/api/misystem/status"
            split_tok, api, via_luci = handler._split()
            self.assertEqual(split_tok, tok)
            self.assertEqual(api, "api/misystem/status")
            self.assertTrue(via_luci)

            conn.request(
                "GET",
                "/cgi-bin/luci/%3Bstok=not-a-token/api/xqsystem/get_miot_did",
            )
            resp = conn.getresponse()
            bad = json.loads(resp.read())
            self.assertEqual(resp.status, 200)
            self.assertEqual(bad.get("code"), 401)
            self.assertEqual(bad.get("msg"), "Invalid token")
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_topo_graph_capmode_no_stok(self):
        self.mod.live_devices = lambda timeout=0.6: []
        self.mod.current_mesh_role = lambda: {
            "role": "cap",
            "reason": "no_cap",
            "cap_detected": False,
            "cap_address": "",
        }
        self.mod.mesh_snapshot = lambda: {
            "local": {
                "did": "1990000423",
                "ip": "192.168.1.206",
                "name": "XiaomiHub_Local",
                "model": "xiaomi.router.rd08",
            },
            "rows": [
                {
                    "did": PROD_DID,
                    "ip": "192.168.1.202",
                    "name": "客厅路由器",
                    "model": "xiaomi.router.rd08",
                }
            ],
        }
        httpd = self.mod.BoundedHTTPServer(("127.0.0.1", 0), self.mod.Handler)
        thread = Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            conn = HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=2)
            conn.request("GET", "/cgi-bin/luci/api/misystem/topo_graph")
            resp = conn.getresponse()
            data = json.loads(resp.read())
            self.assertEqual(resp.status, 200)
            self.assertEqual(data.get("code"), 0)
            graph = data.get("graph") or {}
            self.assertEqual(graph.get("ip"), "192.168.1.206")
            self.assertEqual(graph.get("did"), "1990000423")
            self.assertEqual(graph.get("mode"), 0)
            self.assertNotEqual(graph.get("ip"), "192.168.1.202")
            leafs = graph.get("leafs") or []
            self.assertTrue(leafs)
            self.assertEqual(leafs[0].get("ip"), "192.168.1.202")
            for leaf in leafs:
                self.assertNotIn(leaf.get("link_type"), ("wired", "wireless"))
                self.assertNotIn("scanForCap", leaf)
            dumped = json.dumps(data)
            self.assertNotIn("100000001", graph.get("ip") or "")
            self.assertIn("1990000423", dumped)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_topo_graph_capmode_includes_portable_remotes(self):
        self.mod.current_mesh_role = lambda: {
            "role": "cap",
            "reason": "no_cap",
            "cap_detected": False,
            "cap_address": "",
        }
        self.mod.mesh_snapshot = lambda: {
            "local": {
                "did": "1990000423",
                "ip": "192.168.1.206",
                "name": "XiaomiHub_Local",
                "model": "xiaomi.router.rd08",
            },
            "rows": [
                {
                    "did": "100000001",
                    "ip": "192.168.1.202",
                    "name": "客厅路由器",
                    "model": "xiaomi.router.rd08",
                }
            ],
        }
        self.mod._inventory_payload = lambda: {
            "devices": [
                {
                    "id": "blt.3.synthetic0001",
                    "name": "无线开关1",
                    "model": "lumi.remote.mcn001",
                    "roomName": "主卧",
                },
                {
                    "id": "200000103",
                    "name": "阅读灯",
                    "model": "lemesh.switch.sw0a02",
                    "roomName": "主卧",
                },
                {
                    "id": "blt.3.synthetic0002",
                    "name": "灯开关",
                    "model": "yeelink.remote.contrl",
                    "roomName": "主卧",
                },
                {
                    "id": "blt.3.synthetic0003",
                    "name": "无线开关2",
                    "model": "linp.sensor_ht.ks1bp",
                    "roomName": "主卧",
                },
                {
                    "id": "blt.3.synthetic0004",
                    "name": "插座开关",
                    "model": "linp.sensor_ht.ks2bb",
                    "roomName": "厨房",
                },
                {
                    "id": "1990000423",
                    "name": "this box",
                    "model": "lumi.remote.mcn001",
                },
                {
                    "id": "100000001",
                    "name": "already a snapshot leaf",
                    "model": "lumi.remote.mcn001",
                },
            ]
        }
        graph = self.mod.topo_graph()["graph"]
        leafs = graph.get("leafs") or []
        by_did = {leaf.get("did"): leaf for leaf in leafs}
        self.assertEqual(leafs[0].get("did"), "100000001")
        self.assertEqual(
            [leaf.get("did") for leaf in leafs].count("100000001"), 1
        )
        self.assertIn("blt.3.synthetic0001", by_did)
        self.assertIn("blt.3.synthetic0002", by_did)
        self.assertIn("blt.3.synthetic0003", by_did)
        self.assertNotIn("200000103", by_did)
        self.assertNotIn("blt.3.synthetic0004", by_did)
        self.assertNotIn("1990000423", by_did)
        remote = by_did["blt.3.synthetic0001"]
        self.assertEqual(remote.get("ip"), "")
        self.assertEqual(remote.get("name"), "无线开关1")
        self.assertEqual(remote.get("hardware"), "MCN001")
        self.assertEqual(remote.get("mode"), 0)
        self.assertEqual(remote.get("leafs"), [])
        self.assertNotIn("link_type", remote)
        self.assertNotIn("scanForCap", remote)
        self.assertEqual(by_did["blt.3.synthetic0002"].get("hardware"), "CONTRL")
        self.assertEqual(by_did["blt.3.synthetic0003"].get("hardware"), "KS1BP")

    def test_topo_graph_remode_skips_portable_remotes(self):
        self.mod.current_mesh_role = lambda: {
            "role": "re",
            "reason": "join_ok",
            "cap_detected": True,
            "cap_address": "192.168.1.202:19553",
        }
        self.mod.mesh_snapshot = lambda: {
            "local": {
                "did": "1990000423",
                "ip": "192.168.1.206",
                "name": "XiaomiHub_Local",
                "model": "xiaomi.router.rd08",
            },
            "rows": [
                {
                    "did": "100000001",
                    "ip": "192.168.1.202",
                    "name": "客厅路由器",
                    "model": "xiaomi.router.rd08",
                }
            ],
        }
        self.mod._inventory_payload = lambda: {
            "devices": [
                {
                    "id": "blt.3.synthetic0001",
                    "name": "无线开关1",
                    "model": "lumi.remote.mcn001",
                }
            ]
        }
        data = self.mod.topo_graph()
        self.assertEqual(data.get("show"), 0)
        self.assertEqual(data.get("code"), 0)
        self.assertNotIn("note", data)
        graph = data.get("graph") or {}
        self.assertEqual(graph.get("ip"), self.mod.advertise_lan_ip())
        self.assertEqual(graph.get("name"), self.mod.profile()["routername"])
        self.assertEqual(graph.get("hardware"), "RD08")
        self.assertEqual(graph.get("mode"), 3)
        self.assertEqual(graph.get("channel"), "release")
        self.assertEqual(graph.get("color"), 100)
        self.assertEqual(graph.get("ssid"), "Wireless")
        self.assertEqual(graph.get("locale"), "default")
        self.assertNotEqual(graph.get("locale"), "主卧")
        self.assertNotIn("leafs", graph)
        self.assertNotIn("did", graph)
        self.assertNotIn("note", graph)
        dumped = json.dumps(data)
        self.assertNotIn(PROD_DID, dumped)
        self.assertNotIn("blt.3.synthetic0001", dumped)
        self.assertNotIn("无线开关1", dumped)
        self.assertNotIn("客厅路由器", dumped)
        self.assertNotEqual(graph.get("ip"), "192.168.1.202")

    def test_topo_graph_remode_not_cap_root(self):
        self.mod.live_devices = lambda timeout=0.6: []
        self.mod.current_mesh_role = lambda: {
            "role": "re",
            "reason": "join_ok",
            "cap_detected": True,
            "cap_address": "192.168.1.202:19553",
        }
        self.mod.mesh_snapshot = lambda: {
            "local": {
                "did": "1990000423",
                "ip": "192.168.1.206",
                "name": "XiaomiHub_Local",
                "model": "xiaomi.router.rd08",
            },
            "rows": [],
        }
        httpd = self.mod.BoundedHTTPServer(("127.0.0.1", 0), self.mod.Handler)
        thread = Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            conn = HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=2)
            conn.request("GET", "/cgi-bin/luci/api/misystem/topo_graph")
            resp = conn.getresponse()
            data = json.loads(resp.read())
            self.assertEqual(resp.status, 200)
            self.assertEqual(data.get("code"), 0)
            self.assertEqual(data.get("show"), 0)
            self.assertNotIn("note", data)
            graph = data.get("graph") or {}
            self.assertEqual(graph.get("ip"), self.mod.advertise_lan_ip())
            self.assertEqual(graph.get("mode"), 3)
            self.assertNotEqual(graph.get("mode"), 0)
            self.assertNotIn("leafs", graph)
            self.assertNotIn("did", graph)
            dumped = json.dumps(data)
            self.assertNotIn(PROD_DID, dumped)
            self.assertNotEqual(graph.get("ip"), "192.168.1.202")
        finally:
            httpd.shutdown()
            httpd.server_close()


class ShimOfflineTests(unittest.TestCase):
    """XH_OFFLINE=1 / loopback-only: no live fetch, and no crash on junk.

    Every case pins the whole set of offline switches the shim reads, so the
    suite asserts the same things under `XH_OFFLINE=1 sh scripts/test.sh` as
    under a bare run.
    """

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self._root_env = os.environ.get("XIAOMIHUB_ROOT")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        ident = Path(self.tmp.name)
        (ident / "dinfo.json").write_text(json.dumps({
            "did": "1990000423",
            "model": "xiaomi.router.rd08",
            "mac": "02:00:00:00:04:23",
            "bound": False,
        }))
        (ident / "secrets.json").write_text("{}\n")
        os.environ["XIAOMIHUB_ROOT"] = str(ident)
        self.addCleanup(_restore_env, "XIAOMIHUB_ROOT", self._root_env)
        self.mod = _load_shim(ident)
        self.addCleanup(_restore_env, "IDENTITY_DIR", self._ident_env)
        self.pin_env()

    def pin_env(self, **values):
        for name in self.mod.OFFLINE_ENV_VARS:
            self.addCleanup(_restore_env, name, os.environ.get(name))
        for name in self.mod.OFFLINE_ENV_VARS:
            _restore_env(name, values.get(name))

    def _no_live_devices(self):
        """live_devices() is the miio hello, so calling it is the bug."""
        def boom(*_a, **_k):
            raise AssertionError("offline shim asked for a live device scan")

        self.mod.live_devices = boom

    def test_offline_env_spellings(self):
        for name in self.mod.OFFLINE_ENV_VARS:
            for value in ("1", "true", "TRUE", "yes", "on", " 1 "):
                with self.subTest(name=name, value=value):
                    self.pin_env(**{name: value})
                    self.assertTrue(self.mod.offline_mode())
            for value in ("", "0", "false", "no", "off", "maybe"):
                with self.subTest(name=name, value=value):
                    self.pin_env(**{name: value})
                    self.assertFalse(self.mod.offline_mode())

    def test_env_floor_beats_an_in_process_online_request(self):
        self.assertFalse(self.mod.offline_mode(False))
        self.assertTrue(self.mod.offline_mode(True))
        for name in self.mod.OFFLINE_ENV_VARS:
            with self.subTest(name=name):
                self.pin_env(**{name: "1"})
                self.assertTrue(self.mod.offline_mode(False))

    def test_offline_switches_cover_both_helpers(self):
        """One XH_OFFLINE=1 must silence the CAP fetch and the miio hello."""
        import device_list
        import mesh_view

        self.assertIn("XH_OFFLINE", self.mod.OFFLINE_ENV_VARS)
        self.assertIn("XH_LUCI_OFFLINE", self.mod.OFFLINE_ENV_VARS)
        for name in (*device_list.OFFLINE_ENV_VARS, *mesh_view.OFFLINE_ENV_VARS):
            self.assertIn(name, self.mod.OFFLINE_ENV_VARS)

    def test_mesh_snapshot_offline_never_scans(self):
        self.pin_env(XH_OFFLINE="1")
        self._no_live_devices()
        snap = self.mod.mesh_snapshot()
        self.assertEqual(snap["rows"], [])
        self.assertEqual(snap["local"]["did"], "1990000423")

    def test_mesh_snapshot_shim_scoped_switch_also_stops_the_scan(self):
        """mesh_view cannot see XH_LUCI_OFFLINE, so the shim must act on it."""
        self.pin_env(XH_LUCI_OFFLINE="1")
        self._no_live_devices()
        self.assertEqual(self.mod.mesh_snapshot()["rows"], [])

    def test_mesh_snapshot_online_still_scans(self):
        self.mod.live_devices = lambda timeout=0.6: [
            {"did": PROD_DID, "ip": "192.168.1.202", "model": "xiaomi.router.rd08"}
        ]
        rows = self.mod.mesh_snapshot()["rows"]
        self.assertEqual([r.get("ip") for r in rows], ["192.168.1.202"])

    def test_mesh_snapshot_drops_junk_rows(self):
        for found in ("not-a-list", {"did": PROD_DID}, [None, 7, "x"], None):
            with self.subTest(found=found):
                self.mod.live_devices = lambda timeout=0.6, _f=found: _f
                self.assertEqual(self.mod.mesh_snapshot()["rows"], [])

    def test_mesh_snapshot_degrades_when_the_view_raises(self):
        self.pin_env(XH_OFFLINE="1")

        def boom(*_a, **_k):
            raise ValueError("corrupt inventory")

        self.mod.snapshot = boom
        snap = self.mod.mesh_snapshot()
        self.assertEqual(snap["rows"], [])
        self.assertEqual(snap["local"]["did"], "1990000423")
        self.assertEqual(snap["local"]["model"], "xiaomi.router.rd08")

    def _record_refresh(self) -> list:
        calls: list = []

        def refresh(**kwargs):
            calls.append(kwargs)
            return {"devices": []}

        self.mod.refresh_device_list = refresh
        return calls

    def test_devicelist_offline_pins_the_refresh_and_skips_the_scan(self):
        self.pin_env(XH_OFFLINE="1")
        self._no_live_devices()
        calls = self._record_refresh()
        self.mod.load_device_list = lambda: {}
        self.mod.save_device_list = lambda payload, path=None: None
        self.mod._inventory_payload = lambda: {
            "devices": [
                {"id": PROD_DID, "name": "客厅路由器", "model": "xiaomi.router.rd08"}
            ]
        }
        luci = self.mod.lan_devicelist_payload()
        self.assertEqual(calls, [{"scan": False, "offline": True}])
        self.assertEqual(luci.get("code"), 0)
        dids = [row.get("did") for row in luci.get("list") or []]
        self.assertIn(PROD_DID, dids)

    def test_devicelist_online_keeps_the_historical_refresh_call(self):
        calls = self._record_refresh()
        self.mod.load_device_list = lambda: {}
        self.mod.mesh_snapshot = lambda: {"local": {}, "rows": []}
        self.mod.save_device_list = lambda payload, path=None: None
        self.mod._inventory_payload = lambda: None
        self.mod.lan_devicelist_payload()
        self.assertEqual(calls, [{"scan": False}])

    def test_repeat_devicelist_gets_do_not_refetch_the_cap(self):
        # Without a CAP on the LAN — the default posture — every GET used
        # to make its own pair of HTTP attempts to production.host, on its
        # own handler thread, while the app polls this endpoint.
        calls = self._record_refresh()
        self.mod.load_device_list = lambda: {}
        self.mod.mesh_snapshot = lambda: {"local": {}, "rows": []}
        self.mod.save_device_list = lambda payload, path=None: None
        self.mod._inventory_payload = lambda: None
        for _ in range(10):
            luci = self.mod.lan_devicelist_payload()
            self.assertEqual(luci.get("code"), 0)
        self.assertEqual(calls, [{"scan": False}])
        # The window is a cooldown, not a one-shot.
        self.mod.REFRESH_GATE.reset()
        self.mod.lan_devicelist_payload()
        self.assertEqual(len(calls), 2)

    def test_a_skipped_refresh_still_answers_a_full_list(self):
        # Skipping the live fetch must not thin the response: the
        # inventory-plus-mesh fallback below already answers the request.
        calls = self._record_refresh()
        self.mod.load_device_list = lambda: {}
        self.mod.save_device_list = lambda payload, path=None: None
        self.mod.mesh_snapshot = lambda: {"local": {}, "rows": []}
        self.mod._inventory_payload = lambda: {
            "devices": [
                {"id": PROD_DID, "name": "客厅路由器", "model": "xiaomi.router.rd08"}
            ]
        }
        first = self.mod.lan_devicelist_payload()  # spends the window
        second = self.mod.lan_devicelist_payload()
        self.assertEqual(len(calls), 1)
        self.assertEqual(first, second)
        self.assertIn(PROD_DID, [row.get("did") for row in second.get("list") or []])

    def test_concurrent_devicelist_gets_share_one_refresh(self):
        started = Barrier(6, timeout=10)
        calls = []
        lock = Lock()

        def refresh(**kwargs):
            with lock:
                calls.append(kwargs)
            time.sleep(0.05)
            return {"devices": []}

        self.mod.refresh_device_list = refresh
        self.mod.load_device_list = lambda: {}
        self.mod.mesh_snapshot = lambda: {"local": {}, "rows": []}
        self.mod.save_device_list = lambda payload, path=None: None
        self.mod._inventory_payload = lambda: None

        def worker():
            started.wait()
            self.mod.lan_devicelist_payload()

        threads = [Thread(target=worker) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertEqual(calls, [{"scan": False}])

    def test_the_offline_refresh_is_never_gated(self):
        # It opens no socket, so there is nothing to be thrifty with, and
        # gating it would only make the inventory view go stale.
        self.pin_env(XH_OFFLINE="1")
        self._no_live_devices()
        calls = self._record_refresh()
        self.mod.load_device_list = lambda: {}
        self.mod.save_device_list = lambda payload, path=None: None
        self.mod._inventory_payload = lambda: None
        for _ in range(4):
            self.mod.lan_devicelist_payload()
        self.assertEqual(calls, [{"scan": False, "offline": True}] * 4)

    def test_a_refresh_that_raises_releases_the_gate(self):
        gate = self.mod.RefreshGate()

        def boom():
            raise OSError("no route to host")

        with self.assertRaises(OSError):
            gate.run(boom)
        gate.reset()
        self.assertEqual(gate.run(lambda: "ok"), (True, "ok"))

    def _clocked_gate(self, start=0.0):
        """(gate, clock list) over an injected clock, so the window is testable.

        The cooldown had no timing coverage at all: every case above spends the
        window and then calls reset(), which proves a *reset* gate runs again
        and says nothing about the 30 seconds in between -- the whole point of
        the class, and the thing standing between the app's devicelist poll and
        a pair of connection attempts to PROD_HOST per request.
        """
        now = [float(start)]
        return self.mod.RefreshGate(time_fn=lambda: now[0]), now

    def test_the_window_holds_and_then_expires(self):
        gate, now = self._clocked_gate(start=1000.0)
        runs = []
        self.assertEqual(gate.run(lambda: runs.append("first")), (True, None))
        for step in (0.0, 1.0, gate.COOLDOWN - 0.001):
            now[0] = 1000.0 + step
            with self.subTest(elapsed=step):
                self.assertEqual(gate.run(lambda: runs.append("nope")),
                                 (False, None))
        self.assertEqual(runs, ["first"])
        now[0] = 1000.0 + gate.COOLDOWN
        self.assertEqual(gate.run(lambda: runs.append("second")), (True, None))
        self.assertEqual(runs, ["first", "second"])

    def test_the_window_is_measured_from_completion_not_from_the_start(self):
        # A refresh is two HTTP attempts, each up to device_list's timeout, so
        # one can spend most of the cooldown by itself. Measured from the start
        # it would come due almost immediately after a slow one returns.
        gate, now = self._clocked_gate(start=500.0)

        def slow():
            now[0] += gate.COOLDOWN - 1.0
            return "done"

        self.assertEqual(gate.run(slow), (True, "done"))
        self.assertEqual(gate.run(lambda: "again"), (False, None))
        now[0] += gate.COOLDOWN
        self.assertEqual(gate.run(lambda: "again"), (True, "again"))

    def test_a_clock_reading_zero_is_not_read_as_never_having_run(self):
        """`if self._last` was two things: has it run, and is that a real time.

        0.0 is a legal reading of this clock -- time.monotonic() is uptime on
        Linux, so its zero is the boot -- and a refresh that completed there was
        recorded and then read back as "none has ever run". The cooldown was
        skipped for the whole of the first window, which is exactly the
        per-request pair of attempts to PROD_HOST the gate exists to stop.
        lib/loglimit.py carries the same note on _window_start.
        """
        gate, now = self._clocked_gate(start=0.0)
        runs = []
        self.assertEqual(gate.run(lambda: runs.append("first")), (True, None))
        self.assertEqual(gate._last, 0.0, "the completion time was not recorded")
        now[0] = 1.0
        self.assertEqual(gate.run(lambda: runs.append("second")), (False, None))
        self.assertEqual(runs, ["first"])

    def test_a_reset_gate_is_due_rather_than_a_clock_reading(self):
        # The other half of the same sentinel: reset() has to mean "run the next
        # one" whatever the clock says, including a clock that reads 0.0.
        gate, now = self._clocked_gate(start=0.0)
        self.assertIsNone(gate._last)
        self.assertEqual(gate.run(lambda: "a"), (True, "a"))
        self.assertEqual(gate.run(lambda: "b"), (False, None))
        gate.reset()
        self.assertIsNone(gate._last)
        self.assertEqual(gate.run(lambda: "c"), (True, "c"))
        now[0] = 5.0
        self.assertEqual(gate.run(lambda: "d"), (False, None))

    def test_devicelist_survives_a_junk_store(self):
        self.pin_env(XH_OFFLINE="1")
        self._no_live_devices()

        def boom(*_a, **_k):
            raise ValueError("unreadable")

        self.mod.refresh_device_list = boom
        self.mod.save_device_list = boom
        self.mod._inventory_payload = boom
        for stored in (
            {},
            {"devices": "nope"},
            {"devices": None},
            {"devices": [None, 7, "x"]},
            {"devices": [{"ip": {"nested": True}, "mac": ["a"], "online": object()}]},
            "not-a-dict",
        ):
            with self.subTest(stored=stored):
                self.mod.load_device_list = lambda _s=stored: _s
                luci = self.mod.lan_devicelist_payload()
                self.assertEqual(luci.get("code"), 0)
                self.assertIsInstance(luci.get("list"), list)

    def test_devicelist_survives_an_unreadable_store(self):
        self.pin_env(XH_OFFLINE="1")
        self._no_live_devices()

        def boom(*_a, **_k):
            raise OSError("device_list.json is a directory")

        self.mod.load_device_list = boom
        self.mod.refresh_device_list = boom
        self.mod._inventory_payload = boom
        self.assertEqual(self.mod.lan_devicelist_payload(),
                         {"code": 0, "list": []})


class ShimOfflineServerTests(unittest.TestCase):
    """The real helpers, over loopback, with a socket tripwire armed.

    Nothing here is stubbed out below the shim: device_list and mesh_view do
    their actual offline work, and any packet aimed off this host fails the
    test instead of reaching the LAN.
    """

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        ident = root / "identity" / "current"
        ident.mkdir(parents=True)
        (ident / "dinfo.json").write_text(json.dumps({
            "did": "1990000423",
            "model": "xiaomi.router.rd08",
            "mac": "02:00:00:00:04:23",
        }))
        (ident / "secrets.json").write_text("{}\n")
        self._root_env = os.environ.get("XIAOMIHUB_ROOT")
        os.environ["XIAOMIHUB_ROOT"] = str(root)
        self.addCleanup(_restore_env, "XIAOMIHUB_ROOT", self._root_env)
        self.mod = _load_shim(ident)
        self.addCleanup(_restore_env, "IDENTITY_DIR", self._ident_env)
        for name in self.mod.OFFLINE_ENV_VARS:
            self.addCleanup(_restore_env, name, os.environ.get(name))
            os.environ.pop(name, None)
        os.environ["XH_OFFLINE"] = "1"

        # Keep device_list's snapshot + inventory inside the temp dir: the
        # request path writes the merged list back to disk.
        import device_list
        import mesh_view

        # A discover attempt from the control case must not leave its result
        # in mesh_view's cache for whatever runs next.
        self.addCleanup(setattr, mesh_view, "_cached_at", mesh_view._cached_at)
        self.addCleanup(
            setattr, mesh_view, "_cached_devices", list(mesh_view._cached_devices)
        )

        self.addCleanup(setattr, device_list, "STORE_PATH", device_list.STORE_PATH)
        self.addCleanup(
            setattr, device_list, "DEFAULT_INVENTORY", device_list.DEFAULT_INVENTORY
        )
        device_list.STORE_PATH = root / "data" / "local" / "device_list.json"
        device_list.DEFAULT_INVENTORY = root / "inventory.json"
        self.inventory = root / "inventory.json"

        self.httpd = self.mod.BoundedHTTPServer(("127.0.0.1", 0), self.mod.Handler)
        self.port = self.httpd.server_address[1]
        Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)

    def _get(self, conn: HTTPConnection, path: str) -> dict:
        conn.request("GET", path)
        resp = conn.getresponse()
        raw = resp.read()
        self.assertEqual(resp.status, 200, path)
        return json.loads(raw)

    def test_mesh_and_devicelist_gets_stay_on_this_host(self):
        self.inventory.write_text(json.dumps({
            "devices": [
                {"id": PROD_DID, "name": "客厅路由器", "model": "xiaomi.router.rd08"}
            ]
        }), encoding="utf-8")
        seen: list = []
        with _loopback_only_sockets(seen):
            conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
            tok = self.mod.new_stok()
            for api in ("api/misystem/devicelist",
                        "api/xqnetwork/wifi_connect_devices",
                        "api/xqnetwork/scan_mesh_node",
                        "api/xqnetwork/mesh_node_list",
                        "api/xqnetwork/get_mesh_info"):
                data = self._get(conn, f"/cgi-bin/luci/;stok={tok}/{api}")
                self.assertEqual(data.get("code"), 0, api)
            self._get(conn, "/cgi-bin/luci/api/misystem/topo_graph")
            conn.close()
            self.assertEqual(seen, [])
            # …and the tripwire really was armed for all of that.
            with self.assertRaises(OSError):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    probe.sendto(b"hello", ("255.255.255.255", 54321))
        self.assertEqual(seen, ["sendto 255.255.255.255"])

    def test_junk_inventory_still_answers_every_mesh_get(self):
        self.inventory.write_text("{not json at all", encoding="utf-8")
        seen: list = []
        with _loopback_only_sockets(seen):
            conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
            tok = self.mod.new_stok()
            listed = self._get(conn, f"/cgi-bin/luci/;stok={tok}/api/misystem/devicelist")
            self.assertEqual(listed.get("code"), 0)
            self.assertIsInstance(listed.get("list"), list)
            info = self._get(conn, f"/cgi-bin/luci/;stok={tok}/api/xqnetwork/get_mesh_info")
            self.assertEqual(info["info"]["master"].get("did"), "1990000423")
            self.assertEqual(info["info"].get("slave"), [])
            conn.close()
        self.assertEqual(seen, [])

    def test_control_the_same_get_reaches_the_lan_when_not_offline(self):
        """Without the switch this GET does try the LAN, so the case above
        is about XH_OFFLINE=1 and not about a tripwire that never fires."""
        for name in self.mod.OFFLINE_ENV_VARS:
            os.environ.pop(name, None)
        self.inventory.write_text(json.dumps({"devices": []}), encoding="utf-8")
        seen: list = []
        with _loopback_only_sockets(seen):
            conn = HTTPConnection("127.0.0.1", self.port, timeout=10)
            tok = self.mod.new_stok()
            data = self._get(conn, f"/cgi-bin/luci/;stok={tok}/api/misystem/devicelist")
            self.assertEqual(data.get("code"), 0)  # still answers, just emptier
            conn.close()
        self.assertTrue(seen, "online devicelist reached nothing off this host")
        self.assertTrue(
            any(self.mod.PROD_HOST in entry or "255" in entry for entry in seen),
            seen,
        )

    def test_refuse_production_still_holds_offline(self):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        tok = self.mod.new_stok()
        conn.request(
            "POST",
            f"/;stok={tok}/api/save",
            json.dumps({"did": PROD_DID}).encode(),
            {"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        err = json.loads(resp.read())
        self.assertEqual(resp.status, 403)
        self.assertIn("production DID", err.get("error") or err.get("msg") or "")
        conn.close()


class MeshRoutePayloadTests(ShimOfflineServerTests):
    """The five mesh/devicelist routes, past `code == 0` into what they render.

    The suite reached these routes but mostly asserted that they answered. What
    they answer matters for two separate reasons:

      * api/xqnetwork/add_mesh_node is the join surface. hub.yaml keeps
        lan_plane.cab_meshd_join false, but this route does not consult it --
        the refusal is unconditional -- and that is the property worth locking,
        because a route that refused only while the gate was shut would become
        a joining route the day somebody opened it.
      * the rest render inventory.json, which this repo does not write:
        docker-compose mounts it read-only off the host. Its rows reach an
        `ssid`, a `name` and a `hostname` in a JSON body.

    Inherits the offline fixture with the socket tripwire, so nothing here can
    reach the LAN.
    """

    def _post(self, path: str, payload) -> tuple:
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
            conn.request("POST", path, body, {"Content-Type": "application/json"})
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read())
        finally:
            conn.close()

    def _head(self, path: str) -> tuple:
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("HEAD", path)
            resp = conn.getresponse()
            return resp.status, dict(resp.getheaders()), resp.read()
        finally:
            conn.close()

    def _mesh_inventory(self):
        self.inventory.write_text(json.dumps({"devices": [
            {"id": "5551234", "name": "卧室 AP", "model": "xiaomi.router.rd08",
             "ip": "10.0.0.9", "mac": "aa:bb:cc:dd:ee:09", "isap": 1},
        ]}), encoding="utf-8")

    def _shim_root(self):
        """Point the shim's own ROOT at the fixture's tree.

        The devicelist routes read device_list.DEFAULT_INVENTORY, which setUp
        redirects, but mesh_snapshot() reads `ROOT / "inventory.json"`. Those
        are the same file in a real tree -- ROOT is the repo root and so is
        DEFAULT_INVENTORY's parent -- and only the fixture can tell them apart,
        so without this the mesh_node routes render the developer's own
        inventory.json instead of the one the test wrote.
        """
        return patch.object(self.mod, "ROOT", self.inventory.parent)

    # --- the join surface -------------------------------------------------

    def test_add_mesh_node_refuses_with_a_valid_token(self):
        tok = self.mod.new_stok()
        status, body = self._post(
            f"/cgi-bin/luci/;stok={tok}/api/xqnetwork/add_mesh_node",
            {"ssid": "somewhere", "password": "x", "admin_password": "y"})
        self.assertEqual(status, 200)  # 202 mirrors the code into the body
        self.assertEqual(body.get("code"), 403)
        self.assertEqual(body.get("msg"), "mesh join disabled")

    def test_add_mesh_node_needs_a_token_before_it_refuses(self):
        status, body = self._post(
            "/cgi-bin/luci/;stok=deadbeefdeadbeefdeadbeefdeadbeef"
            "/api/xqnetwork/add_mesh_node", {"ssid": "somewhere"})
        self.assertEqual(status, 200)
        self.assertEqual(body.get("code"), 401)

    def test_add_mesh_node_still_refuses_with_the_join_gate_forced_open(self):
        """The refusal must not be the gate's doing.

        hub.yaml keeps lan_plane.cab_meshd_join false and this test does not
        touch the file -- it forces the *reader* open for the length of one
        request. If this route ever answered anything but 403 here, opening the
        gate for the CLI would silently also open an unauthenticated-adjacent
        HTTP join path, which is not what that switch is documented to do.
        """
        import lanplane

        tok = self.mod.new_stok()
        with patch.object(lanplane, "open_gate", return_value=True), \
                patch.object(lanplane, "why_closed", return_value=""):
            status, body = self._post(
                f"/cgi-bin/luci/;stok={tok}/api/xqnetwork/add_mesh_node",
                {"ssid": "somewhere"})
        self.assertEqual(status, 200)
        self.assertEqual(body.get("code"), 403)
        self.assertEqual(body.get("msg"), "mesh join disabled")
        # And hub.yaml still says what it said.
        self.assertFalse(lanplane.open_gate("cab_meshd_join"))

    def test_add_mesh_node_is_not_a_GET(self):
        tok = self.mod.new_stok()
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(conn.close)
        data = self._get(conn, f"/cgi-bin/luci/;stok={tok}"
                               "/api/xqnetwork/add_mesh_node")
        self.assertEqual(data.get("code"), 404)

    # --- what the render does with the host's inventory.json --------------

    def test_an_ap_row_reaches_both_mesh_node_routes(self):
        self._mesh_inventory()
        tok = self.mod.new_stok()
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(conn.close)
        with self._shim_root():
            for api in ("api/xqnetwork/scan_mesh_node",
                        "api/xqnetwork/mesh_node_list"):
                with self.subTest(api=api):
                    data = self._get(conn, f"/cgi-bin/luci/;stok={tok}/{api}")
                    self.assertEqual(data.get("code"), 0)
                    rows = data.get("list")
                    self.assertIsInstance(rows, list)
                    self.assertTrue(rows, f"{api} dropped the AP row")
                    row = rows[0]
                    self.assertEqual(row.get("mac"), "aa:bb:cc:dd:ee:09")
                    self.assertEqual(row.get("ip"), "10.0.0.9")
                    # Readable, not \u-escaped: the body is utf-8 by its header.
                    self.assertEqual(row.get("ssid"), "卧室 AP")

    def test_a_newline_in_a_name_cannot_forge_a_field(self):
        # The same forgery lib/mesh_role.py _line() exists for, one layer out:
        # these values are rendered into JSON rather than into `key: value`
        # lines, but a reader grepping the body is just as fooled.
        self.inventory.write_text(json.dumps({"devices": [
            {"id": "7", "name": "a\nrole: cap\n", "ip": "10.0.0.7",
             "mac": "aa:bb:cc:dd:ee:07", "isap": 1,
             # The router model is what makes this a row the mesh_node routes
             # render, not only one the devicelist routes do.
             "model": "xiaomi.router.rd08"},
        ]}), encoding="utf-8")
        tok = self.mod.new_stok()
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(conn.close)
        checked = 0
        with self._shim_root():
            for api in ("api/misystem/devicelist",
                        "api/xqnetwork/wifi_connect_devices",
                        "api/xqnetwork/scan_mesh_node",
                        "api/xqnetwork/mesh_node_list"):
                with self.subTest(api=api):
                    data = self._get(conn, f"/cgi-bin/luci/;stok={tok}/{api}")
                    rows = data.get("list") or []
                    self.assertTrue(rows, f"{api} rendered no row to check")
                    for row in rows:
                        for key in ("name", "hostname", "ssid"):
                            value = row.get(key)
                            if isinstance(value, str):
                                checked += 1
                                self.assertNotIn("\n", value)
                                self.assertNotIn("\r", value)
        self.assertTrue(checked, "no field was actually examined")

    def test_hostile_inventory_content_still_answers_every_mesh_route(self):
        deep = current = {}
        for _ in range(60):
            current["n"] = {}
            current = current["n"]
        cases = {
            "not a dict": [1, 2, 3],
            "devices not a list": {"devices": "nope"},
            "rows of junk": {"devices": [None, 1, "x", [], {}]},
            "control chars": {"devices": [{"id": "7", "isap": 1,
                                           "name": "a\x00\x1b[31m\x7fb"}]},
            "huge name": {"devices": [{"id": "7", "isap": 1,
                                       "name": "x" * 200000}]},
            "many rows": {"devices": [{"id": str(i), "name": f"d{i}", "isap": 1}
                                      for i in range(3000)]},
            "deep nesting": {"devices": [deep]},
            "duplicate ids": {"devices": [{"id": "7", "name": "a", "isap": 1},
                                          {"id": "7", "name": "b", "isap": 1}]},
        }
        tok = self.mod.new_stok()
        seen: list = []
        with _loopback_only_sockets(seen), self._shim_root():
            for label, payload in cases.items():
                self.inventory.write_text(json.dumps(payload), encoding="utf-8")
                conn = HTTPConnection("127.0.0.1", self.port, timeout=10)
                try:
                    for api in ("api/misystem/devicelist",
                                "api/xqnetwork/wifi_connect_devices",
                                "api/xqnetwork/scan_mesh_node",
                                "api/xqnetwork/mesh_node_list",
                                "api/xqnetwork/get_mesh_info"):
                        with self.subTest(inventory=label, api=api):
                            data = self._get(
                                conn, f"/cgi-bin/luci/;stok={tok}/{api}")
                            self.assertEqual(data.get("code"), 0)
                            if api.endswith("get_mesh_info"):
                                self.assertIsInstance(data["info"]["slave"], list)
                            else:
                                self.assertIsInstance(data.get("list"), list)
                finally:
                    conn.close()
        self.assertEqual(seen, [], "a mesh render reached off this host")

    def test_a_surrogate_in_an_inventory_name_does_not_drop_the_reply(self):
        # inventory.json is JSON, and JSON carries lone surrogates that utf-8
        # cannot encode. reply_bytes() falls back rather than dropping the
        # connection; this is that fallback reached through a mesh route.
        raw = '{"devices": [{"id": "7", "isap": 1, "name": "bad \\ud800 x"}]}'
        self.inventory.write_text(raw, encoding="utf-8")
        tok = self.mod.new_stok()
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(conn.close)
        with self._shim_root():
            for api in ("api/misystem/devicelist",
                        "api/xqnetwork/scan_mesh_node",
                        "api/xqnetwork/get_mesh_info"):
                with self.subTest(api=api):
                    conn.request("GET", f"/cgi-bin/luci/;stok={tok}/{api}")
                    resp = conn.getresponse()
                    body = resp.read()
                    self.assertIn(resp.status, (200, 500), api)
                    json.loads(body)  # still one parseable document

    # --- framing ----------------------------------------------------------

    def test_HEAD_sends_the_length_without_the_body(self):
        """A body on a HEAD is a framing bug, and these routes answer HEAD.

        do_HEAD() delegates to do_GET(), so every route here formats a full
        reply; _send() is what must then withhold it.
        """
        self._mesh_inventory()
        tok = self.mod.new_stok()
        self.enterContext(self._shim_root())
        for path in ("/cgi-bin/luci/api/xqsystem/init_info",
                     "/cgi-bin/luci/api/xqsystem/fac_info",
                     "/cgi-bin/luci/api/misystem/topo_graph",
                     f"/cgi-bin/luci/;stok={tok}/api/xqnetwork/get_mesh_info",
                     f"/cgi-bin/luci/;stok={tok}/api/misystem/devicelist"):
            with self.subTest(path=path.rsplit("/", 1)[-1]):
                status, headers, body = self._head(path)
                self.assertEqual(status, 200)
                self.assertEqual(body, b"")
                self.assertTrue(int(headers["Content-Length"]) > 0)
                # Nothing can be left over for a next reply to be read as.
                self.assertEqual(headers.get("Connection"), "close")

    def test_fac_info_reports_every_debug_surface_shut(self):
        # It is the no-auth route that says whether telnet/ssh/uart are open.
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(conn.close)
        data = self._get(conn, "/cgi-bin/luci/api/xqsystem/fac_info")
        self.assertEqual(data.get("code"), 0)
        for key in ("facmode", "telnet", "ssh", "uart", "secboot", "4kblock"):
            with self.subTest(key=key):
                self.assertIs(data.get(key), False, f"fac_info says {key} is on")


class LoginThrottleTests(unittest.TestCase):
    """Offline LoginThrottle unit tests with injected (mock) time/sleep."""

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        ident = Path(self.tmp.name)
        (ident / "dinfo.json").write_text(json.dumps({"did": "1990000423"}))
        (ident / "secrets.json").write_text("{}\n")
        self.mod = _load_shim(ident)

    def tearDown(self):
        if self._ident_env is None:
            os.environ.pop("IDENTITY_DIR", None)
        else:
            os.environ["IDENTITY_DIR"] = self._ident_env
        self.tmp.cleanup()

    def _throttle(self):
        self.now = 1000.0
        self.sleeps: list[float] = []
        return self.mod.LoginThrottle(
            time_fn=lambda: self.now, sleep_fn=self.sleeps.append
        )

    def test_default_bind_is_loopback(self):
        self.assertEqual(self.mod.BIND, "127.0.0.1")
        self.assertTrue(self.mod.bind_is_loopback())
        self.assertTrue(self.mod.bind_is_loopback("::1"))
        self.assertFalse(self.mod.bind_is_loopback("0.0.0.0"))
        self.assertFalse(self.mod.bind_is_loopback("192.168.1.206"))

    def test_loopback_peer_keeps_base_delay(self):
        th = self._throttle()
        for _ in range(20):
            self.assertEqual(th.fail("127.0.0.1", loopback_peer=True),
                             th.BASE_DELAY)
        self.assertEqual(self.sleeps, [th.BASE_DELAY] * 20)

    def test_remote_failures_escalate_and_cap(self):
        th = self._throttle()
        delays = [th.fail("203.0.113.9") for _ in range(12)]
        self.assertEqual(delays[0], th.BASE_DELAY)
        self.assertEqual(delays, sorted(delays))  # never speeds back up
        self.assertGreater(delays[-1], th.BASE_DELAY)
        self.assertEqual(delays[-1], th.MAX_DELAY)
        self.assertTrue(all(d <= th.MAX_DELAY for d in delays))
        self.assertEqual(self.sleeps, delays)  # every failure slept

    def test_global_window_throttles_fresh_source(self):
        th = self._throttle()
        for i in range(th.GLOBAL_FREE + 4):
            th.fail(f"198.51.100.{i}")
        # A brand-new source has no per-source history, but the shared
        # window is hot: a distributed attack cannot dodge the brake by
        # rotating source addresses.
        self.assertGreater(th.fail("203.0.113.50"), th.BASE_DELAY)

    def test_success_resets_source_but_not_global_window(self):
        th = self._throttle()
        for _ in range(th.GLOBAL_FREE + th.SOURCE_FREE + 3):
            th.fail("203.0.113.9")
        th.ok("203.0.113.9")
        self.assertNotIn("203.0.113.9", th._per_source)
        # The shared window still counts: one success must not launder
        # the global budget for further guessing.
        self.assertGreater(th.fail("203.0.113.9"), th.BASE_DELAY)

    def test_window_expires_with_mocked_time(self):
        th = self._throttle()
        for i in range(th.GLOBAL_FREE + 6):
            th.fail(f"198.51.100.{i}")
        self.now += th.WINDOW + 1
        # Old failures age out for the window and per-source counters.
        self.assertEqual(th.fail("203.0.113.77"), th.BASE_DELAY)
        self.assertEqual(th.fail("198.51.100.0"), th.BASE_DELAY)

    def test_state_stays_bounded(self):
        th = self._throttle()
        for i in range(th.MAX_TRACKED + 50):
            th.fail(f"10.0.{i // 256}.{i % 256}")
        self.assertLessEqual(len(th._window), th.MAX_TRACKED)
        self.assertLessEqual(len(th._per_source), th.MAX_TRACKED)


class LuciIdentityMeshTests(unittest.TestCase):
    def setUp(self):
        self._root_env = os.environ.get("XIAOMIHUB_ROOT")
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        ident = self.root / "identity" / "current"
        ident.mkdir(parents=True)
        (ident / "dinfo.json").write_text(
            json.dumps(
                {
                    "did": "1990000423",
                    "model": "xiaomi.router.rd08",
                    "mac": "02:00:00:00:04:23",
                    "bound": False,
                }
            ),
            encoding="utf-8",
        )
        (ident / "secrets.json").write_text("{}\n", encoding="utf-8")
        role_dir = self.root / "data" / "local"
        role_dir.mkdir(parents=True)
        (role_dir / "mesh_role.json").write_text(
            json.dumps(
                {
                    "role": "cap",
                    "reason": "no_cap",
                    "updated_at": "2026-08-21T00:00:00+00:00",
                    "cap_detected": False,
                    "cap_address": "",
                }
            ),
            encoding="utf-8",
        )
        os.environ["XIAOMIHUB_ROOT"] = str(self.root)
        os.environ["IDENTITY_DIR"] = str(ident)
        self._orig_hub = hubconf.HUB
        closed = self.root / "hub.yaml"
        closed.write_text(
            "lan_plane:\n  enabled: false\n  cab_meshd_join: false\n",
            encoding="utf-8",
        )
        hubconf.HUB = closed
        hubconf.invalidate_cache()
        self.addCleanup(self._restore_hub)
        self.mod = _load_shim(ident)

    def _restore_hub(self):
        hubconf.HUB = self._orig_hub
        hubconf.invalidate_cache()

    def tearDown(self):
        if self._root_env is None:
            os.environ.pop("XIAOMIHUB_ROOT", None)
        else:
            os.environ["XIAOMIHUB_ROOT"] = self._root_env
        if self._ident_env is None:
            os.environ.pop("IDENTITY_DIR", None)
        else:
            os.environ["IDENTITY_DIR"] = self._ident_env
        self.tmp.cleanup()

    def test_state_includes_mesh_reset_keeps_did(self):
        httpd = self.mod.BoundedHTTPServer(("127.0.0.1", 0), self.mod.Handler)
        thread = Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            conn = HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=2)
            conn.request("GET", "/api/state")
            resp = conn.getresponse()
            state = json.loads(resp.read())
            self.assertEqual(resp.status, 200)
            self.assertEqual(state.get("did"), "1990000423")
            self.assertEqual(state.get("mesh_role"), "cap")
            self.assertEqual(state.get("mesh_reason"), "no_cap")
            self.assertIn("cap_detected", state)
            self.assertFalse(state.get("join_gate"))

            conn.request("GET", "/identity")
            page = conn.getresponse().read().decode("utf-8")
            self.assertIn("填写身份", page)
            self.assertIn("重置 Mesh", page)
            self.assertNotIn(PROD_DID, page)

            tok = self.mod.new_stok()
            conn.request("POST", f"/;stok={tok}/api/mesh-reset")
            resp = conn.getresponse()
            reset_body = json.loads(resp.read())
            self.assertEqual(resp.status, 200)
            self.assertEqual(reset_body.get("mesh_role"), "alone")
            self.assertEqual(reset_body.get("did"), "1990000423")
            self.assertEqual(reset_body.get("mesh_reason"), "reset")

            conn.request(
                "POST",
                f"/;stok={tok}/api/save",
                json.dumps({
                    "did": "1990000888",
                    "model": "xiaomi.router.rd08",
                    "mac": "02:00:00:00:08:88",
                }).encode(),
                {"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            saved = json.loads(resp.read())
            self.assertEqual(resp.status, 200)
            self.assertEqual(saved.get("did"), "1990000888")
            self.assertEqual(saved.get("mesh_role"), "alone")
        finally:
            httpd.shutdown()
            httpd.server_close()


class ConnectionCeilingTests(unittest.TestCase):
    """A peer must not be able to spend the shim's threads.

    ThreadingHTTPServer starts one per accept and counts none of them, and
    Handler.timeout lets a connection sit for 30s without a request line,
    so a loop of connect() calls used to cost a thread each. The reserve
    matters as much as the cap: the operator's panel is on 127.0.0.1, and
    a flood is only reachable through a non-loopback LUCI_BIND.
    """

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        ident = Path(self.tmp.name)
        (ident / "dinfo.json").write_text(json.dumps({"did": "1990000423"}))
        (ident / "secrets.json").write_text("{}\n")
        self.mod = _load_shim(ident)
        self.addCleanup(_restore_env, "IDENTITY_DIR", self._ident_env)
        self.addCleanup(self.tmp.cleanup)

    def _server(self, max_connections=4, loopback_reserved=0):
        httpd = self.mod.BoundedHTTPServer(("127.0.0.1", 0), self.mod.Handler)
        httpd.max_connections = max_connections
        httpd.loopback_reserved = loopback_reserved
        thread = Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return httpd

    def _idle_connection(self, httpd):
        conn = socket.create_connection(httpd.server_address[:2], timeout=5)
        self.addCleanup(conn.close)
        return conn

    def _wait_for_live(self, httpd, want, timeout=5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if httpd.live_connections >= want:
                return
            time.sleep(0.01)
        self.fail(f"only {httpd.live_connections} of {want} connections registered")

    def test_connections_past_the_cap_are_closed_not_served(self):
        httpd = self._server(max_connections=3)
        held = [self._idle_connection(httpd) for _ in range(3)]
        self._wait_for_live(httpd, 3)
        extra = self._idle_connection(httpd)
        extra.sendall(b"GET /api/state HTTP/1.0\r\n\r\n")
        extra.settimeout(5)
        try:
            served = extra.recv(4096)
        except ConnectionResetError:
            served = b""
        self.assertEqual(served, b"", "connection past the cap was served")
        self.assertEqual(httpd.refused, 1)
        self.assertEqual(len(held), 3)

    def test_a_finished_request_returns_its_slot(self):
        httpd = self._server(max_connections=2)
        for _ in range(6):
            conn = HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
            conn.request("GET", "/api/state")
            self.assertEqual(conn.getresponse().status, 200)
            conn.close()
        deadline = time.monotonic() + 5.0
        while httpd.live_connections and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(httpd.live_connections, 0)
        self.assertEqual(httpd.refused, 0)

    def test_the_reserve_is_measured_from_the_peer_address(self):
        # The reserve cannot be exercised end to end without a second
        # interface, so assert the decision the accept path makes.
        httpd = self._server(max_connections=10, loopback_reserved=4)
        self.assertEqual(httpd._limit_for(("127.0.0.1", 5000)), 10)
        self.assertEqual(httpd._limit_for(("::1", 5000, 0, 0)), 10)
        self.assertEqual(httpd._limit_for(("192.168.1.50", 5000)), 6)
        # A reserve wider than the cap must still leave somebody a slot.
        httpd.loopback_reserved = 99
        self.assertEqual(httpd._limit_for(("192.168.1.50", 5000)), 1)
        self.assertEqual(httpd._limit_for(("127.0.0.1", 5000)), 10)

    def test_refusals_are_counted_but_not_logged_per_connection(self):
        # One log line per refused connection is the same amplification
        # with the log file as the target.
        httpd = self._server(max_connections=1)
        lines = []
        with patch.object(self.mod, "log", side_effect=lines.append):
            self._idle_connection(httpd)
            self._wait_for_live(httpd, 1)
            for _ in range(25):
                self._idle_connection(httpd)
            deadline = time.monotonic() + 5.0
            while httpd.refused < 25 and time.monotonic() < deadline:
                time.sleep(0.01)
        self.assertGreaterEqual(httpd.refused, 25)
        refusals = [line for line in lines if "connections already open" in line]
        self.assertEqual(len(refusals), 1, refusals)
        self.assertIn("refused", refusals[0])

    def test_the_access_log_is_bounded(self):
        # One line per request, and the requests are somebody else's to
        # make. The first ones still go through, and the rest are counted.
        httpd = self._server(max_connections=8)
        lines = []
        self.mod.access_log = self.mod.RateLimitedLog(lines.append)
        for _ in range(60):
            conn = HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
            conn.request("GET", "/api/state")
            self.assertEqual(conn.getresponse().status, 200)
            conn.close()
        self.assertTrue(lines, "the traffic should still be visible in the log")
        self.assertLessEqual(len(lines), self.mod.RateLimitedLog.BURST)

    def test_a_handler_thread_that_cannot_start_frees_its_slot(self):
        # RuntimeError("can't start new thread") is exactly what a box that
        # has run out of threads answers, so the slot has to come back on
        # the path where no handler thread ever existed.
        httpd = self._server(max_connections=2)
        boom = RuntimeError("can't start new thread")
        with patch.object(socketserver.ThreadingMixIn, "process_request",
                          side_effect=boom), \
                patch.object(type(httpd), "handle_error", lambda *_a: None):
            self._idle_connection(httpd)
            deadline = time.monotonic() + 5.0
            while httpd.live_connections and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(httpd.live_connections, 0)
        # The listener is still healthy afterwards.
        ok = HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
        ok.request("GET", "/api/state")
        self.assertEqual(ok.getresponse().status, 200)
        ok.close()


class ConfigCacheTests(unittest.TestCase):
    """platform.conf and luci_profile.json are parsed once, not per request.

    Both sit on the unauthenticated init_info route, and profile() did its
    read and JSON parse while holding _init_lock, so an anonymous peer in a
    loop decided how often every other request waited on a disk read.
    """

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self._plat_env = os.environ.get("PLATFORM_CONF")
        self.tmp = tempfile.TemporaryDirectory()
        self.ident = Path(self.tmp.name)
        (self.ident / "dinfo.json").write_text(json.dumps({"did": "1990000423"}))
        (self.ident / "secrets.json").write_text("{}\n")
        self.platform = self.ident / "platform.conf"
        self.platform.write_text("ro.sys.model=xiaomi.router.rd08\n", encoding="utf-8")
        os.environ["PLATFORM_CONF"] = str(self.platform)
        self.mod = _load_shim(self.ident)

    def tearDown(self):
        _restore_env("IDENTITY_DIR", self._ident_env)
        _restore_env("PLATFORM_CONF", self._plat_env)
        self.tmp.cleanup()

    def test_platform_conf_is_read_once_for_repeated_calls(self):
        self.assertEqual(self.mod.platform_props()["ro.sys.model"],
                         "xiaomi.router.rd08")
        # Counted at _read_capped and not at Path.read_text: the read moved
        # there when the bound did, and a counter on the call that is no
        # longer made reports zero reads for a function that reads every time.
        reads = _count_reads(self, self.platform)
        for _ in range(50):
            self.mod.platform_props()
        self.assertEqual(reads, [])

    def test_an_edited_platform_conf_is_picked_up(self):
        self.assertEqual(self.mod.platform_props()["ro.sys.model"],
                         "xiaomi.router.rd08")
        time.sleep(0.01)
        self.platform.write_text("ro.sys.model=xiaomi.router.rp03\n", encoding="utf-8")
        self.assertEqual(self.mod.platform_props()["ro.sys.model"],
                         "xiaomi.router.rp03")

    def test_callers_cannot_poison_the_platform_cache(self):
        self.mod.platform_props()["ro.sys.model"] = "tampered"
        self.assertEqual(self.mod.platform_props()["ro.sys.model"],
                         "xiaomi.router.rd08")

    def test_an_oversized_platform_conf_is_not_parsed(self):
        self.platform.write_text(
            "ro.sys.model=x\n" + "# pad\n" * self.mod.MAX_PLATFORM_BYTES,
            encoding="utf-8",
        )
        self.assertEqual(self.mod.platform_props(), {})

    def test_a_missing_platform_conf_is_empty_not_an_error(self):
        self.platform.unlink()
        self.assertEqual(self.mod.platform_props(), {})

    def test_a_value_is_not_split_on_what_only_splitlines_splits_on(self):
        """Same misreading as lib/hubconf.py _parse(), same file class.

        `str.splitlines()` also splits on \\v, \\f, \\x1c-\\x1e, \\x85,
        \\u2028 and \\u2029, none of which ends a line in platform.conf. One of
        them in a value truncated that value and injected the remainder as a
        second property. Flat key=value with no sections here, so there is no
        header for a value to synthesize the way there is in hub.yaml -- but a
        vendor property read from this file is still not the one on disk.
        """
        for name, ch in (("\\v", "\v"), ("\\f", "\f"), ("\\x1c", "\x1c"),
                         ("\\x1d", "\x1d"), ("\\x1e", "\x1e"), ("\\x85", "\x85"),
                         ("\\u2028", "\u2028"), ("\\u2029", "\u2029")):
            with self.subTest(sep=name):
                time.sleep(0.01)
                self.platform.write_text(
                    f"ro.sys.model=xiaomi{ch}ro.sys.priority=999\n"
                    "ro.sys.mqttport=18883\n",
                    encoding="utf-8")
                props = self.mod.platform_props()
                self.assertEqual(props["ro.sys.model"], f"xiaomi{ch}ro.sys.priority=999")
                self.assertNotIn("ro.sys.priority", props)
                # The key on the next real line is still read.
                self.assertEqual(props["ro.sys.mqttport"], "18883")

    def test_real_line_terminators_still_separate_properties(self):
        for name, nl in (("LF", "\n"), ("CRLF", "\r\n"), ("CR", "\r")):
            with self.subTest(terminator=name):
                time.sleep(0.01)
                self.platform.write_text(
                    f"ro.sys.model=xiaomi.router.rd08{nl}ro.sys.mqttport=18883{nl}",
                    encoding="utf-8")
                props = self.mod.platform_props()
                self.assertEqual(props["ro.sys.model"], "xiaomi.router.rd08")
                self.assertEqual(props["ro.sys.mqttport"], "18883")

    def test_the_profile_is_minted_once_and_then_served_from_memory(self):
        first = self.mod.profile()
        self.assertTrue(first["routerId"])
        reads = []
        real = self.mod.read_json

        def counting(path, *a, **kw):
            reads.append(str(path))
            return real(path, *a, **kw)

        with patch.object(self.mod, "read_json", counting):
            for _ in range(50):
                self.assertEqual(self.mod.profile(), first)
        self.assertEqual(reads, [])

    def test_callers_cannot_poison_the_profile_cache(self):
        minted = self.mod.profile()["routerId"]
        self.mod.profile()["routerId"] = "tampered"
        self.assertEqual(self.mod.profile()["routerId"], minted)

    def test_a_replaced_profile_file_is_picked_up(self):
        self.mod.profile()
        self.mod.write_json(self.mod.PROFILE_PATH, {
            "routerId": "outside-edit", "id": "50422/LOCALAAA",
            "routername": "XiaomiHub_Local",
        })
        self.assertEqual(self.mod.profile()["routerId"], "outside-edit")

    def test_an_unwritable_profile_is_reminted_rather_than_cached(self):
        # No key means nothing landed on disk; serving that from memory
        # would hand out a routerId no restart could reproduce.
        with patch.object(self.mod, "write_json", lambda *a, **kw: None), \
                patch.object(self.mod, "_stat_key", return_value=None):
            first = self.mod.profile()["routerId"]
            second = self.mod.profile()["routerId"]
        self.assertTrue(first and second)
        self.assertNotEqual(first, second)

    def test_a_refused_write_pins_one_profile_for_the_process(self):
        # identity/current is mounted read-only in more than one unit, so the
        # write of a freshly minted profile is refused. The refusal returned
        # early without caching, so the next call read the same empty file and
        # minted a second uuid4 and a second SN — and this runs on init_info,
        # which needs no stok and which the App polls.
        with patch.object(self.mod, "write_json",
                          side_effect=OSError("read-only file system")), \
                patch.object(self.mod, "access_log", lambda _line: None):
            first = self.mod.profile()
            self.assertTrue(first["routerId"] and first["id"])
            for _ in range(20):
                self.assertEqual(self.mod.profile(), first)
        self.assertFalse(self.mod.PROFILE_PATH.exists())

    def test_a_refused_write_is_not_retried_per_request(self):
        # A mkstemp/fsync cycle against a directory that has already said no,
        # scheduled by an anonymous peer — the work password() refuses to
        # repeat for the credential it mints beside this.
        attempts: list[str] = []

        def refusing(path, _data):
            attempts.append(str(path))
            raise OSError("read-only file system")

        with patch.object(self.mod, "write_json", refusing), \
                patch.object(self.mod, "access_log", lambda _line: None):
            for _ in range(20):
                self.mod.profile()
        self.assertEqual(len(attempts), 1, attempts)

    def test_the_reported_router_identity_stops_changing_per_request(self):
        # init_info's routerId/id and misystem/status's sn are how the App
        # tells one router from another.
        with patch.object(self.mod, "write_json",
                          side_effect=OSError("read-only file system")), \
                patch.object(self.mod, "access_log", lambda _line: None):
            seen = {(self.mod.init_info()["routerId"], self.mod.init_info()["id"])
                    for _ in range(10)}
        self.assertEqual(len(seen), 1, seen)

    def test_a_profile_that_appears_on_disk_still_wins_over_the_pinned_one(self):
        with patch.object(self.mod, "write_json",
                          side_effect=OSError("read-only file system")), \
                patch.object(self.mod, "access_log", lambda _line: None):
            pinned = self.mod.profile()["routerId"]
        self.mod.write_json(self.mod.PROFILE_PATH, {
            "routerId": "written-by-another-process", "id": "50422/LOCALBBB",
            "routername": "XiaomiHub_Local",
        })
        self.assertNotEqual(pinned, "written-by-another-process")
        self.assertEqual(self.mod.profile()["routerId"],
                         "written-by-another-process")

    def test_a_half_written_profile_file_does_not_unpin_it(self):
        # A file that is there but carries no whole profile is the same case
        # as no file at all: minting again over a refused write is what this
        # is here to stop.
        with patch.object(self.mod, "write_json",
                          side_effect=OSError("read-only file system")), \
                patch.object(self.mod, "access_log", lambda _line: None):
            pinned = self.mod.profile()
            for partial in ({}, {"routerId": "only-this"}, {"id": ""}):
                self.mod.PROFILE_PATH.write_text(json.dumps(partial),
                                                 encoding="utf-8")
                self.assertEqual(self.mod.profile(), pinned)

    def test_callers_cannot_poison_the_pinned_profile(self):
        with patch.object(self.mod, "write_json",
                          side_effect=OSError("read-only file system")), \
                patch.object(self.mod, "access_log", lambda _line: None):
            pinned = self.mod.profile()["routerId"]
            self.mod.profile()["routerId"] = "tampered"
            self.assertEqual(self.mod.profile()["routerId"], pinned)

    def test_an_unwritable_profile_is_a_line_not_a_traceback(self):
        # init_info, topo_graph and misystem/status all call profile(), and
        # the first needs no stok. An OSError out of the write used to leave
        # the handler with nothing sent and a traceback on stderr that does
        # not go through the bounded access log.
        lines: list[str] = []
        with patch.object(self.mod, "write_json",
                          side_effect=OSError("read-only file system")), \
                patch.object(self.mod, "access_log", lines.append):
            self.assertTrue(self.mod.profile()["routerId"])
            self.assertTrue(self.mod.init_info()["routerId"])
        self.assertTrue(any("cannot write luci_profile.json" in line
                            for line in lines), lines)

    def test_an_unreadable_profile_is_a_line_not_a_traceback(self):
        """The read half of the case above, over the same directory.

        identity/current is mounted off the host, so its mode is whoever
        provisioned it — a `--user` that does not match the host owner leaves a
        store directory this uid cannot search. _stat_key() answers None for
        that, as it does for an absent file, and then profile() reads the file:
        identity_store.read_json() promises "{} for anything unusable" but its
        Path.is_file() sat ahead of its try, and is_file() only swallows ENOENT,
        ENOTDIR, EBADF and ELOOP. EACCES came straight back out.

        So this landed exactly where the write half used to: out of profile(),
        out of init_info() — which needs no stok and which the App polls — with
        nothing sent on the connection and the traceback going to
        handle_error() instead of the bounded access log.
        """
        lines: list[str] = []
        # Restored here rather than through addCleanup, which runs after
        # tearDown: TemporaryDirectory.cleanup() cannot remove a 0000 directory.
        os.chmod(self.ident, 0o000)
        try:
            if os.access(self.mod.PROFILE_PATH, os.R_OK):
                self.skipTest("this uid can search a 0000 directory")
            with patch.object(self.mod, "access_log", lines.append), \
                    patch.object(self.mod, "log", lines.append):
                self.assertTrue(self.mod.profile()["routerId"])
                self.assertTrue(self.mod.init_info()["routerId"])
        finally:
            os.chmod(self.ident, 0o700)
        # Unreadable *and* unwritable, so it takes the pinned-profile path the
        # test above covers: one routerId for the process, and a line saying so.
        self.assertTrue(any("cannot write luci_profile.json" in line
                            for line in lines), lines)

    def test_concurrent_first_requests_agree_on_one_profile(self):
        seen: list[str] = []
        lock = Lock()
        barrier = Barrier(8)

        def call():
            barrier.wait(timeout=5)
            rid = self.mod.profile()["routerId"]
            with lock:
                seen.append(rid)

        threads = [Thread(target=call) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(len(seen), 8)
        self.assertEqual(len(set(seen)), 1)


class PasswordCacheTests(unittest.TestCase):
    """luci_password is read once per change, and never logged.

    api/xqsystem/login needs no stok, so an anonymous peer guessing in a
    loop was opening the file on every attempt — while holding _init_lock,
    the lock profile() takes, so init_info / topo_graph / misystem/status
    queued behind that read too.
    """

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self._pw_env = os.environ.get("LUCI_PASSWORD")
        os.environ.pop("LUCI_PASSWORD", None)
        self.tmp = tempfile.TemporaryDirectory()
        self.ident = Path(self.tmp.name)
        (self.ident / "dinfo.json").write_text(json.dumps({"did": "1990000423"}))
        (self.ident / "secrets.json").write_text("{}\n")
        self.mod = _load_shim(self.ident)

    def tearDown(self):
        _restore_env("IDENTITY_DIR", self._ident_env)
        _restore_env("LUCI_PASSWORD", self._pw_env)
        self.tmp.cleanup()

    def _capture(self, lines: list):
        """Every line this module can emit: log() and the bounded access log."""
        stack = contextlib.ExitStack()
        stack.enter_context(patch.object(self.mod, "log", lines.append))
        stack.enter_context(patch.object(self.mod, "access_log", lines.append))
        return stack

    def _opens(self):
        """Count of PASSWORD_PATH.open() calls, as a mutable list."""
        seen: list[str] = []
        real = Path.open
        path = self.mod.PASSWORD_PATH

        def counting(self_path, *a, **kw):
            if self_path == path:
                seen.append(str(self_path))
            return real(self_path, *a, **kw)

        return seen, patch.object(Path, "open", counting)

    def test_the_file_is_read_once_for_repeated_logins(self):
        first = self.mod.password()
        self.assertTrue(first)
        seen, counting = self._opens()
        with counting:
            for _ in range(50):
                self.assertEqual(self.mod.password(), first)
        self.assertEqual(seen, [])

    def test_a_rotated_password_file_is_picked_up(self):
        self.assertTrue(self.mod.password())
        self.mod.write_private(self.mod.PASSWORD_PATH, "rotated-by-hand\n")
        self.assertEqual(self.mod.password(), "rotated-by-hand")

    def test_the_env_password_still_wins_over_the_cache(self):
        self.assertTrue(self.mod.password())
        with patch.dict(os.environ, {"LUCI_PASSWORD": " from-env "}):
            self.assertEqual(self.mod.password(), "from-env")

    def test_an_unwritable_store_is_a_line_not_a_traceback(self):
        # This runs on the unauthenticated login route: an OSError here used
        # to drop the connection with no reply and print a traceback that
        # does not go through the bounded access log.
        lines: list[str] = []
        with patch.object(self.mod, "write_private",
                          side_effect=OSError("read-only file system")), \
                self._capture(lines):
            first = self.mod.password()
            self.assertTrue(first)
            # One credential for the life of the process, not a new one per
            # attempt — otherwise no login could ever succeed.
            for _ in range(5):
                self.assertEqual(self.mod.password(), first)
        self.assertFalse(self.mod.PASSWORD_PATH.exists())
        self.assertTrue(any("exists only in memory" in line for line in lines), lines)
        for line in lines:
            self.assertNotIn(first, line)

    def test_the_default_password_never_reaches_a_log_line(self):
        lines: list[str] = []
        with self._capture(lines):
            pw = self.mod.password()
        self.assertTrue(pw)
        self.assertTrue(any("wrote admin password" in line for line in lines), lines)
        self.assertNotIn(pw, "\n".join(lines))
        for line in lines:
            self.assertNotIn(pw, line)

    def test_missing_file_uses_hub_yaml_default_and_writes_it(self):
        self.assertFalse(self.mod.PASSWORD_PATH.exists())
        self.assertFalse(hasattr(self.mod, "FACTORY_ADMIN_PASSWORD"))
        self.assertFalse(hubconf.get("identity.default_admin_password", ""))
        pw = self.mod.password()
        self.assertGreaterEqual(len(pw), 20)
        self.assertNotEqual(pw, "XiaomiHub")
        self.assertEqual(
            self.mod.PASSWORD_PATH.read_text(encoding="utf-8").strip(), pw
        )
        self.assertEqual(stat.S_IMODE(self.mod.PASSWORD_PATH.stat().st_mode), 0o600)
        self.assertTrue(self.mod._has_luci_password())
        state = self.mod.public_state()
        self.assertIs(state["has_luci_password"], True)
        self.assertNotIn("luci_password", state)
        self.assertNotIn(pw, json.dumps(state))

    def test_missing_file_uses_hub_yaml_over_factory_constant(self):
        self.assertFalse(self.mod.PASSWORD_PATH.exists())
        real_get = self.mod.get

        def fake_get(dotted, default=""):
            if dotted == "identity.default_admin_password":
                return "YamlAdminPw"
            return real_get(dotted, default)

        with patch.object(self.mod, "get", fake_get), \
                patch.object(self.mod.secrets, "token_urlsafe") as mint:
            pw = self.mod.password()
        mint.assert_not_called()
        self.assertEqual(pw, "YamlAdminPw")
        self.assertEqual(
            self.mod.PASSWORD_PATH.read_text(encoding="utf-8").strip(), "YamlAdminPw"
        )

    def test_missing_file_falls_back_to_factory_when_hub_yaml_is_blank(self):
        self.assertFalse(self.mod.PASSWORD_PATH.exists())
        with patch.object(self.mod, "get", return_value=""), \
                patch.object(
                    self.mod.secrets, "token_urlsafe", return_value="generated-strong-pw-123456"
                ) as mint:
            pw = self.mod.password()
        mint.assert_called_once()
        self.assertEqual(pw, "generated-strong-pw-123456")
        self.assertEqual(
            self.mod.PASSWORD_PATH.read_text(encoding="utf-8").strip(),
            "generated-strong-pw-123456",
        )

    def test_password_does_not_mint_token_urlsafe(self):
        # When no env / file / hub.yaml default is set, password() generates a
        # strong random password via token_urlsafe and persists it with mode 0600.
        with patch.object(
            self.mod.secrets, "token_urlsafe", return_value="generated-random-pw-987654"
        ) as mint:
            pw = self.mod.password()
        mint.assert_called_once()
        self.assertEqual(pw, "generated-random-pw-987654")
        self.assertEqual(stat.S_IMODE(self.mod.PASSWORD_PATH.stat().st_mode), 0o600)

    def test_save_identity_writes_luci_password_and_empty_keeps_it(self):
        secret = "from-save-identity"
        out = self.mod.save_identity({"did": "1990000555", "luci_password": secret})
        self.assertEqual(out.get("did"), "1990000555")
        self.assertEqual(
            self.mod.PASSWORD_PATH.read_text(encoding="utf-8").strip(), secret
        )
        self.assertEqual(self.mod.password(), secret)
        self.mod.save_identity({"did": "1990000666", "luci_password": "  "})
        self.assertEqual(
            self.mod.PASSWORD_PATH.read_text(encoding="utf-8").strip(), secret
        )
        self.mod.save_identity({"did": "1990000666"})
        self.assertEqual(
            self.mod.PASSWORD_PATH.read_text(encoding="utf-8").strip(), secret
        )
        dinfo = json.loads((self.ident / "dinfo.json").read_text())
        secrets = json.loads((self.ident / "secrets.json").read_text())
        self.assertNotIn("luci_password", dinfo)
        self.assertNotIn("luci_password", secrets)
        self.assertIs(self.mod.public_state()["has_luci_password"], True)
        self.assertNotIn(secret, json.dumps(self.mod.public_state()))

    def test_a_refused_luci_password_does_not_echo_or_write(self):
        with self.assertRaises(ValueError) as caught:
            self.mod.save_identity({"did": "1990000777", "luci_password": "x\ny"})
        self.assertIn("luci_password", str(caught.exception))
        self.assertNotIn("x\ny", str(caught.exception))
        self.assertEqual(self.mod.store_dinfo()["did"], "1990000423")
        self.assertFalse(self.mod.PASSWORD_PATH.exists())

    def test_a_login_still_matches_the_cached_password(self):
        pw = self.mod.password()
        nonce = "nonce-abc"
        self.assertEqual(
            self.mod.hash_password(nonce, pw, 1),
            self.mod.hash_password(nonce, self.mod.password(), 1),
        )


class IdentitySnapshotCacheTests(unittest.TestCase):
    """The identity store is read once per change, not once per request.

    STORE.dinfo() takes the cross-process flock and parses two files, and it
    sits on init_info, fac_info, api/state and topo_graph — none of which
    need a stok. So an anonymous peer decided how often this process took a
    lock that `xh mesh sync`, mock_ot and the LAN responder also wait on.
    """

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        self.ident = Path(self.tmp.name)
        (self.ident / "dinfo.json").write_text(
            json.dumps({"did": "1990000423", "model": "xiaomi.router.rd08"}))
        (self.ident / "secrets.json").write_text("{}\n")
        self.mod = _load_shim(self.ident)
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(_restore_env, "IDENTITY_DIR", self._ident_env)

    def _counted(self):
        reads = []
        real = self.mod.STORE.dinfo

        def counting():
            reads.append(1)
            return real()

        return reads, counting

    def test_repeated_unauthenticated_reads_hit_the_store_once(self):
        self.assertEqual(self.mod.store_dinfo()["did"], "1990000423")
        reads, counting = self._counted()
        with patch.object(self.mod.STORE, "dinfo", counting):
            for _ in range(50):
                self.mod.init_info()
                self.mod.fac_info()
                self.mod.public_state()
                self.mod.miio_ot_state()
        self.assertEqual(reads, [])

    def test_a_write_through_this_process_is_visible_at_once(self):
        self.assertEqual(self.mod.store_dinfo()["did"], "1990000423")
        self.mod.save_identity({"did": "1990000999"})
        self.assertEqual(self.mod.store_dinfo()["did"], "1990000999")
        self.assertEqual(self.mod.miio_ot_state()["did"], "1990000999")

    def test_a_refused_write_still_drops_the_snapshot(self):
        self.mod.store_dinfo()
        with self.assertRaises(ValueError):
            self.mod.save_identity({"did": self.mod.PROD_DID})
        self.assertIsNone(self.mod._ident_key)

    def test_an_outside_writer_is_picked_up(self):
        # The real shape: another process replaces the file, so the inode
        # changes and the fingerprint notices on the next request.
        self.assertEqual(self.mod.store_dinfo()["did"], "1990000423")
        self.mod.write_json(self.ident / "dinfo.json",
                            {"did": "1990000777", "model": "xiaomi.router.rd08"})
        self.assertEqual(self.mod.store_dinfo()["did"], "1990000777")

    def test_callers_cannot_poison_the_snapshot(self):
        self.mod.store_dinfo()["did"] = "666"
        self.assertEqual(self.mod.store_dinfo()["did"], "1990000423")

    def test_a_busy_store_serves_the_last_identity_not_a_traceback(self):
        # dinfo() takes a cross-process flock, so it raises TimeoutError
        # while another process holds it and OSError when the lock file is
        # on a read-only mount. init_info, fac_info, api/state and
        # topo_graph all read through it and none of them needs a stok.
        self.assertEqual(self.mod.store_dinfo()["did"], "1990000423")
        lines: list[str] = []
        busy = TimeoutError("identity store lock timeout after 5.0s")
        with patch.object(self.mod, "_store_key", return_value=None), \
                patch.object(self.mod.STORE, "dinfo", side_effect=busy), \
                patch.object(self.mod, "access_log", lines.append):
            self.assertEqual(self.mod.store_dinfo()["did"], "1990000423")
            self.assertEqual(self.mod.init_info()["miioDid"], "1990000423")
            self.assertEqual(self.mod.public_state()["did"], "1990000423")
        self.assertTrue(any("identity read failed" in line for line in lines), lines)

    def test_a_store_that_was_never_readable_is_reported_as_unset(self):
        lines: list[str] = []
        with patch.object(self.mod, "_store_key", return_value=None), \
                patch.object(self.mod.STORE, "dinfo",
                             side_effect=OSError("read-only file system")), \
                patch.object(self.mod, "access_log", lines.append):
            self.assertEqual(self.mod.store_dinfo(), {})
            self.assertEqual(self.mod.init_info()["inited"], 0)
        self.assertTrue(lines)

    def test_a_store_that_cannot_take_the_write_is_a_reason_not_a_crash(self):
        with patch.object(self.mod.STORE, "save_public",
                          side_effect=OSError("read-only file system")):
            with self.assertRaises(OSError):
                self.mod.save_identity({"did": "1990000999"})
        # And the snapshot was dropped, because a partial write may have
        # quarantined the file the cache describes.
        self.assertIsNone(self.mod._ident_key)

    def test_a_store_without_paths_is_never_cached(self):
        class Pathless:
            calls = 0

            def dinfo(self):
                type(self).calls += 1
                return {"did": "7"}

        self.mod.STORE = Pathless()
        self.assertIsNone(self.mod._store_key())
        self.mod.store_dinfo()
        self.mod.store_dinfo()
        self.assertEqual(Pathless.calls, 2)

    def test_a_missing_store_is_a_stable_fingerprint(self):
        for name in ("dinfo.json", "secrets.json"):
            (self.ident / name).unlink()
        self.mod.invalidate_identity()
        self.assertEqual(self.mod.store_dinfo().get("did"), "")
        reads, counting = self._counted()
        with patch.object(self.mod.STORE, "dinfo", counting):
            self.mod.store_dinfo()
        self.assertEqual(reads, [])

    def test_concurrent_readers_agree(self):
        seen: list[str] = []
        lock = Lock()
        barrier = Barrier(8)

        def call():
            barrier.wait(timeout=5)
            for _ in range(20):
                with lock:
                    seen.append(self.mod.store_dinfo().get("did", ""))

        threads = [Thread(target=call) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(set(seen), {"1990000423"})


class InventoryCacheTests(unittest.TestCase):
    """inventory.json is bounded and parsed once, not per devicelist GET.

    The shim read it whole with no size limit on the route the app polls,
    while mesh_view — reading the same file in the same request — has
    refused anything over 1 MiB all along.
    """

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        self.ident = Path(self.tmp.name) / "identity"
        self.ident.mkdir()
        (self.ident / "dinfo.json").write_text(json.dumps({"did": "1990000423"}))
        (self.ident / "secrets.json").write_text("{}\n")
        self.mod = _load_shim(self.ident)
        self.root = Path(self.tmp.name)
        self.mod.ROOT = self.root
        # The same rebinding DeviceListRouteTests does, and for the reason its
        # comment gives: the devicelist route calls device_list.refresh(), which
        # saves the merged list, and `self.mod.ROOT` does not move that file.
        # Without this the 22 saves a run of this class makes landed in the
        # checkout's own data/local/device_list.json -- gitignored, so nothing
        # showed it, and on a hub that is the live cache this route serves.
        import device_list

        self.addCleanup(setattr, device_list, "STORE_PATH", device_list.STORE_PATH)
        self.addCleanup(
            setattr, device_list, "DEFAULT_INVENTORY", device_list.DEFAULT_INVENTORY
        )
        device_list.STORE_PATH = self.root / "data" / "local" / "device_list.json"
        device_list.DEFAULT_INVENTORY = self.root / "inventory.json"
        self.inventory = self.root / "inventory.json"
        self._write({"devices": [{"did": "1990000424", "model": "xiaomi.router.rd08"}]})
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(_restore_env, "IDENTITY_DIR", self._ident_env)

    def _write(self, payload):
        self.inventory.write_text(json.dumps(payload), encoding="utf-8")

    def test_it_is_parsed_once_for_repeated_calls(self):
        self.assertEqual(len(self.mod._inventory_payload()["devices"]), 1)
        # See ConfigCacheTests: the read is _read_capped's now, so that is
        # where a reads-nothing assertion has to be made to mean anything.
        reads = _count_reads(self, self.inventory)
        for _ in range(50):
            self.mod._inventory_payload()
        self.assertEqual(reads, [])

    def test_an_edited_inventory_is_picked_up(self):
        self.mod._inventory_payload()
        time.sleep(0.01)
        self._write({"devices": [{"did": "1"}, {"did": "2"}]})
        self.assertEqual(len(self.mod._inventory_payload()["devices"]), 2)

    def test_an_oversized_inventory_is_not_parsed(self):
        self._write({"devices": [{"did": "1", "pad": "x" * self.mod.MAX_INVENTORY_BYTES}]})
        self.assertIsNone(self.mod._inventory_payload())

    def test_a_missing_or_unparseable_inventory_is_none(self):
        self.inventory.unlink()
        self.assertIsNone(self.mod._inventory_payload())
        time.sleep(0.01)
        self.inventory.write_text("{not json", encoding="utf-8")
        self.assertIsNone(self.mod._inventory_payload())
        time.sleep(0.01)
        self.inventory.write_text("[1, 2, 3]", encoding="utf-8")
        self.assertIsNone(self.mod._inventory_payload())

    def test_callers_cannot_poison_the_cache(self):
        self.mod._inventory_payload()["devices"] = []
        self.assertEqual(len(self.mod._inventory_payload()["devices"]), 1)

    def test_a_devicelist_get_does_not_reparse_it(self):
        # The end-to-end shape: the route the app polls.
        self.mod.lan_devicelist_payload()
        reads = _count_reads(self, self.inventory)
        with patch.dict(os.environ, {"XH_OFFLINE": "1"}):
            for _ in range(10):
                self.mod.lan_devicelist_payload()
        self.assertEqual(reads, [])


class CappedReadTests(unittest.TestCase):
    """The two host-mounted files the shim reads, bounded on the read.

    platform.conf and inventory.json are the shim's only reads of a file this
    repo does not write: docker-compose mounts both off the host. Both were
    read the same way -- `_stat_key(path)[1] <= cap`, then read_text() -- and
    that is a bound on a number taken earlier rather than on the bytes coming
    in. Two states break it, and neither is contrived:

      * st_size is not the length of every regular file. A procfs entry is
        S_ISREG, reports 0 and yields content; a file rewritten in place can
        be statted short and read long. The host's generator replacing
        inventory.json is not this repo's code, so whether it renames or
        truncates-and-writes is not this repo's choice.
      * _stat_key() never asked what kind of file it stat()ed. A FIFO left at
        either name stat()s fine with st_size 0, so it passed the cap and then
        parked the handler thread in read_text() until something wrote to it.
        There is no read deadline on that path, and the shim serves
        MAX_CONNECTIONS threads.

    Both files are read on routes that need no stok: platform.conf on
    init_info, fac_info and misystem/status, inventory.json on devicelist,
    which the App polls. So an oversized read is memory an anonymous peer
    schedules, and a parked thread is one it removes.
    """

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self._plat_env = os.environ.get("PLATFORM_CONF")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.ident = self.root / "identity"
        self.ident.mkdir()
        (self.ident / "dinfo.json").write_text(json.dumps({"did": "1990000423"}))
        (self.ident / "secrets.json").write_text("{}\n")
        self.platform = self.root / "platform.conf"
        self.platform.write_text("ro.sys.model=xiaomi.router.rd08\n",
                                 encoding="utf-8")
        os.environ["PLATFORM_CONF"] = str(self.platform)
        self.mod = _load_shim(self.ident)
        self.mod.ROOT = self.root
        self.inventory = self.root / "inventory.json"
        self.inventory.write_text(json.dumps({"devices": [{"did": "42"}]}),
                                  encoding="utf-8")
        self.addCleanup(_restore_env, "IDENTITY_DIR", self._ident_env)
        self.addCleanup(_restore_env, "PLATFORM_CONF", self._plat_env)

    def _understate_size(self, path: Path):
        """Patch so `path` stat()s as size 0 while still reading its content.

        What a procfs entry does by itself, and what a file rewritten in place
        does for an instant. Both readers' `<= cap` pre-check passes, so the
        read is the only thing left holding the bound -- which is the point.
        """
        real = os.stat
        target = str(path)

        def fake(candidate, *a, **kw):
            st = real(candidate, *a, **kw)
            if str(candidate) == target:
                return os.stat_result(tuple(st)[:6] + (0,) + tuple(st)[7:])
            return st

        real_path_stat = Path.stat
        patchers = (
            patch("os.stat", fake),
            patch.object(
                Path, "stat",
                lambda self, **kw: (fake(str(self)) if str(self) == target
                                    else real_path_stat(self, **kw))),
        )
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def _fifo(self, path: Path) -> None:
        path.unlink()
        try:
            os.mkfifo(path)
        except (AttributeError, OSError) as exc:
            self.skipTest(f"no mkfifo here ({exc})")

    def _within(self, seconds: float, call):
        """`call()`'s return value, or a failure if it did not come back.

        A hang is the failure mode being tested for, so it cannot be asserted
        by simply calling: read_text() on a FIFO with no writer waits forever
        and would take the whole suite with it.
        """
        box: list = []
        worker = Thread(target=lambda: box.append(call()), daemon=True)
        worker.start()
        worker.join(timeout=seconds)
        self.assertFalse(worker.is_alive(),
                         "the read never came back -- it is waiting on a writer")
        self.assertEqual(len(box), 1)
        return box[0]

    def test_a_file_statted_short_and_read_long_is_refused(self):
        pad = "x" * (self.mod.MAX_INVENTORY_BYTES + 4096)
        self.inventory.write_text(
            json.dumps({"devices": [{"did": "42", "pad": pad}]}),
            encoding="utf-8")
        self._understate_size(self.inventory)
        # The pre-check sees 0 and lets the open happen, which is what makes
        # this the read's bound to enforce.
        self.assertEqual(self.mod._stat_key(self.inventory)[1], 0)
        self.assertIsNone(self.mod._inventory_payload())

    def test_a_platform_conf_statted_short_and_read_long_is_refused(self):
        self.platform.write_text(
            "ro.sys.model=x\n" + "# pad\n" * self.mod.MAX_PLATFORM_BYTES,
            encoding="utf-8")
        self._understate_size(self.platform)
        self.assertEqual(self.mod._stat_key(self.platform)[1], 0)
        self.assertEqual(self.mod.platform_props(), {})

    def test_a_file_within_the_cap_still_reads_whole_when_stat_understates(self):
        # The other half: the fix must not turn "stat says 0" into "empty".
        self._understate_size(self.inventory)
        payload = self.mod._inventory_payload()
        self.assertEqual([row["did"] for row in payload["devices"]], ["42"])

    def test_a_procfs_entry_reports_zero_and_still_reads(self):
        source = Path("/proc/self/status")
        if not source.exists():
            self.skipTest("no procfs here")
        self.assertEqual(source.stat().st_size, 0)
        raw = self.mod._read_capped(source, self.mod.MAX_PLATFORM_BYTES)
        self.assertIsNotNone(raw)
        self.assertIn(b"Name:", raw)

    def test_a_fifo_at_the_inventory_name_does_not_park_the_handler(self):
        self._fifo(self.inventory)
        self.assertIsNone(self._within(5.0, self.mod._inventory_payload))

    def test_a_fifo_at_the_platform_name_does_not_park_the_handler(self):
        self._fifo(self.platform)
        self.assertEqual(self._within(5.0, self.mod.platform_props), {})

    def test_the_reader_refuses_everything_that_is_not_a_regular_file(self):
        cap = self.mod.MAX_INVENTORY_BYTES
        self.assertIsNone(self.mod._read_capped(self.root, cap))
        self.assertIsNone(self.mod._read_capped(self.root / "absent.json", cap))
        # A path open() would take as a descriptor number rather than a name.
        self.assertIsNone(self.mod._read_capped(1, cap))
        self.assertIsNone(self.mod._read_capped(self.root / "nul\x00.json", cap))

    def test_the_cap_is_inclusive_and_one_byte_over_is_nothing(self):
        blob = self.root / "blob"
        blob.write_bytes(b"a" * 64)
        self.assertEqual(self.mod._read_capped(blob, 64), b"a" * 64)
        self.assertIsNone(self.mod._read_capped(blob, 63))

    def test_the_reader_leaks_no_descriptor_on_any_path(self):
        fds = Path("/proc/self/fd")
        if not fds.is_dir():
            self.skipTest("no /proc/self/fd here")
        blob = self.root / "blob"
        blob.write_bytes(b"a" * 4096)
        before = len(os.listdir(fds))
        for _ in range(64):
            self.mod._read_capped(blob, 4096)          # read whole
            self.mod._read_capped(blob, 16)            # refused, over cap
            self.mod._read_capped(self.root, 4096)     # refused, a directory
            self.mod._read_capped(self.root / "no", 4096)  # never opened
        self.assertEqual(len(os.listdir(fds)), before)

    def test_the_two_readers_are_the_only_ones_left_reading_a_name_whole(self):
        """No read_text()/read_bytes() on a path in this module.

        The bound belongs on the read for every file the shim does not write,
        and these were the last two expressing it as a stat. A scan rather
        than a comment, so a third cannot be added quietly: the shim has
        _read_capped(), identity_store.read_json() and a capped readline() for
        the password, which covers every file it opens.
        """
        source = (ROOT / "luci" / "luci_shim.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        offenders = []
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("read_text", "read_bytes")):
                offenders.append(node.lineno)
        self.assertEqual(offenders, [], f"unbounded read at line(s) {offenders}")


class ListenPortTests(unittest.TestCase):
    """The listen port is validated, and a bad one does not stop the shim.

    `PORT = int(os.environ.get("LUCI_PORT") or get("local.luci_port", "18088"))`
    raised ValueError at import for a non-numeric value, let an out-of-range one
    through to socket.bind() (OverflowError, which is not an OSError and so was
    not caught by the bind handler either), and silently folded int()'s "+",
    "_" and non-ascii-digit spellings onto a port nobody had written.

    scripts/luci-shim.sh, scripts/identity-panel.sh and scripts/status.sh all
    reduce a malformed local.luci_port to 18088 and then print a URL on it, so
    the listener falling back to the same place is what keeps that URL true.
    """

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self._port_env = os.environ.get("LUCI_PORT")
        self.tmp = tempfile.TemporaryDirectory()
        self.ident = Path(self.tmp.name)
        (self.ident / "dinfo.json").write_text(json.dumps({"did": "1990000423"}))
        (self.ident / "secrets.json").write_text("{}\n")
        self.mod = _load_shim(self.ident)
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(_restore_env, "IDENTITY_DIR", self._ident_env)
        self.addCleanup(_restore_env, "LUCI_PORT", self._port_env)

    def _reload_with_port(self, value):
        os.environ["LUCI_PORT"] = value
        return _load_shim(self.ident)

    def test_the_default_survives_every_shape_int_would_choke_on(self):
        # ValueError at import: the container crash-looped on this.
        for raw in ("abc", "18O88", "18088x", "  ", "\u00b2", "\u2460"):
            with self.subTest(raw=raw):
                self.assertEqual(
                    self.mod._port(raw, "LUCI_PORT"), self.mod.DEFAULT_PORT
                )

    def test_spellings_int_folds_are_refused_not_bound(self):
        # int() accepts all three and returns 18088; binding a port nobody
        # wrote is the failure, not the ValueError.
        for raw in ("+18088", "1_8088", "\uff11\uff18\uff10\uff18\uff18", " 18088 x"):
            with self.subTest(raw=raw):
                self.assertEqual(
                    self.mod._port(raw, "LUCI_PORT"), self.mod.DEFAULT_PORT
                )

    def test_out_of_range_is_refused_before_bind(self):
        # socket.bind() raises OverflowError for these, and OverflowError is
        # not an OSError, so the bind handler in main() never saw it.
        for raw in ("-1", "65536", "99999", "4294967296"):
            with self.subTest(raw=raw):
                self.assertEqual(
                    self.mod._port(raw, "LUCI_PORT"), self.mod.DEFAULT_PORT
                )

    def test_valid_ports_are_returned_unchanged(self):
        for raw, want in (("18088", 18088), ("80", 80), ("1", 1),
                          ("65535", 65535), (" 8080 ", 8080), ("08080", 8080)):
            with self.subTest(raw=raw):
                self.assertEqual(self.mod._port(raw, "LUCI_PORT"), want)

    def test_a_long_run_of_digits_does_not_reach_int(self):
        """isdigit() bounds the alphabet, not the count.

        python refuses to convert a digit string longer than
        sys.int_info.str_digits_check_threshold (4300), so five thousand nines
        raised ValueError from the int() *inside* this guard — at import time,
        which is the container crash-loop the guard exists to prevent.
        """
        self.assertEqual(
            self.mod._port("9" * 5000, "LUCI_PORT"), self.mod.DEFAULT_PORT
        )
        # And through the import path, which is where it actually bit.
        mod = self._reload_with_port("9" * 5000)
        self.assertEqual(mod.PORT, mod.DEFAULT_PORT)

    def test_the_refusal_line_is_bounded(self):
        """A 5000-character value must not be 5000 characters of log."""
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.mod._port("9" * 5000, "hub.yaml local.luci_port")
        line = err.getvalue()
        self.assertLess(len(line), 200)
        self.assertIn("...", line)
        self.assertIn("local.luci_port", line)

    def test_zero_stays_legal(self):
        # 0 means "let the kernel choose", which is how the shim is started
        # under test; server_address then reports the port it actually got.
        self.assertEqual(self.mod._port("0", "LUCI_PORT"), 0)

    def _reload_with_hub_port(self, value):
        """Reload the shim with hub.yaml local.luci_port = value, no env var.

        luci_shim does `from hubconf import get` at import, so the binding is
        made when exec_module() runs and patching hubconf.get first is what
        the module under test actually calls.
        """
        os.environ.pop("LUCI_PORT", None)
        real_get = hubconf.get

        def fake_get(dotted, default=""):
            if dotted == "local.luci_port":
                return value
            return real_get(dotted, default)

        with patch.object(hubconf, "get", fake_get):
            return _load_shim(self.ident)

    def test_zero_out_of_hub_yaml_is_refused_to_the_default(self):
        """`luci_port: 0` is an ephemeral port no other reader can name.

        LUCI_PORT=0 is this process's own argument and whoever set it reads
        server_address. local.luci_port is resolved without this process by
        miio_discover._luci_ports(), scripts/luci-shim.sh,
        scripts/identity-panel.sh and scripts/status.sh, and xh_port refuses 0
        for all four — so the shim honouring it bound an ephemeral port while
        every one of them printed and probed 18088.
        """
        mod = self._reload_with_hub_port("0")
        self.assertEqual(mod.PORT, mod.DEFAULT_PORT)

    def test_a_hub_yaml_zero_says_which_value_was_refused(self):
        with patch.object(self.mod, "_startup_warn") as warn:
            self.assertEqual(
                self.mod._hub_yaml_port("00000"), self.mod.DEFAULT_PORT
            )
        warn.assert_called_once()
        line = warn.call_args[0][0]
        self.assertIn("local.luci_port", line)
        self.assertIn("0", line)

    def test_a_usable_hub_yaml_port_is_still_honoured(self):
        self.assertEqual(self._reload_with_hub_port("18099").PORT, 18099)
        with patch.object(self.mod, "_startup_warn") as warn:
            self.assertEqual(self.mod._hub_yaml_port("18099"), 18099)
        warn.assert_not_called()

    def test_the_env_var_keeps_its_ephemeral_zero(self):
        # The half of the split that must not move: the test harness and
        # scripts/test.sh start the shim on LUCI_PORT=0 so nothing races for
        # a fixed port.
        self.assertEqual(self._reload_with_port("0").PORT, 0)

    def test_hub_yaml_and_xh_port_now_agree_on_every_shape(self):
        """scripts/lib.sh states this equivalence; 0 was where it was false."""
        script = ROOT / "scripts" / "lib.sh"
        raws = ("0", "00000", "18088", "80", "08080", "65535", "65536",
                "abc", "+18088", "1_8088", "", "   ", "999999")
        for raw in raws:
            with self.subTest(raw=raw):
                proc = subprocess.run(
                    ["sh", "-c",
                     f'. "{script}"; xh_port "$1" 18088',
                     "sh", raw],
                    capture_output=True, text=True,
                    env={**os.environ, "XIAOMIHUB_ROOT": str(ROOT)},
                )
                shell_port = int(proc.stdout.strip())
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(self.mod._hub_yaml_port(raw), shell_port)

    def test_a_bad_luci_port_still_yields_an_importable_module(self):
        for raw in ("abc", "99999", "+18088"):
            with self.subTest(raw=raw):
                mod = self._reload_with_port(raw)
                self.assertEqual(mod.PORT, mod.DEFAULT_PORT)

    def test_a_bad_value_is_importable_even_with_no_one_reading_stderr(self):
        """The line above is what _startup_warn writes; this is where it goes.

        Every call to _startup_warn happens at import — `CURRENT =
        _identity_root(...)` and `PORT = _port(...)` are module-level — and it
        was a bare write. So a stderr whose reader has gone away (compose's log
        driver, a supervisor that merges both streams and stops reading, `2>&1
        | head -1`) turned "LUCI_PORT is not a port number" into a
        BrokenPipeError out of the module body: the container failing to import
        and restarting, at the moment the log is being read to find out which
        value was wrong. Measured on the tree before the guard, with a bad
        LUCI_PORT and a bad IDENTITY_DIR: BrokenPipeError, no import.

        A subprocess because the sink has to be a real pipe with a real dead
        reader; a StringIO cannot be one.
        """
        prog = textwrap.dedent(f"""
            import os, sys
            r, w = os.pipe()
            os.close(r)            # reader gone: writing this fd is EPIPE
            os.dup2(w, 2)
            sys.stderr = open(2, "w", closefd=False)
            sys.path.insert(0, {str(ROOT / "luci")!r})
            try:
                import luci_shim
                verdict = f"imported port={{luci_shim.PORT}}"
            except BaseException as exc:
                verdict = f"import died: {{type(exc).__name__}}"
            open(sys.argv[1], "w").write(verdict)
        """)
        with tempfile.TemporaryDirectory(prefix="xh-shim-sink-") as tmp:
            out = Path(tmp) / "verdict.txt"
            env = {**os.environ,
                   "XIAOMIHUB_ROOT": str(ROOT),
                   "XIAOMIHUB_LIB": str(ROOT / "lib"),
                   "IDENTITY_DIR": str(Path(tmp) / "identity"),
                   "XH_OFFLINE": "1",
                   "LUCI_PORT": "notaport"}
            env.pop("PYTHONPATH", None)
            done = subprocess.run(
                [sys.executable, "-c", prog, str(out)],
                capture_output=True, text=True, timeout=120, env=env,
                cwd=str(ROOT))
            self.assertTrue(out.is_file(),
                            f"the child never got that far: {done.stderr[-500:]}")
            self.assertEqual(
                out.read_text(), f"imported port={self.mod.DEFAULT_PORT}",
                "reporting a bad LUCI_PORT took the import down with it")

    def test_a_good_luci_port_is_honoured(self):
        self.assertEqual(self._reload_with_port("18099").PORT, 18099)

    def test_an_empty_luci_port_falls_through_to_hub_yaml(self):
        # The original `or` semantics: an unset or blank env var is not an
        # override, and the checked-in hub.yaml says 18088.
        for raw in ("", "   "):
            with self.subTest(raw=raw):
                self.assertEqual(self._reload_with_port(raw).PORT, 18088)

    def test_the_refusal_says_which_source_and_which_value(self):
        for raw, needle in (("abc", "not a port number"),
                            ("99999", "out of range")):
            with self.subTest(raw=raw):
                with patch.object(self.mod, "_startup_warn") as warn:
                    self.mod._port(raw, "hub.yaml local.luci_port")
                warn.assert_called_once()
                line = warn.call_args[0][0]
                self.assertIn("hub.yaml local.luci_port", line)
                self.assertIn(needle, line)

    def test_the_refusal_line_is_printable_under_an_ascii_locale(self):
        # ascii() on the value, for the same reason scripts/status.sh does it:
        # a non-ascii port is exactly the value whose log line must not itself
        # raise UnicodeEncodeError on the way out.
        with patch.object(self.mod, "_startup_warn") as warn:
            self.mod._port("\uff11\uff18", "LUCI_PORT")
        line = warn.call_args[0][0]
        self.assertTrue(line.isascii(), line)
        line.encode("ascii")

    def test_a_valid_port_logs_nothing(self):
        with patch.object(self.mod, "_startup_warn") as warn:
            self.mod._port("18088", "LUCI_PORT")
        warn.assert_not_called()

    def test_the_shim_actually_listens_after_a_bad_port(self):
        # End to end: a bad LUCI_PORT used to be a traceback at import, so
        # there was no listener at all. Bind the fallback for real.
        mod = self._reload_with_port("not-a-port")
        self.assertEqual(mod.PORT, mod.DEFAULT_PORT)
        server = mod.BoundedHTTPServer(("127.0.0.1", 0), mod.Handler)
        try:
            self.assertGreater(server.server_address[1], 0)
        finally:
            server.server_close()


class ListenAddressTests(unittest.TestCase):
    """LUCI_BIND is a grammar now, and every refusal lands on loopback.

    `BIND = os.environ.get("LUCI_BIND", "127.0.0.1")` was the port's bug on
    the other half of the same socket, except that this half decides who can
    reach /identity — the route that writes identity/current — and the login
    route beside it. An empty value is not the default there: socket.bind()
    reads "" as INADDR_ANY, so a blank LUCI_BIND served the identity panel on
    every interface with the whole of hub.yaml lan_plane.* still false.

    docker-compose.yml writes the same variable as `${LUCI_BIND:-127.0.0.1}`,
    and `:-` substitutes for an empty value as well as an unset one — so the
    compose file and the module disagreed about what a blank LUCI_BIND means,
    in the direction that opens the LAN.

    Everything else here is the rule the siblings already keep: one spelling
    per address (lan/miio_lan.py _bindable, ot/mock_ot.py _dotted_quad,
    scripts/lib.sh xh_ipv4), and a value this process will not bind falls
    back to loopback with a line rather than taking the shim down.
    """

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self._bind_env = os.environ.get("LUCI_BIND")
        self.tmp = tempfile.TemporaryDirectory()
        self.ident = Path(self.tmp.name)
        (self.ident / "dinfo.json").write_text(json.dumps({"did": "1990000423"}))
        (self.ident / "secrets.json").write_text("{}\n")
        os.environ.pop("LUCI_BIND", None)
        self.mod = _load_shim(self.ident)
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(_restore_env, "IDENTITY_DIR", self._ident_env)
        self.addCleanup(_restore_env, "LUCI_BIND", self._bind_env)

    def _reload_with_bind(self, value):
        os.environ["LUCI_BIND"] = value
        with contextlib.redirect_stderr(io.StringIO()):
            return _load_shim(self.ident)

    def _bind_host(self, raw):
        """_bind_host with the refusal line kept out of the test output.

        The line itself has its own test below; here it is only noise.
        """
        with contextlib.redirect_stderr(io.StringIO()):
            return self.mod._bind_host(raw, "LUCI_BIND")

    def test_an_empty_bind_address_is_every_interface(self):
        """The premise, asserted rather than assumed.

        If socket.bind(("", 0)) ever stopped meaning INADDR_ANY, the whole
        class below would be guarding nothing.
        """
        sock = socket.socket()
        self.addCleanup(sock.close)
        sock.bind(("", 0))
        self.assertEqual(sock.getsockname()[0], "0.0.0.0")

    def test_a_blank_luci_bind_falls_back_to_loopback(self):
        for raw in ("", "   ", "\t"):
            with self.subTest(raw=raw):
                self.assertEqual(
                    self._bind_host(raw), self.mod.DEFAULT_BIND
                )

    def test_a_blank_luci_bind_does_not_listen_on_the_lan(self):
        """End to end, because the import path is where it bit.

        `LUCI_BIND= xh luci start`, or the ordinary `LUCI_BIND="$UNSET_VAR"`,
        used to reach socket.bind(("", 18088)).
        """
        mod = self._reload_with_bind("")
        self.assertEqual(mod.BIND, "127.0.0.1")
        self.assertTrue(mod.bind_is_loopback())
        server = mod.BoundedHTTPServer((mod.BIND, 0), mod.Handler)
        self.addCleanup(server.server_close)
        self.assertEqual(server.server_address[0], "127.0.0.1")

    def test_an_unset_luci_bind_is_still_the_documented_default(self):
        self.assertEqual(self.mod.BIND, self.mod.DEFAULT_BIND)
        self.assertEqual(self.mod.BIND, "127.0.0.1")

    def test_inet_aton_only_spellings_are_refused(self):
        """Addresses to inet_aton() and to nothing else.

        "0" is the wildcard again out of a value that does not look like one;
        the rest name loopback or the Mac through a spelling
        bind_is_loopback() — and so the LAN warning at startup — does not
        recognise. Same refusal as miio_lan._bindable and xh_ipv4.
        """
        for raw in ("0", "127.1", "0x7f.1", "192.168.001.206", "3232235982",
                    "192.168.1.206."):
            with self.subTest(raw=raw):
                self.assertEqual(
                    self._bind_host(raw), self.mod.DEFAULT_BIND
                )

    def test_a_stray_space_no_longer_fails_the_bind(self):
        # gaierror is an OSError, so main() reported it as a failed bind and
        # exited 1: under compose, a crash loop over one character. The same
        # stray space was worth stripping in LUCI_PASSWORD and XH_OFFLINE.
        sock = socket.socket()
        self.addCleanup(sock.close)
        with self.assertRaises(OSError):
            sock.bind(("127.0.0.1 ", 0))
        self.assertEqual(self._bind_host("127.0.0.1 "), "127.0.0.1")
        self.assertEqual(self._bind_host(" 0.0.0.0\n"), "0.0.0.0")

    def test_the_documented_opt_ins_are_honoured(self):
        # docker-compose.yml documents 0.0.0.0 as the LAN App opt-in, and a
        # concrete NIC address is the other thing somebody types on purpose.
        self.assertEqual(self._bind_host("0.0.0.0"), "0.0.0.0")
        self.assertEqual(
            self._bind_host("192.168.1.206"), "192.168.1.206"
        )
        self.assertEqual(self._reload_with_bind("0.0.0.0").BIND, "0.0.0.0")

    def test_production_cap_is_not_a_luci_bind(self):
        """192.168.1.202 is the live CAP. The identity panel stays off it."""
        self.assertEqual(self._bind_host("192.168.1.202"), self.mod.DEFAULT_BIND)
        self.assertEqual(self._bind_host("192.168.1.206"), "192.168.1.206")

    def test_loopback_names_reach_the_ipv4_loopback(self):
        # The listener is AF_INET, so "::1" used to be a gaierror and the
        # shim never came up at all.
        for raw in ("localhost", "LOCALHOST", "::1", "[::1]", "::ffff:127.0.0.1"):
            with self.subTest(raw=raw):
                addr = self._bind_host(raw)
                self.assertEqual(addr, "127.0.0.1")
                self.assertTrue(self.mod.bind_is_loopback(addr))

    def test_a_name_is_not_an_address(self):
        # Which NIC serves the identity panel must not be a DNS lookup —
        # the line scripts/lib.sh xh_ipv4 draws for local.host.
        for raw in ("myhost.local", "example.com", "-0.0.0.0", "0.0.0.0/0"):
            with self.subTest(raw=raw):
                self.assertEqual(
                    self._bind_host(raw), self.mod.DEFAULT_BIND
                )

    def test_non_unicast_addresses_are_refused(self):
        # bind() fails on these, so the shim would not come up; and none of
        # them names an interface on this box.
        for raw in ("224.0.0.251", "239.1.1.1", "255.255.255.255"):
            with self.subTest(raw=raw):
                self.assertEqual(
                    self._bind_host(raw), self.mod.DEFAULT_BIND
                )

    def test_the_wildcard_is_the_exception_not_all_of_zero_slash_eight(self):
        """0.0.0.0 is legal here; 0.0.0.1 is EADDRNOTAVAIL, not unicast.

        The refusal was `addr.packed[0] >= 224`, so the rest of 0.0.0.0/8 read
        as an ordinary NIC address and was handed straight to bind(). It is
        "this network": no interface holds it, so bind() answers it the same
        way it answers 224.0.0.1 -- and the shim then does not come up at all,
        which is the failure this branch exists to prevent, out of a value one
        keystroke away from the wildcard the test above documents. Under
        compose that is a container crash-looping on one character.
        """
        self.assertEqual(self._bind_host("0.0.0.0"), "0.0.0.0")
        for raw in ("0.0.0.1", "0.0.1.0", "0.1.2.3", "0.255.255.255"):
            with self.subTest(raw=raw):
                self.assertEqual(self._bind_host(raw), self.mod.DEFAULT_BIND)
                # Refused towards loopback, which is the fail-closed direction
                # every other value in this reader is refused towards.
                self.assertTrue(self.mod.bind_is_loopback(self._bind_host(raw)))

    def test_the_refusal_names_the_source_and_stays_printable(self):
        for raw in ("myhost.local", "\uff10.\uff10.\uff10.\uff10", "9" * 5000):
            with self.subTest(raw=raw):
                with patch.object(self.mod, "_startup_warn") as warn:
                    self.mod._bind_host(raw, "LUCI_BIND")
                warn.assert_called_once()
                line = warn.call_args[0][0]
                self.assertIn("LUCI_BIND", line)
                self.assertIn("127.0.0.1", line)
                # ascii() on the value, and bounded: this line goes to a
                # container log whose codec may be ascii.
                self.assertTrue(line.isascii(), line)
                self.assertLess(len(line), 200)

    def test_a_valid_bind_logs_nothing(self):
        for raw in ("127.0.0.1", "0.0.0.0", "192.168.1.206"):
            with self.subTest(raw=raw):
                with patch.object(self.mod, "_startup_warn") as warn:
                    self.mod._bind_host(raw, "LUCI_BIND")
                warn.assert_not_called()


class RomVersionTests(unittest.TestCase):
    """LUCI_ROMVERSION is read the way MIIO_FW_VER already was.

    `ROMVERSION = os.environ.get("LUCI_ROMVERSION", "1.1.96")` was the third
    value this module read at import where a set-but-blank environment
    variable was taken for the default — after LUCI_BIND and XIAOMIHUB_LIB.
    Here that made this router report its ROM version as the empty string on
    init_info, fac_info and misystem/status, two of which take no stok.

    lib/miio_info.firmware_ver() is the same fact about this box read on the
    miio side; it has run its value through _FW_VER_RE and fallen back to
    1.1.96 all along, and this reader is now the same grammar and the same
    default.
    """

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self._rom_env = os.environ.get("LUCI_ROMVERSION")
        self.tmp = tempfile.TemporaryDirectory()
        self.ident = Path(self.tmp.name)
        (self.ident / "dinfo.json").write_text(json.dumps({"did": "1990000423"}))
        (self.ident / "secrets.json").write_text("{}\n")
        os.environ.pop("LUCI_ROMVERSION", None)
        self.mod = _load_shim(self.ident)
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(_restore_env, "IDENTITY_DIR", self._ident_env)
        self.addCleanup(_restore_env, "LUCI_ROMVERSION", self._rom_env)

    def _reload_with_rom(self, value):
        os.environ["LUCI_ROMVERSION"] = value
        with contextlib.redirect_stderr(io.StringIO()):
            return _load_shim(self.ident)

    def _romversion(self, raw):
        with contextlib.redirect_stderr(io.StringIO()):
            return self.mod._romversion(raw, "LUCI_ROMVERSION")

    def test_unset_is_the_documented_default(self):
        self.assertEqual(self.mod.ROMVERSION, self.mod.DEFAULT_ROMVERSION)
        self.assertEqual(self.mod.ROMVERSION, "1.1.96")

    def test_blank_is_not_the_default_it_is_refused_towards_it(self):
        for raw in ("", "   ", "\t\n"):
            with self.subTest(raw=raw):
                self.assertEqual(self._romversion(raw), "1.1.96")
        # End to end, because the import path is where it bit: `docker compose
        # up` with LUCI_ROMVERSION= in the env file used to answer
        # /cgi-bin/luci/api/xqsystem/init_info with "romversion": "".
        self.assertEqual(self._reload_with_rom("").ROMVERSION, "1.1.96")

    def test_the_empty_answer_is_gone_from_every_route_that_echoes_it(self):
        mod = self._reload_with_rom("")
        with patch.object(mod, "store_dinfo", return_value={"did": "1990000423"}):
            self.assertEqual(mod.init_info()["romversion"], "1.1.96")
            self.assertEqual(mod.fac_info()["version"], "1.1.96")

    def test_a_version_string_is_reported_as_written(self):
        for raw in ("1.1.96", "1.2.7", "3.0.23_1234", "RD08-1.1.96+beta"):
            with self.subTest(raw=raw):
                self.assertEqual(self._romversion(raw), raw)
        self.assertEqual(self._reload_with_rom("1.2.7").ROMVERSION, "1.2.7")

    def test_surrounding_whitespace_is_stripped_like_the_siblings(self):
        self.assertEqual(self._romversion(" 1.2.7\n"), "1.2.7")

    def test_the_grammar_is_miio_info_s_character_for_character(self):
        """Same value, same answer, whichever protocol asks for it."""
        for raw in ("", "  ", "1.2.7", "a b", "1.1.96;rm -rf /", "\uff11.\uff11",
                    "9" * 5000, ".1.2.7", "-1.2.7", "1" * 33):
            with self.subTest(raw=raw):
                with patch.dict(os.environ, {"MIIO_FW_VER": raw}):
                    expected = miio_info.firmware_ver()
                self.assertEqual(self._romversion(raw), expected)

    def test_values_that_do_not_name_a_version_are_refused(self):
        # This string is echoed into JSON the App parses and into the mDNS TXT
        # record on the miio side; the charset stays where it cannot break out
        # of either, and the length stays bounded.
        for raw in ("a b", "1.1.96\n2.0", "1.1.96\"", "<script>", "9" * 5000,
                    "1.1.96/../..", None, ["1.1.96"]):
            with self.subTest(raw=raw):
                self.assertEqual(self._romversion(raw), "1.1.96")

    def test_the_refusal_names_the_source_and_stays_printable(self):
        for raw in ("a b", "\uff11.\uff11.\uff19\uff16", "9" * 5000):
            with self.subTest(raw=raw):
                with patch.object(self.mod, "_startup_warn") as warn:
                    self.mod._romversion(raw, "LUCI_ROMVERSION")
                warn.assert_called_once()
                line = warn.call_args[0][0]
                self.assertIn("LUCI_ROMVERSION", line)
                self.assertIn("1.1.96", line)
                self.assertTrue(line.isascii(), line)
                self.assertLess(len(line), 200)

    def test_a_valid_version_logs_nothing(self):
        for raw in ("1.1.96", "1.2.7"):
            with self.subTest(raw=raw):
                with patch.object(self.mod, "_startup_warn") as warn:
                    self.mod._romversion(raw, "LUCI_ROMVERSION")
                warn.assert_not_called()


class OtPortsTests(unittest.TestCase):
    """miio_ot reports the ports ot_host binds, not the hub.yaml line.

    `"ot_ports": get("local.ot_ports", "54322,54323")` put a hand-edited
    line straight into an App-visible protocol field, while ot/mock_ot.py —
    the process that binds those ports — reads the same key through
    _parse_ports() and drops what it cannot use. So one hub.yaml made the
    two disagree: `54322, 70000, ８０, abc` had ot_host listening on 54322
    alone while this route claimed four ports, and a blank `ot_ports:`
    reported the empty string while ot_host fell back to 54322,54323 and
    bound them. Blank-is-not-the-default is the reading _port(),
    _bind_host() and _romversion() each already had to be given.
    """

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        self.ident = Path(self.tmp.name) / "identity"
        self.ident.mkdir()
        (self.ident / "dinfo.json").write_text(json.dumps({"did": "1990000423"}))
        (self.ident / "secrets.json").write_text("{}\n")
        self.mod = _load_shim(self.ident)
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(_restore_env, "IDENTITY_DIR", self._ident_env)

    def _ports(self, raw=_ABSENT):
        """ot_ports() with hub.yaml local.ot_ports reading `raw`.

        No argument is the key absent, which is what hubconf.get answers for
        with its default; anything else is a line someone wrote, including
        the non-strings a yaml value can be.
        """
        def fake_get(key, default=None):
            if key == "local.ot_ports":
                return default if raw is _ABSENT else raw
            return default

        with patch.object(self.mod, "get", fake_get):
            with contextlib.redirect_stderr(io.StringIO()):
                return self.mod.ot_ports()

    def test_the_checked_in_hub_yaml_is_reported_as_written(self):
        self.assertEqual(self.mod.ot_ports(), "54322,54323")
        self.assertEqual(self.mod.DEFAULT_OT_PORTS, "54322,54323")

    def test_an_absent_key_is_the_documented_default(self):
        self.assertEqual(self._ports(), "54322,54323")

    def test_blank_is_not_no_ports_at_all_it_is_the_default(self):
        # `ot_ports:` written with no value used to report this router's OT
        # ports as "" while ot_host bound 54322 and 54323 regardless.
        for raw in ("", "   ", ",", " , ,"):
            with self.subTest(raw=raw):
                self.assertEqual(self._ports(raw), "54322,54323")

    def test_a_line_ot_host_would_refuse_is_not_echoed_at_a_peer(self):
        self.assertEqual(self._ports("54322, 70000, \uff18\uff10, abc"), "54322")
        self.assertEqual(self._ports("abc"), "54322,54323")

    def test_duplicates_are_dropped_and_order_is_kept(self):
        self.assertEqual(self._ports("54323, 54322, 54323"), "54323,54322")
        self.assertEqual(self._ports("54322,54322,54322"), "54322")

    def test_a_digit_run_longer_than_a_port_is_refused_before_int(self):
        # int() on a digit string past sys.int_info.str_digits_check_threshold
        # raises, and this runs inside a request handler; mock_ot bounds the
        # digit count rather than the alphabet for the same reason.
        self.assertEqual(self._ports("9" * 5000), "54322,54323")
        self.assertEqual(self._ports(f"54322,{'9' * 5000},54323"), "54322,54323")

    def test_non_strings_do_not_reach_the_protocol_field(self):
        for raw in (None, 54322, ["54322"], {"port": 54322}):
            with self.subTest(raw=raw):
                self.assertTrue(self._ports(raw).replace(",", "").isdigit())

    def test_the_grammar_is_mock_ot_s_parse_ports_character_for_character(self):
        """Same hub.yaml line, same ports, in the shim and in the binder."""
        parse = _mock_ot_parse_ports()
        for raw in ("", "   ", "54322,54323", "54322, 70000, \uff18\uff10, abc",
                    "54323, junk, 70000, 0, 54322, 54323, -1", "+54322, 5_4323",
                    "0054322, 54323", "080, 54322", "65535", "65536",
                    "9" * 5000, "54322\n54323", " 54322 , 54323 "):
            with self.subTest(raw=raw):
                bound = ",".join(str(port) for port in parse(raw))
                expected = bound or self.mod.DEFAULT_OT_PORTS
                self.assertEqual(self._ports(raw), expected)

    def test_the_route_carries_the_normalized_value(self):
        with patch.object(self.mod, "store_dinfo",
                          return_value={"did": "1990000423"}):
            def fake_get(key, default=None):
                return "54322, abc" if key == "local.ot_ports" else default

            with patch.object(self.mod, "get", fake_get):
                self.assertEqual(self.mod.miio_ot_state()["ot_ports"], "54322")

    def test_the_refusal_is_rate_limited_and_stays_printable(self):
        # A request path, so the line goes through access_log: a peer polling
        # miio_ot must not decide how large the container's log gets. Bounded
        # and ascii for _safe()'s reason — the value is hand-edited.
        for raw in ("abc", "\uff18\uff10", "9" * 5000, "a\r\nb"):
            with self.subTest(raw=raw):
                with patch.object(self.mod, "access_log") as logged:
                    self._ports(raw)
                logged.assert_called_once()
                line = logged.call_args[0][0]
                self.assertIn("local.ot_ports", line)
                self.assertIn("54322,54323", line)
                self.assertTrue(line.isascii(), line)
                self.assertLess(len(line), 200)

    def test_a_line_with_one_usable_port_left_logs_nothing(self):
        # The refusal is for a line that names no port at all. An entry
        # ot_host drops out of an otherwise usable line is already in that
        # container's log, and this one runs per request.
        for raw in (_ABSENT, "54322,54323", "54322, 70000"):
            with self.subTest(raw=raw):
                with patch.object(self.mod, "access_log") as logged:
                    self._ports(raw)
                logged.assert_not_called()


def _mock_ot_parse_ports():
    """ot/mock_ot.py's _parse_ports, loaded over a throwaway identity dir.

    The two modules run in separate containers and neither imports the other,
    so the grammar is a deliberate copy; this is the test that keeps the copy
    honest. mock_ot logs to stdout at import and resolves PORTS there, so the
    load is quiet and the environment it needs is put back afterwards.
    """
    saved = {key: os.environ.get(key)
             for key in ("IDENTITY_DIR", "EXTERNAL_DIR", "XIAOMIHUB_LIB")}
    try:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "identity").mkdir()
            os.environ["IDENTITY_DIR"] = str(root / "identity")
            os.environ["EXTERNAL_DIR"] = str(root / "external")
            os.environ["XIAOMIHUB_LIB"] = str(ROOT / "lib")
            spec = importlib.util.spec_from_file_location(
                "mock_ot_for_grammar_check", ROOT / "ot" / "mock_ot.py"
            )
            mod = importlib.util.module_from_spec(spec)
            with contextlib.redirect_stdout(io.StringIO()):
                spec.loader.exec_module(mod)

        def parse(spec_text):
            with contextlib.redirect_stdout(io.StringIO()):
                return mod._parse_ports(spec_text, "hub.yaml local.ot_ports")

        return parse
    finally:
        for key, val in saved.items():
            _restore_env(key, val)


class ProductionIdentityTests(unittest.TestCase):
    """The production pair this shim reports is the pair the store refuses.

    `PROD_DID = get("production.did", "100000001")` honoured that default only
    for an *absent* key, so `production.did:` written with no value made these
    routes report the empty string — and empty is not the documented default,
    it is "there is no production identity". identity_store._hub_get,
    scripts/up.sh refuse_target() and load_policy() in
    scripts/gw_runlevel.local all fall back for exactly that reading, so one
    blank line in hub.yaml had api/xqsystem/miio_ot and /api/state tell the App
    and the identity panel that nothing is refused while IdentityStore went on
    refusing 100000001 and 192.168.1.202 — and _has_cap_ip_row(), in this same
    module, went on looking for the CAP at the address it had just reported as
    empty.
    """

    DEFAULT_DID = "100000001"
    DEFAULT_HOST = "192.168.1.202"

    def setUp(self):
        import hubconf

        self.hubconf = hubconf
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        self.ident = Path(self.tmp.name) / "identity"
        self.ident.mkdir()
        (self.ident / "dinfo.json").write_text(json.dumps({"did": "1990000423"}))
        (self.ident / "secrets.json").write_text("{}\n")
        self._orig_hub = hubconf.HUB
        self.addCleanup(self._restore_hub)
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(_restore_env, "IDENTITY_DIR", self._ident_env)

    def _restore_hub(self):
        self.hubconf.HUB = self._orig_hub
        self.hubconf.invalidate_cache()

    def _shim(self, body: str | None = None):
        """The shim imported over a hub.yaml whose production section is `body`.

        None keeps the checked-in file. The values are module constants
        resolved at import, which is where the bug lived, so the module is
        re-executed rather than patched.
        """
        if body is not None:
            hub = Path(self.tmp.name) / "hub.yaml"
            hub.write_text(f"production:\n{body}", encoding="utf-8")
            self.hubconf.HUB = hub
            self.hubconf.invalidate_cache()
        with contextlib.redirect_stderr(io.StringIO()):
            return _load_shim(self.ident)

    def _reported(self, mod):
        with patch.object(mod, "store_dinfo", return_value={"did": "1990000423"}):
            ot = mod.miio_ot_state()
            state = mod.public_state()
        return [
            (ot["production_did"], ot["production_host"]),
            (state["production_did"], state["production_host"]),
        ]

    def test_the_checked_in_hub_yaml_is_reported_as_written(self):
        mod = self._shim()
        self.assertEqual(mod.PROD_DID, self.DEFAULT_DID)
        self.assertEqual(mod.PROD_HOST, self.DEFAULT_HOST)

    def test_blank_keys_are_the_documented_default_not_no_identity(self):
        # `production.did:` / `production.host:` with nothing after the colon.
        mod = self._shim("  did:\n  host:\n  geek_ui_port: 8086\n")
        self.assertEqual(mod.PROD_DID, self.DEFAULT_DID)
        self.assertEqual(mod.PROD_HOST, self.DEFAULT_HOST)
        for did, host in self._reported(mod):
            self.assertEqual(did, self.DEFAULT_DID)
            self.assertEqual(host, self.DEFAULT_HOST)

    def test_absent_keys_are_the_documented_default(self):
        mod = self._shim("  geek_ui_port: 8086\n")
        self.assertEqual(mod.PROD_DID, self.DEFAULT_DID)
        self.assertEqual(mod.PROD_HOST, self.DEFAULT_HOST)

    def test_the_reported_pair_is_the_pair_the_store_refuses(self):
        """The load-bearing one: the panel calls this DID "refused by default".

        A value the shim reports that IdentityStore does not recognise as
        production is a panel and a protocol field disagreeing with the guard
        one screen away.
        """
        import identity_store

        for body in (None,
                     "  did:\n  host:\n",
                     "  geek_ui_port: 8086\n",
                     '  did: "555000111"\n  host: 10.0.0.7\n'):
            with self.subTest(body=body):
                mod = self._shim(body)
                self.assertTrue(identity_store.is_production_did(mod.PROD_DID))
                self.assertTrue(identity_store.is_production_host(mod.PROD_HOST))

    def test_a_configured_production_identity_is_still_honoured(self):
        # The fallback must not become a compiled-in answer: a deployment that
        # names its own hub keeps it.
        mod = self._shim('  did: "555000111"\n  host: 10.0.0.7\n')
        self.assertEqual(mod.PROD_DID, "555000111")
        self.assertEqual(mod.PROD_HOST, "10.0.0.7")
        for did, host in self._reported(mod):
            self.assertEqual(did, "555000111")
            self.assertEqual(host, "10.0.0.7")

    def test_the_cap_row_compare_uses_the_host_it_reports(self):
        # _has_cap_ip_row() had the fallback inline (`PROD_HOST or
        # "192.168.1.202"`), so with a blank key it kept matching the CAP row
        # at an address this shim was reporting as the empty string — and an
        # empty cap would have matched a row with no ip at all.
        mod = self._shim("  did:\n  host:\n")
        self.assertTrue(mod._has_cap_ip_row([{"ip": mod.PROD_HOST}]))
        self.assertTrue(mod._has_cap_ip_row([{"ip": self.DEFAULT_HOST}]))
        self.assertFalse(mod._has_cap_ip_row([{"ip": ""}, {"onip": None}]))


class ReplyEncodingTests(unittest.TestCase):
    """A payload JSON can carry that utf-8 or a parser cannot.

    `_json` was `json.dumps(payload, ensure_ascii=False).encode()`. Both
    halves can fail on a value that arrived through an ordinary route, and a
    raise there is the one thing the request path may not do: nothing has
    been sent yet, so the peer gets a dropped connection instead of a reply.
    """

    # A lone surrogate: legal in a JSON document, unencodable as utf-8.
    SURROGATE = "\ud800"

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(_restore_env, "IDENTITY_DIR", self._ident_env)
        self.ident = Path(self.tmp.name)
        (self.ident / "secrets.json").write_text("{}\n")

    def _shim(self, dinfo: dict):
        (self.ident / "dinfo.json").write_text(
            json.dumps(dinfo, ensure_ascii=True), encoding="utf-8"
        )
        return _load_shim(self.ident)

    def test_a_json_escape_really_survives_json_loads_as_a_surrogate(self):
        # The premise: this is how the character reaches a payload at all, and
        # the file on disk is pure ASCII, so no strict decode rejects it first.
        raw = (self.ident / "dinfo.json")
        raw.write_text('{"model": "xiaomi.router.\\ud800"}', encoding="utf-8")
        self.assertTrue(raw.read_text(encoding="utf-8").isascii())
        self.assertEqual(
            json.loads(raw.read_text(encoding="utf-8"))["model"][-1],
            self.SURROGATE,
        )
        with self.assertRaises(UnicodeEncodeError):
            self.SURROGATE.encode("utf-8")

    def test_reply_bytes_escapes_a_surrogate_instead_of_raising(self):
        mod = self._shim({"did": "1990000423"})
        raw = mod.reply_bytes({"code": 0, "model": f"router.{self.SURROGATE}"})
        self.assertIsNotNone(raw)
        # Escaped back to ASCII, so the document is valid utf-8 …
        self.assertIn(b"\\ud800", raw)
        # … and lossless: a parser reads the character that came in.
        self.assertEqual(json.loads(raw)["model"], f"router.{self.SURROGATE}")

    def test_reply_bytes_keeps_ordinary_non_ascii_unescaped(self):
        # The retry must not cost every other reply its readable Chinese.
        mod = self._shim({"did": "1990000423"})
        raw = mod.reply_bytes({"code": 0, "name": "客厅路由器"})
        self.assertIn("客厅路由器".encode(), raw)

    def test_reply_bytes_refuses_what_json_cannot_write(self):
        mod = self._shim({"did": "1990000423"})
        # Infinity/NaN: json.loads accepts them as extensions and json.dumps
        # writes the same tokens back, so a 200 whose body no conforming
        # parser can read. None means "answer 500" rather than that.
        for bad in (float("inf"), float("-inf"), float("nan")):
            self.assertIsNone(mod.reply_bytes({"code": 0, "id": bad}), bad)
        # No `default=` here, so a value json cannot render is a TypeError.
        self.assertIsNone(mod.reply_bytes({"code": 0, "x": object()}))

    def test_reply_bytes_never_raises_on_a_deeply_nested_payload(self):
        # RecursionError is caught rather than shown to be reachable: how deep
        # the C encoder goes before raising is an implementation detail, and
        # _body() bounds what a POST can nest anyway. The invariant this
        # asserts is the one the request path needs — bytes or None, never a
        # raise, whichever side of that limit the payload lands on.
        mod = self._shim({"did": "1990000423"})
        deep: dict = {}
        node = deep
        for _ in range(sys.getrecursionlimit() * 4):
            node["n"] = {}
            node = node["n"]
        raw = mod.reply_bytes(deep)
        self.assertTrue(raw is None or isinstance(raw, bytes))

    def test_unencodable_reply_is_ascii_and_parses(self):
        mod = self._shim({"did": "1990000423"})
        self.assertTrue(mod.UNENCODABLE_REPLY.isascii())
        fallback = json.loads(mod.UNENCODABLE_REPLY)
        self.assertEqual(fallback.get("code"), 500)
        self.assertIn("msg", fallback)

    def test_no_auth_init_info_still_answers_with_a_surrogate_in_the_store(self):
        # The reachable case, end to end and without a stok:
        # api/xqsystem/init_info is the endpoint-discovery read the App does
        # first, and it echoes `model` straight out of dinfo.json. Before the
        # fix this route sent nothing at all — an empty reply, so the shim
        # read as dead — and logged a UnicodeEncodeError.
        mod = self._shim({
            "did": "1990000423",
            "model": f"xiaomi.router.{self.SURROGATE}",
            "mac": "02:00:00:00:04:23",
        })
        self.assertEqual(mod.store_dinfo().get("model")[-1], self.SURROGATE)
        httpd = mod.BoundedHTTPServer(("127.0.0.1", 0), mod.Handler)
        Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        conn = HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
        self.addCleanup(conn.close)
        conn.request("GET", "/cgi-bin/luci/api/xqsystem/init_info")
        resp = conn.getresponse()
        body = resp.read()
        self.assertEqual(resp.status, 200)
        self.assertTrue(body, "no reply body at all")
        data = json.loads(body)
        self.assertEqual(data.get("code"), 0)
        self.assertEqual(data.get("miioDid"), "1990000423")
        self.assertEqual(data["model"], f"xiaomi.router.{self.SURROGATE}")

    def test_json_falls_back_to_500_when_the_payload_cannot_be_encoded(self):
        mod = self._shim({"did": "1990000423"})
        httpd = mod.BoundedHTTPServer(("127.0.0.1", 0), mod.Handler)
        Thread(target=httpd.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        # A payload no retry can write, on a no-auth route.
        mod.topo_graph = lambda: {"code": 0, "graph": {"onlines": float("inf")}}
        conn = HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
        self.addCleanup(conn.close)
        conn.request("GET", "/cgi-bin/luci/api/misystem/topo_graph")
        resp = conn.getresponse()
        body = resp.read()
        self.assertEqual(resp.status, 500)
        self.assertEqual(json.loads(body).get("code"), 500)


class UnihomeLinkRouteTests(unittest.TestCase):
    def setUp(self):
        import unihome_link

        self._ul = unihome_link
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        ident = Path(self.tmp.name) / "identity"
        ident.mkdir()
        (ident / "dinfo.json").write_text(
            json.dumps({
                "did": "1990000423",
                "model": "xiaomi.router.rd08",
                "mac": "02:00:00:00:04:23",
                "bound": False,
            }),
            encoding="utf-8",
        )
        (ident / "secrets.json").write_text("{}\n", encoding="utf-8")
        self.cfg_path = Path(self.tmp.name) / "unihome-link.json"

        self.addCleanup(_restore_env, "IDENTITY_DIR", os.environ.get("IDENTITY_DIR"))
        self.addCleanup(
            _restore_env,
            "XH_UNIHOME_LINK_CONFIG_PATH",
            os.environ.get("XH_UNIHOME_LINK_CONFIG_PATH"),
        )
        self.addCleanup(
            _restore_env,
            "XH_UNIHOME_LINK_OFFLINE",
            os.environ.get("XH_UNIHOME_LINK_OFFLINE"),
        )
        os.environ["XH_UNIHOME_LINK_CONFIG_PATH"] = str(self.cfg_path)
        os.environ["XH_UNIHOME_LINK_OFFLINE"] = "1"

        def _reset_singleton():
            self._ul.close()
            self._ul._GLOBAL_SERVER = None

        _reset_singleton()
        self.addCleanup(_reset_singleton)

        self.mod = _load_shim(ident)
        self.httpd = self.mod.BoundedHTTPServer(("127.0.0.1", 0), self.mod.Handler)
        Thread(
            target=self.httpd.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        ).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)

    def _request(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        headers: dict | None = None,
    ) -> tuple[int, dict]:
        conn = HTTPConnection("127.0.0.1", self.httpd.server_address[1], timeout=3)
        try:
            hdrs = dict(headers or {})
            raw = None
            if body is not None:
                raw = json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=raw, headers=hdrs)
            resp = conn.getresponse()
            data = json.loads(resp.read().decode("utf-8"))
            return resp.status, data
        finally:
            conn.close()

    def test_get_defaults_and_post_persists_isolated_config(self):
        status, body = self._request("GET", "/api/unihome-link")
        self.assertEqual(status, 200)
        self.assertFalse(body["enabled"])
        self.assertEqual(body["host"], "127.0.0.1")
        self.assertEqual(body["tcp_port"], 18089)
        self.assertEqual(body["socket_path"], "/tmp/xiaomihub/link.sock")
        self.assertFalse(body["has_key"])
        self.assertFalse(body["require_auth_on_unix"])
        self.assertNotIn("key", body)
        self.assertIsInstance(body["status"], dict)
        self.assertFalse(body["status"]["running"])

        tok = self.mod.new_stok()
        status, updated = self._request(
            "POST",
            f"/;stok={tok}/api/unihome-link",
            {
                "enabled": True,
                "host": "0.0.0.0",
                "tcp_port": 18099,
                "socket_path": "/tmp/xh-test.sock",
                "key": "test-link-secret",
                "require_auth_on_unix": True,
            },
        )
        self.assertEqual(status, 200)
        self.assertTrue(updated["enabled"])
        self.assertEqual(updated["host"], "0.0.0.0")
        self.assertEqual(updated["tcp_port"], 18099)
        self.assertEqual(updated["socket_path"], "/tmp/xh-test.sock")
        self.assertTrue(updated["require_auth_on_unix"])
        self.assertTrue(updated["has_key"])
        self.assertNotIn("key", updated)
        self.assertFalse(updated["status"]["running"])
        self.assertTrue(self.cfg_path.exists())
        self.assertEqual(stat.S_IMODE(self.cfg_path.stat().st_mode), 0o600)

        status, fetched = self._request("GET", "/api/unihome-link")
        self.assertEqual(status, 200)
        self.assertEqual(fetched["host"], "0.0.0.0")
        self.assertEqual(fetched["tcp_port"], 18099)
        self.assertEqual(fetched["socket_path"], "/tmp/xh-test.sock")
        self.assertTrue(fetched["require_auth_on_unix"])

    def test_key_redaction_empty_preserves_and_clear_key_removes(self):
        tok = self.mod.new_stok()
        secret = "unihome-link-secret-not-for-api"
        status, body = self._request("POST", f"/;stok={tok}/api/unihome-link", {"key": secret})
        self.assertEqual(status, 200)
        self.assertTrue(body["has_key"])
        self.assertNotIn("key", body)
        self.assertNotIn(secret, json.dumps(body))

        status, fetched = self._request("GET", "/api/unihome-link")
        self.assertEqual(status, 200)
        self.assertTrue(fetched["has_key"])
        self.assertNotIn("key", fetched)
        self.assertNotIn(secret, json.dumps(fetched))
        self.assertEqual(stat.S_IMODE(self.cfg_path.stat().st_mode), 0o600)
        self.assertEqual(json.loads(self.cfg_path.read_text(encoding="utf-8"))["key"], secret)

        status, kept = self._request("POST", f"/;stok={tok}/api/unihome-link", {"key": ""})
        self.assertEqual(status, 200)
        self.assertTrue(kept["has_key"])

        status, cleared = self._request("POST", f"/;stok={tok}/api/unihome-link", {"clear_key": True})
        self.assertEqual(status, 200)
        self.assertFalse(cleared["has_key"])
        self.assertNotIn("key", cleared)
        self.assertEqual(json.loads(self.cfg_path.read_text(encoding="utf-8"))["key"], "")

    def test_invalid_payload_returns_400_without_writing_config(self):
        tok = self.mod.new_stok()
        invalid_cases = (
            {"tcp_port": 70000},
            {"tcp_port": True},
            {"host": "-bad-host"},
            {"socket_path": "relative/link.sock"},
            {"enabled": "maybe"},
            {"require_auth_on_unix": "nope"},
            {"clear_key": "nope"},
            {"enabled": True, "host": "", "tcp_port": 0, "socket_path": ""},
            {"enabled": True, "host": "0.0.0.0", "tcp_port": 18099},
        )
        for bad in invalid_cases:
            with self.subTest(bad=bad):
                status, body = self._request("POST", f"/;stok={tok}/api/unihome-link", bad)
                self.assertEqual(status, 400)
                self.assertEqual(body["code"], 400)
                self.assertTrue(body["error"])
                self.assertEqual(body["error"], body["msg"])
                self.assertFalse(self.cfg_path.exists())

    def test_auth_guard_csrf_non_loopback_luci_prefix_and_stok(self):
        # Missing stok rejected even on loopback (SEC-03).
        _status, unauth = self._request("POST", "/api/unihome-link", {"enabled": True})
        self.assertEqual(unauth["code"], 401)
        self.assertFalse(self.cfg_path.exists())

        tok = self.mod.new_stok()
        status, body = self._request(
            "POST",
            f"/;stok={tok}/api/unihome-link",
            {"enabled": True},
            headers={"Origin": "http://evil.example"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["code"], 403)
        self.assertIn("cross-origin", body["error"])
        self.assertFalse(self.cfg_path.exists())

        with patch.object(self.mod.Handler, "_is_loopback", return_value=False):
            _status, body = self._request("POST", "/api/unihome-link", {"enabled": True})
            self.assertEqual(body["code"], 401)
            self.assertFalse(self.cfg_path.exists())

        _status, get_luci = self._request("GET", "/cgi-bin/luci/api/unihome-link")
        self.assertEqual(get_luci["code"], 401)
        _status, post_luci = self._request("POST", "/cgi-bin/luci/api/unihome-link", {"enabled": True})
        self.assertEqual(post_luci["code"], 401)

        with patch.object(self.mod.Handler, "_is_loopback", return_value=False):
            status, body = self._request(
                "POST",
                f"/;stok={tok}/api/unihome-link",
                {"enabled": True},
                headers={"Origin": "http://192.0.2.10:18088"},
            )
            self.assertEqual(status, 200)
            self.assertTrue(body["enabled"])

    def test_identity_page_includes_sec_link_panel(self):
        tok = self.mod.new_stok()
        secret = "unihome-link-html-secret"
        status, saved = self._request("POST", f"/;stok={tok}/api/unihome-link", {"key": secret})
        self.assertEqual(status, 200)
        self.assertIs(saved.get("has_key"), True)

        conn = HTTPConnection("127.0.0.1", self.httpd.server_address[1], timeout=3)
        try:
            conn.request("GET", "/identity")
            resp = conn.getresponse()
            html = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200)
            self.assertIn("text/html", resp.getheader("Content-Type", ""))
        finally:
            conn.close()

        for marker in (
            'id="sec-link"',
            'href="#sec-link"',
            'id="link-form"',
            'action="/api/unihome-link"',
            'id="link-enabled"',
            'id="link-host"',
            'id="link-port"',
            'id="link-sock"',
            'id="link-key"',
            'id="link-clear-key"',
            'id="link-unix-auth"',
            "/api/unihome-link",
        ):
            self.assertIn(marker, html)
        self.assertNotIn(secret, html)

    def test_bounded_http_server_early_shutdown_before_serve_forever(self):
        import threading

        srv = self.mod.BoundedHTTPServer(("127.0.0.1", 0), self.mod.Handler)
        try:
            srv.shutdown()
            done = threading.Event()

            def _run() -> None:
                srv.serve_forever()
                done.set()

            t = threading.Thread(target=_run, daemon=True)
            t.start()
            self.assertTrue(done.wait(timeout=1.5), "serve_forever hung after early shutdown()")
            t.join(timeout=1.0)
        finally:
            srv.server_close()

    def test_head_identity_skips_gzip_decompress_and_has_qsid_guard(self):
        conn = HTTPConnection("127.0.0.1", self.httpd.server_address[1], timeout=3)
        try:
            with patch.object(self.mod.gzip, "decompress", wraps=self.mod.gzip.decompress) as dec_spy:
                conn.request("HEAD", "/identity", headers={"Accept-Encoding": "identity"})
                resp = conn.getresponse()
                body = resp.read()
                self.assertEqual(resp.status, 200)
                self.assertEqual(body, b"")
                self.assertEqual(int(resp.getheader("Content-Length") or -1), self.mod._IDENTITY_RAW_LEN)
                self.assertEqual(dec_spy.call_count, 0)
        finally:
            conn.close()
        html = self.mod.IDENTITY_HTML
        self.assertIn("let _qt=null,_qsid='';", html)
        self.assertIn("if(sid!==_qsid)return;", html)


if __name__ == "__main__":
    unittest.main()
