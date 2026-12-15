"""Offline tests for lan/mesh_icons.py.

Nothing here binds host :80. Serving cases use 127.0.0.1 and port 0 (kernel
ephemeral). main() cases that must stay idle patch IconServer so an accidental
listen fails the test instead of taking a port.

Every switch the module reads is pinned per test — XH_OFFLINE, MESH_ICON_HOST,
MESH_ICON_PORT — so the suite asserts the same things under `XH_OFFLINE=1 sh
scripts/test.sh` as under a bare run. Luci-proxy cases pin MESH_ICON_LUCI_PORT
to a loopback stub (or a closed port); they never open 192.168.1.202.
"""
from __future__ import annotations

import importlib.util
import json
import os
import socket
import threading
import time
import unittest
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
ICONS = REPO / "lan" / "static" / "icons"
PNG = ICONS / "router_rd08_100.png"
PNG_ON = ICONS / "router_rd08_100_on.png"
PNG_RP02 = ICONS / "router_rp02_100.png"
PNG_RP02_ON = ICONS / "router_rp02_100_on.png"
CAP_PATH = "/xiaoqiang/web/img/icons/router_rd08_100.png"
CAP_PATH_ON = "/xiaoqiang/web/img/icons/router_rd08_100_on.png"
CAP_PATH_RP02 = "/xiaoqiang/web/img/icons/router_rp02_100.png"
CAP_PATH_RP02_ON = "/xiaoqiang/web/img/icons/router_rp02_100_on.png"
ALLOWED_NAMES = frozenset({
    "router_rd08_100.png",
    "router_rd08_100_on.png",
    "router_rp02_100.png",
    "router_rp02_100_on.png",
})
LUCI_INIT = "/cgi-bin/luci/api/xqsystem/init_info"
LUCI_LOGIN = "/cgi-bin/luci/api/xqsystem/login"
STOK_PATH = "/cgi-bin/luci/;stok=deadbeefcafebabe0123456789abcdef/api/xqsystem/get_miot_did"
STOK_SECRET = "deadbeefcafebabe0123456789abcdef"


class _StubLuciHandler(BaseHTTPRequestHandler):
    """Loopback luci stand-in. Records method/path/body; never binds :80."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *_args) -> None:
        return

    def _reply(self, payload, code=200) -> None:
        raw = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def do_GET(self) -> None:
        self.server.seen.append((self.command, self.path, b""))
        if self.path.split("?", 1)[0].endswith("/init_info"):
            self._reply({"code": 0, "bound": 0, "from": "stub-luci"})
            return
        self._reply({"code": 0, "path": self.path})

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_POST(self) -> None:
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        self.server.seen.append(("POST", self.path, raw))
        if self.path.split("?", 1)[0].endswith("/login"):
            self._reply({"code": 0, "stok": "stub-stok"})
            return
        self._reply({"code": 0, "echo": len(raw)})


def _load_mesh_icons():
    spec = importlib.util.spec_from_file_location(
        "mesh_icons_under_test", REPO / "lan" / "mesh_icons.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Default pin: idle, and even if a test arms the gate, loopback + ephemeral.
ENV_SAFE = {
    "XH_OFFLINE": "1",
    "MESH_ICON_HOST": "127.0.0.1",
    "MESH_ICON_PORT": "0",
}

REJECT_PATHS = (
    "/xiaoqiang/web/img/icons/../router_rd08_100.png",
    "/xiaoqiang/web/img/icons/foo/router_rd08_100.png",
    "/xiaoqiang/web/img/icons/router_rd08_100.png/../../etc/passwd",
    "/xiaoqiang/web/img/icons/./router_rd08_100.png",
    "/xiaoqiang/web/img/icons/router_rd08_100.png/",
    "/xiaoqiang/web/img/icons/ROUTER_RD08_100.png",
    "/xiaoqiang/web/img/icons/router_rd08_100.png%2f..%2fetc%2fpasswd",
    "/xiaoqiang/web/img/icons/%2e%2e/router_rd08_100.png",
    "/xiaoqiang/web/img/icons/router_rd08_100%2epng",
    "/xiaoqiang/web/img/icons/router_rd08_100.png%00.png",
    "/xiaoqiang/web/img/icons/router_rd08_100.png?x=1",
    "/xiaoqiang/web/img/icons/router_rd08_100.png?../../etc/passwd",
    "/xiaoqiang/web/img/icons/router_rd08_100.png#on",
    "/xiaoqiang/web/img/icons/router_rd08_100.png;foo",
    "//xiaoqiang/web/img/icons/router_rd08_100.png",
    "/xiaoqiang/web/img/icons/",
    "/xiaoqiang/web/img/icons/common.png",
    "/xiaoqiang/web/img/icons/router_rd08_100",
    "/etc/passwd",
    "/",
    "",
    "http://127.0.0.1/xiaoqiang/web/img/icons/router_rd08_100.png",
    "/xiaoqiang/web/img/icons/router_rd08_100.png/extra",
    "/xiaoqiang/web/img/icons/..%2fstatic%2ficons%2frouter_rd08_100.png",
)


class _EnvPinned(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, dict(ENV_SAFE), clear=False)
        env.start()
        self.addCleanup(env.stop)
        self.mod = _load_mesh_icons()
        self.logs: list[str] = []
        logs = patch.object(self.mod, "log", self.logs.append)
        logs.start()
        self.addCleanup(logs.stop)
        # request_log captured the original log() at import; point it here.
        self.mod.request_log = self.mod.RateLimitedLog(self.logs.append)

    def assertLogged(self, needle: str) -> None:
        self.assertTrue(
            any(needle in line for line in self.logs),
            f"{needle!r} not in {self.logs}",
        )

    def assertNotLoggedBytes(self, blob: bytes) -> None:
        joined = "".join(self.logs)
        self.assertNotIn(blob.decode("latin1"), joined)

    def run_main_without_listen(self) -> None:
        errors: list[BaseException] = []

        def target():
            try:
                self.mod.main()
            except BaseException as exc:  # noqa: BLE001 - handed to the assertion
                errors.append(exc)

        with patch.object(
            self.mod,
            "IconServer",
            side_effect=AssertionError("icon server opened a socket"),
        ):
            worker = threading.Thread(target=target, daemon=True)
            worker.start()
            time.sleep(0.05)
            self.mod.close()
            worker.join(5.0)
        self.assertEqual([str(exc) for exc in errors], [])
        self.assertFalse(worker.is_alive())


class IconNameTests(_EnvPinned):
    def test_cap_paths_are_allowlisted(self):
        self.assertEqual(self.mod.icon_name(CAP_PATH), "router_rd08_100.png")
        self.assertEqual(self.mod.icon_name(CAP_PATH_ON), "router_rd08_100_on.png")
        self.assertEqual(self.mod.icon_name(CAP_PATH_RP02), "router_rp02_100.png")
        self.assertEqual(self.mod.icon_name(CAP_PATH_RP02_ON), "router_rp02_100_on.png")

    def test_rejects_traversal_query_and_extra_segments(self):
        for raw in REJECT_PATHS:
            with self.subTest(raw=raw):
                self.assertIsNone(self.mod.icon_name(raw), raw)

    def test_rejects_overlong_and_non_strings(self):
        self.assertIsNone(self.mod.icon_name("x" * (self.mod._MAX_PATH + 1)))
        self.assertIsNone(self.mod.icon_name(None))
        self.assertIsNone(self.mod.icon_name(b"/xiaoqiang/web/img/icons/router_rd08_100.png"))

    def test_gate_name_is_cab_meshd_join(self):
        self.assertEqual(self.mod.GATE, "cab_meshd_join")
        self.assertEqual(self.mod.PREFIX, "/xiaoqiang/web/img/icons/")
        self.assertEqual(self.mod.ALLOWED, ALLOWED_NAMES)


class IconFileTests(_EnvPinned):
    def test_disk_pngs_are_the_allowlisted_names(self):
        for name, path in (
            ("router_rd08_100.png", PNG),
            ("router_rd08_100_on.png", PNG_ON),
            ("router_rp02_100.png", PNG_RP02),
            ("router_rp02_100_on.png", PNG_RP02_ON),
        ):
            with self.subTest(name=name):
                found = self.mod.icon_file(name)
                self.assertIsNotNone(found)
                self.assertEqual(found.read_bytes(), path.read_bytes())
                self.assertTrue(path.read_bytes().startswith(b"\x89PNG"))

    def test_unknown_basename_is_not_joined(self):
        self.assertIsNone(self.mod.icon_file("common.png"))
        self.assertIsNone(self.mod.icon_file("../router_rd08_100.png"))
        self.assertIsNone(self.mod.icon_file("/etc/passwd"))
        self.assertIsNone(self.mod.icon_file("router_rd08_100.png/../../etc/passwd"))


class ListenAddrTests(_EnvPinned):
    def test_defaults_are_wildcard_eighty(self):
        os.environ.pop("MESH_ICON_HOST", None)
        os.environ.pop("MESH_ICON_PORT", None)
        self.assertEqual(self.mod.listen_addr(), ("0.0.0.0", 80))

    def test_env_pins_loopback_ephemeral(self):
        self.assertEqual(self.mod.listen_addr(), ("127.0.0.1", 0))

    def test_junk_host_or_port_does_not_fall_back_to_eighty(self):
        os.environ["MESH_ICON_HOST"] = "not-an-ip"
        self.assertIsNone(self.mod.listen_addr())
        os.environ["MESH_ICON_HOST"] = "127.0.0.1"
        os.environ["MESH_ICON_PORT"] = "not-a-port"
        self.assertIsNone(self.mod.listen_addr())
        os.environ["MESH_ICON_PORT"] = "65536"
        self.assertIsNone(self.mod.listen_addr())
        os.environ["MESH_ICON_PORT"] = "-1"
        self.assertIsNone(self.mod.listen_addr())
        os.environ["MESH_ICON_HOST"] = "224.0.0.1"
        os.environ["MESH_ICON_PORT"] = "0"
        self.assertIsNone(self.mod.listen_addr())

    def test_blank_env_uses_the_default(self):
        os.environ["MESH_ICON_HOST"] = "  "
        os.environ["MESH_ICON_PORT"] = ""
        self.assertEqual(self.mod.listen_addr(), ("0.0.0.0", 80))

    def test_production_cap_is_not_a_bindable_host(self):
        """MESH_ICON_HOST=192.168.1.202 would put :80 on 主."""
        self.assertEqual(self.mod._bindable("192.168.1.206"), "192.168.1.206")
        self.assertEqual(self.mod._bindable("0.0.0.0"), "0.0.0.0")
        self.assertEqual(self.mod._bindable("192.168.1.202"), "")
        os.environ["MESH_ICON_HOST"] = "192.168.1.202"
        os.environ["MESH_ICON_PORT"] = "80"
        self.assertIsNone(self.mod.listen_addr())


class LuciTargetTests(_EnvPinned):
    def test_init_info_and_login_are_luci(self):
        self.assertTrue(self.mod.luci_target(LUCI_INIT))
        self.assertTrue(self.mod.luci_target(LUCI_LOGIN))
        self.assertTrue(self.mod.luci_target("/cgi-bin/luci"))
        self.assertTrue(self.mod.luci_target("/cgi-bin/luci/"))
        self.assertTrue(self.mod.luci_target(LUCI_INIT + "?x=1"))
        self.assertTrue(self.mod.luci_target(STOK_PATH))
        self.assertTrue(self.mod.luci_target(
            "/cgi-bin/luci/%3Bstok=abc/api/xqsystem/get_miot_did"
        ))

    def test_rejects_non_luci_and_traversal(self):
        for raw in (
            "/",
            "",
            "/xiaoqiang/web/img/icons/common.png",
            CAP_PATH,
            "/cgi-bin/luci/../etc/passwd",
            "/cgi-bin/luci/../../etc/passwd",
            "/cgi-bin/luci/%2e%2e/api/xqsystem/init_info",
            "/cgi-bin/lucifoo/api/xqsystem/init_info",
            "/cgi-bin/luci.ubus/api/xqsystem/init_info",
            "/identity",
            "/etc/passwd",
            "x" * (self.mod._MAX_LUCI_PATH + 1),
            None,
        ):
            with self.subTest(raw=raw):
                self.assertFalse(self.mod.luci_target(raw), raw)

    def test_dot_segments_inside_prefix_still_match(self):
        self.assertTrue(self.mod.luci_target(
            "/cgi-bin/luci/api/../api/xqsystem/init_info"
        ))


class LuciPortTests(_EnvPinned):
    def test_defaults_to_18088(self):
        os.environ.pop("MESH_ICON_LUCI_PORT", None)
        os.environ.pop("LUCI_PORT", None)
        self.assertEqual(self.mod.luci_loopback_port(), 18088)
        self.assertEqual(self.mod.LUCI_PROXY_HOST, "127.0.0.1")

    def test_mesh_icon_luci_port_wins(self):
        os.environ["MESH_ICON_LUCI_PORT"] = "18089"
        os.environ["LUCI_PORT"] = "18088"
        self.assertEqual(self.mod.luci_loopback_port(), 18089)

    def test_luci_port_when_mesh_icon_unset(self):
        os.environ.pop("MESH_ICON_LUCI_PORT", None)
        os.environ["LUCI_PORT"] = "18090"
        self.assertEqual(self.mod.luci_loopback_port(), 18090)

    def test_junk_or_zero_is_none(self):
        os.environ["MESH_ICON_LUCI_PORT"] = "0"
        self.assertIsNone(self.mod.luci_loopback_port())
        os.environ["MESH_ICON_LUCI_PORT"] = "not-a-port"
        self.assertIsNone(self.mod.luci_loopback_port())
        os.environ["MESH_ICON_LUCI_PORT"] = "65536"
        self.assertIsNone(self.mod.luci_loopback_port())
        os.environ["MESH_ICON_LUCI_PORT"] = "-1"
        self.assertIsNone(self.mod.luci_loopback_port())


class GateAndOfflineTests(_EnvPinned):
    def test_offline_floor_even_with_gate_open(self):
        with patch.object(self.mod.lanplane, "open_gate", return_value=True):
            self.assertTrue(self.mod.offline_mode())
            self.assertFalse(self.mod.should_listen())

    def test_gate_closed_does_not_listen(self):
        os.environ["XH_OFFLINE"] = ""
        with patch.object(self.mod.lanplane, "open_gate", return_value=False):
            self.assertFalse(self.mod.should_listen())
            self.run_main_without_listen()
        self.assertLogged("not serving mesh icons")

    def test_main_opens_no_socket_while_pinned_offline(self):
        with patch.object(self.mod.lanplane, "open_gate", return_value=True):
            self.run_main_without_listen()
        self.assertLogged("not serving mesh icons: XH_OFFLINE is set")

    def test_bind_failure_idles_and_does_not_raise(self):
        os.environ["XH_OFFLINE"] = ""
        errors: list[BaseException] = []

        def target():
            try:
                self.mod.main()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        with patch.object(self.mod.lanplane, "open_gate", return_value=True):
            with patch.object(
                self.mod, "IconServer", side_effect=OSError("Address already in use")
            ):
                worker = threading.Thread(target=target, daemon=True)
                worker.start()
                time.sleep(0.05)
                self.assertTrue(worker.is_alive())
                self.mod.close()
                worker.join(5.0)
        self.assertEqual([str(exc) for exc in errors], [])
        self.assertFalse(worker.is_alive())
        self.assertLogged("bind 127.0.0.1:0 failed")
        self.assertLogged("not serving icons")


class HandlerTests(_EnvPinned):
    def setUp(self):
        super().setUp()
        self.httpd = self.mod.IconServer(("127.0.0.1", 0), self.mod.Handler)
        host, port = self.httpd.server_address[:2]
        self.assertEqual(host, "127.0.0.1")
        self.assertNotEqual(port, 80)
        self.port = port
        self.worker = threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        self.worker.start()
        self.addCleanup(self._stop)

    def _stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.worker.join(5.0)

    def _request(self, method: str, path: str, body=None, headers=None):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=3.0)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        hdrs = dict(resp.getheaders())
        status = resp.status
        conn.close()
        return status, hdrs, raw

    def _start_stub(self):
        stub = ThreadingHTTPServer(("127.0.0.1", 0), _StubLuciHandler)
        stub.seen = []
        worker = threading.Thread(target=stub.serve_forever, args=(0.01,), daemon=True)
        worker.start()

        def _stop():
            stub.shutdown()
            stub.server_close()
            worker.join(5.0)

        self.addCleanup(_stop)
        host, port = stub.server_address[:2]
        self.assertEqual(host, "127.0.0.1")
        self.assertNotEqual(port, 80)
        os.environ["MESH_ICON_LUCI_PORT"] = str(port)
        return stub

    def test_serves_both_pngs_with_image_png(self):
        for path, disk in (
            (CAP_PATH, PNG),
            (CAP_PATH_ON, PNG_ON),
            (CAP_PATH_RP02, PNG_RP02),
            (CAP_PATH_RP02_ON, PNG_RP02_ON),
        ):
            with self.subTest(path=path):
                status, headers, body = self._request("GET", path)
                self.assertEqual(status, 200)
                ctype = headers.get("Content-Type") or headers.get("content-type")
                self.assertEqual(ctype, "image/png")
                self.assertEqual(body, disk.read_bytes())
                self.assertTrue(body.startswith(b"\x89PNG"))
        self.assertNotLoggedBytes(PNG.read_bytes())
        self.assertNotLoggedBytes(PNG_ON.read_bytes())
        self.assertNotLoggedBytes(PNG_RP02.read_bytes())
        self.assertNotLoggedBytes(PNG_RP02_ON.read_bytes())

    def test_rejects_traversal_and_query_over_http(self):
        for raw in REJECT_PATHS:
            # http.client collapses a leading "//" into the legitimate CAP
            # path; send those on the wire with a raw request instead.
            if not raw.startswith("/") or raw.startswith("//"):
                continue
            with self.subTest(raw=raw):
                status, _headers, body = self._request("GET", raw)
                self.assertEqual(status, 404, raw)
                self.assertNotEqual(body, PNG.read_bytes())

    def _raw(self, target: str) -> bytes:
        with socket.create_connection(("127.0.0.1", self.port), timeout=3.0) as sock:
            sock.sendall(
                f"GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                f"Connection: close\r\n\r\n".encode()
            )
            chunks = []
            while True:
                buf = sock.recv(4096)
                if not buf:
                    break
                chunks.append(buf)
        return b"".join(chunks)

    def test_leading_slashes_are_collapsed_then_allowlisted(self):
        # BaseHTTPRequestHandler.parse_request (gh-87389) reduces a leading
        # '//' to '/' so clients cannot treat the request-target as a
        # scheme-relative URI. After that collapse the allowlist still applies:
        # the CAP path is served, a `..` segment is not.
        ok = self._raw("//xiaoqiang/web/img/icons/router_rd08_100.png")
        self.assertTrue(ok.startswith(b"HTTP/1.1 200"), ok[:80])
        self.assertIn(PNG.read_bytes(), ok)
        bad = self._raw("//xiaoqiang/web/img/icons/../router_rd08_100.png")
        self.assertTrue(bad.startswith(b"HTTP/1.1 404"), bad[:80])
        self.assertNotIn(PNG.read_bytes(), bad)

    def test_non_get_is_404(self):
        for method in ("POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"):
            with self.subTest(method=method):
                status, _headers, body = self._request(method, CAP_PATH)
                self.assertEqual(status, 404, method)
                self.assertEqual(body, b"")

    def test_init_info_is_proxied_to_loopback_luci(self):
        stub = self._start_stub()
        status, headers, body = self._request("GET", LUCI_INIT)
        self.assertEqual(status, 200)
        ctype = headers.get("Content-Type") or headers.get("content-type")
        self.assertEqual(ctype, "application/json")
        data = json.loads(body)
        self.assertEqual(data.get("from"), "stub-luci")
        self.assertEqual(data.get("code"), 0)
        self.assertEqual(stub.seen, [("GET", LUCI_INIT, b"")])
        icon_status, icon_headers, icon_body = self._request("GET", CAP_PATH)
        self.assertEqual(icon_status, 200)
        icon_type = icon_headers.get("Content-Type") or icon_headers.get("content-type")
        self.assertEqual(icon_type, "image/png")
        self.assertEqual(icon_body, PNG.read_bytes())
        self.assertEqual(stub.seen, [("GET", LUCI_INIT, b"")])

    def test_login_post_is_forwarded(self):
        stub = self._start_stub()
        payload = b'{"username":"admin","password":"not-a-real-secret"}'
        status, _headers, body = self._request(
            "POST", LUCI_LOGIN, body=payload,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data.get("code"), 0)
        self.assertEqual(data.get("stok"), "stub-stok")
        self.assertEqual(len(stub.seen), 1)
        self.assertEqual(stub.seen[0][0], "POST")
        self.assertEqual(stub.seen[0][1], LUCI_LOGIN)
        self.assertEqual(stub.seen[0][2], payload)
        joined = "".join(self.logs)
        self.assertNotIn("not-a-real-secret", joined)

    def test_slash_and_common_png_still_404(self):
        stub = self._start_stub()
        for raw in ("/", "/xiaoqiang/web/img/icons/common.png"):
            with self.subTest(raw=raw):
                status, _headers, body = self._request("GET", raw)
                self.assertEqual(status, 404, raw)
                self.assertNotEqual(body, PNG.read_bytes())
        self.assertEqual(stub.seen, [])

    def test_luci_down_is_502_not_a_crash(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            dead = sock.getsockname()[1]
        os.environ["MESH_ICON_LUCI_PORT"] = str(dead)
        status, _headers, body = self._request("GET", LUCI_INIT)
        self.assertEqual(status, 502)
        self.assertEqual(body, b"")
        self.assertTrue(
            any("luci proxy failed" in line for line in self.logs),
            self.logs,
        )

    def test_proxy_connects_only_to_loopback(self):
        stub = self._start_stub()
        seen_hosts = []
        real = self.mod.HTTPConnection

        class _Wrapped(real):
            def __init__(self, host, port=None, *args, **kwargs):
                seen_hosts.append((host, port))
                super().__init__(host, port, *args, **kwargs)

        with patch.object(self.mod, "HTTPConnection", _Wrapped):
            status, _headers, body = self._request("GET", LUCI_INIT)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body).get("from"), "stub-luci")
        self.assertEqual(seen_hosts, [("127.0.0.1", stub.server_address[1])])
        self.assertNotIn("192.168.1.202", str(seen_hosts))

    def test_luci_traversal_is_not_proxied(self):
        stub = self._start_stub()
        for raw in (
            "/cgi-bin/luci/../etc/passwd",
            "/cgi-bin/luci/../../etc/passwd",
            "/cgi-bin/luci/%2e%2e/api/xqsystem/init_info",
            "/cgi-bin/lucifoo/api/xqsystem/init_info",
            "/cgi-bin/luci.ubus/api/xqsystem/init_info",
            "/identity",
        ):
            with self.subTest(raw=raw):
                status, _headers, _body = self._request("GET", raw)
                self.assertEqual(status, 404, raw)
        self.assertEqual(stub.seen, [])

    def test_put_on_luci_is_404(self):
        stub = self._start_stub()
        status, _headers, body = self._request("PUT", LUCI_INIT)
        self.assertEqual(status, 404)
        self.assertEqual(body, b"")
        self.assertEqual(stub.seen, [])

    def test_head_init_info_is_forwarded(self):
        stub = self._start_stub()
        status, headers, body = self._request("HEAD", LUCI_INIT)
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        ctype = headers.get("Content-Type") or headers.get("content-type")
        self.assertEqual(ctype, "application/json")
        self.assertEqual(stub.seen[0][0], "HEAD")

    def test_oversize_post_is_404_and_not_forwarded(self):
        stub = self._start_stub()
        n = self.mod._MAX_PROXY_BODY + 1
        status, _headers, body = self._request(
            "POST", LUCI_LOGIN,
            body=b"x" * n,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 404)
        self.assertEqual(body, b"")
        self.assertEqual(stub.seen, [])

    def test_stok_is_not_logged(self):
        self._start_stub()
        status, _headers, _body = self._request("GET", STOK_PATH)
        self.assertEqual(status, 200)
        joined = "".join(self.logs)
        self.assertNotIn(STOK_SECRET, joined)
        self.assertNotIn("deadbeef", joined)


class MainServeTests(_EnvPinned):
    def _start_main(self) -> int:
        os.environ["XH_OFFLINE"] = ""
        errors: list[BaseException] = []

        def target():
            try:
                self.mod.main()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        self._main_errors = errors
        with patch.object(self.mod.lanplane, "open_gate", return_value=True):
            worker = threading.Thread(target=target, daemon=True)
            worker.start()
            self.addCleanup(lambda: (self.mod.close(), worker.join(5.0)))
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                httpd = self.mod._ACTIVE_HTTP
                if httpd is not None:
                    host, port = httpd.server_address[:2]
                    self.assertEqual(host, "127.0.0.1")
                    self.assertNotEqual(port, 80)
                    return port
                time.sleep(0.01)
        self.fail(f"main() never bound: logs={self.logs} errors={errors}")

    def test_main_serves_on_loopback_ephemeral(self):
        port = self._start_main()
        conn = HTTPConnection("127.0.0.1", port, timeout=3.0)
        conn.request("GET", CAP_PATH)
        resp = conn.getresponse()
        body = resp.read()
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("Content-Type"), "image/png")
        self.assertEqual(body, PNG.read_bytes())
        conn.close()
        self.assertEqual(self._main_errors, [])
        self.assertLogged("tcp 127.0.0.1:")

    def test_main_gate_open_serves_cap_icons_and_proxies_init_info(self):
        stub = ThreadingHTTPServer(("127.0.0.1", 0), _StubLuciHandler)
        stub.seen = []
        worker = threading.Thread(target=stub.serve_forever, args=(0.01,), daemon=True)
        worker.start()

        def _stop():
            stub.shutdown()
            stub.server_close()
            worker.join(5.0)

        self.addCleanup(_stop)
        os.environ["MESH_ICON_LUCI_PORT"] = str(stub.server_address[1])
        port = self._start_main()
        for path, disk in ((CAP_PATH, PNG), (CAP_PATH_ON, PNG_ON)):
            conn = HTTPConnection("127.0.0.1", port, timeout=3.0)
            conn.request("GET", path)
            resp = conn.getresponse()
            body = resp.read()
            self.assertEqual(resp.status, 200, path)
            self.assertEqual(resp.getheader("Content-Type"), "image/png")
            self.assertEqual(body, disk.read_bytes())
            conn.close()
        conn = HTTPConnection("127.0.0.1", port, timeout=3.0)
        conn.request("GET", LUCI_INIT)
        resp = conn.getresponse()
        body = resp.read()
        self.assertEqual(resp.status, 200)
        data = json.loads(body)
        self.assertEqual(data.get("from"), "stub-luci")
        self.assertEqual(data.get("bound"), 0)
        conn.close()
        self.assertEqual(stub.seen, [("GET", LUCI_INIT, b"")])
        self.assertEqual(self._main_errors, [])
        host, bound = self.mod._ACTIVE_HTTP.server_address[:2]
        self.assertEqual(host, "127.0.0.1")
        self.assertNotEqual(bound, 80)

    def test_close_unblocks_main(self):
        self._start_main()
        self.mod.close()
        # addCleanup joins; just assert close is idempotent here.
        self.mod.close()
        self.assertEqual(self._main_errors, [])


if __name__ == "__main__":
    unittest.main()
