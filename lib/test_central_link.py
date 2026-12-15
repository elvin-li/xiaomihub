"""Offline tests for lan/central_link.py and the S99 nginx rewrite.

Serving cases bind 127.0.0.1 and port 0 (kernel ephemeral). Nothing here
binds 18765, 0.0.0.0, 8086 or 18883.
"""
from __future__ import annotations

import importlib.util
import os
import socket
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
COMPOSE = REPO / "docker-compose.yml"
S99 = REPO / "scripts" / "S99local-overrides"
SOCK_UPSTREAM = "http://unix:/tmp/central_link_server.sock"
LOOPBACK_UPSTREAM = "http://127.0.0.1:18765"
_PORT_ENV = "XH_CENTRAL_LINK_PORT"


def _load():
    spec = importlib.util.spec_from_file_location(
        "central_link_under_test", REPO / "lan" / "central_link.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _service_block(text: str, name: str) -> str:
    """Body of a top-level compose service, or '' if the key is absent."""
    lines = text.splitlines()
    start = None
    for idx, line in enumerate(lines):
        if line == f"  {name}:":
            start = idx
            break
    if start is None:
        return ""
    end = len(lines)
    for idx in range(start + 1, len(lines)):
        raw = lines[idx]
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 2 and raw.rstrip().endswith(":"):
            end = idx
            break
        if indent == 0 and not raw.lstrip().startswith("#"):
            end = idx
            break
    return "\n".join(lines[start:end])


def _read_http_headers(sock: socket.socket, limit: int = 65536) -> bytes:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        if len(buf) > limit:
            break
    return buf


class PortEnvTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self._saved = os.environ.get(_PORT_ENV)

    def tearDown(self):
        if self._saved is None:
            os.environ.pop(_PORT_ENV, None)
        else:
            os.environ[_PORT_ENV] = self._saved

    def test_default_port_is_18765(self):
        os.environ.pop(_PORT_ENV, None)
        self.assertEqual(self.mod.listen_port(), 18765)
        self.assertEqual(self.mod.DEFAULT_PORT, 18765)

    def test_env_zero_is_ephemeral(self):
        os.environ[_PORT_ENV] = "0"
        self.assertEqual(self.mod.listen_port(), 0)

    def test_env_junk_falls_back(self):
        os.environ[_PORT_ENV] = "not-a-port"
        self.assertEqual(self.mod.listen_port(), 18765)
        os.environ[_PORT_ENV] = "65536"
        self.assertEqual(self.mod.listen_port(), 18765)
        os.environ[_PORT_ENV] = "1" + "9" * 80
        self.assertEqual(self.mod.listen_port(), 18765)


class ListenerTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self.httpd = self.mod.make_server(0)
        self.addCleanup(self.httpd.server_close)
        thread = threading.Thread(
            target=self.httpd.serve_forever, args=(0.01,), name="central-link-test", daemon=True
        )
        thread.start()
        self.addCleanup(self.httpd.shutdown)
        host, self.port = self.httpd.server_address
        self.assertEqual(host, "127.0.0.1")

    def test_binds_loopback_not_wildcard(self):
        bound_host, bound_port = self.httpd.socket.getsockname()[:2]
        self.assertEqual(bound_host, "127.0.0.1")
        self.assertEqual(bound_port, self.port)
        self.assertNotIn(bound_host, ("0.0.0.0", "", "::", "*"))
        self.assertEqual(self.mod.LISTEN_HOST, "127.0.0.1")

    def test_get_centrallinkws_returns_200(self):
        conn = HTTPConnection("127.0.0.1", self.port, timeout=2)
        try:
            conn.request("GET", "/centrallinkws/")
            resp = conn.getresponse()
            body = resp.read()
        finally:
            conn.close()
        self.assertEqual(resp.status, 200)
        self.assertTrue(body)
        self.assertLessEqual(len(body), 64)
        connection = (resp.getheader("Connection") or "").lower()
        self.assertIn("close", connection)

    def test_get_without_upgrade_is_200_even_when_connection_upgrade(self):
        # autowebconfig nginx always sets Connection: Upgrade.
        conn = HTTPConnection("127.0.0.1", self.port, timeout=2)
        try:
            conn.request(
                "GET",
                "/centrallinkws/",
                headers={"Connection": "Upgrade"},
            )
            resp = conn.getresponse()
            body = resp.read()
        finally:
            conn.close()
        self.assertEqual(resp.status, 200)
        self.assertTrue(body)

    def test_get_with_upgrade_websocket_returns_101(self):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=2)
        try:
            sock.sendall(
                b"GET /centrallinkws/ HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Upgrade: websocket\r\n"
                b"Connection: Upgrade\r\n"
                b"\r\n"
            )
            raw = _read_http_headers(sock)
            status = raw.split(b"\r\n", 1)[0]
            self.assertIn(b"101", status)
            self.assertIn(b"Switching Protocols", status)
            # Peer still holds the socket: a short recv times out, it does
            # not return empty (which would mean the server closed).
            sock.settimeout(0.3)
            try:
                leftover = sock.recv(1)
            except (TimeoutError, socket.timeout):
                leftover = None
            if leftover is not None:
                self.assertNotEqual(leftover, b"")
        finally:
            sock.close()


class ComposeAndS99Tests(unittest.TestCase):
    def test_compose_central_link_shares_miot_central_netns(self):
        text = COMPOSE.read_text(encoding="utf-8")
        self.assertEqual(
            _service_block(text, "central_link"),
            "",
            "central_link must not be a compose service; it runs in ot_host",
        )
        self.assertNotRegex(text, r"(?m)^  central_link:")
        block = _service_block(text, "ot_host")
        self.assertTrue(block, "ot_host service missing from docker-compose.yml")
        self.assertIn("network_mode: service:miot_central", block)
        self.assertNotRegex(block, r"(?m)^\s+profiles:")
        self.assertNotRegex(block, r"(?m)^\s+ports:")
        self.assertIn("depends_on:", block)
        self.assertIn("miot_central", block)
        self.assertIn("lan/central_link.py", block)
        self.assertIn("ot/run.py", block)
        self.assertIn("ot/mock_ot.py", block)
        self.assertIn(":ro", block)
        self.assertNotIn("8086", block)
        self.assertNotIn("18883", block)
        self.assertEqual(
            _service_block(text, "lan_plane"),
            "",
            "lan_plane must not be a compose service; LAN runs inside sidecar",
        )
        self.assertNotRegex(text, r"(?m)^  lan_plane:")

    def test_s99_rewrites_unix_socket_proxy_pass(self):
        text = S99.read_text(encoding="utf-8")
        self.assertIn(SOCK_UPSTREAM, text)
        self.assertIn(LOOPBACK_UPSTREAM, text)
        self.assertIn("/tmp/autowebconfig/nginx.conf", text)
        self.assertIn("/var/run/autowebconfig_nginx.pid", text)
        self.assertIn("kill -HUP", text)
        self.assertIn("do_start()", text)
        start_fn = text.split("do_start()", 1)[1]
        self.assertIn("rewrite_central_link_proxy", start_fn)
        # sed s|unix sock|loopback| — both /centrallinkws/ and :8082 proxy_pass.
        self.assertIn("s|$SOCK_UPSTREAM|$LOOPBACK_UPSTREAM|g", text)


if __name__ == "__main__":
    unittest.main()
