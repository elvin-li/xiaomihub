"""Offline tests for lan/central_pass.py.

Serving cases bind 127.0.0.1 and port 0 (kernel ephemeral). Nothing here
binds 18883, 0.0.0.0, 8086 or 192.168.1.206.
"""
from __future__ import annotations

import importlib.util
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
PROD_DID = "100000001"


def _load():
    spec = importlib.util.spec_from_file_location(
        "central_pass_under_test", REPO / "lan" / "central_pass.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _echo_server():
    """TCP echo on 127.0.0.1:ephemeral. Returns (port, stop, thread)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(4)
    port = int(sock.getsockname()[1])
    stop = threading.Event()

    def _run() -> None:
        sock.settimeout(0.3)
        while not stop.is_set():
            try:
                conn, _addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(2)
                while not stop.is_set():
                    data = conn.recv(4096)
                    if not data:
                        break
                    conn.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
        try:
            sock.close()
        except OSError:
            pass

    thread = threading.Thread(target=_run, name="cp-echo", daemon=True)
    thread.start()
    return port, stop, sock, thread


def _dummy_first_then_echo():
    """Sends a greeting, then echoes. Bytes both ways without the client writing first."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    port = int(sock.getsockname()[1])
    stop = threading.Event()

    def _run() -> None:
        sock.settimeout(2)
        try:
            conn, _addr = sock.accept()
        except OSError:
            sock.close()
            return
        try:
            conn.settimeout(2)
            conn.sendall(b"from-up")
            got = conn.recv(8)
            if got:
                conn.sendall(got)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
            stop.set()

    thread = threading.Thread(target=_run, name="cp-dummy", daemon=True)
    thread.start()
    return port, stop, sock, thread


def _tls_files():
    tmp = tempfile.mkdtemp(prefix="xh-cp-tls-")
    crt = os.path.join(tmp, "crt.pem")
    key = os.path.join(tmp, "key.pem")
    try:
        proc = subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                key,
                "-out",
                crt,
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=127.0.0.1",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 or not os.path.isfile(crt) or not os.path.isfile(key):
        return None
    return tmp, crt, key


class _Base(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self._env_saved = {name: os.environ.get(name) for name in self.mod.OFFLINE_ENV_VARS}
        for name in self.mod.OFFLINE_ENV_VARS:
            os.environ[name] = ""
        self._flag = patch.object(self.mod.lanplane, "flag", return_value=False)
        self._flag.start()
        self.addCleanup(self._flag.stop)

    def tearDown(self):
        for name, value in self._env_saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


class DefaultsTests(_Base):
    def test_listen_default_is_local_host_not_wildcard(self):
        host = self.mod.listen_host()
        self.assertEqual(host, "192.168.1.206")
        self.assertEqual(self.mod.DEFAULT_LISTEN_HOST, "192.168.1.206")
        self.assertNotIn(host, ("0.0.0.0", "", "::", "192.168.139.2", "192.168.139.3"))

    def test_dial_default_is_resolved_central(self):
        with patch.object(
            self.mod, "resolve_central",
            return_value=type("R", (), {"host": "192.168.1.129", "source": "hub.yaml"})(),
        ):
            host, why = self.mod.dial_target()
        self.assertEqual(host, "192.168.1.129")
        self.assertEqual(why, "hub.yaml")
        self.assertEqual(self.mod.MQTT_PORT, 18883)
        self.assertNotEqual(host, "192.168.1.202")

    def test_self_address_is_refused(self):
        for ip in ("192.168.1.206", "192.168.1.204", "127.0.0.1"):
            with self.subTest(ip=ip), patch.object(
                self.mod, "resolve_central",
                return_value=type("R", (), {"host": ip, "source": "seen"})(),
            ):
                with self.assertRaises(self.mod.Refused) as ctx:
                    self.mod.dial_target()
                self.assertIn("this box", str(ctx.exception).lower())

    def test_wildcard_override_is_refused(self):
        with self.assertRaises(self.mod.Refused) as ctx:
            self.mod.listen_host("0.0.0.0")
        self.assertIn("unicast", str(ctx.exception).lower())

    def test_orbstack_vnet_is_refused(self):
        with self.assertRaises(self.mod.Refused):
            self.mod.listen_host("192.168.139.2")
        with self.assertRaises(self.mod.Refused):
            self.mod.listen_host("192.168.139.3")

    def test_production_202_is_refused_as_listen(self):
        # Dialing 202 is the splice. Binding it would contest the live CAP.
        with patch.object(socket.socket, "bind") as bound:
            with self.assertRaises(self.mod.Refused) as ctx:
                self.mod.listen_host("192.168.1.202")
            self.assertIn("production cap", str(ctx.exception).lower())
            with self.assertRaises(self.mod.Refused):
                self.mod.CentralPass("192.168.1.202", 18883, "192.168.1.50", 18883)
            bound.assert_not_called()
        self.assertEqual(self.mod.dial_host("192.168.1.202"), "192.168.1.202")

    def test_blank_hub_key_is_refused(self):
        with patch.object(self.mod, "get", return_value=""):
            with self.assertRaises(self.mod.Refused) as ctx:
                self.mod.listen_host()
        self.assertIn("empty", str(ctx.exception))


class RefuseTests(_Base):
    def test_offline_does_not_bind(self):
        with patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            why = self.mod.refuse_reason()
            self.assertIn("XH_OFFLINE", why)
            with patch.object(socket.socket, "bind") as bound:
                with self.assertRaises(self.mod.Refused):
                    self.mod.CentralPass("127.0.0.1", 0, "127.0.0.1", 9)
                bound.assert_not_called()
                rc = self.mod.main()
                self.assertEqual(rc, 2)
                bound.assert_not_called()

    def test_mesh_offline_does_not_bind(self):
        with patch.dict(os.environ, {"XH_MESH_OFFLINE": "true"}, clear=False):
            why = self.mod.refuse_reason()
            self.assertIn("XH_MESH_OFFLINE", why)
            with patch.object(socket.socket, "bind") as bound:
                with self.assertRaises(self.mod.Refused):
                    self.mod.CentralPass("127.0.0.1", 0, "127.0.0.1", 9)
                bound.assert_not_called()

    def test_broker_gate_open_does_not_listen(self):
        def _flag(name, default=False):
            return name == "mosquitto_18883"

        with patch.object(self.mod.lanplane, "flag", side_effect=_flag):
            why = self.mod.refuse_reason()
            self.assertIn("mosquitto_18883", why)
            with patch.object(socket.socket, "bind") as bound:
                with self.assertRaises(self.mod.Refused):
                    self.mod.CentralPass("127.0.0.1", 0, "127.0.0.1", 9)
                bound.assert_not_called()
                rc = self.mod.main()
                self.assertEqual(rc, 2)
                bound.assert_not_called()

    def test_wildcard_construct_does_not_bind(self):
        with patch.object(socket.socket, "bind") as bound:
            with self.assertRaises(self.mod.Refused) as ctx:
                self.mod.CentralPass("0.0.0.0", 0, "127.0.0.1", 9)
            self.assertIn("unicast", str(ctx.exception).lower())
            bound.assert_not_called()

    def test_same_address_is_refused_before_bind(self):
        with patch.object(socket.socket, "bind") as bound:
            with self.assertRaises(self.mod.Refused) as ctx:
                self.mod.CentralPass("127.0.0.1", 34567, "127.0.0.1", 34567)
            self.assertIn("same address", str(ctx.exception))
            bound.assert_not_called()

    def test_ephemeral_on_non_loopback_is_refused(self):
        with patch.object(socket.socket, "bind") as bound:
            with self.assertRaises(self.mod.Refused) as ctx:
                self.mod.CentralPass("192.168.1.206", 0, "192.168.1.202", 9)
            self.assertIn("loopback", str(ctx.exception).lower())
            bound.assert_not_called()


class SpliceTests(_Base):
    def _serve(self, dial_host: str, dial_port: int) -> object:
        server = self.mod.CentralPass("127.0.0.1", 0, dial_host, dial_port)
        self.addCleanup(server.close)
        bound_host = server.bind_host
        self.assertEqual(bound_host, "127.0.0.1")
        self.assertNotEqual(server.port, 18883)
        self.assertNotEqual(server.port, 0)
        self.assertNotIn(bound_host, ("0.0.0.0", "", "::"))
        thread = threading.Thread(
            target=server.serve_forever, name="cp-serve", daemon=True
        )
        thread.start()
        self.addCleanup(lambda: thread.join(timeout=2))
        time.sleep(0.05)
        return server

    def test_echo_bytes_both_ways(self):
        echo_port, echo_stop, echo_sock, echo_thread = _echo_server()
        self.addCleanup(echo_stop.set)
        self.addCleanup(echo_sock.close)
        self.addCleanup(lambda: echo_thread.join(timeout=2))
        server = self._serve("127.0.0.1", echo_port)
        conn = socket.create_connection(("127.0.0.1", server.port), timeout=2)
        self.addCleanup(conn.close)
        conn.sendall(b"hello")
        self.assertEqual(conn.recv(5), b"hello")
        conn.sendall(b"world-back")
        self.assertEqual(conn.recv(10), b"world-back")

    def test_listener_survives_a_closed_client(self):
        """First splice must not set CentralPass._stop (that made python exit 0)."""
        echo_port, echo_stop, echo_sock, echo_thread = _echo_server()
        self.addCleanup(echo_stop.set)
        self.addCleanup(echo_sock.close)
        self.addCleanup(lambda: echo_thread.join(timeout=2))
        server = self._serve("127.0.0.1", echo_port)
        first = socket.create_connection(("127.0.0.1", server.port), timeout=2)
        first.sendall(b"first")
        self.assertEqual(first.recv(5), b"first")
        first.close()
        time.sleep(0.15)
        self.assertFalse(server._stop.is_set())
        second = socket.create_connection(("127.0.0.1", server.port), timeout=2)
        self.addCleanup(second.close)
        second.sendall(b"again")
        self.assertEqual(second.recv(5), b"again")

    def test_dummy_sends_first_then_echoes(self):
        dummy_port, dummy_stop, dummy_sock, dummy_thread = _dummy_first_then_echo()
        self.addCleanup(dummy_stop.set)
        self.addCleanup(dummy_sock.close)
        self.addCleanup(lambda: dummy_thread.join(timeout=2))
        server = self._serve("127.0.0.1", dummy_port)
        conn = socket.create_connection(("127.0.0.1", server.port), timeout=2)
        self.addCleanup(conn.close)
        self.assertEqual(conn.recv(7), b"from-up")
        conn.sendall(b"pingpong")
        self.assertEqual(conn.recv(8), b"pingpong")


class TlsSpliceTests(_Base):
    def test_tls_through_splice_completes(self):
        files = _tls_files()
        if files is None:
            self.skipTest("openssl not available to mint a loopback cert")
        tmp, crt, key = files
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))

        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(crt, key)
        upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        upstream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        upstream.bind(("127.0.0.1", 0))
        upstream.listen(1)
        up_port = int(upstream.getsockname()[1])
        up_stop = threading.Event()

        def _tls_echo() -> None:
            try:
                conn, _addr = upstream.accept()
            except OSError:
                return
            tls = None
            try:
                tls = server_ctx.wrap_socket(conn, server_side=True)
                conn = None
                while not up_stop.is_set():
                    data = tls.recv(4096)
                    if not data:
                        break
                    tls.sendall(data)
            except OSError:
                pass
            finally:
                if tls is not None:
                    try:
                        tls.close()
                    except OSError:
                        pass
                if conn is not None:
                    try:
                        conn.close()
                    except OSError:
                        pass
                try:
                    upstream.close()
                except OSError:
                    pass

        up_thread = threading.Thread(target=_tls_echo, name="cp-tls-echo", daemon=True)
        up_thread.start()
        self.addCleanup(up_stop.set)
        self.addCleanup(lambda: up_thread.join(timeout=2))

        pass_srv = self.mod.CentralPass("127.0.0.1", 0, "127.0.0.1", up_port)
        self.addCleanup(pass_srv.close)
        serve_t = threading.Thread(
            target=pass_srv.serve_forever, name="cp-tls-serve", daemon=True
        )
        serve_t.start()
        self.addCleanup(lambda: serve_t.join(timeout=2))

        client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_ctx.check_hostname = False
        client_ctx.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection(("127.0.0.1", pass_srv.port), timeout=3)
        tls = client_ctx.wrap_socket(raw, server_hostname="127.0.0.1")
        self.addCleanup(tls.close)
        tls.sendall(b"tls-ping")
        self.assertEqual(tls.recv(8), b"tls-ping")


class SourceInvariantTests(unittest.TestCase):
    def test_never_mentions_publishing_miot_central(self):
        text = (REPO / "lan" / "central_pass.py").read_text(encoding="utf-8")
        self.assertIn("Never publishes _miot-central", text)
        self.assertNotIn("_miot-central._tcp", text)
        self.assertIn("Never clones DID 100000001", text)
        # Runtime must not treat the production DID as this box.
        self.assertNotIn(f'DID = "{PROD_DID}"', text)

    def test_mesh_up_owns_the_pidfile(self):
        mesh_up = (REPO / "scripts" / "mesh-up.sh").read_text(encoding="utf-8")
        self.assertIn("central-pass.pid", mesh_up)
        self.assertIn("xh-mac.pid", mesh_up)
        self.assertIn("lan.mac_run", mesh_up)
        mac_run = (REPO / "lan" / "mac_run.py").read_text(encoding="utf-8")
        self.assertIn("lan.central_pass", mac_run)
        xh = (REPO / "scripts" / "xh").read_text(encoding="utf-8")
        self.assertIn("xh-mac.pid", xh)


if __name__ == "__main__":
    unittest.main()
