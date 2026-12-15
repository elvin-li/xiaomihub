"""Offline tests for lan/prod_splice.py and scripts/lan-nat.sh.

Serving cases bind 127.0.0.1 and port 0 (kernel ephemeral). Nothing here
binds 18883, 0.0.0.0, 8086, 192.168.1.206 or 192.168.139.2.
"""
from __future__ import annotations

import importlib.util
import os
import socket
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
PROD_DID = "100000001"


def _load():
    spec = importlib.util.spec_from_file_location(
        "prod_splice_under_test", REPO / "lan" / "prod_splice.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _echo_server():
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

    thread = threading.Thread(target=_run, name="ps-echo", daemon=True)
    thread.start()
    return port, stop, sock, thread


class _Base(unittest.TestCase):
    def setUp(self):
        self.mod = _load()
        self._bind_saved = os.environ.get("MDNS_REFLECT_BIND")
        self._ports_saved = os.environ.get("XH_PROD_SPLICE_PORTS")
        os.environ.pop("MDNS_REFLECT_BIND", None)
        os.environ.pop("XH_PROD_SPLICE_PORTS", None)

    def tearDown(self):
        if self._bind_saved is None:
            os.environ.pop("MDNS_REFLECT_BIND", None)
        else:
            os.environ["MDNS_REFLECT_BIND"] = self._bind_saved
        if self._ports_saved is None:
            os.environ.pop("XH_PROD_SPLICE_PORTS", None)
        else:
            os.environ["XH_PROD_SPLICE_PORTS"] = self._ports_saved


class CentralDialTests(_Base):
    def test_default_dial_uses_resolver_not_production_host(self):
        with patch.object(
            self.mod, "resolve_central",
            return_value=type("R", (), {"host": "192.168.1.51", "source": "hub.yaml"})(),
        ):
            host, why = self.mod.dial_target()
        self.assertEqual(host, "192.168.1.51")
        self.assertEqual(why, "hub.yaml")
        self.assertNotEqual(host, "192.168.1.202")

    def test_self_address_is_refused(self):
        for ip in ("192.168.1.206", "192.168.1.204"):
            with self.subTest(ip=ip), patch.object(
                self.mod, "resolve_central",
                return_value=type("R", (), {"host": ip, "source": "env"})(),
            ):
                with self.assertRaises(self.mod.Refused) as ctx:
                    self.mod.dial_target()
                self.assertIn("not allowed", str(ctx.exception).lower())

    def test_override_still_dials_the_given_host(self):
        self.assertEqual(self.mod.dial_host("192.168.1.50"), "192.168.1.50")


class BindRefuseTests(_Base):
    def test_default_listen_is_orbstack_mac_not_sidecar(self):
        host = self.mod.listen_host()
        self.assertEqual(host, "192.168.139.3")
        self.assertEqual(self.mod.DEFAULT_LISTEN_HOST, "192.168.139.3")
        self.assertNotIn(host, ("0.0.0.0", "", "::", "192.168.1.206", "192.168.139.2"))

    def test_default_ports_are_mqtt_and_unprivileged_rsync(self):
        self.assertEqual(self.mod.listen_ports(), (18883, 10873))
        self.assertEqual(self.mod.DEFAULT_DIAL_PORTS, (18883, 873))
        self.assertNotIn(8086, self.mod.listen_ports())
        self.assertNotIn(873, self.mod.listen_ports())

    def test_wildcard_is_refused_before_bind(self):
        with patch.object(socket.socket, "bind") as bound:
            with self.assertRaises(self.mod.Refused):
                self.mod.listen_host("0.0.0.0")
            with self.assertRaises(self.mod.Refused):
                self.mod.ProdSplice("0.0.0.0", [0], "127.0.0.1", [9])
            bound.assert_not_called()

    def test_sidecar_206_is_refused_before_bind(self):
        with patch.object(socket.socket, "bind") as bound:
            with self.assertRaises(self.mod.Refused):
                self.mod.listen_host("192.168.1.206")
            with self.assertRaises(self.mod.Refused):
                self.mod.ProdSplice("192.168.1.206", [18883], "192.168.1.202")
            bound.assert_not_called()

    def test_production_202_is_refused_before_listen(self):
        # Dialing 202 is the splice. Binding it would contest the live CAP.
        with patch.object(socket.socket, "bind") as bound:
            with self.assertRaises(self.mod.Refused):
                self.mod.listen_host("192.168.1.202")
            with self.assertRaises(self.mod.Refused):
                self.mod.ProdSplice("192.168.1.202", [18883], "192.168.1.50")
            bound.assert_not_called()
        self.assertEqual(self.mod.dial_host("192.168.1.202"), "192.168.1.202")

    def test_mdns_reflect_bind_202_is_refused(self):
        with patch.dict(os.environ, {"MDNS_REFLECT_BIND": "192.168.1.202"}, clear=False):
            with self.assertRaises(self.mod.Refused):
                self.mod.listen_host()

    def test_vm_139_2_is_refused_before_bind(self):
        with patch.object(socket.socket, "bind") as bound:
            with self.assertRaises(self.mod.Refused):
                self.mod.listen_host("192.168.139.2")
            with self.assertRaises(self.mod.Refused):
                self.mod.ProdSplice("192.168.139.2", [18883], "192.168.1.202")
            bound.assert_not_called()

    def test_mdns_reflect_bind_206_is_refused(self):
        with patch.dict(os.environ, {"MDNS_REFLECT_BIND": "192.168.1.206"}, clear=False):
            with self.assertRaises(self.mod.Refused):
                self.mod.listen_host()

    def test_loopback_override_is_allowed(self):
        self.assertEqual(self.mod.listen_host("127.0.0.1"), "127.0.0.1")

    def test_port_8086_is_refused(self):
        with self.assertRaises(self.mod.Refused) as ctx:
            self.mod.listen_ports([8086])
        self.assertIn("8086", str(ctx.exception))


class SpliceTests(_Base):
    def test_echo_bytes_both_ways(self):
        echo_port, echo_stop, echo_sock, echo_thread = _echo_server()
        self.addCleanup(echo_stop.set)
        self.addCleanup(echo_sock.close)
        self.addCleanup(lambda: echo_thread.join(timeout=2))
        server = self.mod.ProdSplice("127.0.0.1", [0], "127.0.0.1", [echo_port])
        self.addCleanup(server.close)
        self.assertEqual(server.bind_host, "127.0.0.1")
        self.assertNotEqual(server.ports[0], 18883)
        self.assertNotIn(server.bind_host, ("0.0.0.0", "192.168.1.206", "192.168.139.2"))
        thread = threading.Thread(target=server.serve_forever, name="ps-serve", daemon=True)
        thread.start()
        self.addCleanup(lambda: thread.join(timeout=2))
        time.sleep(0.05)
        conn = socket.create_connection(("127.0.0.1", server.ports[0]), timeout=2)
        self.addCleanup(conn.close)
        conn.sendall(b"hello")
        self.assertEqual(conn.recv(5), b"hello")

    def test_nonblocking_listener_and_wakeable_stop_exits_promptly(self):
        echo_port, echo_stop, echo_sock, echo_thread = _echo_server()
        self.addCleanup(echo_stop.set)
        self.addCleanup(echo_sock.close)
        self.addCleanup(lambda: echo_thread.join(timeout=2))
        server = self.mod.ProdSplice("127.0.0.1", [0], "127.0.0.1", [echo_port])
        self.addCleanup(server.close)
        self.assertIsInstance(server._stop, self.mod.wake_loop.WakeableEvent)
        for sock in server._listen:
            self.assertEqual(sock.gettimeout(), 0.0)
        thread = threading.Thread(target=server.serve_forever, name="ps-wake", daemon=True)
        thread.start()
        conn = socket.create_connection(("127.0.0.1", server.ports[0]), timeout=2)
        self.addCleanup(conn.close)
        conn.sendall(b"ping")
        self.assertEqual(conn.recv(4), b"ping")
        t0 = time.monotonic()
        server.close()
        thread.join(timeout=1.5)
        self.assertFalse(thread.is_alive())
        self.assertLess(time.monotonic() - t0, 1.0)


class OfflineAndHelpTests(_Base):
    def test_offline_env_refuses_before_any_resolve_or_bind(self):
        for name in ("XH_OFFLINE", "XH_MESH_OFFLINE"):
            with self.subTest(name=name), patch.dict(os.environ, {name: "1"}), \
                    patch.object(self.mod, "dial_target") as dial, \
                    patch.object(self.mod, "ProdSplice") as splice:
                self.assertEqual(self.mod.main([]), 2)
                dial.assert_not_called()
                splice.assert_not_called()
    def test_help_and_typos_never_dispatch(self):
        with patch.object(self.mod, "dial_target") as dial, \
                patch.object(self.mod, "ProdSplice") as splice:
            self.assertEqual(self.mod.main(["--help"]), 0)
            self.assertEqual(self.mod.main(["statsu"]), 2)
            dial.assert_not_called()
            splice.assert_not_called()
class SourceInvariantTests(unittest.TestCase):
    def test_never_clones_production_did(self):
        text = (REPO / "lan" / "prod_splice.py").read_text(encoding="utf-8")
        self.assertIn("Never clones DID 100000001", text)
        self.assertNotIn(f'DID = "{PROD_DID}"', text)
        self.assertIn("Never binds 0.0.0.0", text)
        self.assertIn("192.168.1.202", text)
        self.assertIn("REFUSED_LISTEN", text)

    def test_lan_nat_has_mqtt_and_rsync_not_geek_ui(self):
        text = (REPO / "scripts" / "lan-nat.sh").read_text(encoding="utf-8")
        self.assertIn("18883", text)
        self.assertIn("873", text)
        self.assertNotIn("8086", text)
        self.assertIn("OUTPUT", text)
        self.assertIn("DNAT", text)
        self.assertIn("192.168.1.202", text)
        self.assertNotIn("192.168.1.51", text)
        self.assertIn("MQTT=18883", text)
        self.assertIn("XH_LAN_NAT_DST", text)
        self.assertIn("production-central.seen", text)

    def test_up_starts_splice_behind_ota_apply_gate(self):
        up = (REPO / "scripts" / "up.sh").read_text(encoding="utf-8")
        self.assertIn("prod-splice.pid", up)
        self.assertIn("lan/prod_splice.py", up)
        self.assertIn("XH_OTA_APPLY", up)
        clean = (REPO / "scripts" / "clean.sh").read_text(encoding="utf-8")
        self.assertIn("prod-splice.pid", clean)
        mesh = (REPO / "scripts" / "mesh-up.sh").read_text(encoding="utf-8")
        self.assertIn("prod-splice.pid", mesh)


if __name__ == "__main__":
    unittest.main()
