"""Offline unit tests for ot/dnssd_bridge.py (/var/run/mdnsd IPC server)."""
from __future__ import annotations

import json
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import dnssd_bridge as db  # noqa: E402


def _send_shared_req(sock: socket.socket, op: int, ctx: bytes, body: bytes) -> int:
    payload = b"\x00" + body
    hdr = struct.pack(db.HDR_FMT, db.IPC_VERSION, len(payload), 0, op, ctx, 0)
    full = hdr + payload
    sp0, sp1 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.sendall(full[:-1])
        socket.send_fds(sock, [full[-1:]], [sp1.fileno()])
        sp1.close()
        sp0.settimeout(2.0)
        raw = sp0.recv(4)
        return struct.unpack(">i", raw)[0]
    finally:
        try:
            sp0.close()
        except OSError:
            pass
        try:
            sp1.close()
        except OSError:
            pass


def _read_reply(sock: socket.socket) -> tuple[int, bytes, int, int, int, bytes]:
    sock.settimeout(2.0)
    hdr = sock.recv(db.HDR_LEN)
    ver, datalen, _flags, op, ctx, _reg = struct.unpack(db.HDR_FMT, hdr)
    assert ver == 1
    payload = b""
    while len(payload) < datalen:
        payload += sock.recv(datalen - len(payload))
    cb_flags, cb_ifi, cb_err = struct.unpack_from(">IIi", payload, 0)
    return op, ctx, cb_flags, cb_ifi, cb_err, payload[12:]


class DnssdBridgeTests(unittest.TestCase):
    def test_help_and_bad_args(self) -> None:
        self.assertEqual(db.main(["--help"]), 0)
        self.assertEqual(db.main(["--bogus"]), 2)

    def test_a_registration_left_by_a_killed_bridge_is_removed_at_start(self) -> None:
        # P1d F7: unlinked only on cancel, disconnect or a clean stop, the file
        # outlived a SIGKILL and hostd went on publishing it on the LAN.
        with tempfile.TemporaryDirectory(prefix="d") as td:
            base = Path(td)
            if len(str(base / "mdnsd").encode()) > 100:
                self.skipTest(f"TMPDIR too long for an AF_UNIX socket path: {base}")
            (base / "local").mkdir(parents=True)
            reg = base / "local" / "central-register.json"
            reg.write_text('{"instance":"xiaomi-gateway-hub1-0002","port":18883,"profile":""}\n', encoding="utf-8")
            srv = db.DnssdBridgeServer(uds_path=base / "mdnsd", data_dir=base)
            stop = threading.Event()
            th = threading.Thread(target=srv.serve, args=(stop,), daemon=True)
            th.start()
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not (base / "mdnsd").exists():
                    time.sleep(0.02)
                self.assertTrue((base / "mdnsd").exists())
                self.assertFalse(reg.exists())
            finally:
                stop.set()
                srv.close()
                th.join(5.0)
            self.assertFalse(th.is_alive())

    def test_full_shared_browse_resolve_addrinfo_register_and_cancel_lifecycle(self) -> None:
        # TMPDIR-based dir (never /tmp); the socket path must fit the AF_UNIX sun_path limit (104 on macOS)
        with tempfile.TemporaryDirectory(prefix="d") as td:
            base = Path(td)
            if len(str(base / "mdnsd").encode()) > 100:
                self.skipTest(f"TMPDIR too long for an AF_UNIX socket path: {base}")
            (base / "local").mkdir(parents=True)
            peers_file = base / "local" / "live-peers.json"
            peers_file.write_text(
                json.dumps(
                    {
                        "peers": [
                            {
                                "instance": "xiaomi-gateway-hub1-0003",
                                "host": "XiaoQiang.local.",
                                "ip": "192.168.1.51",
                                "port": 18883,
                                "profile": "FAAAAAAL68IDAQIDBAUGBwjRAAAQAAI=",
                                "did": 200000003,
                                "mid": "0102030405060708",
                                "priority": "209.0.0",
                                "role_byte": 20,
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            uds = base / "mdnsd"
            srv = db.DnssdBridgeServer(uds_path=uds, data_dir=base)
            stop = threading.Event()
            t = threading.Thread(target=srv.serve, args=(stop,), daemon=True)
            t.start()
            try:
                # `_srv` is assigned after bind() *and* listen(); the socket file alone appears at bind().
                deadline = time.monotonic() + 5.0
                while srv._srv is None and time.monotonic() < deadline:
                    time.sleep(0.005)
                self.assertIsNotNone(srv._srv, "bridge did not start listening")

                cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                cli.connect(str(uds))
                try:
                    # 1. DNSServiceCreateConnection
                    cli.sendall(struct.pack(db.HDR_FMT, 1, 0, 0, db.OP_CONNECTION, b"MAINCONN", 0))
                    self.assertEqual(cli.recv(4), b"\x00\x00\x00\x00")

                    # 2. DNSServiceBrowse (_miot-central._tcp)
                    b_ctx = b"BROWSE01"
                    b_body = struct.pack(">II", 0, 0) + b"_miot-central._tcp\x00local.\x00"
                    self.assertEqual(_send_shared_req(cli, db.OP_BROWSE, b_ctx, b_body), 0)
                    op, ctx, cbf, _ifi, err, body = _read_reply(cli)
                    self.assertEqual((op, ctx, cbf & db.FLAGS_ADD, err), (db.REPLY_BROWSE, b_ctx, db.FLAGS_ADD, 0))
                    self.assertIn(b"xiaomi-gateway-hub1-0003\x00", body)

                    # 3. DNSServiceResolve
                    r_ctx = b"RESOLV01"
                    r_body = struct.pack(">II", 0, 0) + b"xiaomi-gateway-hub1-0003\x00_miot-central._tcp.\x00local.\x00"
                    self.assertEqual(_send_shared_req(cli, db.OP_RESOLVE, r_ctx, r_body), 0)
                    op, ctx, _cbf, _ifi, err, body = _read_reply(cli)
                    self.assertEqual((op, ctx, err), (db.REPLY_RESOLVE, r_ctx, 0))
                    full, pos = db._get_cstr(body, 0)
                    target, pos = db._get_cstr(body, pos)
                    port, txtlen = struct.unpack_from(">HH", body, pos)
                    txt = body[pos + 4 : pos + 4 + txtlen]
                    self.assertEqual(full, "xiaomi-gateway-hub1-0003._miot-central._tcp.local.")
                    self.assertEqual(target, "xiaomi-gateway-hub1-0003.local.")
                    self.assertEqual(port, 18883)
                    self.assertIn(b"profile=FAAAAAAL68IDAQIDBAUGBwjRAAAQAAI=", txt)

                    # 4. DNSServiceGetAddrInfo
                    a_ctx = b"ADDRIN01"
                    a_body = struct.pack(">III", 0, 0, 1) + b"xiaomi-gateway-hub1-0003.local.\x00"
                    self.assertEqual(_send_shared_req(cli, db.OP_GET_HOST, a_ctx, a_body), 0)
                    op, ctx, cbf, _ifi, err, body = _read_reply(cli)
                    self.assertEqual((op, ctx, cbf, err), (db.REPLY_GET_HOST, a_ctx, db.FLAGS_ADD, 0))
                    _hn, pos = db._get_cstr(body, 0)
                    rrtype, rrclass, rdlen = struct.unpack_from(">HHH", body, pos)
                    ip_raw = body[pos + 6 : pos + 10]
                    self.assertEqual((rrtype, rrclass, rdlen, socket.inet_ntoa(ip_raw)), (1, 1, 4, "192.168.1.51"))

                    # 5. DNSServiceRegister writes central-register.json & Cancel removes it
                    reg_ctx = b"REGSVC01"
                    kv = b"profile=FAAAAAAL68ICAQIDBAUGBwigAAAQAAI="
                    txt_wire = bytes([len(kv)]) + kv
                    reg_body = (
                        struct.pack(">II", 0, 0)
                        + b"xiaomi-gateway-hub1-0002\x00_miot-central._tcp\x00local.\x00\x00"
                        + struct.pack(">HH", 18883, len(txt_wire))
                        + txt_wire
                    )
                    self.assertEqual(_send_shared_req(cli, db.OP_REG_SERVICE, reg_ctx, reg_body), 0)
                    op, ctx, cbf, _ifi, err, _body = _read_reply(cli)
                    self.assertEqual((op, ctx, cbf, err), (db.REPLY_REG_SERVICE, reg_ctx, db.FLAGS_ADD, 0))
                    self.assertTrue(srv.reg_file.is_file())
                    saved = json.loads(srv.reg_file.read_text(encoding="utf-8"))
                    self.assertEqual(saved["instance"], "xiaomi-gateway-hub1-0002")
                    self.assertEqual(saved["port"], 18883)

                    # Cancel registration -> central-register.json deleted immediately
                    cli.sendall(struct.pack(db.HDR_FMT, 1, 0, 0, db.OP_CANCEL, reg_ctx, 0))
                    deadline = time.monotonic() + 2.0
                    while srv.reg_file.exists() and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertFalse(srv.reg_file.exists())

                    # 6. Peer profile update (e.g. backup 0x04 -> primary 0x14) emits Rmv + Add
                    time.sleep(0.05)
                    peers_file.write_text(
                        json.dumps(
                            {
                                "peers": [
                                    {
                                        "instance": "xiaomi-gateway-hub1-0003",
                                        "host": "XiaoQiang.local.",
                                        "ip": "192.168.1.51",
                                        "port": 18883,
                                        "profile": "BAAAAAAL68IDAQIDBAUGBwjRAAAQAAI=",
                                        "did": 200000003,
                                        "mid": "0102030405060708",
                                        "priority": "209.0.0",
                                        "role_byte": 4,
                                    }
                                ]
                            }
                        ),
                        encoding="utf-8",
                    )
                    op, ctx, cbf, _ifi, err, body = _read_reply(cli)
                    self.assertEqual((op, ctx, cbf & db.FLAGS_ADD, err), (db.REPLY_BROWSE, b_ctx, 0, 0))
                    self.assertIn(b"xiaomi-gateway-hub1-0003\x00", body)
                    op, ctx, cbf, _ifi, err, body = _read_reply(cli)
                    self.assertEqual((op, ctx, cbf & db.FLAGS_ADD, err), (db.REPLY_BROWSE, b_ctx, db.FLAGS_ADD, 0))
                    self.assertIn(b"xiaomi-gateway-hub1-0003\x00", body)

                    # 7. Peer removal in live-peers.json triggers Rmv browse event
                    time.sleep(0.05)
                    peers_file.write_text('{"peers":[]}\n', encoding="utf-8")
                    op, ctx, cbf, _ifi, err, body = _read_reply(cli)
                    self.assertEqual((op, ctx, cbf & db.FLAGS_ADD, err), (db.REPLY_BROWSE, b_ctx, 0, 0))
                    self.assertIn(b"xiaomi-gateway-hub1-0003\x00", body)
                finally:
                    cli.close()
            finally:
                stop.set()
                srv.close()
                t.join(timeout=2)

    def test_serve_does_not_unlink_uds_path_when_bind_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="d") as td:
            base = Path(td)
            uds = base / "mdnsd"
            uds.write_text("existing-peer-marker", encoding="utf-8")
            srv = db.DnssdBridgeServer(uds_path=uds, data_dir=base)
            # Simulate an un-unlinkable socket/file owned by another process so bind fails.
            with mock.patch.object(Path, "unlink", side_effect=OSError("busy")):
                with self.assertRaises(OSError):
                    srv.serve(threading.Event())
            self.assertTrue(uds.exists())
            self.assertEqual(uds.read_text(encoding="utf-8"), "existing-peer-marker")

    def test_serve_unlinks_uds_path_on_clean_shutdown_after_bind(self) -> None:
        with tempfile.TemporaryDirectory(prefix="d") as td:
            base = Path(td)
            uds = base / "mdnsd"
            if len(str(uds).encode()) > 100:
                self.skipTest(f"TMPDIR too long for an AF_UNIX socket path: {base}")
            srv = db.DnssdBridgeServer(uds_path=uds, data_dir=base)
            stop = threading.Event()
            t = threading.Thread(target=srv.serve, args=(stop,), daemon=True)
            t.start()
            try:
                deadline = time.monotonic() + 5.0
                while srv._srv is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(uds.exists())
            finally:
                stop.set()
                srv.close()
                t.join(timeout=3.0)
            self.assertFalse(t.is_alive())
            self.assertFalse(uds.exists())


if __name__ == "__main__":
    unittest.main()
