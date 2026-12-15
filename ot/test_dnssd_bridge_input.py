"""C11/C14: bad or unreadable peer inputs must not kill the bridge or read as "no peers"."""
from __future__ import annotations

import json
import os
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
from test_dnssd_bridge import _send_shared_req  # noqa: E402

INST = "xiaomi-gateway-hub1-0003"
BROWSE_BODY = struct.pack(">II", 0, 0) + b"_miot-central._tcp\x00local.\x00"
RESOLVE_BODY = struct.pack(">II", 0, 0) + INST.encode() + b"\x00_miot-central._tcp.\x00local.\x00"


def primary_doc(**over: object) -> dict:
    doc = {"instance": INST, "host": "XiaoQiang.local.", "ip": "192.0.2.51", "port": 18883,
           "profile": "FAAAAAAL68IDAQIDBAUGBwjRAAAQAAI="}
    doc.update(over)
    return doc


class _Bridge:
    def __init__(self, tc: unittest.TestCase) -> None:
        self.tc = tc
        td = tempfile.TemporaryDirectory(prefix="d")
        tc.addCleanup(td.cleanup)
        self.base = Path(td.name)
        if len(str(self.base / "mdnsd").encode()) > 100:
            tc.skipTest(f"TMPDIR too long for an AF_UNIX socket path: {self.base}")
        (self.base / "local").mkdir(parents=True)
        self.uds = self.base / "mdnsd"
        self.srv = db.DnssdBridgeServer(uds_path=self.uds, data_dir=self.base)
        self.stop = threading.Event()
        self.errors: list[BaseException] = []
        orig = self.srv.serve

        def run(stop: threading.Event) -> None:
            try:
                orig(stop)
            except BaseException as exc:  # noqa: BLE001 - recorded for the assertion
                self.errors.append(exc)

        self.thread = threading.Thread(target=run, args=(self.stop,), daemon=True)
        tc.addCleanup(self.shutdown)
        self.thread.start()
        deadline = time.monotonic() + 5.0
        while self.srv._srv is None and time.monotonic() < deadline:
            time.sleep(0.005)
        tc.assertIsNotNone(self.srv._srv)

    def shutdown(self) -> None:
        self.stop.set()
        self.srv.close()
        self.thread.join(3.0)

    def write(self, name: str, text: str | bytes) -> None:
        path = self.base / "local" / name
        if isinstance(text, bytes):
            path.write_bytes(text)
        else:
            path.write_text(text, encoding="utf-8")

    def client(self) -> socket.socket:
        cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.tc.addCleanup(cli.close)
        cli.settimeout(3.0)
        cli.connect(str(self.uds))
        cli.sendall(struct.pack(db.HDR_FMT, 1, 0, 0, db.OP_CONNECTION, b"MAINCONN", 0))
        self.tc.assertEqual(cli.recv(4), b"\x00\x00\x00\x00")
        return cli

    def browse_names(self, cli: socket.socket, ctx: bytes = b"BROWSE01") -> list[str]:
        """Browse; return the instance names announced as Add (stops at the first quiet 0.4 s)."""
        self.tc.assertEqual(_send_shared_req(cli, db.OP_BROWSE, ctx, BROWSE_BODY), 0)
        names: list[str] = []
        cli.settimeout(0.4)
        try:
            while True:
                hdr = cli.recv(db.HDR_LEN)
                if not hdr:
                    break
                _v, datalen, _f, _op, _c, _r = struct.unpack(db.HDR_FMT, hdr)
                payload = b""
                while len(payload) < datalen:
                    payload += cli.recv(datalen - len(payload))
                flags = struct.unpack_from(">I", payload, 0)[0]
                if flags & db.FLAGS_ADD:
                    names.append(db._get_cstr(payload[12:], 0)[0])
        except (socket.timeout, TimeoutError):
            pass
        cli.settimeout(3.0)
        return names


class BadPortTests(unittest.TestCase):
    def setUp(self) -> None:
        mock.patch.object(db, "log", lambda _m: None).start()
        self.addCleanup(mock.patch.stopall)
        getattr(db, "_log_rl_last", {}).clear()

    def test_null_port_in_live_primary_does_not_end_the_bridge(self) -> None:
        b = _Bridge(self)
        b.write("live-primary.json", json.dumps(primary_doc(port=None)))
        c1 = b.client()
        self.assertEqual(b.browse_names(c1), [])
        self.assertTrue(b.thread.is_alive(), f"bridge thread ended: {b.errors!r}")
        # The bridge still serves: a corrected file is picked up by the next browse.
        b.write("live-primary.json", json.dumps(primary_doc()))
        self.assertEqual(b.browse_names(b.client()), [INST])

    def test_out_of_range_or_string_port_is_rejected_and_never_reaches_resolve(self) -> None:
        for bad in (70000, 0, -5, "18883", True, 1.5):
            with self.subTest(port=bad):
                b = _Bridge(self)
                b.write("live-primary.json", json.dumps(primary_doc(port=bad)))
                cli = b.client()
                self.assertEqual(b.browse_names(cli), [])
                self.assertTrue(b.thread.is_alive(), f"bridge thread ended: {b.errors!r}")
                self.assertEqual(db.load_live_peers(b.base), {})
                b.shutdown()

    def test_bad_port_keeps_the_last_good_value(self) -> None:
        b = _Bridge(self)
        b.write("live-primary.json", json.dumps(primary_doc()))
        self.assertEqual(b.browse_names(b.client()), [INST])
        b.write("live-primary.json", json.dumps(primary_doc(port=70000)))
        cli = b.client()
        self.assertEqual(b.browse_names(cli), [INST])
        self.assertEqual(b.srv._peers[INST]["port"], 18883)
        self.assertTrue(b.thread.is_alive())

    def test_valid_ports_keep_working(self) -> None:
        b = _Bridge(self)
        b.write("live-primary.json", json.dumps(primary_doc(port=18884)))
        self.assertEqual(b.browse_names(b.client()), [INST])
        self.assertEqual(b.srv._peers[INST]["port"], 18884)

    def test_exception_while_handling_one_request_keeps_serving_others(self) -> None:
        b = _Bridge(self)
        b.write("live-primary.json", json.dumps(primary_doc()))
        victim = b.client()
        with mock.patch.object(b.srv, "_push_browse_deltas", side_effect=struct.error("boom")) as m:
            try:
                _send_shared_req(victim, db.OP_BROWSE, b"BROWSE01", BROWSE_BODY)
            except (OSError, struct.error):
                pass
            # The ack goes out before _push_browse_deltas runs: wait until the
            # bridge has dropped this client, so the mock is still in place
            # when it is called.
            victim.settimeout(3.0)
            self.assertEqual(victim.recv(1), b"")
        self.assertTrue(m.called)
        self.assertEqual(b.browse_names(b.client(), b"BROWSE02"), [INST])
        self.assertTrue(b.thread.is_alive(), f"bridge thread ended: {b.errors!r}")


def peers_doc(*names: str, pad: int = 0) -> str:
    peers = [{"instance": n, "host": f"{n}.local.", "ip": "192.0.2.51", "port": 18883,
              "profile": "FAAAAAAL68IDAQIDBAUGBwjRAAAQAAI="} for n in names]
    doc = {"peers": peers}
    if pad:
        doc["pad"] = "x" * pad
    return json.dumps(doc)


class BadPeersFileTests(unittest.TestCase):
    """C14: a peers file that cannot be read whole must not read as "no peers"."""

    def setUp(self) -> None:
        mock.patch.object(db, "log", lambda _m: None).start()
        self.addCleanup(mock.patch.stopall)
        getattr(db, "_log_rl_last", {}).clear()

    def test_oversize_file_keeps_the_last_good_list(self) -> None:
        b = _Bridge(self)
        b.write("live-peers.json", peers_doc(INST))
        self.assertEqual(b.browse_names(b.client()), [INST])
        big = peers_doc(INST, pad=40000)
        self.assertGreater(len(big), 32768)
        b.write("live-peers.json", big)
        self.assertEqual(b.browse_names(b.client()), [INST])
        self.assertTrue(b.thread.is_alive())

    def test_oversize_file_is_reported_by_the_loader(self) -> None:
        b = _Bridge(self)
        b.write("live-peers.json", peers_doc(INST, pad=40000))
        peers, bad = db.load_live_peers_checked(b.base)
        self.assertEqual(peers, {})
        self.assertIn("larger", bad)

    def test_unreadable_file_keeps_the_last_good_list(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root reads a 0000 file")
        b = _Bridge(self)
        b.write("live-peers.json", peers_doc(INST))
        self.assertEqual(b.browse_names(b.client()), [INST])
        path = b.base / "local" / "live-peers.json"
        os.chmod(path, 0)
        self.addCleanup(os.chmod, path, 0o600)
        self.assertIsNotNone(db.load_live_peers_checked(b.base)[1])
        self.assertEqual(b.browse_names(b.client()), [INST])

    def test_garbage_file_keeps_the_last_good_list(self) -> None:
        b = _Bridge(self)
        b.write("live-peers.json", peers_doc(INST))
        self.assertEqual(b.browse_names(b.client()), [INST])
        b.write("live-peers.json", b'{"peers": [{"instance": "x')
        self.assertEqual(b.browse_names(b.client()), [INST])

    def test_truly_empty_list_in_a_good_file_still_reads_as_empty(self) -> None:
        b = _Bridge(self)
        b.write("live-peers.json", peers_doc(INST))
        self.assertEqual(b.browse_names(b.client()), [INST])
        b.write("live-peers.json", peers_doc())
        self.assertEqual(db.load_live_peers_checked(b.base), ({}, None))
        self.assertEqual(b.browse_names(b.client()), [])

    def test_missing_file_still_reads_as_no_peers(self) -> None:
        b = _Bridge(self)
        self.assertEqual(db.load_live_peers_checked(b.base), ({}, None))
        self.assertEqual(b.browse_names(b.client()), [])

    def test_first_read_of_a_bad_file_is_empty_not_a_crash(self) -> None:
        b = _Bridge(self)
        b.write("live-peers.json", peers_doc(INST, pad=40000))
        self.assertEqual(b.browse_names(b.client()), [])
        self.assertTrue(b.thread.is_alive())

    def test_wrong_structure_and_bool_port_and_corrupt_primary(self) -> None:
        b = _Bridge(self)
        b.write("live-peers.json", peers_doc(INST))
        self.assertEqual(b.browse_names(b.client()), [INST])
        for bad_json in (b"{}", b"[]", b'{"peers": null}'):
            b.write("live-peers.json", bad_json)
            _peers, err = db.load_live_peers_checked(b.base)
            self.assertIsNotNone(err, bad_json)
            self.assertEqual(b.browse_names(b.client()), [INST])
        # bool port in live-peers.json must fall back to 18883, never port 1
        b.write("live-peers.json", json.dumps({"peers": [primary_doc(port=True)]}))
        peers, err = db.load_live_peers_checked(b.base)
        self.assertIsNone(err)
        self.assertEqual(peers[INST]["port"], 18883)
        # corrupt live-primary.json when live-peers.json is absent sets bad
        (b.base / "local" / "live-peers.json").unlink()
        b.write("live-primary.json", b"{not-json")
        self.assertIsNotNone(db.load_live_peers_checked(b.base)[1])


if __name__ == "__main__":
    unittest.main()
