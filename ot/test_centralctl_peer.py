"""Offline tests for ot/centralctl_peer.py. No real container, no cloud."""
from __future__ import annotations

import json
import os
import socket
import stat
import tempfile
import threading
import time
import unittest
from pathlib import Path

from ot import centralctl_peer as peer
from ot.ota import apply as ota_apply

LIVE_FRAME = (
    b'{"method":"update","params":{"package":"/data/ota_package.tar.xz"}}\x00'
)


class _UnixServer(threading.Thread):
    """Accept one client and write NUL frames. Does not require a reply."""

    def __init__(self, path: str, frames: list[bytes], *, hold: float = 0.3):
        super().__init__(daemon=True)
        self.path = path
        self.frames = frames
        self.hold = hold
        self.ready = threading.Event()
        self.accepted = threading.Event()
        self.reply = b""
        self.error: Exception | None = None

    def run(self):
        try:
            if os.path.exists(self.path):
                os.unlink(self.path)
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(self.path)
            srv.listen(1)
            srv.settimeout(5.0)
            self.ready.set()
            conn, _ = srv.accept()
            self.accepted.set()
            try:
                for frame in self.frames:
                    conn.sendall(frame)
                conn.settimeout(self.hold)
                try:
                    self.reply = conn.recv(4096) or b""
                except TimeoutError:
                    self.reply = b""
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
                try:
                    srv.close()
                except OSError:
                    pass
        except Exception as exc:  # pragma: no cover - surfaced in tests
            self.error = exc
            self.ready.set()


class PeerHandleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = Path(self.tmp.name) / "data"
        self.external = self.data / "external"
        self.external.mkdir(parents=True)
        (self.data / "ota_package.tar.xz").write_bytes(b"signed-pkg-bytes")
        (self.data / "p.tar.xz").write_bytes(b"p-pkg-bytes")
        (self.data / "second.tar.xz").write_bytes(b"second-pkg-bytes")
        self._saved = {
            key: os.environ.get(key) for key in ("EXTERNAL_DIR", "CENTRALCTL_SOCK", "XH_DATA_DIR")
        }
        os.environ["EXTERNAL_DIR"] = str(self.external)
        os.environ["XH_DATA_DIR"] = str(self.data)
        os.environ.pop("CENTRALCTL_SOCK", None)

    def tearDown(self):
        peer.close()
        peer._SHUTDOWN.clear()
        for key, val in self._saved.items():
            if val is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = val

    def test_update_writes_package_and_ts_only(self):
        action = peer.handle_message(
            {"method": "update", "params": {"package": "/data/ota_package.tar.xz"}}
        )
        self.assertEqual(action, "update")
        path = self.external / "ota-apply.request"
        body = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(
            set(body),
            {"package", "canonical_path", "size", "sha256", "nonce", "ts", "signer", "hmac"},
        )
        self.assertEqual(body["package"], "/data/ota_package.tar.xz")
        self.assertIsInstance(body["ts"], int)
        self.assertEqual(stat.S_IMODE(path.lstat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.external.lstat().st_mode), 0o700)
        ok, reason = ota_apply.verify_receipt_envelope(body, self.external)
        self.assertTrue(ok, reason)

    def test_update_refuses_missing_package_without_signing(self):
        action = peer.handle_message(
            {"method": "update", "params": {"package": "/data/nonexistent.tar.xz"}}
        )
        self.assertEqual(action, "ignore")
        self.assertFalse((self.external / "ota-apply.request").exists())

    def test_update_without_string_package_is_ignored(self):
        for params in (None, {}, {"package": 1}, {"package": ""}, {"package": None}):
            with self.subTest(params=params):
                msg = {"method": "update"}
                if params is not None:
                    msg["params"] = params
                self.assertEqual(peer.handle_message(msg), "ignore")
        self.assertFalse((self.external / "ota-apply.request").exists())

    def test_restore_and_reconfig_do_not_wipe_data(self):
        canary = self.external / "keep-me"
        canary.write_text("stay\n", encoding="utf-8")
        data = Path(self.tmp.name) / "data"
        data.mkdir(exist_ok=True)
        marker = data / "device.dat"
        marker.write_text("keep\n", encoding="utf-8")
        for method in ("restore", "reconfig"):
            self.assertEqual(peer.handle_message({"method": method}), "ignore")
        self.assertEqual(canary.read_text(encoding="utf-8"), "stay\n")
        self.assertEqual(marker.read_text(encoding="utf-8"), "keep\n")
        self.assertFalse((self.external / "ota-apply.request").exists())

    def test_unknown_and_ui_methods_are_ignored(self):
        for method in ("set_ui", "setUIState", "ping", ""):
            self.assertEqual(peer.handle_message({"method": method}), "ignore")
        self.assertFalse((self.external / "ota-apply.request").exists())


class PeerSocketTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data = Path(self.tmp.name) / "data"
        self.external = self.data / "external"
        self.external.mkdir(parents=True)
        (self.data / "ota_package.tar.xz").write_bytes(b"live-pkg")
        (self.data / "p.tar.xz").write_bytes(b"p-pkg")
        (self.data / "second.tar.xz").write_bytes(b"second-pkg")
        self.sock = str(Path(self.tmp.name) / "centralCtl.sock")
        self._saved = {
            key: os.environ.get(key) for key in ("EXTERNAL_DIR", "CENTRALCTL_SOCK", "XH_DATA_DIR")
        }
        os.environ["EXTERNAL_DIR"] = str(self.external)
        os.environ["XH_DATA_DIR"] = str(self.data)
        os.environ["CENTRALCTL_SOCK"] = self.sock
        peer._SHUTDOWN.clear()

    def tearDown(self):
        peer.close()
        peer._SHUTDOWN.clear()
        for key, val in self._saved.items():
            if val is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = val

    def _serve(self, *, reconnect=0.05):
        stop = threading.Event()
        t = threading.Thread(
            target=peer.serve_forever,
            kwargs={"path": self.sock, "shutdown": stop, "reconnect": reconnect},
            name="centralctl-test",
            daemon=True,
        )
        t.start()
        self.addCleanup(lambda: (stop.set(), peer.close(), t.join(2.0)))
        return stop, t

    def test_live_nul_frame_writes_request_and_sends_no_reply(self):
        srv = _UnixServer(self.sock, [LIVE_FRAME], hold=0.4)
        srv.start()
        self.assertTrue(srv.ready.wait(5.0), srv.error)
        self._serve()
        path = self.external / "ota-apply.request"
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if path.is_file():
                break
            time.sleep(0.02)
        else:
            self.fail(f"request not written; server error={srv.error}")
        body = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(body["package"], "/data/ota_package.tar.xz")
        srv.join(5.0)
        self.assertIsNone(srv.error)
        self.assertEqual(srv.reply, b"")

    def test_message_with_id_is_still_a_notification(self):
        frame = (
            b'{"id":7,"method":"update","params":{"package":"/data/p.tar.xz"}}\x00'
        )
        srv = _UnixServer(self.sock, [frame], hold=0.4)
        srv.start()
        self.assertTrue(srv.ready.wait(5.0), srv.error)
        self._serve()
        path = self.external / "ota-apply.request"
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not path.is_file():
            time.sleep(0.02)
        self.assertTrue(path.is_file())
        srv.join(5.0)
        self.assertEqual(srv.reply, b"")

    def test_close_unblocks_wait_for_missing_socket(self):
        stop, t = self._serve()
        time.sleep(0.05)
        self.assertTrue(t.is_alive())
        peer.close()
        stop.set()
        t.join(2.0)
        self.assertFalse(t.is_alive())

    def test_reconnects_after_drop(self):
        first = _UnixServer(self.sock, [LIVE_FRAME], hold=0.05)
        first.start()
        self.assertTrue(first.ready.wait(5.0), first.error)
        stop, _t = self._serve(reconnect=0.05)
        path = self.external / "ota-apply.request"
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not path.is_file():
            time.sleep(0.02)
        self.assertTrue(path.is_file())
        first.join(5.0)
        path.unlink()
        second_frame = (
            b'{"method":"update","params":{"package":"/data/second.tar.xz"}}\x00'
        )
        second = _UnixServer(self.sock, [second_frame], hold=0.2)
        second.start()
        self.assertTrue(second.ready.wait(5.0), second.error)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if path.is_file():
                body = json.loads(path.read_text(encoding="utf-8"))
                if body.get("package") == "/data/second.tar.xz":
                    break
            time.sleep(0.02)
        else:
            self.fail("did not reconnect for the second frame")
        stop.set()
        peer.close()


if __name__ == "__main__":
    unittest.main()
