"""C12: the bridge's event loop never blocks on one client; a repeated OP_CONNECTION closes its fd."""
from __future__ import annotations

import json
import selectors
import socket
import struct
import sys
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
from test_dnssd_bridge_input import BROWSE_BODY, INST, _Bridge, primary_doc  # noqa: E402


class _Quiet(unittest.TestCase):
    def setUp(self) -> None:
        mock.patch.object(db, "log", lambda _m: None).start()
        self.addCleanup(mock.patch.stopall)
        getattr(db, "_log_rl_last", {}).clear()


class LoopStaysResponsiveTests(_Quiet):
    def _hold_back_last_byte(self, b: _Bridge) -> socket.socket:
        """A shared client that sends a request without its final SCM_RIGHTS byte."""
        cli = b.client()
        payload = b"\x00" + BROWSE_BODY
        hdr = struct.pack(db.HDR_FMT, db.IPC_VERSION, len(payload), 0, db.OP_BROWSE, b"STALL001", 0)
        cli.sendall((hdr + payload)[:-1])
        return cli

    def test_client_holding_back_the_last_byte_does_not_stall_the_others(self) -> None:
        b = _Bridge(self)
        b.write("live-primary.json", json.dumps(primary_doc()))
        self._hold_back_last_byte(b)
        time.sleep(0.2)  # let the bridge read the prefix
        t0 = time.monotonic()
        self.assertEqual(b.browse_names(b.client(), b"BROWSE02"), [INST])
        # browse_names waits 0.4 s for quiet; the old 2 s blocking recv_fds made this >= 2 s.
        self.assertLess(time.monotonic() - t0, 1.5)

    def test_client_that_never_sends_the_last_byte_is_dropped_after_the_stall_limit(self) -> None:
        b = _Bridge(self)
        with mock.patch.object(db, "_STALL_S", 0.3):
            stuck = self._hold_back_last_byte(b)
            stuck.settimeout(3.0)
            self.assertEqual(stuck.recv(16), b"")  # closed by the bridge
        self.assertTrue(b.thread.is_alive(), f"bridge thread ended: {b.errors!r}")

    def test_last_byte_arriving_late_is_still_served(self) -> None:
        b = _Bridge(self)
        b.write("live-primary.json", json.dumps(primary_doc()))
        cli = b.client()
        payload = b"\x00" + BROWSE_BODY
        hdr = struct.pack(db.HDR_FMT, db.IPC_VERSION, len(payload), 0, db.OP_BROWSE, b"LATE0001", 0)
        full = hdr + payload
        sp0, sp1 = socket.socketpair()
        self.addCleanup(sp0.close)
        cli.sendall(full[:-1])
        time.sleep(0.2)
        socket.send_fds(cli, [full[-1:]], [sp1.fileno()])
        sp1.close()
        sp0.settimeout(2.0)
        self.assertEqual(struct.unpack(">i", sp0.recv(4))[0], 0)


class SendQuietTests(_Quiet):
    def _client(self, sndbuf: int = 4096) -> tuple[db.DnssdBridgeServer, db._ClientConn, socket.socket, selectors.BaseSelector]:
        a, peer = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(peer.close)
        a.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, sndbuf)
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, sndbuf)
        a.setblocking(False)
        srv = db.DnssdBridgeServer(uds_path=Path("/nonexistent/x"), data_dir=Path("/nonexistent"))
        sel = selectors.DefaultSelector()
        self.addCleanup(sel.close)
        client = db._ClientConn(sock=a, conn_id=1)
        sel.register(a, selectors.EVENT_READ, data=client)
        srv._sel = sel
        srv._clients[1] = client
        return srv, client, peer, sel

    def test_reply_to_a_client_that_does_not_read_is_queued_not_waited_for(self) -> None:
        srv, client, _peer, _sel = self._client()
        t0 = time.monotonic()
        self.assertTrue(srv._send_quiet(client, b"x" * 100_000))
        self.assertLess(time.monotonic() - t0, 0.5)  # old code: sendall blocked for 2 s, then failed
        self.assertTrue(client.out and client.writing)

    def test_queued_bytes_arrive_complete_and_in_order(self) -> None:
        srv, client, peer, _sel = self._client()
        blob = bytes(range(256)) * 400
        self.assertTrue(srv._send_quiet(client, blob))
        self.assertTrue(srv._send_quiet(client, b"TAIL"))  # queued behind the blob, not sent past it
        got = bytearray()
        peer.settimeout(2.0)
        deadline = time.monotonic() + 5.0
        while len(got) < len(blob) + 4 and time.monotonic() < deadline:
            self.assertTrue(srv._flush_client(client))
            try:
                got.extend(peer.recv(65536))
            except (socket.timeout, BlockingIOError):
                pass
        self.assertEqual(bytes(got), blob + b"TAIL")
        self.assertFalse(client.out)
        self.assertFalse(client.writing)

    def test_non_reader_is_refused_past_the_queue_cap_and_swept_after_the_stall_limit(self) -> None:
        srv, client, _peer, _sel = self._client()
        self.assertFalse(srv._send_quiet(client, b"x" * (db._MAX_OUT + 100_000)))
        self.assertTrue(srv._send_quiet(client, b"x" * 100_000))
        self.assertEqual(srv._stalled_clients(client.out_since + 0.1), [])
        self.assertEqual(srv._stalled_clients(client.out_since + db._STALL_S + 0.1), [client])

    def test_dead_peer_makes_send_quiet_fail(self) -> None:
        srv, client, peer, _sel = self._client()
        peer.close()
        self.assertFalse(srv._send_quiet(client, b"hello"))


class RepeatedConnectionTests(_Quiet):
    def test_second_op_connection_closes_the_fd_it_received(self) -> None:
        b = _Bridge(self)
        cli = b.client()  # first OP_CONNECTION: the client is now shared
        hdr = struct.pack(db.HDR_FMT, db.IPC_VERSION, 1, 0, db.OP_CONNECTION, b"MAINCONN", 0)
        sp0, sp1 = socket.socketpair()
        self.addCleanup(sp0.close)
        cli.sendall(hdr)
        socket.send_fds(cli, [b"\x00"], [sp1.fileno()])
        sp1.close()
        self.assertEqual(cli.recv(4), b"\x00\x00\x00\x00")
        # Once the bridge has closed its copy, our end sees EOF; a leaked fd keeps it silent.
        sp0.settimeout(2.0)
        self.assertEqual(sp0.recv(4), b"")


if __name__ == "__main__":
    unittest.main()
