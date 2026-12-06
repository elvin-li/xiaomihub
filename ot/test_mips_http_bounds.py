"""C8 (bounded http job queue), C9 (oversize packet), C10 (idle wake-ups) for ot/mips_http_service.py."""
from __future__ import annotations

import json
import os
import socket
import struct
import sys
import tempfile
import threading
import selectors
import unittest
import time
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import mips_http_service as mhs  # noqa: E402


class BoundedHttpQueueTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        base = Path(self._td.name)
        self.release = threading.Event()
        self.addCleanup(self.release.set)
        self.started = 0
        self._lk = threading.Lock()
        self.four_running = threading.Event()

        def blocking(url, is_post, headers, body, _ct, _tt):  # noqa: ANN001
            with self._lk:
                self.started += 1
                if self.started >= 4:
                    self.four_running.set()
            self.release.wait(10.0)
            return 200, b"{}"

        self.svc = mhs.MipsHttpService(
            unix_sock=base / "none.sock", rootfs=base / "rootfs", data_dir=base / "data",
            https_requester=blocking,
        )
        self.addCleanup(self.svc._executor.shutdown, wait=False, cancel_futures=True)
        self.replies: list[tuple[int, bytes]] = []
        self.svc._publish_mips = lambda topic, payload, msg_id=None, **kw: (  # type: ignore[assignment]
            self.replies.append((msg_id, payload if isinstance(payload, bytes) else payload.encode())) or True
        )
        patcher = mock.patch.object(mhs, "log", lambda _m: None)
        patcher.start()
        self.addCleanup(patcher.stop)
        mhs._log_rl_last.clear()
        env = mock.patch.dict("os.environ", {"XH_OFFLINE": "0"})
        env.start()
        self.addCleanup(env.stop)

    def _publish(self, mid: int) -> None:
        raw = mhs.pack_mips_message(
            mid, '{"url":"https://cdn.example.invalid/x"}', reply_topic="local/p/rpcReply"
        )
        self.svc._dispatch_publish("local/http/request", raw)

    def test_queue_is_bounded_and_excess_gets_an_immediate_error(self) -> None:
        cap = getattr(mhs, "_MAX_HTTP_JOBS", 32)
        for mid in range(1, 101):
            self._publish(mid)
        self.assertTrue(self.four_running.wait(5.0))
        self.assertLessEqual(self.svc._executor._work_queue.qsize(), cap)
        errs = [m for m, p in self.replies if b'"error"' in p]
        self.assertEqual(len(errs), 100 - cap)
        self.assertEqual(sorted(errs), list(range(cap + 1, 101)))
        body = json.loads([p for m, p in self.replies if m == 100][0])
        self.assertEqual(body["error"]["code"], mhs.ERR_RESOURCE)
        self.assertEqual(body["error"]["message"], "curl result code error: TimeoutError")

    def test_slots_are_returned_when_jobs_finish(self) -> None:
        cap = getattr(mhs, "_MAX_HTTP_JOBS", 32)
        for mid in range(1, cap + 1):
            self._publish(mid)
        self.release.set()
        self.svc._executor.shutdown(wait=True)
        self.assertEqual(self.svc._http_jobs, 0)
        self.assertEqual([p for _m, p in self.replies if b'"error"' in p], [])
        self.assertEqual(len(self.replies), cap)


class _ScriptedBroker:
    """One-connection MQTT peer: handshakes, hands the test its raw socket, collects publishes."""

    def __init__(self) -> None:
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(2)
        self.srv.settimeout(5.0)
        self.port = self.srv.getsockname()[1]
        self.conn: socket.socket | None = None
        self.connected = threading.Event()
        self.topics: list[tuple[str, int]] = []  # (topic, msg_id) of publishes the service sent
        self.pings = 0
        self._buf = bytearray()
        self.lock = threading.Lock()

    def accept_and_handshake(self) -> None:
        conn, _ = self.srv.accept()
        conn.settimeout(5.0)
        self.conn = conn
        got_sub = False
        while not got_sub:
            for first, _body in self._read_frames():
                if (first & 0xF0) == 0x10:
                    conn.sendall(b"\x20\x02\x00\x00")
                elif (first & 0xF0) == 0x80:
                    got_sub = True
        self.connected.set()

    def _read_frames(self):
        assert self.conn is not None
        chunk = self.conn.recv(65536)
        if not chunk:
            raise OSError("closed")
        self._buf.extend(chunk)
        while len(self._buf) >= 2:
            dec = mhs._mqtt_decode_len(self._buf, 1)
            if dec is None:
                break
            rem, hdr_end = dec
            end = hdr_end + rem
            if len(self._buf) < end:
                break
            first = self._buf[0]
            body = bytes(self._buf[hdr_end:end])
            del self._buf[:end]
            if (first & 0xF0) == 0xC0:
                self.pings += 1
            if (first & 0xF0) == 0x30:
                tlen = struct.unpack_from("!H", body, 0)[0]
                m = mhs.unpack_mips_message(body[2 + tlen:])
                self.topics.append((body[2:2 + tlen].decode(), m.msg_id if m else -1))
            yield first, body

    def pump_until(self, topic: str, msg_id: int) -> None:
        assert self.conn is not None
        self.conn.settimeout(2.0)
        try:
            while (topic, msg_id) not in self.topics:
                list(self._read_frames())
        except (TimeoutError, OSError):
            pass

    def close(self) -> None:
        for s in (self.conn, self.srv):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def _ready_query(msg_id: int) -> bytes:
    return mhs._mqtt_publish_pkt(
        "local/http/getServiceReady",
        mhs.pack_mips_message(msg_id, "{}", reply_topic="local/p/rpcReply"),
    )


class OversizePacketTests(unittest.TestCase):
    def test_oversize_packet_is_skipped_not_parsed_as_new_frames(self) -> None:
        limit = mhs._PACKET_LIMIT_BYTES
        total = limit + 1024 * 1024  # remaining length of the oversize packet
        broker = _ScriptedBroker()
        self.addCleanup(broker.close)
        stop = threading.Event()
        self.addCleanup(stop.set)
        seen_oversize = threading.Event()
        real_decode = mhs._mqtt_decode_len

        def watching_decode(buf, start=1):  # noqa: ANN001
            out = real_decode(buf, start)
            if out is not None and out[0] > limit:
                seen_oversize.set()
            return out

        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        base = Path(td.name)
        svc = mhs.MipsHttpService(
            unix_sock=base / "none.sock", tcp_endpoint=("127.0.0.1", broker.port),
            rootfs=base / "rootfs", data_dir=base / "data",
        )
        patches = [
            mock.patch.object(mhs, "log", lambda _m: None),
            mock.patch.object(mhs, "_mqtt_decode_len", watching_decode),
            mock.patch.dict(os.environ, {"XH_OFFLINE": "1"}),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        t = threading.Thread(target=svc.serve_forever, args=(stop,), daemon=True)
        t.start()
        broker.accept_and_handshake()
        # Header of a publish whose remaining length exceeds the limit, then (only after the
        # service has seen that header) its body: valid-looking frames asking for msg id 777.
        header = b"\x30" + mhs._mqtt_encode_len(total)
        broker.conn.sendall(header)
        self.assertTrue(seen_oversize.wait(5.0))
        frame = _ready_query(777)
        body = (frame * (total // len(frame) + 1))[:total]
        broker.conn.sendall(body)
        broker.conn.sendall(_ready_query(888))
        broker.pump_until("local/p/rpcReply", 888)
        replies = [m for tp, m in broker.topics if tp == "local/p/rpcReply"]
        self.assertLessEqual(len(replies), 1, "oversize packet body was parsed as frames")
        self.assertEqual(replies, [888])
        self.assertTrue(t.is_alive())
        stop.set()
        t.join(5.0)
        self.assertFalse(t.is_alive())


class IdleWakeupTests(unittest.TestCase):
    def _start(self, **consts: float):
        broker = _ScriptedBroker()
        self.addCleanup(broker.close)
        stop = threading.Event()
        self.addCleanup(stop.set)
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        base = Path(td.name)
        svc = mhs.MipsHttpService(
            unix_sock=base / "none.sock", tcp_endpoint=("127.0.0.1", broker.port),
            rootfs=base / "rootfs", data_dir=base / "data",
        )
        timeouts: list[float | None] = []

        class _RecordingSelector(selectors.DefaultSelector):
            def select(self, timeout=None):  # noqa: ANN001
                timeouts.append(timeout)
                return super().select(timeout)

        patches = [
            mock.patch.object(mhs, "log", lambda _m: None),
            mock.patch.object(mhs.selectors, "DefaultSelector", _RecordingSelector),
            mock.patch.dict(os.environ, {"XH_OFFLINE": "1"}),
        ] + [mock.patch.object(mhs, k, v, create=True) for k, v in consts.items()]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        t = threading.Thread(target=svc.serve_forever, args=(stop,), daemon=True)
        t.start()
        broker.accept_and_handshake()
        return broker, stop, t, timeouts

    def test_idle_loop_sleeps_until_the_next_timer_and_still_stops_promptly(self) -> None:
        broker, stop, t, timeouts = self._start(_MQTT_PING_S=40.0, _TOKEN_CHECK_S=60.0)
        deadline = time.monotonic() + 5.0
        while not timeouts and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(timeouts)
        self.assertGreater(timeouts[0], 30.0, "idle loop still wakes every second")
        t0 = time.monotonic()
        stop.set()
        t.join(2.0)
        self.assertFalse(t.is_alive(), "stop must not wait for the long select timeout")
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_ping_is_still_sent_on_schedule(self) -> None:
        broker, stop, t, timeouts = self._start(_MQTT_PING_S=0.3, _TOKEN_CHECK_S=60.0)
        assert broker.conn is not None
        broker.conn.settimeout(3.0)
        while broker.pings < 2:
            list(broker._read_frames())
        self.assertGreaterEqual(broker.pings, 2)
        stop.set()
        t.join(2.0)
        self.assertFalse(t.is_alive())


if __name__ == "__main__":
    unittest.main()
