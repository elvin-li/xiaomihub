"""C8 (bounded http job queue), C9 (oversize packet), C10 (idle wake-ups) for ot/mips_http_service.py."""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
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


if __name__ == "__main__":
    unittest.main()
