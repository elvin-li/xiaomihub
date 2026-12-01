"""C7: authenticated `local/http/get|post|get2|post2` never send the access token off the cloud host."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import mips_http_service as mhs  # noqa: E402

BASE = "https://product.smarthome.iot.mi.com"


class _Harness:
    def __init__(self, td: str) -> None:
        self.calls: list[tuple[str, list[str]]] = []
        self.replies: list[bytes] = []
        base = Path(td)

        def fake(url, is_post, headers, body, _ct, _tt):  # noqa: ANN001
            self.calls.append((url, list(headers)))
            return 200, b'{"code":0}'

        self.svc = mhs.MipsHttpService(
            unix_sock=base / "none.sock",
            rootfs=base / "rootfs",
            data_dir=base / "data",
            https_requester=fake,
        )
        self.svc._access_token = "TOKEN-PLACEHOLDER"
        self.svc._expire_time = mhs._epoch_sec() + 7200
        self.svc._refresh_at = self.svc._expire_time
        self.svc._publish_mips = lambda topic, payload, **kw: self.replies.append(  # type: ignore[assignment]
            payload if isinstance(payload, bytes) else payload.encode()
        ) or True

    def run(self, url: str, *, api_ver: int, is_post: bool = False) -> bytes:
        payload = {"url": url}
        if is_post:
            payload["body"] = {}
        msg = mhs.MipsMessage(1, "local", "local/x/rpcReply", json.dumps(payload).encode())
        self.replies.clear()
        with mock.patch.dict("os.environ", {"XH_OFFLINE": "0"}):
            self.svc._handle_http_rpc(msg, is_generic=False, is_post=is_post, api_ver=api_ver)
        self.svc._executor.shutdown(wait=False)
        self.assertion_replies = list(self.replies)
        return self.replies[-1]


class TokenHostConfinementTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.h = _Harness(self._td.name)
        mhs._log_rl_last.clear()
        self._logs: list[str] = []
        patcher = mock.patch.object(mhs, "log", self._logs.append)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_hostile_urls_are_refused_without_a_request(self) -> None:
        bad = [
            "@attacker.example/x",
            ".attacker.example/x",
            ":8443/x",
            ":443@attacker.example/x",
            "\\@attacker.example/x",
            "@attacker.example:80/x",
            "@[::1]/x",
            "@\u0430ttacker.example/x",
            "\t@attacker.example/x",
        ]
        for api_ver, is_post in ((2, False), (2, True)):
            for rel in bad:
                with self.subTest(rel=rel, post=is_post):
                    self.h.calls.clear()
                    out = self.h.run(rel, api_ver=api_ver, is_post=is_post)
                    self.assertEqual(self.h.calls, [], f"token request went out for {rel!r}")
                    obj = json.loads(out)
                    self.assertEqual(obj["error"]["code"], mhs.ERR_RESOURCE)
                    self.assertEqual(obj["error"]["message"], "curl result code error: ValueError")

    def test_refusal_is_logged_but_rate_limited(self) -> None:
        for _ in range(5):
            self.h.run("@attacker.example/x", api_ver=2)
        self.assertEqual(len(self._logs), 1)
        self.assertIn("cloud host", self._logs[0])

    def test_v1_requests_never_leave_the_cloud_host(self) -> None:
        for rel in ("@attacker.example/x", ":8443/x", "\\@attacker.example/x"):
            with self.subTest(rel=rel):
                self.h.calls.clear()
                self.h.run(rel, api_ver=1)
                for url, _ in self.h.calls:
                    parsed = mhs.urllib.parse.urlsplit(url)
                    self.assertEqual(parsed.hostname, "product.smarthome.iot.mi.com")
                    self.assertIsNone(parsed.username)

    def test_normal_urls_still_carry_the_token(self) -> None:
        for api_ver, rel in ((2, "/hub/topology?a=1"), (2, "/x"), (1, "/hub/topology")):
            with self.subTest(api_ver=api_ver, rel=rel):
                self.h.calls.clear()
                out = self.h.run(rel, api_ver=api_ver)
                self.assertEqual(json.loads(out), {"code": 0})
                self.assertEqual(len(self.h.calls), 1)
                url, headers = self.h.calls[0]
                self.assertTrue(url.startswith(BASE + ("" if api_ver == 2 else mhs.HTTP_URL_PREFIX)))
                self.assertIn("accessToken: TOKEN-PLACEHOLDER", headers)

    def test_other_country_hosts_are_kept(self) -> None:
        self.h.svc._set_country("pv")
        out = self.h.run("/x", api_ver=2)
        self.assertEqual(json.loads(out), {"code": 0})
        self.assertEqual(self.h.calls[0][0], "https://pv-product.smarthome.iot.mi.com/x")


if __name__ == "__main__":
    unittest.main()
