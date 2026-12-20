import contextlib
import errno
import fcntl
import importlib
import importlib.util
import io
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import hubconf
import identity_store
import lanplane
import miio_info

REPO = Path(__file__).resolve().parents[1]
PROD_DID = "100000001"
# Long enough to clear mock_ot._MIN_SECRET_LEN, shaped like a real one.
FAKE_TOKEN = "aabbccddeeff00112233445566778899"

_ENV_KEYS = (
    "IDENTITY_DIR",
    "EXTERNAL_DIR",
    "XIAOMIHUB_LIB",
    "MOCK_OT_HOST",
    "MOCK_OT_PORTS",
    "SIDECAR_LAN_IP",
)


def _load_mock_ot(identity_dir: Path, external_dir: Path):
    os.environ["IDENTITY_DIR"] = str(identity_dir)
    os.environ["EXTERNAL_DIR"] = str(external_dir)
    os.environ["XIAOMIHUB_LIB"] = str(REPO / "lib")
    spec = importlib.util.spec_from_file_location(
        "mock_ot_under_test", REPO / "ot" / "mock_ot.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _fresh_mock_ot(case: unittest.TestCase, dinfo=None, secrets=None, env=None):
    """Private mock_ot over a throwaway identity dir; cleans itself up.

    `env` is applied before the module is executed because LISTEN_HOST and
    PORTS are decided at import time. dinfo/secrets of None leave the file
    absent, which is what a never-provisioned sidecar looks like.
    """
    saved = {key: os.environ.get(key) for key in _ENV_KEYS}

    def _restore():
        for key, val in saved.items():
            if val is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = val

    case.addCleanup(_restore)
    tmp = tempfile.TemporaryDirectory()
    case.addCleanup(tmp.cleanup)
    root = Path(tmp.name)
    ident = root / "identity"
    ident.mkdir()
    if dinfo is not None:
        (ident / "dinfo.json").write_text(json.dumps(dinfo), encoding="utf-8")
    if secrets is not None:
        (ident / "secrets.json").write_text(json.dumps(secrets), encoding="utf-8")
    for key, val in (env or {}).items():
        if val is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = val
    return _load_mock_ot(ident, root / "external"), ident, root / "external"


@contextlib.contextmanager
def _captured_log():
    """mock_ot.log() prints, so stdout is the log stream."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        yield buf


def _ipv6_loopback_works() -> bool:
    """True when ::1 can be bound here; CI images sometimes have no IPv6."""
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
            probe.bind(("::1", 0))
    except OSError:
        return False
    return True


class _BlockImport:
    """sys.meta_path finder that makes one top-level package unimportable."""

    def __init__(self, name: str):
        self.name = name

    def find_spec(self, name, path=None, target=None):
        if name == self.name or name.startswith(self.name + "."):
            raise ImportError(f"blocked: {name}")
        return None


class StubThreadGuard(unittest.TestCase):
    """Base: a `serve_unix` accept thread still running at teardown fails.

    Those threads are named after the socket file, so they are identifiable,
    and they were not being stopped: two cases here closed the returned socket
    in a cleanup and left the thread parked in `accept()` for the rest of the
    process, because a blocking accept() does not notice a closed descriptor
    (see mock_ot.close_unix). The suite ended with `central_proxy.sock` and
    `bridge_service.sock` still in `threading.enumerate()`.

    Measured at teardown rather than trusted, because the fix is a wake-up that
    lands on another thread: `close_unix` returning is not the same as the
    accept having returned, so the difference between "stopped" and "stopped
    eventually, or never" is only visible from out here.

    A window rather than a single look, for that same reason -- the shutdown()
    has to be seen by the parked syscall first. `before` is subtracted so a
    thread some earlier class leaked is not charged to this one; it is the
    class that leaked it that fails.
    """

    #: Long enough for a wake-up to be seen, short enough that a genuine leak
    #: does not stall the suite. The poll backstop in serve_unix is 0.5s, and
    #: shutdown() normally lands in microseconds, so this is ~6x the slow path.
    STUB_JOIN_TIMEOUT = 3.0

    def setUp(self):
        super().setUp()
        self.addCleanup(self._assert_no_stub_threads, self._stub_threads())

    @staticmethod
    def _stub_threads() -> set:
        return {t for t in threading.enumerate() if t.name.endswith(".sock")}

    def _assert_no_stub_threads(self, before: set) -> None:
        deadline = time.monotonic() + self.STUB_JOIN_TIMEOUT
        leaked = self._stub_threads() - before
        while leaked and time.monotonic() < deadline:
            time.sleep(0.02)
            leaked = self._stub_threads() - before
        if leaked:
            raise AssertionError(
                f"this test left {sorted(t.name for t in leaked)} parked in "
                f"accept() -- release a serve_unix stub with "
                f"mock_ot.close_unix(sock, path), not sock.close()"
            )


class MockOtReplyTests(StubThreadGuard):
    def setUp(self):
        self._env = {
            k: os.environ.get(k) for k in ("IDENTITY_DIR", "EXTERNAL_DIR", "XIAOMIHUB_LIB")
        }
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.ident = root / "identity"
        self.ident.mkdir()
        (self.ident / "dinfo.json").write_text(
            json.dumps({"did": "1990000423", "model": "xiaomi.router.rd08", "bound": False}),
            encoding="utf-8",
        )
        (self.ident / "secrets.json").write_text("{}\n", encoding="utf-8")
        self.mod = _load_mock_ot(self.ident, root / "external")

    def tearDown(self):
        for key, val in self._env.items():
            if val is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = val
        self.tmp.cleanup()

    def test_request_dinfo_uses_local_identity(self):
        reply = self.mod.reply_for({"method": "_internal.request_dinfo", "id": 3})
        self.assertEqual(reply["method"], "_internal.response_dinfo")
        self.assertEqual(reply["id"], 3)
        self.assertEqual(reply["params"]["did"], 1990000423)
        self.assertNotEqual(str(reply["params"]["did"]), PROD_DID)

    def test_query_did_returns_store_did_as_unsigned_int(self):
        reply = self.mod.reply_for({"method": "local.query_did", "id": 4})
        self.assertEqual(reply["id"], 4)
        self.assertEqual(reply["method"], "local.did")
        self.assertEqual(reply["params"], 1990000423)
        self.assertNotIn("result", reply)

    def test_query_country_falls_back_to_cn_on_empty_secrets(self):
        with _captured_log() as buf:
            reply = self.mod.reply_for({"method": "local.query_country", "id": 4})
        self.assertEqual(reply["id"], 4)
        self.assertEqual(reply["method"], "local.country")
        self.assertEqual(reply["params"], "cn")
        self.assertNotIn("result", reply)
        self.assertEqual(list(reply.keys()), ["id", "method", "params"])
        self.assertNotIn("unhandled method", buf.getvalue())

    def test_query_country_returns_store_country(self):
        self.mod.STORE.save_public({"country": "sg"})
        with _captured_log() as buf:
            reply = self.mod.reply_for({"method": "local.query_country", "id": 4})
        self.assertEqual(reply["id"], 4)
        self.assertEqual(reply["method"], "local.country")
        self.assertEqual(reply["params"], "sg")
        self.assertNotIn("result", reply)
        self.assertNotIn("sg", buf.getvalue())
        self.assertNotIn("unhandled method", buf.getvalue())

    def test_get_homeroom_info_is_empty_result_without_method(self):
        with _captured_log() as buf:
            reply = self.mod.reply_for(
                {"method": "_sync.get_homeroom_info", "id": 6}
            )
        self.assertEqual(reply["id"], 6)
        self.assertEqual(reply["result"], {})
        self.assertNotIn("method", reply)
        self.assertEqual(list(reply.keys()), ["id", "result"])
        self.assertNotIn("unhandled method", buf.getvalue())

    def test_get_access_token_returns_store_token(self):
        (self.ident / "secrets.json").write_text(
            json.dumps({"token": FAKE_TOKEN}), encoding="utf-8"
        )
        with _captured_log() as buf:
            reply = self.mod.reply_for(
                {"method": "_sync.get_access_token", "params": {}, "id": 8}
            )
        self.assertEqual(reply["id"], 8)
        self.assertNotIn("method", reply)
        self.assertEqual(list(reply.keys()), ["id", "result"])
        result = reply["result"]
        self.assertIsInstance(result, dict)
        self.assertEqual(list(result.keys()), ["accessToken"])
        self.assertTrue(
            result.get("accessToken") == FAKE_TOKEN,
            "accessToken did not match the store token",
        )
        logged = buf.getvalue()
        self.assertNotIn("unhandled method", logged)
        self.assertNotIn(FAKE_TOKEN, logged)
        self.assertNotIn("accessToken", logged)

    def test_get_access_token_missing_token_is_empty_result(self):
        with _captured_log() as buf:
            reply = self.mod.reply_for(
                {"method": "_sync.get_access_token", "id": 8}
            )
        self.assertEqual(reply["id"], 8)
        self.assertEqual(reply["result"], {})
        self.assertNotIn("method", reply)
        self.assertEqual(list(reply.keys()), ["id", "result"])
        self.assertNotIn("unhandled method", buf.getvalue())

    def test_device_get_cert_missing_files_is_jsonrpc_without_method(self):
        with _captured_log() as buf:
            reply = self.mod.reply_for(
                {"method": "_sync.device_get_cert", "id": 7}
            )
        self.assertEqual(reply["id"], 7)
        self.assertEqual(reply["result"], {"code": -1})
        self.assertNotIn("method", reply)
        self.assertEqual(list(reply.keys()), ["id", "result"])
        self.assertNotIn("cert", reply["result"])
        self.assertNotIn("ca", reply["result"])
        self.assertNotIn("unhandled method", buf.getvalue())

    def test_ot_config_keeps_first_token(self):
        first = self.mod.reply_for(
            {"method": "_internal.request_ot_config", "params": {"ntoken": "tok-1"}}
        )
        self.assertEqual(first["params"]["token"], "tok-1")
        second = self.mod.reply_for(
            {"method": "_internal.request_ot_config", "params": {"ntoken": "tok-2"}}
        )
        self.assertEqual(second["params"]["token"], "tok-1")
        updated = self.mod.reply_for(
            {"method": "_internal.update_dtoken", "params": {"ntoken": "tok-3"}}
        )
        self.assertEqual(updated["method"], "_internal.token_updated")
        self.assertEqual(updated["params"], "tok-3")

    def test_local_bind_requires_key(self):
        reply = self.mod.reply_for({"method": "local.bind", "params": {}})
        self.assertEqual(reply["result"], "failed")
        self.mod.STORE.save_public({"miot_key": "factory"})
        reply = self.mod.reply_for({"method": "local.bind", "params": {}})
        self.assertEqual(reply["result"], "ok")
        self.assertTrue(self.mod.STORE.dinfo()["bound"])

    def test_unknown_method_is_acked_not_crashed(self):
        reply = self.mod.reply_for({"method": "totally.unknown", "id": 9})
        self.assertEqual(reply["result"], "ok")
        self.assertEqual(reply["id"], 9)

    def test_ports_env_parsing_skips_garbage(self):
        self.assertTrue(all(isinstance(p, int) for p in self.mod.PORTS))

    def test_parse_ports_filters_dedupes_and_keeps_order(self):
        self.assertEqual(
            self.mod._parse_ports("54323, junk, 70000, 0, 54322, 54323, -1"),
            [54323, 54322],
        )

    def test_parse_ports_empty_spec(self):
        self.assertEqual(self.mod._parse_ports(""), [])
        self.assertEqual(self.mod._parse_ports(" , ,"), [])

    def test_parse_ports_bounds_the_digit_count_not_just_the_alphabet(self):
        """A long run of digits used to raise ValueError out of int().

        isdigit() says the characters are digits and nothing about how many,
        and python refuses to convert a digit string longer than
        sys.int_info.str_digits_check_threshold. `MOCK_OT_PORTS=<5000 nines>`
        therefore raised at import — a container crash-looping on a traceback,
        which is exactly what this parser exists to turn into a logged line.
        """
        self.assertEqual(self.mod._parse_ports("9" * 5000), [])
        # The good entries beside it still parse.
        self.assertEqual(
            self.mod._parse_ports(f"54322,{'9' * 5000},54323"), [54322, 54323]
        )

    def test_parse_ports_refuses_the_spellings_int_folds(self):
        # int() takes "+", PEP 515 underscores and non-ascii decimal digits, so
        # each of these opened a listener on a port nobody wrote.
        self.assertEqual(
            self.mod._parse_ports("+54322, 5_4323, \uff18\uff10"), []
        )

    def test_main_refuses_empty_port_list(self):
        self.mod.PORTS = []
        with self.assertRaises(SystemExit) as ctx:
            self.mod.main()
        self.assertEqual(ctx.exception.code, 1)

    def test_methods_that_do_not_need_the_identity_never_read_it(self):
        # dinfo() takes the cross-process flock and reads both store files.
        # This port needs no credential, so a peer used to decide how often
        # this process took a lock the shim and `xh mesh sync` also wait on.
        reads = []
        real = self.mod.STORE.dinfo

        def counting():
            reads.append(1)
            return real()

        with patch.object(self.mod.STORE, "dinfo", counting):
            for method in ("_internal.hello", "local.info", "_internal.config_tz",
                           "_internal.wifi_start", "_internal.req_wifi_conf_status",
                           "totally.unknown", "_internal.helper_ready",
                           "local.query_country", "_sync.get_homeroom_info",
                           "_sync.get_access_token", "_sync.device_get_cert"):
                self.mod.reply_for({"method": method})
        self.assertEqual(reads, [])

    def test_the_methods_that_do_need_it_read_it_once(self):
        reads = []
        real = self.mod.STORE.dinfo

        def counting():
            reads.append(1)
            return real()

        with patch.object(self.mod.STORE, "dinfo", counting):
            self.mod.reply_for({"method": "local.status"})
        self.assertEqual(len(reads), 1)
        reads.clear()
        with patch.object(self.mod.STORE, "dinfo", counting):
            self.mod.reply_for({"method": "local.query_status", "id": 1})
        self.assertEqual(len(reads), 1)
        reads.clear()
        with patch.object(self.mod.STORE, "dinfo", counting):
            self.mod.reply_for({"method": "local.query_did", "id": 1})
        self.assertEqual(len(reads), 1)
        reads.clear()
        with patch.object(self.mod.STORE, "dinfo", counting):
            self.mod.reply_for({"method": "local.bind", "params": {}})
        self.assertEqual(len(reads), 1)

    def test_a_first_ot_config_still_logs_the_token_as_written(self):
        # The has_token read has to happen before res_ot_config persists the
        # ntoken, or the line always says "kept".
        lines = []
        with patch.object(self.mod, "log", lines.append):
            self.mod.reply_for(
                {"method": "_internal.request_ot_config", "params": {"ntoken": "tok-1"}}
            )
        self.assertIn("ot_config token written", lines)
        lines.clear()
        with patch.object(self.mod, "log", lines.append):
            self.mod.reply_for(
                {"method": "_internal.request_ot_config", "params": {"ntoken": "tok-2"}}
            )
        self.assertIn("ot_config token kept", lines)


class MockOtSocketTests(MockOtReplyTests):
    """Offline TCP / unix-socket behavior on ephemeral ports and tmp paths."""

    def _connect(self, srv):
        host, port = srv.server_address[:2]
        conn = socket.create_connection((host, port), timeout=3)
        self.addCleanup(conn.close)
        return conn, conn.makefile("rwb")

    def _rpc(self, fh, body: dict) -> dict:
        fh.write((json.dumps(body) + "\n").encode())
        fh.flush()
        return json.loads(fh.readline())

    def test_tcp_roundtrip_hello_then_dinfo(self):
        srv = self.mod.serve_tcp(0)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        _, fh = self._connect(srv)
        hello = self._rpc(fh, {"method": "_internal.helper_ready", "id": 1})
        self.assertEqual(hello["method"], "_internal.hello")
        self.assertEqual(hello["id"], 1)
        reply = self._rpc(fh, {"method": "_internal.request_dinfo", "id": 7})
        self.assertEqual(reply["method"], "_internal.response_dinfo")
        self.assertEqual(reply["id"], 7)
        self.assertEqual(reply["params"]["did"], 1990000423)

    def test_multiple_listeners_share_one_store(self):
        srv_a = self.mod.serve_tcp(0)
        srv_b = self.mod.serve_tcp(0)
        for srv in (srv_a, srv_b):
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        _, fh_a = self._connect(srv_a)
        _, fh_b = self._connect(srv_b)
        self._rpc(fh_a, {"method": "_internal.request_ot_config", "params": {"ntoken": "tok-x"}})
        reply = self._rpc(fh_b, {"method": "_internal.request_ot_config", "params": {"ntoken": "tok-y"}})
        self.assertEqual(reply["params"]["token"], "tok-x")

    def test_handler_survives_reply_exception(self):
        original = self.mod.reply_for

        def flaky(req):
            if req.get("method") == "boom.now":
                raise RuntimeError("boom")
            return original(req)

        self.mod.reply_for = flaky
        srv = self.mod.serve_tcp(0)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        _, fh = self._connect(srv)
        err = self._rpc(fh, {"method": "boom.now", "id": 11})
        self.assertEqual(err["result"], "error")
        self.assertEqual(err["id"], 11)
        ok = self._rpc(fh, {"method": "local.info", "id": 12})
        self.assertEqual(ok["result"], "ok")
        self.assertEqual(ok["id"], 12)

    def test_a_reply_is_always_standard_json_a_strict_reader_accepts(self):
        # `id` is echoed straight from the request, and json.loads accepts the
        # three tokens RFC 8259 §6 does not define. So a peer could choose to
        # be answered with `"id":Infinity` -- a reply line the helper's reader
        # has to refuse, out of the process whose replies are its API.
        def refuse(token):
            raise AssertionError(f"reply is not standard JSON: {token}")

        srv = self.mod.serve_tcp(0)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        _, fh = self._connect(srv)
        for line in (b'{"method":"local.info","id":Infinity}',
                     b'{"method":"local.info","id":NaN}',
                     b'{"method":"_internal.request_dinfo","id":-Infinity}',
                     b'{"method":"local.status","id":[Infinity]}'):
            with self.subTest(line=line):
                fh.write(line + b"\n")
                fh.flush()
                reply = json.loads(fh.readline(), parse_constant=refuse)
                self.assertNotIn("id", reply)
        # The connection is still the helper's to keep, and an id json can
        # write is still echoed.
        ok = self._rpc(fh, {"method": "local.info", "id": 12})
        self.assertEqual(ok["id"], 12)

    def test_serve_unix_reclaims_stale_socket(self):
        path = Path(self.tmp.name) / "external" / "central_proxy.sock"
        path.parent.mkdir(parents=True, exist_ok=True)
        dead = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        dead.bind(str(path))
        dead.close()  # file remains, no listener → stale
        stub = self.mod.serve_unix(path)
        self.assertIsNotNone(stub)
        sock, bound_path = stub
        self.addCleanup(self.mod.close_unix, sock, bound_path)
        self.assertEqual(bound_path, path)
        self.assertTrue(self.mod._unix_socket_alive(path))

    def test_serve_unix_keeps_live_socket(self):
        path = Path(self.tmp.name) / "external" / "bridge_service.sock"
        path.parent.mkdir(parents=True, exist_ok=True)
        live = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        live.bind(str(path))
        live.listen(1)
        self.addCleanup(live.close)
        self.assertIsNone(self.mod.serve_unix(path))
        self.assertTrue(path.exists())

    def test_serve_unix_keeps_a_live_socket_whose_backlog_is_full(self):
        """A busy listener is not a dead one, and this decides an unlink.

        Every OSError out of the probe's connect() counted as "nothing is
        listening", and a full AF_UNIX backlog is one of them: it is EAGAIN,
        and it arrives at once rather than after the timeout, because
        settimeout() makes the socket non-blocking and EAGAIN is not the
        EINPROGRESS python waits on. So a live service that was merely busy
        was logged "removing stale", had its socket path unlinked, and went on
        holding an fd for a name nothing could reach -- while a stub bound the
        same path, so the next request landed here instead of on the service
        that was already answering it.

        These paths are on the `external` volume that docker-compose.yml
        shares with miot_central and that persists across restarts, and
        `central_proxy` / `bridge_service` are the vendor pack's own names, so
        the socket being judged can be the real one.
        """
        path = Path(self.tmp.name) / "external" / "central_proxy.sock"
        path.parent.mkdir(parents=True, exist_ok=True)
        live = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        live.bind(str(path))
        live.listen(1)
        self.addCleanup(live.close)
        # Queue connects until one is refused: that is the backlog full, and
        # the next probe is the one that used to be read as death.
        queued = []
        refuse_errno = None
        for _ in range(16):
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client.settimeout(0.3)
            self.addCleanup(client.close)
            try:
                client.connect(str(path))
            except OSError as exc:
                refuse_errno = exc.errno
                break
            queued.append(client)
        self.assertTrue(queued, "nothing could connect to the live listener")
        if refuse_errno == errno.ECONNREFUSED:
            self.skipTest(
                "platform reports ECONNREFUSED for a full AF_UNIX backlog, "
                "indistinguishable from a dead listener"
            )

        self.assertTrue(self.mod._unix_socket_alive(path))
        self.assertIsNone(self.mod.serve_unix(path))
        self.assertTrue(path.exists(), "a live listener's socket was unlinked")
        # And the path still belongs to that listener rather than to something
        # bound over it: drain the backlog and the next connect arrives at
        # `live`. (An inode comparison would not say this -- unlink plus rebind
        # gets the freed inode number back.)
        live.settimeout(2.0)
        live.accept()[0].close()
        queued.pop(0).close()
        fresh = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        fresh.settimeout(2.0)
        self.addCleanup(fresh.close)
        fresh.connect(str(path))
        served, _peer = live.accept()
        self.addCleanup(served.close)

    def test_a_probe_that_cannot_answer_is_not_read_as_death(self):
        # socket.timeout (a slow peer), EACCES (a path bound by somebody with
        # other credentials) and EMFILE out of socket() itself (our own limit,
        # said about somebody else's socket) are all "cannot tell", and the
        # last one did not even reach this function: it escaped serve_unix()
        # and main()'s only `except KeyboardInterrupt` as a traceback.
        path = Path(self.tmp.name) / "external" / "central_proxy.sock"
        path.parent.mkdir(parents=True, exist_ok=True)
        dead = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        dead.bind(str(path))
        dead.close()  # genuinely stale, so only the injected error can decide
        self.assertFalse(self.mod._unix_socket_alive(path))

        for exc in (socket.timeout("timed out"),
                    OSError(errno.EACCES, "Permission denied"),
                    OSError(errno.EPERM, "Operation not permitted"),
                    OSError(errno.EAGAIN, "Resource temporarily unavailable")):
            with self.subTest(error=repr(exc)):
                with patch.object(socket.socket, "connect", side_effect=exc):
                    self.assertTrue(self.mod._unix_socket_alive(path))

        real_socket = socket.socket

        def no_fds(*args, **kwargs):
            raise OSError(errno.EMFILE, "Too many open files")

        with patch.object(socket, "socket", no_fds):
            self.assertTrue(self.mod._unix_socket_alive(path))
        self.assertIs(socket.socket, real_socket)
        # serve_unix keeps the path rather than raising through main().
        with patch.object(socket, "socket", no_fds):
            self.assertIsNone(self.mod.serve_unix(path))
        self.assertTrue(path.exists())

    def test_a_refused_connect_is_still_the_one_reason_to_unlink(self):
        # The narrowing must not cost the case the probe exists for: a socket
        # left behind by a killed previous run answers ECONNREFUSED, and that
        # is still reclaimed.
        path = Path(self.tmp.name) / "external" / "bridge_service.sock"
        path.parent.mkdir(parents=True, exist_ok=True)
        dead = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        dead.bind(str(path))
        dead.listen(1)
        dead.close()
        self.assertFalse(self.mod._unix_socket_alive(path))

        stub = self.mod.serve_unix(path)

        self.assertIsNotNone(stub)
        sock, bound = stub
        self.addCleanup(self.mod.close_unix, sock, bound)
        self.assertEqual(bound, path)
        # The path now has a listener, which the orphan it replaced did not.
        self.assertTrue(self.mod._unix_socket_alive(path))

    def test_serve_unix_leaves_non_socket_file_alone(self):
        path = Path(self.tmp.name) / "external" / "central_proxy.sock"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("not a socket\n", encoding="utf-8")
        self.assertIsNone(self.mod.serve_unix(path))
        self.assertEqual(path.read_text(encoding="utf-8"), "not a socket\n")

    def test_main_shutdown_event_cleans_stub_sockets(self):
        self.mod.PORTS = [0]
        external = Path(self.tmp.name) / "external"
        worker = threading.Thread(target=self.mod.main, daemon=True)
        worker.start()
        stub_paths = [external / name for name in self.mod.STUB_SOCKS]
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not all(p.exists() for p in stub_paths):
            time.sleep(0.02)
        self.assertTrue(all(p.exists() for p in stub_paths), "stub sockets never appeared")
        self.mod._SHUTDOWN.set()
        worker.join(timeout=5)
        self.assertFalse(worker.is_alive(), "main() did not exit on shutdown event")
        for p in stub_paths:
            self.assertFalse(p.exists(), f"{p} not removed on shutdown")


class EmptyIdentityTests(unittest.TestCase):
    """A sidecar started before any identity was ingested must still answer."""

    def setUp(self):
        self.mod, self.ident, _ = _fresh_mock_ot(self)

    def test_identity_dir_starts_with_no_store_files(self):
        self.assertFalse((self.ident / "dinfo.json").exists())
        self.assertFalse((self.ident / "secrets.json").exists())

    def test_response_dinfo_omits_did_and_key(self):
        params = self.mod.reply_for({"method": "_internal.request_dinfo", "id": 1})["params"]
        self.assertNotIn("did", params)
        self.assertNotIn("key", params)
        self.assertNotIn("mac", params)
        self.assertEqual(params["vendor"], "xiaomi")
        self.assertEqual(params["model"], "xiaomi.router.rd08")
        self.assertEqual(params["sc_type"], [1])

    def test_status_reports_retry_not_connected(self):
        reply = self.mod.reply_for({"method": "local.status"})
        self.assertEqual(reply["params"], "cloud_retry")
        queried = self.mod.reply_for({"method": "local.query_status", "id": 2})
        self.assertEqual(queried["method"], "local.status")
        self.assertEqual(queried["params"], "cloud_retry")
        self.assertEqual(queried["id"], 2)

    def test_query_did_is_zero_without_store_did(self):
        reply = self.mod.reply_for({"method": "local.query_did", "id": 3})
        self.assertEqual(reply["method"], "local.did")
        self.assertEqual(reply["params"], 0)
        self.assertEqual(reply["id"], 3)
        self.assertNotIn("result", reply)

    def test_query_country_is_cn_without_store_country(self):
        reply = self.mod.reply_for({"method": "local.query_country", "id": 3})
        self.assertEqual(reply["method"], "local.country")
        self.assertEqual(reply["params"], "cn")
        self.assertEqual(reply["id"], 3)
        self.assertNotIn("result", reply)

    def test_get_access_token_is_empty_without_store_token(self):
        with _captured_log() as buf:
            reply = self.mod.reply_for(
                {"method": "_sync.get_access_token", "id": 3}
            )
        self.assertEqual(reply["id"], 3)
        self.assertEqual(reply["result"], {})
        self.assertNotIn("method", reply)
        self.assertNotIn("unhandled method", buf.getvalue())

    def test_device_get_cert_is_code_minus_1_without_files(self):
        with _captured_log() as buf:
            reply = self.mod.reply_for(
                {"method": "_sync.device_get_cert", "id": 3}
            )
        self.assertEqual(reply["id"], 3)
        self.assertEqual(reply["result"], {"code": -1})
        self.assertNotIn("method", reply)
        self.assertNotIn("cert", reply["result"])
        self.assertNotIn("ca", reply["result"])
        self.assertNotIn("unhandled method", buf.getvalue())

    def test_ot_config_without_token_returns_empty_params(self):
        reply = self.mod.reply_for({"method": "_internal.request_ot_config", "params": {}})
        self.assertEqual(reply["method"], "_internal.res_ot_config")
        self.assertEqual(reply["params"], {})

    def test_token_updated_with_no_token_is_empty_not_none(self):
        reply = self.mod.reply_for({"method": "_internal.update_dtoken", "params": {}})
        self.assertEqual(reply["params"], "")

    def test_internal_info_has_no_bind_key_and_blank_partner(self):
        saved = os.environ.pop("SIDECAR_LAN_IP", None)
        try:
            params = self.mod.reply_for({"method": "_internal.info"})["params"]
        finally:
            if saved is None:
                os.environ.pop("SIDECAR_LAN_IP", None)
            else:
                os.environ["SIDECAR_LAN_IP"] = saved
        self.assertNotIn("bind_key", params)
        self.assertEqual(params["partner_id"], "")
        self.assertNotEqual(params["netif"]["localIp"], "192.168.139.2")
        self.assertEqual(params["netif"]["localIp"], miio_info.advertise_ip())

    def test_bind_refused_without_did_or_key(self):
        reply = self.mod.reply_for({"method": "local.bind", "params": {"token": FAKE_TOKEN}})
        self.assertEqual(reply["result"], "failed")
        self.assertFalse(self.mod.STORE.dinfo()["bound"])

    def test_every_known_method_answers_on_an_empty_store(self):
        methods = (
            "_internal.hello",
            "local.info",
            "local.status",
            "local.query_status",
            "local.query_did",
            "local.query_country",
            "_sync.get_homeroom_info",
            "_sync.get_access_token",
            "_sync.device_get_cert",
            "_internal.request_dinfo",
            "_internal.response_dinfo",
            "_internal.request_ot_config",
            "_internal.update_dtoken",
            "_internal.req_wifi_conf_status",
            "_internal.info",
            "_internal.config_tz",
            "_internal.wifi_start",
            "_internal.wifi_reconnect",
            "_internal.wifi_reload",
            "local.bind",
            "_internal.helper_ready",
        )
        with _captured_log():
            for method in methods:
                with self.subTest(method=method):
                    reply = self.mod.reply_for({"method": method, "id": 1})
                    self.assertIsInstance(reply, dict)
                    self.assertEqual(reply["id"], 1)
                    json.dumps(reply)

    def test_main_refuses_an_uncreatable_identity_dir(self):
        blocker = self.ident / "not-a-dir"
        blocker.write_text("file\n", encoding="utf-8")
        self.mod.IDENTITY = blocker / "current"
        self.mod.PORTS = [0]
        with _captured_log() as buf:
            with self.assertRaises(SystemExit) as ctx:
                self.mod.main()
        self.assertEqual(ctx.exception.code, 1)
        self.assertIn("cannot create", buf.getvalue())


class ProvisionedIdentityTests(unittest.TestCase):
    """The mirror of EmptyIdentityTests: what a *full* store puts on the wire.

    Every field the handshake carries was pinned from the absent side only.
    EmptyIdentityTests asserts response_dinfo omits did/key/mac, that
    res_ot_config's params are empty and that _internal.info has no bind_key --
    and nothing asserted any of them appear when the store does hold them. Three
    branches were reachable by no test at all: identity_store.res_ot_config()'s
    `params["country"]`, mock_ot's `params["bind_key"]`, and the `_internal.` /
    `local.` prefix arm of reply_for(), which is what keeps a namespaced method
    this mock has not implemented from being logged as unhandled.

    That is the half of the contract that matters to the helper. An omitted
    field is not an error it reports: 202's miio_client_helper_nomqtt.sh reads
    what it was sent and carries on with a default, so a reply that quietly
    stopped carrying `country` or `bind_key` looks exactly like a working
    handshake from here. The empty-store assertions cannot catch that -- a
    field that is never emitted passes all of them.

    Values are distinct per field so a reply cannot satisfy an assertion with
    some other field's value, and long enough to clear _MIN_SECRET_LEN, since
    these are the names log() redacts.
    """

    DID = "1990000423"
    MAC = "aa:bb:cc:dd:ee:ff"
    MODEL = "xiaomi.router.rd08"
    VENDOR = "xiaomi"
    SECRETS = {
        "token": "token-aaaaaaaaaaaaaaaaaaaa",
        "miot_key": "miotkey-bbbbbbbbbbbbbbbb",
        "bind_key": "bindkey-cccccccccccccccc",
        "partner_id": "partnerid-dddddddddddddd",
        "country": "CN",
    }

    # Where each secret the store keeps appears in the handshake:
    # secrets.json name -> (request method, key in the reply's params).
    ON_THE_WIRE = {
        "token": ("_internal.request_ot_config", "token"),
        "country": ("_internal.request_ot_config", "country"),
        "miot_key": ("_internal.request_dinfo", "key"),
        "bind_key": ("_internal.info", "bind_key"),
        "partner_id": ("_internal.info", "partner_id"),
    }

    def setUp(self):
        self.mod, self.ident, _ = _fresh_mock_ot(
            self,
            dinfo={"did": self.DID, "mac": self.MAC, "model": self.MODEL,
                   "vendor": self.VENDOR, "bound": False},
            secrets=dict(self.SECRETS),
        )

    def _params(self, method: str) -> dict:
        with _captured_log():
            reply = self.mod.reply_for({"method": method, "id": 1})
        return reply["params"]

    def test_response_dinfo_carries_did_key_and_mac(self):
        # The mirror of test_response_dinfo_omits_did_and_key.
        params = self._params("_internal.request_dinfo")
        self.assertEqual(params["did"], int(self.DID))
        self.assertEqual(params["key"], self.SECRETS["miot_key"])
        self.assertEqual(params["mac"], self.MAC)
        self.assertEqual(params["model"], self.MODEL)
        self.assertEqual(params["vendor"], self.VENDOR)
        self.assertEqual(params["sc_type"], [1])

    def test_ot_config_carries_the_token_and_the_country(self):
        # The mirror of test_ot_config_without_token_returns_empty_params, and
        # the only test that reaches identity_store.res_ot_config()'s country
        # arm. ingest-identity.sh scrapes `uci get miio_ot.ot.country` off the
        # router specifically so this reply can carry it.
        params = self._params("_internal.request_ot_config")
        self.assertEqual(params["token"], self.SECRETS["token"])
        self.assertEqual(params["country"], self.SECRETS["country"])

    def test_internal_info_carries_the_bind_key_and_the_partner_id(self):
        # The mirror of test_internal_info_has_no_bind_key_and_blank_partner.
        params = self._params("_internal.info")
        self.assertEqual(params["bind_key"], self.SECRETS["bind_key"])
        self.assertEqual(params["partner_id"], self.SECRETS["partner_id"])

    def test_every_secret_the_store_keeps_has_a_place_in_the_handshake(self):
        """ON_THE_WIRE has to track identity_store.SECRET_KEYS.

        The same drift LogRedactionTests guards from the other side. There it is
        "a new secret would be printed"; here it is "a new secret would be
        stored, ingested and never sent", which is the quieter failure of the
        two -- nothing raises, and the helper falls back to a default.
        """
        stored = set(identity_store.SECRET_KEYS)
        self.assertEqual(
            stored - set(self.ON_THE_WIRE),
            set(),
            "identity_store.SECRET_KEYS grew a name no reply carries; either "
            "put it in a reply or record here that the helper does not get it",
        )
        self.assertEqual(
            set(self.ON_THE_WIRE) - stored,
            set(),
            "ON_THE_WIRE names a secret the store no longer keeps",
        )
        # Every name in SECRETS above is one of them, so no field is pinned by
        # a value the store was never given.
        self.assertEqual(set(self.SECRETS), stored)

    def test_each_secret_reaches_the_reply_the_table_names(self):
        # The table agreeing is not the table working: this asserts the value,
        # under a distinct spelling per field, in the reply it is mapped to.
        for name, (method, key) in sorted(self.ON_THE_WIRE.items()):
            with self.subTest(secret=name, method=method):
                params = self._params(method)
                self.assertIn(key, params)
                self.assertEqual(params[key], self.SECRETS[name])

    def test_status_reports_connected_once_bound(self):
        # The mirror of test_status_reports_retry_not_connected.
        self.assertEqual(self._params("local.status"), "cloud_retry")
        with _captured_log():
            reply = self.mod.reply_for({"method": "local.bind", "params": {}})
        self.assertEqual(reply["result"], "ok")
        self.assertTrue(self.mod.STORE.dinfo()["bound"])
        self.assertEqual(self._params("local.status"), "cloud_connected")

    def test_a_namespaced_method_is_acked_without_being_called_unhandled(self):
        # reply_for's prefix arm, which no test reached. It is the difference
        # between "this mock has not implemented a method of the protocol" and
        # "this is not the protocol": the first must not add a line to a log an
        # operator reads with `docker logs`, once per request, forever.
        for method in ("_internal.something_this_mock_lacks",
                       "local.something_this_mock_lacks"):
            with self.subTest(method=method):
                with _captured_log() as buf:
                    reply = self.mod.reply_for({"method": method, "id": 4})
                self.assertEqual(reply, {"method": method, "result": "ok",
                                         "id": 4})
                self.assertEqual(buf.getvalue(), "")

    def test_a_method_outside_both_namespaces_is_still_logged(self):
        # The control for the arm above: the catch-all past it does log, so the
        # silence there is the prefix arm and not a broken _captured_log.
        for method in ("totally.unknown", "no_dot_at_all"):
            with self.subTest(method=method):
                with _captured_log() as buf:
                    reply = self.mod.reply_for({"method": method, "id": 4})
                self.assertEqual(reply["result"], "ok")
                self.assertIn("unhandled method", buf.getvalue())

    def test_a_reply_carries_no_secret_beyond_the_ones_mapped_to_it(self):
        # The other half of the table: each reply carries the secrets ON_THE_WIRE
        # names for it and none of the rest. Without this the table only says
        # where a value may appear, not where it may not, and the reply that
        # needs `bind_key` would satisfy it while also handing over the token.
        for method in sorted({m for m, _ in self.ON_THE_WIRE.values()}):
            mine = {name for name, (m, _) in self.ON_THE_WIRE.items()
                    if m == method}
            others = set(self.ON_THE_WIRE) - mine
            self.assertTrue(others, "a method mapped to every secret proves "
                                    "nothing; the table has collapsed")
            with self.subTest(method=method, withheld=sorted(others)):
                blob = json.dumps(self._params(method))
                for name in sorted(others):
                    self.assertNotIn(self.SECRETS[name], blob)
                for name in sorted(mine):
                    self.assertIn(self.SECRETS[name], blob)

    def test_the_whole_handshake_is_json_and_carries_the_id(self):
        # The provisioned mirror of test_every_known_method_answers_on_an_empty
        # _store: the same fifteen methods, against a store that holds
        # everything, so a field that only appears when populated is encodable.
        methods = (
            "_internal.hello", "local.info", "local.status",
            "_internal.request_dinfo", "_internal.response_dinfo",
            "_internal.request_ot_config", "_internal.update_dtoken",
            "_internal.req_wifi_conf_status", "_internal.info",
            "_internal.config_tz", "_internal.wifi_start",
            "_internal.wifi_reconnect", "_internal.wifi_reload",
            "local.bind", "_internal.helper_ready",
        )
        with _captured_log():
            for method in methods:
                with self.subTest(method=method):
                    reply = self.mod.reply_for({"method": method, "id": 11})
                    self.assertIsInstance(reply, dict)
                    self.assertEqual(reply["id"], 11)
                    # allow_nan=False is what the handler encodes with.
                    json.dumps(reply, allow_nan=False)


class MalformedRequestTests(unittest.TestCase):
    """A hostile or broken peer must not take the responder down."""

    def setUp(self):
        self.mod, self.ident, _ = _fresh_mock_ot(
            self, dinfo={"did": "1990000423", "bound": False}, secrets={}
        )

    def test_non_string_method_is_acked_not_crashed(self):
        for method in ({"a": 1}, ["local.info"], 42, 3.5, None, True, b"local.info"):
            with self.subTest(method=method):
                with _captured_log():
                    reply = self.mod.reply_for({"method": method, "id": 5})
                self.assertEqual(reply["method"], "unknown")
                self.assertEqual(reply["result"], "ok")
                self.assertEqual(reply["id"], 5)

    def test_non_dict_request_returns_none(self):
        for req in (None, [], "local.info", 7):
            with self.subTest(req=req):
                self.assertIsNone(self.mod.reply_for(req))

    def test_non_dict_params_are_ignored(self):
        for params in ("ntoken", ["ntoken"], 7, None):
            with self.subTest(params=params):
                reply = self.mod.reply_for(
                    {"method": "_internal.request_ot_config", "params": params}
                )
                self.assertEqual(reply["params"], {})
        self.assertFalse(self.mod.STORE.dinfo()["has_token"])

    def test_non_string_ntoken_is_not_stored(self):
        for ntoken in ([FAKE_TOKEN], {"t": FAKE_TOKEN}, 12345, True, None):
            with self.subTest(ntoken=ntoken):
                reply = self.mod.reply_for(
                    {"method": "_internal.request_ot_config", "params": {"ntoken": ntoken}}
                )
                self.assertEqual(reply["params"], {})
        self.assertFalse(self.mod.STORE.dinfo()["has_token"])

    def test_non_string_bind_token_is_ignored(self):
        with _captured_log():
            reply = self.mod.reply_for({"method": "local.bind", "params": {"token": [1, 2]}})
        self.assertEqual(reply["result"], "failed")

    def test_falsy_id_is_still_echoed(self):
        for req_id in (0, "", False):
            with self.subTest(req_id=req_id):
                reply = self.mod.reply_for({"method": "local.info", "id": req_id})
                self.assertEqual(reply["id"], req_id)

    def test_missing_id_is_not_invented(self):
        self.assertNotIn("id", self.mod.reply_for({"method": "local.info"}))

    def test_overlong_method_is_answered_and_logged_bounded(self):
        method = "x" * 10000
        with _captured_log() as buf:
            reply = self.mod.reply_for({"method": method, "id": 2})
        self.assertEqual(reply["result"], "ok")
        self.assertEqual(reply["method"], method)
        self.assertLess(len(buf.getvalue()), 200)

    def test_uci_hostile_ntoken_is_refused_without_raising(self):
        for ntoken in ("tok'en injected", "tok\nen", "tok en", "'" * 8, "a" * 4096):
            with self.subTest(ntoken=ntoken):
                reply = self.mod.reply_for(
                    {"method": "_internal.request_ot_config", "params": {"ntoken": ntoken}}
                )
                self.assertEqual(reply["params"], {})
        self.assertFalse(self.mod.STORE.dinfo()["has_token"])
        self.assertFalse((self.ident / "uci-miio_ot").exists())


class LogRedactionTests(unittest.TestCase):
    """Log lines carry no secret and cannot be forged by request data."""

    def setUp(self):
        self.mod, self.ident, _ = _fresh_mock_ot(
            self,
            dinfo={"did": "1990000423"},
            secrets={
                "token": FAKE_TOKEN,
                "miot_key": "0123456789abcdef",
                "bind_key": "bindkeybindkey12",
                "partner_id": "partner-secret-id",
                "country": "cn",
            },
        )

    def test_store_secrets_are_replaced_in_log_lines(self):
        for secret in (FAKE_TOKEN, "0123456789abcdef", "bindkeybindkey12", "partner-secret-id"):
            with self.subTest(secret=secret):
                with _captured_log() as buf:
                    self.mod.log(f"value is {secret} here")
                out = buf.getvalue()
                self.assertNotIn(secret, out)
                self.assertIn("<redacted>", out)

    # `country` is the one field identity_store keeps in secrets.json that this
    # module deliberately does not scrub, and _SECRET_KEYS says why: it is not a
    # secret, and at two characters ("cn") it would match inside half the log
    # lines. Named here so the exception is the only one, rather than the first
    # of an unknown number.
    NOT_SCRUBBED = frozenset({"country"})

    def test_the_redaction_list_covers_every_secret_the_store_writes(self):
        """_SECRET_KEYS has to track identity_store.SECRET_KEYS, or drift is a leak.

        _store_secrets() builds the redaction value list by reading exactly
        these names out of secrets.json, and identity_store.SECRET_KEYS is the
        list of what that file holds. The two agree today and nothing made them:
        a secret added to the store would go on being written, and log() would
        go on printing it, with every redaction test here still passing —
        they all name their secrets by hand.

        The sink is reachable. The `reply error for ...` line in the request
        handler formats `str(exc)` from reply_for(), which is the code that
        touches the store, and _redact() is what stands between that text and
        stdout — which scripts/status.sh reads back with `docker logs`.
        """
        import identity_store

        stored = set(identity_store.SECRET_KEYS)
        scrubbed = set(self.mod._SECRET_KEYS)
        self.assertEqual(
            stored - scrubbed,
            set(self.NOT_SCRUBBED),
            "identity_store.SECRET_KEYS grew a name mock_ot._SECRET_KEYS does "
            "not scrub; add it there or add it to NOT_SCRUBBED with a reason",
        )
        self.assertEqual(
            scrubbed - stored,
            set(),
            "mock_ot._SECRET_KEYS names a field identity_store no longer "
            "stores; the redaction list is describing a file that changed",
        )
        self.assertFalse(scrubbed & set(self.NOT_SCRUBBED))

    def test_every_scrubbed_name_is_scrubbed_from_a_real_store(self):
        # The list agreeing is not the same as the list working: this plants a
        # distinct long value under each name the store writes and asserts the
        # log line comes back without it. The `country` exception is asserted
        # from the other side — it survives, and the surrounding text with it.
        import identity_store

        values = {
            name: f"secretvalue-{name}-0123456789"
            for name in identity_store.SECRET_KEYS
        }
        mod, _ident, _ = _fresh_mock_ot(self, dinfo={"did": "1990000423"},
                                        secrets=values)
        for name, value in values.items():
            with self.subTest(name=name):
                with _captured_log() as buf:
                    mod.log(f"carrying {value} in a line")
                out = buf.getvalue()
                if name in self.NOT_SCRUBBED:
                    self.assertIn(value, out)
                else:
                    self.assertNotIn(value, out)
                    self.assertIn("<redacted>", out)

    def test_exception_text_carrying_a_secret_is_scrubbed(self):
        with _captured_log() as buf:
            self.mod.log(f"reply error: ValueError: bad token {FAKE_TOKEN}")
        self.assertNotIn(FAKE_TOKEN, buf.getvalue())

    def test_a_token_written_at_runtime_is_redacted_afterwards(self):
        mod, _ident, _ = _fresh_mock_ot(self, dinfo={"did": "1990000423"}, secrets={})
        fresh = "ffeeddccbbaa99887766554433221100"
        mod.reply_for({"method": "_internal.update_dtoken", "params": {"ntoken": fresh}})
        with _captured_log() as buf:
            mod.log(f"echoing {fresh}")
        self.assertNotIn(fresh, buf.getvalue())
        self.assertIn("<redacted>", buf.getvalue())

    def _rewrite_secrets(self, payload: dict, *, keep_stat: bool) -> None:
        """Rewrite secrets.json, optionally leaving stat() saying the same.

        `keep_stat` reproduces what a coarse filesystem clock does by itself:
        the rotation is a same-length document, so st_size never moved, and the
        timestamp is restored to what it was because a millisecond-granular
        mtime frequently does not move either.
        """
        path = self.ident / "secrets.json"
        before = path.stat()
        text = json.dumps(payload)
        path.write_text(text, encoding="utf-8")
        after = path.stat()
        if keep_stat:
            self.assertEqual(after.st_size, before.st_size,
                             "the test's rewrite was not the same length")
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
            self.assertEqual(path.stat().st_mtime_ns, before.st_mtime_ns)

    def test_a_rotated_token_is_redacted_even_when_stat_did_not_move(self):
        # The cache used to key on (path, st_mtime_ns, st_size). A token
        # rotation is a same-length rewrite -- `_internal.update_dtoken`
        # replaces 32 characters with 32 characters -- and a filesystem
        # timestamp is only as granular as the kernel's coarse clock, so
        # neither field of that key moved and redaction went on scrubbing the
        # *previous* token while printing the live one.
        secrets = {"token": FAKE_TOKEN, "miot_key": "0123456789abcdef",
                   "bind_key": "bindkeybindkey12",
                   "partner_id": "partner-secret-id", "country": "cn"}
        with _captured_log() as buf:
            self.mod.log(f"priming the cache with {FAKE_TOKEN}")
        self.assertNotIn(FAKE_TOKEN, buf.getvalue())
        rotated = "99887766554433221100ffeeddccbbaa"
        self.assertEqual(len(rotated), len(FAKE_TOKEN))
        self._rewrite_secrets({**secrets, "token": rotated}, keep_stat=True)
        with _captured_log() as buf:
            self.mod.log(f"echoing {rotated}")
        out = buf.getvalue()
        self.assertNotIn(rotated, out)
        self.assertIn("<redacted>", out)

    def test_a_request_line_quoting_the_live_token_is_scrubbed(self):
        # The reachable path: `bad json ...` quotes the front of a request
        # line, and an update_dtoken line carries the ntoken. With the cache
        # keyed on stat() this line printed the live token in the clear, and
        # scripts/status.sh reads these lines back with `docker logs`.
        stale = "0011223344556677889900aabbccddee"
        self._rewrite_secrets({"token": stale}, keep_stat=False)
        with _captured_log():
            self.mod.log("priming the cache")
        self._rewrite_secrets({"token": FAKE_TOKEN}, keep_stat=True)
        with _captured_log() as buf:
            srv = self.mod.serve_tcp(0)
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            conn = socket.create_connection(srv.server_address[:2], timeout=3)
            self.addCleanup(conn.close)
            fh = conn.makefile("rwb")
            # Truncated on purpose: this is the bad-json path, and the token
            # is inside the first bytes of the line it quotes.
            fh.write(b'{"ntoken":"' + FAKE_TOKEN.encode() + b'"\n')
            fh.write(b'{"method":"local.info","id":9}\n')
            fh.flush()
            self.assertEqual(json.loads(fh.readline())["id"], 9)
        out = buf.getvalue()
        self.assertIn("bad json", out)
        self.assertNotIn(FAKE_TOKEN, out)
        self.assertIn("<redacted>", out)

    def test_removing_the_store_file_forgets_the_cached_values(self):
        with _captured_log():
            self.mod.log(f"priming the cache with {FAKE_TOKEN}")
        (self.ident / "secrets.json").unlink()
        self.assertEqual(self.mod._store_secrets(), ())

    def test_a_secrets_file_that_is_not_a_regular_file_is_no_secret_at_all(self):
        # O_NONBLOCK: a FIFO at the fixed leaf name must not park a log line,
        # and O_NOFOLLOW is why a symlink over it reads as nothing rather than
        # as whatever it points at. Same flags identity_store opens it with.
        path = self.ident / "secrets.json"
        path.unlink()
        os.mkfifo(path)
        self.addCleanup(path.unlink)
        start = time.monotonic()
        self.assertEqual(self.mod._store_secrets(), ())
        self.assertLess(time.monotonic() - start, 1.0, "the read blocked")

    def test_an_unopenable_secrets_path_still_leaves_a_readable_log(self):
        """_redact() fails closed, so a raise here blanks the log permanently.

        A NUL byte in the path is a ValueError out of os.open() and a lone
        surrogate is a UnicodeEncodeError -- neither an OSError, which was the
        only arm _secret_file_bytes() carried. The consequence is not an
        unredacted line but the opposite: _redact() replaces the whole line with
        <redacted> on any exception, and the path does not change between calls,
        so every line for the life of the process came out blank. scripts/
        status.sh reads these lines back with `docker logs`.
        """
        for label, path in (("NUL byte", Path("secrets\x00.json")),
                            ("lone surrogate", Path("secrets\ud800.json")),
                            ("empty", Path("")),
                            ("a directory", self.ident)):
            with self.subTest(path=label):
                self.assertIsNone(self.mod._secret_file_bytes(path))

    def test_a_store_whose_secrets_path_cannot_be_opened_still_logs(self):
        class _Unopenable:
            secrets_path = Path("secrets\x00.json")

        with patch.object(self.mod, "STORE", _Unopenable()):
            self.assertEqual(self.mod._store_secrets(), ())
            with _captured_log() as buf:
                self.mod.log("a diagnostic worth keeping")
        out = buf.getvalue()
        self.assertIn("a diagnostic worth keeping", out,
                      "the whole log line was swallowed by the fail-closed path")
        self.assertNotIn("<redacted>", out)

    def test_ot_config_log_states_the_outcome_without_the_token(self):
        with _captured_log() as buf:
            self.mod.reply_for(
                {"method": "_internal.request_ot_config", "params": {"ntoken": FAKE_TOKEN}}
            )
            self.mod.reply_for(
                {"method": "_internal.update_dtoken", "params": {"ntoken": FAKE_TOKEN}}
            )
        out = buf.getvalue()
        self.assertNotIn(FAKE_TOKEN, out)
        self.assertIn("ot_config token", out)
        self.assertIn("token updated", out)

    def test_short_values_are_left_alone(self):
        # _MIN_SECRET_LEN keeps redaction from mangling unrelated text: a
        # two-character value would match inside half the log lines, and a
        # real token or key is far longer than the threshold anyway.
        mod, _ident, _ = _fresh_mock_ot(self, dinfo={}, secrets={"token": "ab"})
        with _captured_log() as buf:
            mod.log("stable behaviour")
        out = buf.getvalue()
        self.assertIn("stable behaviour", out)
        self.assertNotIn("<redacted>", out)

    def test_logging_neither_blocks_nor_leaks_while_a_writer_holds_the_lock(self):
        # Redaction reads secrets.json directly, so a log line must not queue
        # behind another process' write cycle (which would cost the store lock
        # timeout per line) and must still scrub.
        path = self.ident / identity_store.LOCK_FILE
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            start = time.monotonic()
            with _captured_log() as buf:
                self.mod.log(f"holding {FAKE_TOKEN}")
            elapsed = time.monotonic() - start
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        self.assertLess(elapsed, 1.0, "log() waited on the identity store lock")
        self.assertNotIn(FAKE_TOKEN, buf.getvalue())
        self.assertIn("<redacted>", buf.getvalue())

    def test_redaction_failure_fails_closed(self):
        with patch.object(self.mod, "_store_secrets", side_effect=RuntimeError("boom")):
            with _captured_log() as buf:
                self.mod.log(f"would leak {FAKE_TOKEN}")
        out = buf.getvalue()
        self.assertNotIn(FAKE_TOKEN, out)
        self.assertIn("<redacted>", out)

    def test_method_newline_cannot_forge_a_second_log_line(self):
        with _captured_log() as buf:
            self.mod.reply_for({"method": "evil\n[ot_host] forged shutdown"})
        out = buf.getvalue()
        self.assertEqual(len(out.strip().splitlines()), 1)
        self.assertNotIn("\n[ot_host] forged", out)
        self.assertIn("unhandled method", out)

    def test_every_character_that_ends_a_line_is_flattened(self):
        # \x00-\x1f\x7f was not the whole set. python — and most of what reads
        # a container log — ends a line at \x85, \u2028 and \u2029 as well, and
        # `rx <method>` puts the method name in a line without repr() around
        # it. The rest of C1 goes with them.
        safe = self.mod._safe
        for sep in ("\n", "\r", "\v", "\f", "\x1c", "\x1d", "\x1e",
                    "\x85", "\u2028", "\u2029", "\x80", "\x9f"):
            with self.subTest(sep=repr(sep)):
                out = safe(f"local.info{sep}[ot_host] forged shutdown")
                self.assertNotIn(sep, out)
                self.assertEqual(len(out.splitlines()), 1, repr(out))

    def test_a_line_break_in_a_method_name_forges_no_log_line(self):
        # Through the handler, not only the helper: an unhandled method is
        # logged verbatim apart from _safe().
        for sep in ("\x85", "\u2028", "\u2029"):
            with self.subTest(sep=repr(sep)):
                with _captured_log() as buf:
                    self.mod.reply_for(
                        {"method": f"evil{sep}[ot_host] forged shutdown"}
                    )
                out = buf.getvalue()
                self.assertEqual(len(out.strip().splitlines()), 1, repr(out))
                self.assertNotIn(f"{sep}[ot_host] forged", out)
                self.assertIn("unhandled method", out)

    def test_ordinary_text_still_survives_safe(self):
        # The widened class must not eat legitimate values: the sidecar logs
        # a model out of the store and Chinese status text.
        safe = self.mod._safe
        self.assertEqual(safe("_internal.request_dinfo"), "_internal.request_dinfo")
        self.assertEqual(safe("xiaomi.router.rd08"), "xiaomi.router.rd08")
        self.assertEqual(safe("小米路由"), "小米路由")

    def test_control_characters_in_ports_spec_are_neutralized(self):
        with _captured_log() as buf:
            self.assertEqual(self.mod._parse_ports("54322,ju\r\nnk,54323"), [54322, 54323])
        self.assertEqual(len(buf.getvalue().strip().splitlines()), 1)

    def test_safe_bounds_and_flattens_untrusted_values(self):
        safe = self.mod._safe
        self.assertEqual(safe("a\nb\tc\x00d"), "a.b.c.d")
        self.assertEqual(safe(None), "NoneType")
        self.assertEqual(safe({"k": "v"}), "dict")
        self.assertEqual(safe(True), "bool")
        self.assertEqual(safe(7), "7")
        long = safe("z" * 500)
        self.assertLessEqual(len(long), 64 + 3)
        self.assertTrue(long.endswith("..."))

    def test_non_utf8_line_is_logged_as_bad_json_without_raising(self):
        srv = self.mod.serve_tcp(0)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        host, port = srv.server_address[:2]
        conn = socket.create_connection((host, port), timeout=3)
        self.addCleanup(conn.close)
        fh = conn.makefile("rwb")
        fh.write(b"\xff\xfe not json \x00\n")
        fh.write(b'{"method":"local.info","id":4}\n')
        fh.flush()
        reply = json.loads(fh.readline())
        self.assertEqual(reply["id"], 4)
        self.assertEqual(reply["result"], "ok")


class ListenHostTests(unittest.TestCase):
    """Token-handling sidecar: loopback until hub.yaml opens the LAN plane."""

    def test_checked_in_hub_yaml_opens_the_lan_plane(self):
        committed = subprocess.check_output(
            ["git", "-C", str(REPO), "show", "HEAD:hub.yaml"],
            text=True,
        )
        plane = committed.split("lan_plane:", 1)[1][:400]
        self.assertIn("enabled: true", plane)

    def test_default_is_loopback(self):
        mod, _ident, _ = _fresh_mock_ot(self, dinfo={})
        self.assertEqual(mod.LISTEN_HOST, "127.0.0.1")

    def test_wildcard_env_is_clamped_while_the_gate_is_closed(self):
        with patch.object(lanplane, "enabled", return_value=False):
            with _captured_log() as buf:
                mod, _ident, _ = _fresh_mock_ot(self, dinfo={}, env={"MOCK_OT_HOST": "0.0.0.0"})
        self.assertEqual(mod.LISTEN_HOST, "127.0.0.1")
        self.assertIn("lan_plane.enabled", buf.getvalue())

    def test_lan_addresses_are_clamped_while_the_gate_is_closed(self):
        mod, _ident, _ = _fresh_mock_ot(self, dinfo={})
        with patch.object(lanplane, "enabled", return_value=False):
            with _captured_log():
                for host in ("0.0.0.0", "192.168.1.206", "::", "10.0.0.5", "example.invalid", "  "):
                    with self.subTest(host=host):
                        self.assertEqual(mod._listen_host(host), "127.0.0.1")

    def test_loopback_spellings_are_accepted(self):
        mod, _ident, _ = _fresh_mock_ot(self, dinfo={})
        self.assertEqual(mod._listen_host("localhost"), "localhost")
        self.assertEqual(mod._listen_host("127.0.0.5"), "127.0.0.5")
        self.assertEqual(mod._listen_host("127.000.000.001"), "127.0.0.1")
        self.assertEqual(mod._listen_host("::1"), "::1")

    def test_a_bracketed_v6_loopback_is_returned_as_an_address(self):
        # `[::1]` is one of the spellings _LOOPBACK_NAMES accepts, and the
        # brackets belong to a URL rather than to an address: bind() has no
        # reading for them. Same strip scripts/peers.py does before dialling.
        mod, _ident, _ = _fresh_mock_ot(self, dinfo={})
        self.assertEqual(mod._listen_host("[::1]"), "::1")
        self.assertEqual(mod._listen_host(" [::1] "), "::1")
        with _captured_log():
            # Not an address once unbracketed: the gate-closed fallback, not a
            # bind that fails.
            self.assertEqual(mod._listen_host("[]"), "127.0.0.1")

    def test_bind_family_follows_the_address(self):
        mod, _ident, _ = _fresh_mock_ot(self, dinfo={})
        for host in ("127.0.0.1", "localhost", "0.0.0.0", "192.168.1.206"):
            with self.subTest(host=host):
                self.assertEqual(mod._bind_family(host), socket.AF_INET)
        for host in ("::1", "::", "fd00::1"):
            with self.subTest(host=host):
                self.assertEqual(mod._bind_family(host), socket.AF_INET6)

    def test_production_cap_is_clamped_even_with_the_gate_open(self):
        """192.168.1.202 is the live CAP. Binding OT there contests 主."""
        mod, _ident, _ = _fresh_mock_ot(self, dinfo={})
        with patch.object(lanplane, "enabled", return_value=True):
            with _captured_log() as buf:
                self.assertEqual(mod._listen_host("192.168.1.202"), "127.0.0.1")
                self.assertEqual(mod._listen_host("192.168.001.202"), "127.0.0.1")
            self.assertIn("production CAP", buf.getvalue())
            self.assertEqual(mod._listen_host("192.168.1.206"), "192.168.1.206")


@unittest.skipUnless(_ipv6_loopback_works(), "no IPv6 loopback on this host")
class Ipv6LoopbackTests(unittest.TestCase):
    """MOCK_OT_HOST=::1 has to *start*, not just be accepted.

    _LOOPBACK_NAMES accepts `::1` and `[::1]` and _listen_host() returns them
    unchanged, so they are the documented gate-free way to ask for loopback.
    ThreadedTCP inherited TCPServer's AF_INET though, so bind() answered
    "Address family for hostname not supported" — an OSError that serve_tcp()
    turns into SystemExit(1). Under compose with `restart: unless-stopped`
    that is this container crash-looping with nothing bound on 54322/54323 at
    all, which is the one outcome _resolve_ports() and _ports_spec() are both
    written to avoid, reached through the host instead of the ports.
    """

    def _serve(self, mod):
        with _captured_log():
            srv = mod.serve_tcp(0)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv

    def test_v6_loopback_listener_starts_and_answers(self):
        for host in ("::1", "[::1]"):
            with self.subTest(host=host):
                mod, _ident, _ = _fresh_mock_ot(
                    self, dinfo={"did": "1990000423"}, env={"MOCK_OT_HOST": host}
                )
                self.assertEqual(mod.LISTEN_HOST, "::1")
                srv = self._serve(mod)
                self.assertEqual(srv.address_family, socket.AF_INET6)
                self.assertEqual(srv.server_address[0], "::1")
                conn = socket.create_connection(srv.server_address[:2], timeout=3)
                self.addCleanup(conn.close)
                fh = conn.makefile("rwb")
                fh.write(b'{"method": "local.info", "id": 3}\n')
                fh.flush()
                reply = json.loads(fh.readline())
                self.assertEqual(reply["result"], "ok")
                self.assertEqual(reply["id"], 3)

    def test_the_v4_default_is_still_an_af_inet_listener(self):
        mod, _ident, _ = _fresh_mock_ot(self, dinfo={})
        srv = self._serve(mod)
        self.assertEqual(srv.address_family, socket.AF_INET)
        self.assertEqual(srv.server_address[0], "127.0.0.1")

    def test_a_v6_lan_address_is_still_clamped_while_the_gate_is_closed(self):
        # The family follows the address, not the other way round: an IPv6
        # address that is not loopback still needs lan_plane.enabled.
        with patch.object(lanplane, "enabled", return_value=False):
            with _captured_log() as buf:
                mod, _ident, _ = _fresh_mock_ot(
                    self, dinfo={}, env={"MOCK_OT_HOST": "fd00::1"}
                )
        self.assertEqual(mod.LISTEN_HOST, "127.0.0.1")
        self.assertIn("lan_plane.enabled", buf.getvalue())
        srv = self._serve(mod)
        self.assertEqual(srv.address_family, socket.AF_INET)

    def test_hostname_that_merely_starts_with_127_is_not_loopback(self):
        mod, _ident, _ = _fresh_mock_ot(self, dinfo={})
        with patch.object(lanplane, "enabled", return_value=False):
            with _captured_log():
                self.assertEqual(mod._listen_host("127.evil.example"), "127.0.0.1")

    def test_lan_address_is_honored_once_the_gate_is_open(self):
        mod, _ident, _ = _fresh_mock_ot(self, dinfo={})
        with patch.object(lanplane, "enabled", return_value=True):
            self.assertEqual(mod._listen_host("192.168.1.206"), "192.168.1.206")
            self.assertEqual(mod._listen_host("0.0.0.0"), "0.0.0.0")

    def test_serve_tcp_binds_loopback(self):
        with patch.object(lanplane, "enabled", return_value=False):
            mod, _ident, _ = _fresh_mock_ot(self, dinfo={}, env={"MOCK_OT_HOST": "0.0.0.0"})
        with _captured_log():
            srv = mod.serve_tcp(0)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.assertEqual(srv.server_address[0], "127.0.0.1")

    def test_dotted_quad_rejects_junk(self):
        mod, _ident, _ = _fresh_mock_ot(self, dinfo={})
        bad = (
            "", "  ", "localhost", "1.2.3", "1.2.3.4.5", "1.2.3.256", "1.2.3.-1",
            "1.2.3.0004", "１.2.3.4", "1.2.3.4/24", "1.2.3.4:80", "::1", None, 42, ["1.2.3.4"],
        )
        for value in bad:
            with self.subTest(value=value):
                self.assertEqual(mod._dotted_quad(value), "")
        self.assertEqual(mod._dotted_quad(" 010.001.002.003 "), "10.1.2.3")

    def test_malformed_sidecar_lan_ip_falls_back_to_advertise_ip(self):
        mod, _ident, _ = _fresh_mock_ot(self, dinfo={})
        lan = "192.168.1.206"
        vm = "192.168.139.2"
        keys = ("SIDECAR_LAN_IP", "MIIO_ADVERTISE_IP", "MDNS_IP")
        saved = {k: os.environ.pop(k, None) for k in keys}

        def _restore():
            for key, val in saved.items():
                if val is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = val

        self.addCleanup(_restore)
        for value in ("not-an-ip", "192.168.1", "192.168.1.999", "", vm):
            with self.subTest(value=value):
                os.environ["SIDECAR_LAN_IP"] = value
                params = mod.reply_for({"method": "_internal.info"})["params"]
                self.assertEqual(params["netif"]["localIp"], lan)
                self.assertNotEqual(params["netif"]["localIp"], vm)
        os.environ["SIDECAR_LAN_IP"] = "192.168.001.206"
        params = mod.reply_for({"method": "_internal.info"})["params"]
        self.assertEqual(params["netif"]["localIp"], lan)
        os.environ["SIDECAR_LAN_IP"] = lan
        params = mod.reply_for({"method": "_internal.info"})["params"]
        self.assertEqual(params["netif"]["localIp"], lan)


class PortsSourceTests(unittest.TestCase):
    """MOCK_OT_PORTS, then hub.yaml local.ot_ports, then the built-in pair.

    Two separate faults lived in `os.environ.get("MOCK_OT_PORTS", "54322,54323")`:
    a set-but-blank value was read as "no ports" and ended the run at exit 1
    (crash-loop under `restart: unless-stopped`), and the fallback never
    consulted hub.yaml, so local.ot_ports moved what luci_shim advertises
    without moving what this process binds.
    """

    def test_blank_env_is_unset_not_no_ports(self):
        for value in ("", "   ", "\t\n"):
            with self.subTest(value=value):
                mod, _ident, _ = _fresh_mock_ot(
                    self, dinfo={}, env={"MOCK_OT_PORTS": value}
                )
                self.assertEqual(mod.PORTS, [54322, 54323])

    def test_unset_env_reads_hub_yaml(self):
        with patch.object(hubconf, "get", return_value="19322,19323"):
            mod, _ident, _ = _fresh_mock_ot(
                self, dinfo={}, env={"MOCK_OT_PORTS": None}
            )
        self.assertEqual(mod.PORTS, [19322, 19323])

    def test_blank_env_reads_hub_yaml_too(self):
        with patch.object(hubconf, "get", return_value="19322"):
            mod, _ident, _ = _fresh_mock_ot(self, dinfo={}, env={"MOCK_OT_PORTS": ""})
        self.assertEqual(mod.PORTS, [19322])

    def test_checked_in_hub_yaml_names_the_documented_ports(self):
        mod, _ident, _ = _fresh_mock_ot(self, dinfo={}, env={"MOCK_OT_PORTS": None})
        self.assertEqual(mod.PORTS, [54322, 54323])
        self.assertEqual(mod._parse_ports(mod.DEFAULT_PORTS), mod.PORTS)

    def test_env_wins_over_hub_yaml(self):
        with patch.object(hubconf, "get", return_value="19322"):
            mod, _ident, _ = _fresh_mock_ot(
                self, dinfo={}, env={"MOCK_OT_PORTS": "54999"}
            )
        self.assertEqual(mod.PORTS, [54999])

    def test_junk_hub_yaml_falls_back_and_says_so(self):
        with patch.object(hubconf, "get", return_value="junk"):
            with _captured_log() as buf:
                mod, _ident, _ = _fresh_mock_ot(
                    self, dinfo={}, env={"MOCK_OT_PORTS": None}
                )
        self.assertEqual(mod.PORTS, [54322, 54323])
        self.assertIn("hub.yaml local.ot_ports", buf.getvalue())

    def test_unreadable_hub_yaml_is_not_a_traceback(self):
        blocker = _BlockImport("hubconf")
        sys.meta_path.insert(0, blocker)
        self.addCleanup(sys.meta_path.remove, blocker)
        # Put back the very same module object: the other tests here patch
        # attributes on the `hubconf` this file imported, and a re-import would
        # leave them patching a module nothing else looks at.
        self.addCleanup(sys.modules.__setitem__, "hubconf", hubconf)
        sys.modules.pop("hubconf", None)
        mod, _ident, _ = _fresh_mock_ot(self, dinfo={}, env={"MOCK_OT_PORTS": None})
        self.assertEqual(mod.PORTS, [54322, 54323])

    def test_junk_env_is_still_refused_not_quietly_defaulted(self):
        """An operator naming ports gets those ports or none, never others."""
        with _captured_log():
            mod, _ident, _ = _fresh_mock_ot(
                self, dinfo={}, env={"MOCK_OT_PORTS": "junk,70000"}
            )
        self.assertEqual(mod.PORTS, [])

    def test_parse_ports_names_the_file_the_typo_is_in(self):
        mod, _ident, _ = _fresh_mock_ot(self, dinfo={})
        with _captured_log() as buf:
            mod._parse_ports("junk", "hub.yaml local.ot_ports")
        self.assertIn("hub.yaml local.ot_ports: ignoring", buf.getvalue())


class OversizeLineTests(unittest.TestCase):
    def setUp(self):
        self.mod, _ident, _ = _fresh_mock_ot(self, dinfo={"did": "1990000423"}, secrets={})
        with _captured_log():
            self.srv = self.mod.serve_tcp(0)
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def _connect(self):
        host, port = self.srv.server_address[:2]
        conn = socket.create_connection((host, port), timeout=5)
        self.addCleanup(conn.close)
        fh = conn.makefile("rwb")
        return conn, fh

    def test_newline_less_flood_closes_that_connection_only(self):
        conn, fh = self._connect()
        blob = b"x" * (self.mod._MAX_LINE + 8192)
        with contextlib.suppress(OSError):
            conn.sendall(blob)
        self.assertEqual(fh.readline(), b"", "server kept buffering an unterminated line")
        _conn2, fh2 = self._connect()
        fh2.write(b'{"method":"local.info","id":8}\n')
        fh2.flush()
        reply = json.loads(fh2.readline())
        self.assertEqual(reply["id"], 8)
        self.assertEqual(reply["result"], "ok")

    def test_large_but_terminated_line_is_still_parsed(self):
        _conn, fh = self._connect()
        padded = {"method": "local.info", "id": 9, "pad": "p" * 4096}
        fh.write((json.dumps(padded) + "\n").encode())
        fh.flush()
        reply = json.loads(fh.readline())
        self.assertEqual(reply["id"], 9)

    def test_deeply_nested_json_is_rejected_without_dropping_the_connection(self):
        # ~40 KB of brackets fits inside _MAX_LINE but overflows the JSON
        # parser's recursion, which is a RecursionError rather than a
        # JSONDecodeError.
        _conn, fh = self._connect()
        fh.write(b"[" * 20000 + b"]" * 20000 + b"\n")
        fh.write(b'{"method":"local.info","id":11}\n')
        fh.flush()
        reply = json.loads(fh.readline())
        self.assertEqual(reply["id"], 11)
        self.assertEqual(reply["result"], "ok")

    def test_unencodable_reply_degrades_to_an_error(self):
        with patch.object(self.mod, "reply_for", return_value={"method": "x", "id": object()}):
            _conn, fh = self._connect()
            fh.write(b'{"method":"local.info","id":1}\n')
            fh.flush()
            reply = json.loads(fh.readline())
        self.assertEqual(reply["result"], "error")

    def test_many_requests_in_one_packet_are_all_answered(self):
        _conn, fh = self._connect()
        batch = b"".join(
            json.dumps({"method": "local.info", "id": i}).encode() + b"\n" for i in range(20)
        )
        fh.write(batch)
        fh.flush()
        for i in range(20):
            self.assertEqual(json.loads(fh.readline())["id"], i)


class ShutdownAbortTests(unittest.TestCase):
    """A daemon thread inside log() when the interpreter finalises.

    CPython flushes sys.stdout on the way out and takes the BufferedWriter's
    lock to do it, without waiting: a daemon thread holding that lock is
    Py_FatalError and the process dies of SIGABRT, printing

        Fatal Python error: _enter_buffered_busy: could not acquire lock for
        <_io.BufferedWriter name='<stdout>'> at interpreter shutdown

    over whatever the last real line was. Every log() caller in this module is
    on a daemon thread -- one per connection, plus an accept loop per unix
    stub -- so a `docker stop` of ot_host could end as a 134 rather than a 0,
    and the more traffic it was serving the likelier that was.

    Measured before loglimit.emit(): NonAsciiLogTests' child aborted on 1 run
    in 40, and the loop below on 29 of 30. Both are 0 with it.

    A subprocess because the failure *is* interpreter shutdown -- it cannot be
    provoked in-process, and it is a fatal error rather than an exception, so
    the only thing that observes it is the exit status. The loop runs the
    window wide open (four threads doing nothing but log) so that a handful of
    iterations is enough to see it; that is the same code path a busy handler
    takes, at a rate that makes it reproducible.
    """

    # Enough to catch a regression reliably (29/30 aborted unguarded) without
    # making this the slowest case in the suite.
    RUNS = 8

    def _child(self, guarded: bool) -> str:
        return textwrap.dedent(f"""
            import os, sys, tempfile, threading, time
            os.environ["IDENTITY_DIR"] = tempfile.mkdtemp()
            sys.path.insert(0, {str(REPO / "lib")!r})
            sys.path.insert(0, {str(REPO / "ot")!r})
            import loglimit
            if not {guarded!r}:
                # The unguarded shape, for the control: write straight to the
                # stream the way this module's log() used to. Same signature as
                # the real emit(), or every spam thread dies of a TypeError on
                # its first line and the control reports zero aborts for the
                # one reason that does not mean the abort has stopped
                # happening -- which is what it did when `stream` was added.
                loglimit.emit = lambda write, stream=None: (write(), True)[1]
            import mock_ot
            def spam():
                while True:
                    mock_ot.log("x" * 200)
            for _ in range(4):
                threading.Thread(target=spam, daemon=True).start()
            time.sleep(0.05)
        """)

    def _aborts(self, guarded: bool) -> int:
        env = dict(os.environ, XIAOMIHUB_ROOT=str(REPO), XH_OFFLINE="1")
        env.pop("PYTHONPATH", None)
        aborts = 0
        for _ in range(self.RUNS):
            proc = subprocess.run(
                [sys.executable, "-c", self._child(guarded)],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                env=env, timeout=90,
            )
            if proc.returncode != 0:
                aborts += 1
                self.assertIn(
                    b"_enter_buffered_busy", proc.stderr,
                    f"died {proc.returncode} for some other reason: "
                    f"{proc.stderr[-400:]!r}")
        return aborts

    def test_a_daemon_thread_logging_at_exit_does_not_abort(self):
        aborts = self._aborts(guarded=True)
        self.assertEqual(
            aborts, 0,
            f"{aborts} of {self.RUNS} runs died at interpreter shutdown with a "
            f"daemon thread in log(); loglimit.emit()/close_logging() is what "
            f"keeps it out of the stream")

    def test_the_check_can_still_see_the_failure_it_is_about(self):
        """Without the guard this must abort, or the case above proves nothing.

        Not asserted as "always": it is a race, and a slow enough machine may
        win it. One abort in RUNS is enough to show the check is live; zero
        means the reproduction has stopped reproducing and the case above has
        quietly become a check that a process can exit.
        """
        if os.environ.get("XH_SKIP_SLOW_RACE"):
            self.skipTest("XH_SKIP_SLOW_RACE is set")
        self.assertGreater(
            self._aborts(guarded=False), 0,
            f"none of {self.RUNS} unguarded runs aborted, so this pair no "
            f"longer demonstrates anything -- check that the control really "
            f"bypasses loglimit.emit()")


class NonAsciiLogTests(unittest.TestCase):
    """A peer picks the method name; it must not pick whether we survive.

    _safe() bounds a request field and strips its control characters, but
    it does not fold it to ascii. log() used to be a print(), and stdout
    takes its codec from the locale and encodes strictly, so under LC_ALL=C
    a non-ascii method name raised UnicodeEncodeError out of the handler —
    the connection died and socketserver logged a full traceback, which is
    considerably more log than the line we declined to print.
    """

    def setUp(self):
        self.mod, _ident, _ = _fresh_mock_ot(self, dinfo={"did": "1990000423"}, secrets={})

    def test_a_non_ascii_line_is_logged_not_raised(self):
        with _captured_log() as buf:
            self.mod.log("rx 客厅")
        self.assertIn("客厅", buf.getvalue())

    def test_a_stdout_that_is_gone_does_not_end_the_connection(self):
        class Detached:
            buffer = None

            def write(self, *_a):
                raise ValueError("I/O operation on closed file")

            def flush(self):
                raise ValueError("I/O operation on closed file")

        with patch.object(self.mod.sys, "stdout", Detached()):
            self.mod.log("still here")  # must not raise

    def test_a_peer_sending_a_non_ascii_method_is_answered(self):
        # End to end through the real listener, in a subprocess so the
        # ascii locale is the one the interpreter started with. Loopback
        # only; nothing here touches the LAN.
        # TMPDIR of our own, so the child's cleanup is measurable from here
        # rather than assumed: mkdtemp() honours it, and an empty directory
        # afterwards is the whole assertion. A shared /tmp could not carry it —
        # anything else on the box writing there would read as this test's leak.
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        env = dict(os.environ)
        env.update(
            LC_ALL="C",
            LANG="C",
            PYTHONCOERCECLOCALE="0",
            PYTHONUTF8="0",
            PYTHONPATH=os.pathsep.join([str(REPO / "lib"), str(REPO / "ot")]),
            XH_OFFLINE="1",
            TMPDIR=scratch.name,
        )
        # The child cleans up its own identity directory: this used to be a
        # bare mkdtemp() and the directory outlived the process, so every run
        # of the suite left one behind. addCleanup cannot reach into a
        # subprocess, and /tmp is a tmpfs on the hub.
        script = r"""
import json, os, shutil, socket, sys, tempfile, threading
root = tempfile.mkdtemp()
try:
    os.environ["IDENTITY_DIR"] = os.path.join(root, "identity", "current")
    import mock_ot
    srv = mock_ot.ThreadedTCP(("127.0.0.1", 0), mock_ot.LineHandler)
    threading.Thread(
        target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    ).start()
    c = socket.create_connection(("127.0.0.1", srv.server_address[1]), timeout=10)
    c.settimeout(10)
    c.sendall(json.dumps({"method": "\u5ba2\u5385", "id": 7}).encode("utf-8") + b"\n")
    reply = json.loads(c.recv(4096).decode("utf-8"))
    srv.shutdown()
    srv.server_close()
    c.close()
    print("id=%s result=%s" % (reply.get("id"), reply.get("result")))
finally:
    shutil.rmtree(root, ignore_errors=True)
"""
        proc = subprocess.run(
            [sys.executable, "-c", script],
            cwd=str(REPO),
            env=env,
            capture_output=True,
            timeout=90,
        )
        out = proc.stdout.decode("utf-8", "replace")
        err = proc.stderr.decode("utf-8", "replace")
        self.assertEqual(proc.returncode, 0, err)
        # The request was answered rather than the connection dropped...
        self.assertIn("id=7 result=ok", out)
        # ...and nothing spilled a traceback into the log.
        self.assertNotIn("UnicodeEncodeError", out + err)
        self.assertNotIn("Traceback", err)
        # ...and the child took its identity directory with it.
        self.assertEqual(
            sorted(os.listdir(scratch.name)), [],
            "the child left its mkdtemp() behind; /tmp is a tmpfs on the hub",
        )


class ConnectionLimitTests(unittest.TestCase):
    """One thread per accept, with nothing counting them, is a thread bomb.

    The peer does not have to send anything: ThreadingTCPServer spawned a
    handler that then blocked in recv() forever, so a loop of connect()
    calls held a thread (and its stack) each until the process died.
    """

    def setUp(self):
        self.mod, _ident, _ = _fresh_mock_ot(self, dinfo={"did": "1990000423"}, secrets={})
        self.mod.ThreadedTCP.max_connections = 4
        self.addCleanup(setattr, self.mod.ThreadedTCP, "max_connections",
                        self.mod._MAX_CONNECTIONS)
        with _captured_log():
            self.srv = self.mod.serve_tcp(0)
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.addr = self.srv.server_address[:2]

    def _silent_connect(self):
        conn = socket.create_connection(self.addr, timeout=5)
        self.addCleanup(conn.close)
        return conn

    def _wait_for_live(self, want, timeout=5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.srv.live_connections >= want:
                return
            time.sleep(0.01)
        self.fail(f"only {self.srv.live_connections} of {want} connections registered")

    def test_connections_past_the_cap_are_refused_not_queued(self):
        with _captured_log() as out:
            held = [self._silent_connect() for _ in range(4)]
            self._wait_for_live(4)
            extra = self._silent_connect()
            # A refused peer is closed before the handler runs, so recv
            # returns empty rather than blocking for a request.
            extra.settimeout(5)
            self.assertEqual(extra.recv(4096), b"", "connection past the cap was served")
        self.assertEqual(self.srv.refused, 1)
        self.assertIn("connections already open; refusing", out.getvalue())
        self.assertEqual(len(held), 4)

    def test_a_closed_connection_gives_its_slot_back(self):
        with _captured_log():
            first = self._silent_connect()
            rest = [self._silent_connect() for _ in range(3)]
            self._wait_for_live(4)
            first.close()
            deadline = time.monotonic() + 5.0
            while self.srv.live_connections > 3 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(self.srv.live_connections, 3)
            replacement = socket.create_connection(self.addr, timeout=5)
            self.addCleanup(replacement.close)
            fh = replacement.makefile("rwb")
            fh.write(b'{"method":"local.info","id":1}\n')
            fh.flush()
            self.assertEqual(json.loads(fh.readline())["id"], 1)
        self.assertEqual(self.srv.refused, 0)
        self.assertEqual(len(rest), 3)

    def test_the_helpers_connection_is_never_refused_for_being_idle(self):
        # The real helper opens one connection per port and can be quiet on
        # it for hours; only the pre-request timeout may close a session.
        self.mod.LineHandler.timeout = 0.5
        self.addCleanup(setattr, self.mod.LineHandler, "timeout",
                        self.mod._HANDSHAKE_TIMEOUT)
        with _captured_log():
            conn = socket.create_connection(self.addr, timeout=5)
            self.addCleanup(conn.close)
            fh = conn.makefile("rwb")
            fh.write(b'{"method":"local.info","id":1}\n')
            fh.flush()
            self.assertEqual(json.loads(fh.readline())["id"], 1)
            self.mod.LineHandler.timeout = self.mod._HANDSHAKE_TIMEOUT
            time.sleep(1.1)  # more than two handshake windows of silence
            fh.write(b'{"method":"local.info","id":2}\n')
            fh.flush()
            self.assertEqual(json.loads(fh.readline())["id"], 2)

    def test_a_peer_that_never_speaks_is_dropped(self):
        self.mod.LineHandler.timeout = 0.2
        self.addCleanup(setattr, self.mod.LineHandler, "timeout",
                        self.mod._HANDSHAKE_TIMEOUT)
        with _captured_log() as out:
            conn = socket.create_connection(self.addr, timeout=5)
            self.addCleanup(conn.close)
            fh = conn.makefile("rb")
            self.assertEqual(fh.readline(), b"", "silent peer held the connection")
        self.assertIn("no request within", out.getvalue())
        deadline = time.monotonic() + 5.0
        while self.srv.live_connections and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(self.srv.live_connections, 0)

    def _partial_speaker(self, payload: bytes = b"x"):
        """A connection that sends `payload` and never terminates a line."""
        sock = socket.create_connection(self.addr, timeout=5)
        self.addCleanup(sock.close)
        sock.settimeout(5)
        sock.sendall(payload)
        return sock

    def test_a_byte_without_a_newline_is_not_a_request(self):
        """The handshake deadline used to be cleared by the first chunk.

        Any chunk: `if not spoke: settimeout(None)` ran before the buffer was
        even examined, so one byte with no newline bought a connection with no
        deadline left anywhere on the path. That is the same peer the test
        above covers, holding a thread by sending one character instead of
        none.
        """
        self.mod.LineHandler.timeout = 0.2
        self.addCleanup(setattr, self.mod.LineHandler, "timeout",
                        self.mod._HANDSHAKE_TIMEOUT)
        with _captured_log() as out:
            sock = self._partial_speaker()
            self.assertEqual(sock.recv(4096), b"",
                             "a partial line held the connection")
        self.assertIn("no request within", out.getvalue())
        deadline = time.monotonic() + 5.0
        while self.srv.live_connections and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(self.srv.live_connections, 0)

    def test_partial_lines_cannot_fill_the_listener(self):
        """The cap and the deadline are one guard, and a byte defeated both.

        _MAX_CONNECTIONS bounds how many connections a peer may hold at once
        and _HANDSHAKE_TIMEOUT bounds how long it may hold one without
        speaking. With the deadline gone after a single byte, `max_connections`
        sockets carrying one character each was the listener permanently full
        and the helper's own connect refused.
        """
        self.mod.LineHandler.timeout = 0.2
        self.addCleanup(setattr, self.mod.LineHandler, "timeout",
                        self.mod._HANDSHAKE_TIMEOUT)
        with _captured_log():
            socks = [self._partial_speaker() for _ in range(self.srv.max_connections)]
            for s in socks:
                self.assertEqual(s.recv(4096), b"")
            deadline = time.monotonic() + 5.0
            while self.srv.live_connections and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(self.srv.live_connections, 0)
            self.mod.LineHandler.timeout = self.mod._HANDSHAKE_TIMEOUT
            # The slots came back, so the helper is served rather than refused.
            helper = socket.create_connection(self.addr, timeout=5)
            self.addCleanup(helper.close)
            fh = helper.makefile("rwb")
            fh.write(b'{"method":"_internal.helper_ready","id":1}\n')
            fh.flush()
            self.assertIn(b"_internal.hello", fh.readline())
        self.assertEqual(self.srv.refused, 0)

    def test_a_request_split_across_two_writes_still_clears_the_deadline(self):
        """The deadline is per-recv, so a request in pieces is not a drop.

        This is what the narrowed condition must not break: the helper's line
        arrives whole in practice, but the guard has to be measured against
        silence between chunks and not against the number of them.
        """
        self.mod.LineHandler.timeout = 1.0
        self.addCleanup(setattr, self.mod.LineHandler, "timeout",
                        self.mod._HANDSHAKE_TIMEOUT)
        with _captured_log():
            conn = socket.create_connection(self.addr, timeout=5)
            self.addCleanup(conn.close)
            fh = conn.makefile("rwb")
            conn.sendall(b'{"method":"local.info"')
            time.sleep(0.4)
            conn.sendall(b',"id":7}\n')
            self.assertEqual(json.loads(fh.readline())["id"], 7)
            # And from here the session is the helper's to keep quiet on.
            time.sleep(1.5)
            conn.sendall(b'{"method":"local.info","id":8}\n')
            self.assertEqual(json.loads(fh.readline())["id"], 8)

    # Each one is a complete line and none of them is a request this handler
    # can act on. The bare newline is the one that matters most: it is a
    # single byte, which is what the previous fix cost the peer as well.
    _NOT_A_REQUEST = (
        (b"\n", "a bare newline"),
        (b"   \n", "whitespace"),
        (b"junk\n", "unparseable"),
        (b"[]\n", "valid json, an array"),
        (b'"x"\n', "valid json, a string"),
        (b"42\n", "valid json, a number"),
        (b"null\n", "valid json, null"),
    )

    def test_a_line_that_is_not_a_request_does_not_clear_the_deadline(self):
        """The same hole as the byte, one fix later, at the same price.

        Requiring a newline replaced "the first chunk of anything" with "the
        first line of anything", and a bare "\\n" is a line: one byte, again,
        and the connection then sat in recv() with no deadline anywhere on the
        path. `printf '\\n'` on _MAX_CONNECTIONS sockets was the listener
        permanently full and the real helper's connect refused -- which is
        what _HANDSHAKE_TIMEOUT and _MAX_CONNECTIONS both exist to stop.

        So the deadline is now cleared where a request is known to have
        arrived, and this asserts it for every shape that is a line without
        being one.
        """
        self.mod.LineHandler.timeout = 0.2
        self.addCleanup(setattr, self.mod.LineHandler, "timeout",
                        self.mod._HANDSHAKE_TIMEOUT)
        for payload, label in self._NOT_A_REQUEST:
            with self.subTest(sent=label):
                with _captured_log():
                    conn = socket.create_connection(self.addr, timeout=5)
                    self.addCleanup(conn.close)
                    conn.settimeout(5)
                    conn.sendall(payload)
                    # The server closes rather than holding the slot: recv on
                    # a closed connection comes back empty.
                    self.assertEqual(
                        conn.recv(4096), b"",
                        f"{label} bought a connection with no deadline left")
                deadline = time.monotonic() + 5.0
                while self.srv.live_connections and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(self.srv.live_connections, 0, label)

    def test_lines_that_are_not_requests_cannot_fill_the_listener(self):
        """The reason the case above matters: it is the refusal of the helper."""
        self.mod.LineHandler.timeout = 0.2
        self.addCleanup(setattr, self.mod.LineHandler, "timeout",
                        self.mod._HANDSHAKE_TIMEOUT)
        with _captured_log():
            socks = []
            for _ in range(self.srv.max_connections):
                sock = self._partial_speaker(b"\n")
                sock.settimeout(5)
                socks.append(sock)
            for s in socks:
                self.assertEqual(s.recv(4096), b"")
            deadline = time.monotonic() + 5.0
            while self.srv.live_connections and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(self.srv.live_connections, 0)
            self.mod.LineHandler.timeout = self.mod._HANDSHAKE_TIMEOUT
            helper = socket.create_connection(self.addr, timeout=5)
            self.addCleanup(helper.close)
            fh = helper.makefile("rwb")
            fh.write(b'{"method":"_internal.helper_ready","id":1}\n')
            fh.flush()
            self.assertIn(b"_internal.hello", fh.readline())
        self.assertEqual(self.srv.refused, 0)

    def test_a_non_object_line_is_logged_rather_than_dropped_in_silence(self):
        """It was the one malformed shape that left no trace at all.

        `bad json` is logged and a request is logged as `rx`; valid JSON that
        is not an object fell between them and was `continue`d silently, so
        `[]` and a peer that had sent nothing looked identical in the log. It
        is now also the difference between keeping the deadline and clearing
        it, which is worth being able to read.
        """
        self.mod.LineHandler.timeout = 1.0
        self.addCleanup(setattr, self.mod.LineHandler, "timeout",
                        self.mod._HANDSHAKE_TIMEOUT)
        lines: list[str] = []
        self.mod.peer_log = self.mod.RateLimitedLog(lines.append)
        self.addCleanup(setattr, self.mod, "peer_log",
                        self.mod.RateLimitedLog(self.mod.log))
        conn = socket.create_connection(self.addr, timeout=5)
        self.addCleanup(conn.close)
        conn.settimeout(5)
        conn.sendall(b"[]\n")
        deadline = time.monotonic() + 5.0
        while not any("not an object" in line for line in lines) \
                and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(any("not an object" in line for line in lines),
                        f"nothing said a non-object arrived: {lines}")

    def test_a_flood_without_a_newline_is_still_closed_by_the_byte_cap(self):
        """_MAX_LINE is checked ahead of the deadline, so they cannot disagree.

        A peer sending _MAX_LINE bytes with no newline in them must be closed
        for the size and not kept alive by it: the two guards bound the same
        partial line from opposite ends.
        """
        with _captured_log() as out:
            conn = socket.create_connection(self.addr, timeout=10)
            self.addCleanup(conn.close)
            conn.settimeout(10)
            with contextlib.suppress(OSError):
                conn.sendall(b"A" * (self.mod._MAX_LINE + 4096))
                self.assertEqual(conn.recv(4096), b"")
        self.assertIn("bytes from", out.getvalue())
        self.assertNotIn("no request within", out.getvalue())

    def test_the_per_request_log_is_bounded(self):
        # accept + one line per request + close, all chosen by the peer.
        lines = []
        self.mod.peer_log = self.mod.RateLimitedLog(lines.append)
        conn = socket.create_connection(self.addr, timeout=5)
        self.addCleanup(conn.close)
        fh = conn.makefile("rwb")
        for i in range(80):
            fh.write(json.dumps({"method": "local.info", "id": i}).encode() + b"\n")
        fh.flush()
        for i in range(80):
            self.assertEqual(json.loads(fh.readline())["id"], i)
        self.assertTrue(lines, "the traffic should still be visible in the log")
        self.assertLessEqual(len(lines), self.mod.RateLimitedLog.BURST)

    def test_a_handler_thread_that_cannot_start_still_frees_its_slot(self):
        with _captured_log():
            with patch.object(self.mod.threading, "Thread",
                              side_effect=RuntimeError("can't start new thread")):
                conn = socket.create_connection(self.addr, timeout=5)
                self.addCleanup(conn.close)
                deadline = time.monotonic() + 5.0
                while self.srv.live_connections and time.monotonic() < deadline:
                    time.sleep(0.01)
            self.assertEqual(self.srv.live_connections, 0)
            self.assertEqual(self.srv.refused, 0)
            # Not a permanent leak: the listener still serves the next peer.
            ok = socket.create_connection(self.addr, timeout=5)
            self.addCleanup(ok.close)
            fh = ok.makefile("rwb")
            fh.write(b'{"method":"local.info","id":1}\n')
            fh.flush()
            self.assertEqual(json.loads(fh.readline())["id"], 1)


class LifecycleErrorPathTests(unittest.TestCase):
    """serve_tcp / serve_unix / main failure exits, and the signal handler."""

    def setUp(self):
        self.mod, self.ident, self.external = _fresh_mock_ot(
            self, dinfo={"did": "1990000423"}, secrets={}
        )

    def _keep_signal_handlers(self):
        for sig in (signal.SIGTERM, signal.SIGINT):
            self.addCleanup(signal.signal, sig, signal.getsignal(sig))

    def test_serve_tcp_exits_when_the_port_is_taken(self):
        taken = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(taken.close)
        taken.bind(("127.0.0.1", 0))
        taken.listen(1)
        port = taken.getsockname()[1]
        with _captured_log() as buf:
            with self.assertRaises(SystemExit) as ctx:
                self.mod.serve_tcp(port)
        self.assertEqual(ctx.exception.code, 1)
        self.assertIn(f"bind 127.0.0.1:{port} failed", buf.getvalue())

    def test_serve_unix_returns_none_when_the_bind_fails(self):
        # AF_UNIX paths max out around 108 bytes; a too-long one exercises the
        # bind failure branch without needing an unwritable directory.
        path = self.external / ("s" * 140 + ".sock")
        with _captured_log() as buf:
            self.assertIsNone(self.mod.serve_unix(path))
        self.assertIn("failed", buf.getvalue())
        self.assertFalse(path.exists())

    def test_shutdown_signal_handler_sets_the_event(self):
        self.mod._SHUTDOWN.clear()
        with _captured_log() as buf:
            self.mod._request_shutdown(int(signal.SIGTERM))
        self.assertTrue(self.mod._SHUTDOWN.is_set())
        self.assertIn(f"signal {int(signal.SIGTERM)}", buf.getvalue())

    def test_main_cleans_up_stub_sockets_on_keyboard_interrupt(self):
        self._keep_signal_handlers()
        self.mod.PORTS = [0]
        with patch.object(self.mod._SHUTDOWN, "wait", side_effect=KeyboardInterrupt):
            with _captured_log() as buf:
                self.mod.main()
        self.assertIn("interrupted", buf.getvalue())
        for name in self.mod.STUB_SOCKS:
            self.assertFalse((self.external / name).exists(), name)

    def test_a_peer_flood_is_counted_before_main_returns(self):
        """The end of the wiring: a flood that ends with the process stopping.

        peer_log keeps the first BURST lines of each window and turns the rest
        into a count that the *next* line emits -- and on the way out there is
        no next line. The log said "line over 65536 bytes from ..." twenty
        times and never said whether that was all of it, which is the only
        question worth asking of a peer that filled the window.

        Through main() rather than by calling flush_all(), because what broke
        was not the counting: it was that nothing on this path asked for the
        count. The KeyboardInterrupt is the ordinary stop for this worker
        (SIGTERM lands on _SHUTDOWN.wait), and the flush has to survive it.
        """
        self._keep_signal_handlers()
        self.mod.PORTS = [0]
        floods = self.mod.RateLimitedLog.BURST + 137

        def flood_then_stop(*_args, **_kwargs):
            for _ in range(floods):
                self.mod.peer_log("line over 65536 bytes from 10.0.0.9")
            raise KeyboardInterrupt

        self.mod.peer_log.reset()
        self.addCleanup(self.mod.peer_log.reset)
        with patch.object(self.mod._SHUTDOWN, "wait",
                          side_effect=flood_then_stop):
            with _captured_log() as buf:
                self.mod.main()
        out = buf.getvalue()
        self.assertIn(f"{floods - self.mod.RateLimitedLog.BURST} further log "
                      "lines suppressed", out)
        # And it is the final-window wording, since nothing follows it.
        self.assertIn("in the final", out)

    def test_main_closes_the_first_stub_when_the_second_one_raises(self):
        """A stub socket built before an unexpected raise is still ours.

        The two stubs used to be built as a list comprehension, whose result
        does not exist until every element does -- so a serve_unix() that
        raised on the second one threw away the first: its fd, its accept
        thread, and the bound path on the persistent external volume, none of
        which main()'s finally could then reach. serve_unix() returns None for
        the failures it expects, but `path.parent.mkdir()` on a read-only
        mount, or a name the filesystem encoding cannot take, raises instead.

        The leak outlives the process that made it: the path is on the
        external volume, so the next run finds a socket there and keeps it.
        """
        self._keep_signal_handlers()
        self.mod.PORTS = [0]
        real_serve_unix = self.mod.serve_unix
        built = []

        def once_then_raise(path):
            if built:
                raise OSError("cannot create the second stub")
            stub = real_serve_unix(path)
            built.append(stub)
            return stub

        with patch.object(self.mod, "serve_unix", side_effect=once_then_raise):
            with _captured_log():
                with self.assertRaises(OSError):
                    self.mod.main()
        self.assertEqual(len(built), 1)
        sock, path = built[0]
        # close_unix ran: the fd is gone and the path no longer names a socket
        # for the next run to "keep existing live" on.
        self.assertEqual(sock.fileno(), -1)
        self.assertFalse(path.exists(), path)
        for name in self.mod.STUB_SOCKS:
            self.assertFalse((self.external / name).exists(), name)

    def test_main_closes_earlier_listeners_when_a_later_bind_fails(self):
        self._keep_signal_handlers()
        taken = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(taken.close)
        taken.bind(("127.0.0.1", 0))
        taken.listen(1)
        self.mod.PORTS = [0, taken.getsockname()[1]]
        with _captured_log():
            with self.assertRaises(SystemExit) as ctx:
                self.mod.main()
        self.assertEqual(ctx.exception.code, 1)
        for name in self.mod.STUB_SOCKS:
            self.assertFalse((self.external / name).exists(), name)


class StoreUnreadableAtStartupTests(StubThreadGuard):
    """A store this process cannot read must not stop it holding the ports.

    main() read the store once at startup and used the result for exactly one
    log line, and the read was bare -- so every way IdentityStore.dinfo() can
    fail was ot_host refusing to start, with a traceback, on the ports the App
    reaches through the shim's miio_ot report. Measured as a real process:

      * the exclusive flock held by somebody else -> `TimeoutError: identity
        store lock timeout after 5.0s waiting on identity.lock (held by another
        process)`, exit 1. That holder is not hypothetical: it is the shim's
        own /identity POST, which takes the write lock for a whole
        dinfo/secrets/uci cycle, and `xh mesh sync`. compose restarts this
        service `unless-stopped`, so a writer that takes longer than the lock
        timeout was a restart loop rather than a wait;
      * a fifo at identity.lock -> `ValueError: identity store lock file is
        not a regular file`, exit 1. _open_lock_file() refuses it on purpose,
        because flock on a fifo is not the exclusion the caller was promised.

    luci/luci_shim.py store_dinfo() absorbs the same thing and its docstring
    names lan/miio_lan.py _read_dinfo() and lan/mdns_advertise.py _dinfo() as
    having got there first. This was the fourth reader and the only fatal one
    -- and the request path here never agreed with it either: reply_for() runs
    inside `except Exception`, so an unreadable store costs one request a
    `result: error`.
    """

    def setUp(self):
        super().setUp()
        self.mod, self.ident, self.external = _fresh_mock_ot(
            self, dinfo={"did": "1990000423", "bound": True}, secrets={}
        )

    def _keep_signal_handlers(self):
        for sig in (signal.SIGTERM, signal.SIGINT):
            self.addCleanup(signal.signal, sig, signal.getsignal(sig))

    def test_a_readable_store_still_reports_what_it_holds(self):
        line = self.mod._identity_line()
        self.assertIn("bound=True", line)
        self.assertIn("has_did=True", line)
        self.assertNotIn("unreadable", line)

    def test_an_unreadable_store_is_a_line_and_not_an_exit(self):
        with patch.object(self.mod.STORE, "dinfo",
                          side_effect=TimeoutError("lock timeout after 5.0s")):
            line = self.mod._identity_line()
        self.assertIn("identity unreadable", line)
        # Which failure it was, because that is what the operator is reading
        # the line to find out.
        self.assertIn("TimeoutError", line)
        self.assertIn("lock timeout", line)
        self.assertIn("serving the ports anyway", line)

    def test_the_reason_is_bounded_like_every_other_untrusted_value(self):
        with patch.object(self.mod.STORE, "dinfo",
                          side_effect=ValueError("x" * 4000)):
            line = self.mod._identity_line()
        self.assertLess(len(line), 400, line)
        self.assertIn("...", line)

    def test_a_dinfo_that_is_not_a_mapping_is_the_same_answer(self):
        with patch.object(self.mod.STORE, "dinfo", return_value=["not", "a", "dict"]):
            line = self.mod._identity_line()
        self.assertIn("identity unreadable", line)
        self.assertIn("list", line)

    def test_a_lock_held_elsewhere_does_not_stop_the_read_being_reported(self):
        """flock is per open file description, so a second fd here contends.

        The same contention the shim's write cycle produces, without a second
        process: IdentityStore opens its own descriptor and takes LOCK_EX on
        it, which this one already holds.
        """
        self.mod.STORE.lock_timeout = 0.05
        fd = os.open(self.ident / identity_store.LOCK_FILE,
                     os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        self.addCleanup(fcntl.flock, fd, fcntl.LOCK_UN)
        line = self.mod._identity_line()
        self.assertIn("identity unreadable", line)
        self.assertIn("TimeoutError", line)

    def test_main_reaches_the_listeners_with_the_store_unreadable(self):
        """The whole point: the ports come up anyway.

        Run through main() rather than by calling _identity_line() again,
        because what was broken is not the rendering -- it is that the line
        sat between argless() and the first serve_tcp().
        """
        self._keep_signal_handlers()
        self.mod.PORTS = [0]
        with patch.object(self.mod.STORE, "dinfo",
                          side_effect=ValueError("identity store lock file is"
                                                 " not a regular file")):
            with patch.object(self.mod._SHUTDOWN, "wait",
                              side_effect=KeyboardInterrupt):
                with _captured_log() as buf:
                    rc = self.mod.main()
        out = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("identity unreadable", out)
        # Past the line and into the listeners, then cleanly back out.
        self.assertIn("listen 127.0.0.1:", out)
        self.assertIn("interrupted", out)
        for name in self.mod.STUB_SOCKS:
            self.assertFalse((self.external / name).exists(), name)

    def test_the_startup_read_is_not_bare_again(self):
        """A `STORE.dinfo()` back on main()'s own path reopens all of this."""
        source = (REPO / "ot" / "mock_ot.py").read_text(encoding="utf-8")
        body = source.split("\ndef main(", 1)
        self.assertEqual(len(body), 2, "mock_ot.py has no module-level main()")
        tail = body[1]
        end = tail.find('\nif __name__')
        main_body = tail[:end if end != -1 else len(tail)]
        offenders = [line.strip() for line in main_body.splitlines()
                     if "STORE.dinfo()" in line and not line.lstrip().startswith("#")]
        self.assertEqual(
            offenders, [],
            f"main() reads the store directly at {offenders}; that read is "
            f"one log line and every way it fails is exit 1")


class BindAndHelloTests(unittest.TestCase):
    def setUp(self):
        self.mod, self.ident, _ = _fresh_mock_ot(
            self, dinfo={"did": "1990000423"}, secrets={"miot_key": "factory-key"}
        )

    def test_bind_persists_the_offered_token_without_overwriting(self):
        first = self.mod.reply_for({"method": "local.bind", "params": {"token": FAKE_TOKEN}})
        self.assertEqual(first["result"], "ok")
        self.assertTrue(self.mod.STORE.dinfo()["has_token"])
        later = "ffffffffffffffffffffffffffffffff"
        self.mod.reply_for({"method": "local.bind", "params": {"token": later}})
        self.assertEqual(self.mod.STORE.secrets()["token"], FAKE_TOKEN)

    def test_blank_bind_token_is_ignored(self):
        self.mod.reply_for({"method": "local.bind", "params": {"token": "   "}})
        self.assertFalse(self.mod.STORE.dinfo()["has_token"])

    def test_helper_ready_is_answered_with_hello(self):
        reply = self.mod.reply_for({"method": "_internal.helper_ready", "id": 3})
        self.assertEqual(reply["method"], "_internal.hello")
        self.assertEqual(reply["id"], 3)

    def test_wifi_conf_status_is_reported_configured(self):
        reply = self.mod.reply_for({"method": "_internal.req_wifi_conf_status"})
        self.assertEqual(reply["method"], "_internal.res_wifi_conf_status")
        self.assertEqual(reply["params"], 1)

    def test_status_reports_connected_once_bound(self):
        self.mod.reply_for({"method": "local.bind", "params": {"token": FAKE_TOKEN}})
        reply = self.mod.reply_for({"method": "local.status"})
        self.assertEqual(reply["params"], "cloud_connected")
        queried = self.mod.reply_for({"method": "local.query_status", "id": 9})
        self.assertEqual(queried["id"], 9)
        self.assertEqual(queried["method"], "local.status")
        self.assertEqual(queried["params"], "cloud_connected")


class NoCryptographyTests(unittest.TestCase):
    """The sidecar image carries no crypto library; mock_ot must not need one."""

    def test_no_crypto_library_is_imported(self):
        src = (REPO / "ot" / "mock_ot.py").read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(
                r"^\s*(?:from|import)\s+(?:cryptography|Crypto|OpenSSL|nacl)\b",
                src,
                re.MULTILINE,
            )
        )

    def test_module_loads_and_answers_with_cryptography_blocked(self):
        blocker = _BlockImport("cryptography")
        drop = [
            name
            for name in sys.modules
            if name == "cryptography"
            or name.startswith("cryptography.")
            or name in ("identity_store", "lanplane", "hubconf")
        ]
        saved = {name: sys.modules[name] for name in drop}
        for name in drop:
            del sys.modules[name]
        sys.meta_path.insert(0, blocker)
        try:
            with self.assertRaises(ImportError):
                importlib.import_module("cryptography")
            mod, _ident, _ = _fresh_mock_ot(
                self, dinfo={"did": "1990000423", "model": "xiaomi.router.rd08"}, secrets={}
            )
            reply = mod.reply_for({"method": "_internal.request_dinfo", "id": 6})
            self.assertEqual(reply["params"]["did"], 1990000423)
            self.assertEqual(reply["id"], 6)
            ot = mod.reply_for(
                {"method": "_internal.request_ot_config", "params": {"ntoken": FAKE_TOKEN}}
            )
            self.assertEqual(ot["params"]["token"], FAKE_TOKEN)
            self.assertEqual(mod.LISTEN_HOST, "127.0.0.1")
        finally:
            sys.meta_path.remove(blocker)
            sys.modules.update(saved)


class StaleSocketEdgeTests(StubThreadGuard):
    def setUp(self):
        super().setUp()
        self.mod, _ident, self.external = _fresh_mock_ot(self, dinfo={})
        self.external.mkdir(parents=True, exist_ok=True)

    def test_dangling_symlink_is_refused_before_the_bind(self):
        # exists() follows symlinks, so a dangling one used to slip past the
        # cleanup branch and only fail later inside bind().
        path = self.external / "central_proxy.sock"
        path.symlink_to(self.external / "gone.sock")
        with _captured_log() as buf:
            stub = self.mod.serve_unix(path)
        self.assertIsNone(stub, "a symlink is not a socket we own")
        self.assertIn("keep existing non-socket", buf.getvalue())
        self.assertNotIn("failed", buf.getvalue())
        self.assertTrue(path.is_symlink())

    def test_vanishing_stale_socket_does_not_raise(self):
        path = self.external / "bridge_service.sock"
        dead = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        dead.bind(str(path))
        dead.close()
        real_unlink = Path.unlink

        def racing_unlink(self_path, *args, **kwargs):
            real_unlink(self_path, *args, **kwargs)
            if self_path == path:
                raise FileNotFoundError(2, "raced")

        with patch.object(Path, "unlink", racing_unlink):
            with _captured_log():
                stub = self.mod.serve_unix(path)
        self.assertIsNotNone(stub)
        sock, bound = stub
        self.addCleanup(self.mod.close_unix, sock, bound)


class StubShutdownTests(StubThreadGuard):
    """close_unix has to actually stop the thread, and say so from outside it.

    The shutdown path used to be `sock.close()` plus `path.unlink()`, which
    reads like a release and is not one: the accept thread had entered the
    syscall already, so it kept the socket alive underneath and stayed parked
    on a backlog nothing could reach. Every in-process run of `main()` added
    two such threads. The container exiting hid it, because they are daemons.
    """

    def setUp(self):
        super().setUp()
        self.mod, _ident, self.external = _fresh_mock_ot(self, dinfo={})
        self.external.mkdir(parents=True, exist_ok=True)

    def _stub(self, name="central_proxy.sock"):
        """Bind a stub and remember which thread it started.

        The thread is identified by difference rather than by name, because the
        name is the socket file's and is therefore reused across cases: looking
        one up by name found a thread an earlier failing case had leaked and
        asserted against that instead, so a single real failure reported two.
        """
        path = self.external / name
        before = set(threading.enumerate())
        with _captured_log():
            stub = self.mod.serve_unix(path)
        self.assertIsNotNone(stub, "the bind should have succeeded")
        started = [t for t in set(threading.enumerate()) - before
                   if t.name == path.name]
        self.assertEqual(len(started), 1, "serve_unix should start exactly one")
        self._threads = getattr(self, "_threads", {})
        self._threads[path] = started[0]
        return stub

    def _thread_for(self, path: Path):
        return getattr(self, "_threads", {}).get(path)

    def test_the_accept_thread_is_gone_after_close_unix(self):
        sock, path = self._stub()
        thread = self._thread_for(path)
        self.assertIsNotNone(thread, "serve_unix should have started one")
        self.mod.close_unix(sock, path)
        thread.join(self.STUB_JOIN_TIMEOUT)
        self.assertFalse(
            thread.is_alive(),
            "close_unix returned with the accept still parked",
        )

    def test_close_unix_releases_the_socket_and_the_path(self):
        sock, path = self._stub("bridge_service.sock")
        self.assertTrue(path.exists())
        self.mod.close_unix(sock, path)
        self.assertEqual(sock.fileno(), -1, "the descriptor should be closed")
        self.assertFalse(path.exists(), "the socket file should be unlinked")
        # And the path is free for a fresh bind, which is the point of
        # unlinking it: a restart must not meet its own leftovers.
        with _captured_log():
            again = self.mod.serve_unix(path)
        self.assertIsNotNone(again)
        self.addCleanup(self.mod.close_unix, *again)

    def test_a_missing_path_is_not_an_error(self):
        # The unlink races the volume being cleaned, and a shutdown that raises
        # here would skip the rest of the stubs in main()'s finally.
        sock, path = self._stub()
        path.unlink()
        self.mod.close_unix(sock, path)  # must not raise
        self.assertEqual(sock.fileno(), -1)

    def test_no_path_means_close_only(self):
        sock, path = self._stub()
        self.mod.close_unix(sock)
        self.assertEqual(sock.fileno(), -1)
        self.assertTrue(path.exists(), "close_unix(sock) must not unlink")
        path.unlink()

    def test_a_platform_that_refuses_shutdown_still_stops_the_thread(self):
        """The poll in _accept is the backstop, so prove it carries the case.

        shutdown() on a listening socket is what wakes the parked accept here,
        but it is only specified for connected sockets and other platforms
        answer ENOTCONN. With it forced to fail, the thread has to exit anyway
        -- via the timeout that lets the loop re-read _SHUTDOWN -- or the fix
        is Linux-only and silently so.
        """
        sock, path = self._stub()
        thread = self._thread_for(path)
        self.assertIsNotNone(thread)

        def refuse(_self, _how):
            raise OSError(107, "Transport endpoint is not connected")

        # On the class: a socket object's `shutdown` is a read-only slot, so it
        # cannot be replaced per instance.
        self.mod._SHUTDOWN.set()
        self.addCleanup(self.mod._SHUTDOWN.clear)
        with patch.object(socket.socket, "shutdown", refuse):
            self.mod.close_unix(sock, path)
        thread.join(self.mod._STUB_ACCEPT_POLL * 6)
        self.assertFalse(
            thread.is_alive(),
            "with shutdown() refused, only the accept timeout can end this "
            "thread; it did not",
        )

    def test_a_connection_to_a_stub_is_still_accepted_and_dropped(self):
        # The timeout is on the listener, so the loop is doing real work
        # between polls; a stub that stopped answering would be a regression
        # traded for the leak.
        sock, path = self._stub()
        self.addCleanup(self.mod.close_unix, sock, path)
        for _ in range(3):
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            client.settimeout(self.STUB_JOIN_TIMEOUT)
            client.connect(str(path))
            # The stub closes immediately, so a read sees EOF rather than
            # hanging -- that is the whole contract these sockets have.
            self.assertEqual(client.recv(16), b"")
            client.close()

    def test_main_leaves_no_stub_threads_behind(self):
        """The reason any of this matters: main() returns, it does not exit.

        Two threads per run, and this class's guard is what notices. Run twice,
        because one leak is invisible against a fresh process and the second
        run is where the accumulation shows.
        """
        self.mod.PORTS = [0]
        for run in range(2):
            with self.subTest(run=run):
                before = self._stub_threads()
                worker = threading.Thread(target=self.mod.main, daemon=True)
                with _captured_log():
                    worker.start()
                    paths = [self.external / n for n in self.mod.STUB_SOCKS]
                    deadline = time.monotonic() + 5
                    while (time.monotonic() < deadline
                           and not all(p.exists() for p in paths)):
                        time.sleep(0.02)
                    self.assertTrue(all(p.exists() for p in paths),
                                    "the stubs never came up")
                    self.assertEqual(len(self._stub_threads() - before), 2)
                    self.mod._SHUTDOWN.set()
                    worker.join(10)
                self.assertFalse(worker.is_alive(), "main() did not return")
                deadline = time.monotonic() + self.STUB_JOIN_TIMEOUT
                while (self._stub_threads() - before) and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertEqual(
                    sorted(t.name for t in self._stub_threads() - before), [],
                    "main() returned with its stub accept threads still parked",
                )
                self.assertFalse(any(p.exists() for p in paths),
                                 "main() left socket files on the volume")


class RemoteAuthAndBoundsTests(unittest.TestCase):
    def test_unauthenticated_non_loopback_refuses_secrets_and_mutations(self):
        mod, _ident, store = _fresh_mock_ot(
            self,
            dinfo={"did": "200000002", "model": "xiaomi.router.rd08"},
            secrets={
                "token": "secret-access-token-123",
                "bind_key": "secret-bind-key-456",
                "partner_id": "secret-partner-789",
                "miot_key": "0123456789abcdef",
            },
        )
        tok_resp = mod.reply_for({"id": 1, "method": "_sync.get_access_token"}, remote_peer=True)
        self.assertIn("error", tok_resp)
        self.assertEqual(tok_resp["error"]["code"], -401)
        self.assertNotIn("secret-access-token-123", json.dumps(tok_resp))

        info_resp = mod.reply_for({"id": 2, "method": "_internal.info"}, remote_peer=True)
        self.assertNotIn("bind_key", info_resp["params"])
        self.assertEqual(info_resp["params"]["partner_id"], "")

        upd_resp = mod.reply_for(
            {"id": 3, "method": "_internal.update_dtoken", "params": {"ntoken": "attacker"}},
            remote_peer=True,
        )
        self.assertIn("error", upd_resp)
        self.assertEqual(upd_resp["error"]["code"], -401)

        bind_resp = mod.reply_for({"id": 4, "method": "local.bind", "params": {}}, remote_peer=True)
        self.assertIn("error", bind_resp)
        self.assertFalse(mod.STORE.dinfo().get("bound"))

        # Loopback still works
        loop_tok = mod.reply_for({"id": 5, "method": "_sync.get_access_token"}, remote_peer=False)
        self.assertEqual(loop_tok["result"]["accessToken"], "secret-access-token-123")

    def test_oversized_single_json_and_params_rejected_before_parsing(self):
        mod, _ident, _store = _fresh_mock_ot(self, dinfo={"did": "200000002"})
        oversized = b'{"id":1,"method":"local.info","pad":"' + (b"x" * (mod._MAX_LINE + 128)) + b'"}'
        with self.assertRaises(ValueError):
            mod._take_request(oversized)
        too_many_params = {"id": 2, "method": "local.info", "params": list(range(mod._MAX_PARAMS + 1))}
        resp = mod.reply_for(too_many_params)
        self.assertIn("error", resp)


if __name__ == "__main__":
    unittest.main()
