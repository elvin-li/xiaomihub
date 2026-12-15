import importlib.util
import json
import os
import random
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import miio_info
from miio_frame import FF16, HEADER, HELLO, parse_hello_reply

REPO = Path(__file__).resolve().parents[1]

# Env that must not leak in from the caller: these decide whether the responder
# is allowed off loopback at all.
_CLEAN_ENV = {name: "" for name in ("XH_OFFLINE", "XH_MIIO_LAN_OFFLINE", "MIIO_LAN_PORT")}

#: The checkout's own identity directory. Nothing here may read or lock it.
CHECKOUT_IDENTITY = REPO / "identity" / "current"


def _load_miio_lan():
    spec = importlib.util.spec_from_file_location(
        "miio_lan_under_test", REPO / "lan" / "miio_lan.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class IdentitySandbox(unittest.TestCase):
    """Base: IDENTITY_DIR is a temporary directory, and the real one is watched.

    Most classes here already pointed IDENTITY_DIR at a temp dir before loading
    the module. Two did not — InfoGatewayTests and PacketLogTests — and both
    reach `handle_command`, which reads the identity through the store, so they
    used the checkout's `identity/current`: they read whatever dinfo/secrets an
    operator has there, and `IdentityStore._open_lock_file` created a real
    `identity.lock` (mkdir -p included) as a side effect of the read.

    Two things follow, and the second is why this is a base class rather than
    two setUp lines. Reading the real directory makes the assertions depend on
    a file the test did not write, so the same case can pass on a dev box and
    fail on a hub. And taking the real flock means `sh scripts/test.sh` on a
    hub serialises against the live readers of that lock — the shim, mock_ot
    and the lan daemons — for as long as the suite holds it.

    The refusal is asserted as well as prevented, and at the store's own door
    rather than by watching the directory. Watching it was the first attempt
    and it has a blind spot exactly here: the lock is opened O_CREAT without
    O_EXCL because it is meant to persist, so on a tree that already has one —
    which is every tree the suite has ever run on — a repeat offence changes no
    name, no inode and no mtime. Its arrival is only visible the first time.

    `STORE = IdentityStore(CURRENT)` runs at *module import* in
    lan/miio_lan.py, which is why the convention is to set IDENTITY_DIR before
    `_load_miio_lan()` and why forgetting it cannot be undone afterwards.
    """

    def setUp(self):
        super().setUp()
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        self.ident = Path(self.tmp.name)
        os.environ["IDENTITY_DIR"] = str(self.ident)
        self.addCleanup(_restore_identity_dir, self._ident_env)
        self.addCleanup(self.tmp.cleanup)

        import identity_store

        real_init = identity_store.IdentityStore.__init__
        checkout = CHECKOUT_IDENTITY.resolve()

        def guarded(store, root, *args, **kwargs):
            try:
                asked = Path(root).resolve()
            except (OSError, TypeError, ValueError):
                asked = None
            if asked == checkout:
                raise AssertionError(
                    f"this test opened the checkout's identity store at "
                    f"{CHECKOUT_IDENTITY} -- set IDENTITY_DIR to a temporary "
                    f"directory before loading the module under test"
                )
            return real_init(store, root, *args, **kwargs)

        guard = patch.object(identity_store.IdentityStore, "__init__", guarded)
        guard.start()
        self.addCleanup(guard.stop)


def _restore_identity_dir(previous):
    if previous is None:
        os.environ.pop("IDENTITY_DIR", None)
    else:
        os.environ["IDENTITY_DIR"] = previous


class FakeLanplane:
    """Stand-in for lib/lanplane.py: the gate answer without editing hub.yaml."""

    def __init__(self, *, open_gate=False, bind="127.0.0.1"):
        self._open = open_gate
        self._bind = bind

    def open_gate(self, _name):
        return self._open

    def bind_addr(self, _name, key="miio_bind"):
        # Mirrors the real one: loopback unless the gate is open.
        return self._bind if self._open else "127.0.0.1"

    def why_closed(self, _name):
        return "" if self._open else "lan_plane.enabled is false in hub.yaml"

    def risk(self, _name):
        return "second miio responder on the LAN"


class MiioLanTests(unittest.TestCase):
    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        self.ident = Path(self.tmp.name)
        os.environ["IDENTITY_DIR"] = str(self.ident)
        self.mod = _load_miio_lan()

    def tearDown(self):
        if self._ident_env is None:
            os.environ.pop("IDENTITY_DIR", None)
        else:
            os.environ["IDENTITY_DIR"] = self._ident_env
        self.tmp.cleanup()

    def _write_identity(self, dinfo: dict, secrets: dict | None = None) -> None:
        (self.ident / "dinfo.json").write_text(json.dumps(dinfo), encoding="utf-8")
        (self.ident / "secrets.json").write_text(
            json.dumps(secrets or {}), encoding="utf-8"
        )
        # The module caches the store against stat(). A real writer replaces
        # the files (new inode), but these tests rewrite them in place and
        # can land inside one clock tick, so say so explicitly rather than
        # depending on the fingerprint noticing.
        self.mod.invalidate_identity()

    def test_build_frame_parses_with_lib(self):
        self._write_identity({"did": "1990000423", "bound": True})
        raw = self.mod.build(0, checksum=self.mod.hello_checksum())
        self.assertEqual(len(raw), HEADER)
        parsed = parse_hello_reply(raw)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["did"], 1990000423)
        self.assertFalse(parsed["token_present"])

    def test_hello_checksum_withholds_token_when_bound(self):
        token = "a1" * 16
        self._write_identity({"did": "1", "bound": True}, {"token": token})
        self.assertEqual(self.mod.hello_checksum(), FF16)
        # factory (unbound) devices leak the token — mirror that behavior
        self._write_identity({"did": "1", "bound": False}, {"token": token})
        self.assertEqual(self.mod.hello_checksum(), bytes.fromhex(token))

    def test_handle_command_info_never_returns_token(self):
        token = "b2" * 16
        self._write_identity(
            {"did": "1990000423", "model": "xiaomi.router.rd08", "bound": True},
            {"token": token},
        )
        reply = self.mod.handle_command({"method": "miIO.info", "id": 7})
        self.assertEqual(reply["id"], 7)
        self.assertEqual(reply["result"]["token"], "")
        self.assertNotIn(token, json.dumps(reply))

    def test_decrypt_rejects_bad_input(self):
        if not self.mod.HAVE_AES:
            self.skipTest("cryptography not installed")
        tok = bytes(16)
        with self.assertRaises(ValueError):
            self.mod.decrypt(tok, b"")
        with self.assertRaises(ValueError):
            self.mod.decrypt(tok, b"\x00" * 15)  # not a whole AES block

    def test_encrypt_decrypt_roundtrip(self):
        if not self.mod.HAVE_AES:
            self.skipTest("cryptography not installed")
        tok = bytes(range(16))
        blob = self.mod.encrypt(tok, b'{"id":1}')
        self.assertEqual(len(blob) % 16, 0)
        self.assertEqual(self.mod.decrypt(tok, blob), b'{"id":1}')

    def test_encrypt_decrypt_empty_and_full_block(self):
        if not self.mod.HAVE_AES:
            self.skipTest("cryptography not installed")
        tok = bytes(range(16))
        # Empty plaintext pads to one full 0x10 block and round-trips.
        self.assertEqual(self.mod.decrypt(tok, self.mod.encrypt(tok, b"")), b"")
        exact = b"0123456789abcdef"  # already a whole block -> +16 pad bytes
        self.assertEqual(self.mod.decrypt(tok, self.mod.encrypt(tok, exact)), exact)

    def test_decrypt_rejects_inconsistent_pkcs7(self):
        if not self.mod.HAVE_AES:
            self.skipTest("cryptography not installed")
        tok = bytes(range(16))
        enc = self.mod.crypto(tok).encryptor()
        # Last byte claims pad=5 but the trailing bytes are not all 0x05.
        forged = enc.update(b"A" * 15 + bytes([5])) + enc.finalize()
        with self.assertRaises(ValueError):
            self.mod.decrypt(tok, forged)

    def test_send_swallows_oserror(self):
        class BoomSock:
            def sendto(self, data, peer):
                raise OSError("network is unreachable")

        # A failed reply must not raise out of the responder loop.
        self.mod._send(BoomSock(), b"x", ("10.0.0.9", 54321))

    def test_did_bytes_handles_missing_identity(self):
        # no dinfo.json at all
        self.assertEqual(self.mod.did_bytes(), b"\xff\xff\xff\xff")

    def test_token_bytes_accepts_hex_and_sixteen_ascii(self):
        hex_tok = "a1" * 16
        self._write_identity({"did": "1", "bound": False}, {"token": hex_tok})
        self.assertEqual(self.mod.token_bytes(), bytes.fromhex(hex_tok))

        # Same shape as uci miio_ot.ot.token / cloud_bind.token_ascii_hex input.
        # 16 hex digits would fromhex() to 8 bytes; the wire token is the ASCII.
        ascii_tok = "0123456789abcdef"
        self._write_identity({"did": "1", "bound": False}, {"token": ascii_tok})
        self.assertEqual(self.mod.token_bytes(), ascii_tok.encode("ascii"))

        self._write_identity({"did": "1", "bound": False}, {"token": "g" * 32})
        self.assertEqual(self.mod.token_bytes(), b"")
        self._write_identity({"did": "1", "bound": False}, {"token": "abcdefghijklmnoé"})
        self.assertEqual(self.mod.token_bytes(), b"")
        self._write_identity({"did": "1", "bound": False}, {"token": "short"})
        self.assertEqual(self.mod.token_bytes(), b"")

    def test_ascii_token_decrypts_config_router_and_hello_checksum(self):
        if not self.mod.HAVE_AES:
            self.skipTest("cryptography not installed")
        token = "0123456789abcdef"
        bind_key = "bindkeybindkey12"
        self._write_identity(
            {"did": "1990000423", "bound": False},
            {"token": token},
        )
        tok = token.encode("ascii")
        self.assertEqual(self.mod.hello_checksum(), tok)
        self.assertNotEqual(self.mod.hello_checksum(), FF16)
        hello = parse_hello_reply(
            self.mod.build(0, checksum=self.mod.hello_checksum())
        )
        self.assertTrue(hello["token_present"])

        req = {
            "id": 9,
            "method": "miIO.config_router",
            "params": {
                "ssid": "x",
                "passwd": "secret-wifi-password",
                "uid": 1,
                "bind_key": bind_key,
            },
        }
        payload = self.mod.encrypt(
            tok, json.dumps(req, separators=(",", ":")).encode()
        )
        frame = self.mod.build(0, payload)

        logs: list[str] = []
        log_patch = patch.object(self.mod, "log", logs.append)
        pkt_patch = patch.object(self.mod, "packet_log", logs.append)
        log_patch.start()
        pkt_patch.start()
        self.addCleanup(log_patch.stop)
        self.addCleanup(pkt_patch.stop)

        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        self.addCleanup(server.close)
        self.mod._register(server)
        worker = threading.Thread(target=self.mod.serve, args=(server,), daemon=True)
        worker.start()
        self.addCleanup(worker.join, 5.0)
        self.addCleanup(self.mod.close)

        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(client.close)
        client.settimeout(5.0)
        client.sendto(frame, server.getsockname())
        data, _peer = client.recvfrom(4096)
        self.assertGreater(len(data), HEADER)
        reply = json.loads(
            self.mod.decrypt(tok, data[HEADER:]).rstrip(b"\x00") or b"{}"
        )
        self.assertEqual(reply, {"id": 9, "result": ["ok"]})
        secrets = json.loads(
            (self.ident / "secrets.json").read_text(encoding="utf-8")
        )
        self.assertEqual(secrets.get("bind_key"), bind_key)
        self.assertEqual(secrets.get("token"), token)
        blob = "\n".join(logs)
        self.assertNotIn(token, blob)
        self.assertNotIn(bind_key, blob)
        self.assertNotIn("secret-wifi-password", blob)
        self.assertNotIn("encrypted frame dropped", blob)


class ConfigRouterTests(unittest.TestCase):
    """miIO.config_router persists bind_key / uid; it does not bind the device.

    The App sends bind_key and uid here so mock_ot can present them on
    _internal.info. passwd/ssid stay out of the store, bound stays false
    until cloud OT confirms, and none of those values reach a log line.
    """

    BIND_KEY = "bindkeybindkey12"
    PASSWD = "secret-wifi-password"
    SSID = "MyWiFi"
    UID = 1234567890

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        self.ident = Path(self.tmp.name)
        os.environ["IDENTITY_DIR"] = str(self.ident)
        self.mod = _load_miio_lan()
        self.logs: list[str] = []
        log_patch = patch.object(self.mod, "log", self.logs.append)
        pkt_patch = patch.object(self.mod, "packet_log", self.logs.append)
        log_patch.start()
        pkt_patch.start()
        self.addCleanup(log_patch.stop)
        self.addCleanup(pkt_patch.stop)

    def tearDown(self):
        if self._ident_env is None:
            os.environ.pop("IDENTITY_DIR", None)
        else:
            os.environ["IDENTITY_DIR"] = self._ident_env
        self.tmp.cleanup()

    def _cmd(self, params, mid=9):
        return self.mod.handle_command(
            {"method": "miIO.config_router", "id": mid, "params": params}
        )

    def _secrets(self) -> dict:
        path = self.ident / "secrets.json"
        if not path.exists():
            return {}
        return json.loads(path.read_text(encoding="utf-8"))

    def _dinfo(self) -> dict:
        path = self.ident / "dinfo.json"
        if not path.exists():
            return {}
        return json.loads(path.read_text(encoding="utf-8"))

    def _assert_no_secret_in_logs(self, *values: str) -> None:
        blob = "\n".join(self.logs)
        for value in values:
            self.assertNotIn(value, blob)
        self.assertNotIn("bind_key", blob)
        self.assertNotIn("passwd", blob)
        self.assertNotIn("token", blob)

    def test_config_router_persists_bind_key_and_uid(self):
        reply = self._cmd(
            {
                "ssid": self.SSID,
                "passwd": self.PASSWD,
                "uid": self.UID,
                "bind_key": self.BIND_KEY,
            }
        )
        self.assertEqual(reply, {"id": 9, "result": ["ok"]})
        secrets = self._secrets()
        self.assertEqual(secrets.get("bind_key"), self.BIND_KEY)
        self.assertEqual(secrets.get("partner_id"), str(self.UID))
        self.assertNotIn("passwd", secrets)
        self.assertNotIn("ssid", secrets)
        raw = (self.ident / "secrets.json").read_text(encoding="utf-8")
        self.assertNotIn(self.PASSWD, raw)
        self.assertNotIn(self.SSID, raw)
        self.assertFalse(self._dinfo().get("bound"))
        self._assert_no_secret_in_logs(self.BIND_KEY, self.PASSWD, str(self.UID))

    def test_config_router_without_bind_key_still_ok(self):
        reply = self._cmd(
            {"ssid": self.SSID, "passwd": self.PASSWD, "uid": self.UID}, mid=3
        )
        self.assertEqual(reply, {"id": 3, "result": ["ok"]})
        secrets = self._secrets()
        self.assertNotIn("bind_key", secrets)
        self.assertNotIn("partner_id", secrets)
        self.assertFalse(self._dinfo().get("bound"))
        self._assert_no_secret_in_logs(self.PASSWD, str(self.UID))

    def test_config_router_blank_or_non_string_bind_key_does_not_persist(self):
        for key in ("", "   ", 12345, None, ["x"]):
            with self.subTest(bind_key=key):
                self.logs.clear()
                reply = self._cmd({"bind_key": key, "uid": self.UID, "passwd": self.PASSWD})
                self.assertEqual(reply["result"], ["ok"])
                secrets = self._secrets()
                self.assertNotIn("bind_key", secrets)
                self.assertNotIn("partner_id", secrets)

    def test_config_router_store_error_still_returns_ok(self):
        with patch.object(self.mod.STORE, "save_public", side_effect=OSError("erofs")):
            reply = self._cmd({"bind_key": self.BIND_KEY, "uid": self.UID})
        self.assertEqual(reply, {"id": 9, "result": ["ok"]})
        self.assertNotIn("bind_key", self._secrets())
        blob = "\n".join(self.logs)
        self.assertNotIn(self.BIND_KEY, blob)
        self.assertNotIn(str(self.UID), blob)


class ReplyIdTests(unittest.TestCase):
    """Every reply this responder builds, not only miIO.info.

    serve() encrypts `json.dumps(handle_command(...))` and the id comes
    straight off the request, so a value json.loads accepts and json.dumps
    writes back out unchanged costs the App the whole reply — it cannot parse
    the body at all. miio_info.message_id() folds those values, and
    handle_command answered four of its five methods with a hand-built
    `{"id": mid, ...}` that never saw it.
    """

    # The methods handle_command answers, plus one it does not know: the
    # catch-all echoes the id as well.
    METHODS = ("miIO.info", "get_properties", "miIO.ota", "miIO.config_router",
               "set_properties", "no.such.method")
    # json.loads reads all three of these (RFC 8259 §6 defines none of them);
    # a container hides the same token one level down.
    NOT_JSON = (float("inf"), float("-inf"), float("nan"),
                [float("nan")], {"x": float("inf")})

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["IDENTITY_DIR"] = self.tmp.name
        self.mod = _load_miio_lan()
        (Path(self.tmp.name) / "dinfo.json").write_text(
            json.dumps({"did": "1990000423", "model": "xiaomi.router.rd08"}),
            encoding="utf-8",
        )

    def tearDown(self):
        if self._ident_env is None:
            os.environ.pop("IDENTITY_DIR", None)
        else:
            os.environ["IDENTITY_DIR"] = self._ident_env
        self.tmp.cleanup()

    def _encoded(self, req: dict) -> str:
        # The encoder serve() uses, argument for argument.
        return json.dumps(self.mod.handle_command(req), separators=(",", ":"))

    def test_every_reply_is_standard_json_whatever_the_request_id_was(self):
        def refuse(token):
            raise AssertionError(f"reply is not standard JSON: {token}")

        for method in self.METHODS:
            for mid in self.NOT_JSON:
                with self.subTest(method=method, mid=mid):
                    text = self._encoded({"method": method, "id": mid})
                    json.loads(text, parse_constant=refuse)
                    self.assertEqual(json.loads(text)["id"], 1)

    def test_an_id_a_client_can_correlate_is_still_echoed(self):
        for mid in (0, 7, -1, 4294967295, 1.5, "42", True):
            for method in self.METHODS:
                with self.subTest(method=method, mid=mid):
                    reply = self.mod.handle_command({"method": method, "id": mid})
                    self.assertEqual(reply["id"], mid)

    def test_a_request_with_no_id_answers_the_documented_one(self):
        for method in self.METHODS:
            with self.subTest(method=method):
                self.assertEqual(
                    self.mod.handle_command({"method": method})["id"], 1
                )


class InfoGatewayTests(IdentitySandbox):
    """netif.gw in the App-visible reply is hub.yaml's production.host.

    The responder used to build it as `get("production.host") or
    "192.168.1.202"`: no default passed to get(), one applied after. hubconf
    honours a caller default only for an *absent* key, so `production.host:`
    written with no value read exactly like a hub.yaml that never named a
    gateway, and this reply told the App the live CAP was it. The dialling
    half of the same key is already refused in lib/device_list.py and
    lib/miio_discover.py; this is the publishing half.
    """

    def setUp(self):
        # IdentitySandbox first: the module reads the identity through the
        # store, and this class used the checkout's own directory.
        super().setUp()
        self.mod = _load_miio_lan()
        env = patch.dict("os.environ", {"MIIO_ADVERTISE_IP": "192.168.1.206"})
        env.start()
        self.addCleanup(env.stop)

    def _gw(self, configured=None, *, absent=False):
        def fake(dotted, default=""):
            if dotted != "production.host":
                return default
            return default if absent else configured

        # miio_info owns the grammar and binds `get` at import; patch there.
        with patch.object(miio_info, "get", side_effect=fake):
            reply = self.mod.handle_command({"method": "miIO.info", "id": 5})
        self.assertEqual(reply["id"], 5)
        return reply["result"]["netif"]["gw"]

    def test_a_blank_key_does_not_publish_the_production_gateway(self):
        for configured in ("", "   ", None):
            with self.subTest(configured=configured):
                self.assertEqual(self._gw(configured), miio_info.NO_GATEWAY)

    def test_an_absent_key_still_publishes_the_documented_default(self):
        self.assertEqual(self._gw(absent=True), miio_info.DEFAULT_GW)

    def test_a_configured_gateway_is_published_as_written(self):
        self.assertEqual(self._gw("192.168.9.9"), "192.168.9.9")

    def test_the_checked_in_hub_yaml_is_unchanged_by_this(self):
        # No patch: the repo's own hub.yaml names the gateway, and the reply
        # has to keep saying so.
        reply = self.mod.handle_command({"method": "miIO.info", "id": 1})
        self.assertEqual(reply["result"]["netif"]["gw"], "192.168.1.202")


class PortEnvTests(unittest.TestCase):
    """MIIO_LAN_PORT is hand-set and lands in bind(), which answers junk with
    OverflowError — not an OSError — so it is validated where it is read."""

    def setUp(self):
        self.mod = _load_miio_lan()

    def test_valid_port(self):
        self.assertEqual(self.mod.env_port("5000"), 5000)
        self.assertEqual(self.mod.env_port(" 5000 "), 5000)
        self.assertEqual(self.mod.env_port("65535"), 65535)

    def test_junk_falls_back_to_default(self):
        for bad in ("abc", "", "   ", "0", "-1", "65536", "99999", "1e3", "54321x", 5):
            with self.subTest(bad=bad):
                self.assertEqual(self.mod.env_port(bad), self.mod.DEFAULT_PORT)

    def test_module_import_survives_junk_env(self):
        # This used to be a ValueError at import: the whole LAN unit died on a
        # typo in one env var, before a single line of its own logging.
        with patch.dict("os.environ", {"MIIO_LAN_PORT": "abc"}):
            mod = _load_miio_lan()
        self.assertEqual(mod.PORT, 54321)
        with patch.dict("os.environ", {"MIIO_LAN_PORT": "99999"}):
            mod = _load_miio_lan()
        self.assertEqual(mod.PORT, 54321)
        with patch.dict("os.environ", {"MIIO_LAN_PORT": "15432"}):
            mod = _load_miio_lan()
        self.assertEqual(mod.PORT, 15432)


class BindableTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_miio_lan()

    def test_accepts_wildcard_and_dotted_quads(self):
        self.assertEqual(self.mod._bindable("0.0.0.0"), "0.0.0.0")
        self.assertEqual(self.mod._bindable(" 192.168.1.206 "), "192.168.1.206")
        self.assertEqual(self.mod._bindable("127.0.0.1"), "127.0.0.1")

    def test_rejects_junk_and_unusable_addresses(self):
        for bad in ("", "   ", "192.168.001.206", "224.0.0.251", "255.255.255.255",
                    "0.0.0.1", "192.168.1.206:54321", "example.com", "::1", None, 42,
                    "192.168.1.202"):
            with self.subTest(bad=bad):
                self.assertEqual(self.mod._bindable(bad), "")

    def test_the_wildcard_is_the_exception_not_the_whole_block(self):
        """0.0.0.0/8 minus 0.0.0.0 is refused, like everything from 224 up.

        The check was `addr.packed[0] >= 224`, so the whole of 0.0.0.0/8 read
        as an ordinary unicast address. Only 0.0.0.0 means anything to bind():
        the rest is "this network", which no interface holds, so bind() answers
        it with EADDRNOTAVAIL exactly as it answers 224.0.0.1 -- and it is one
        keystroke from the wildcard hub.yaml documents, not an exotic value.

        Accepted, it was worse than garbage: bind_target() handed it back as a
        LAN address with no reason attached, main() logged "LAN mode on
        0.0.0.1:54321" with the gate's risk note, and then SystemExit(1) out of
        the failed bind ended the worker *thread* silently, so lan/run.py lost
        the responder while `xh lan status` still showed the gate armed.
        """
        self.assertEqual(self.mod._bindable("0.0.0.0"), "0.0.0.0")
        self.assertEqual(self.mod._bindable(" 0.0.0.0 "), "0.0.0.0")
        for bad in ("0.0.0.1", "0.0.1.0", "0.1.2.3", "0.255.255.255"):
            with self.subTest(bad=bad):
                self.assertEqual(self.mod._bindable(bad), "")

    def test_the_refused_band_degrades_to_loopback_with_a_reason(self):
        # The point of refusing it here rather than at the socket: the same
        # outcome any other unusable value gets.
        gates = FakeLanplane(open_gate=True, bind="0.0.0.1")
        with patch.object(self.mod, "lanplane", gates), \
                patch.dict("os.environ", _CLEAN_ENV):
            addr, why = self.mod.bind_target()
        self.assertEqual(addr, self.mod.LOOPBACK)
        self.assertIn("miio_bind", why)
        self.assertIn("0.0.0.1", why)


class BindTargetTests(unittest.TestCase):
    """The one place that decides whether this unit leaves loopback."""

    def setUp(self):
        self.mod = _load_miio_lan()
        env = patch.dict("os.environ", _CLEAN_ENV)
        env.start()
        self.addCleanup(env.stop)

    def test_real_hub_yaml_binds_the_lan_address(self):
        # 54321 is on for official-RE hello; bind follows lan_plane.miio_bind
        # (192.168.1.206, not 0.0.0.0: vendor client keeps 127.0.0.1:54321).
        bind, why = self.mod.bind_target()
        self.assertEqual(bind, "192.168.1.206")
        self.assertEqual(why, "")

    def test_closed_gate_wins_over_a_configured_lan_address(self):
        self.mod.lanplane = FakeLanplane(open_gate=False, bind="0.0.0.0")
        bind, why = self.mod.bind_target()
        self.assertEqual(bind, "127.0.0.1")
        self.assertIn("lan_plane.enabled is false", why)

    def test_open_gate_uses_the_configured_address(self):
        self.mod.lanplane = FakeLanplane(open_gate=True, bind="192.168.1.206")
        self.assertEqual(self.mod.bind_target(), ("192.168.1.206", ""))

    def test_open_gate_with_junk_bind_address_stays_on_loopback(self):
        self.mod.lanplane = FakeLanplane(open_gate=True, bind="192.168.001.206")
        bind, why = self.mod.bind_target()
        self.assertEqual(bind, "127.0.0.1")
        self.assertIn("miio_bind", why)

    def test_open_gate_with_production_cap_stays_on_loopback(self):
        """lan_plane.miio_bind=192.168.1.202 would put 54321 on 主."""
        self.mod.lanplane = FakeLanplane(open_gate=True, bind="192.168.1.202")
        bind, why = self.mod.bind_target()
        self.assertEqual(bind, "127.0.0.1")
        self.assertIn("miio_bind", why)

    def test_offline_floor_pins_an_open_gate_to_loopback(self):
        self.mod.lanplane = FakeLanplane(open_gate=True, bind="0.0.0.0")
        for var in ("XH_OFFLINE", "XH_MIIO_LAN_OFFLINE"):
            with self.subTest(var=var), patch.dict("os.environ", {var: "1"}):
                bind, why = self.mod.bind_target()
                self.assertEqual(bind, "127.0.0.1")
                self.assertIn(var, why)

    def test_offline_floor_cannot_arm_a_closed_gate(self):
        # A floor only silences: "off" is not a value that opens anything.
        self.mod.lanplane = FakeLanplane(open_gate=False, bind="0.0.0.0")
        with patch.dict("os.environ", {"XH_OFFLINE": "off"}):
            self.assertFalse(self.mod.offline_mode())
            self.assertEqual(self.mod.bind_target()[0], "127.0.0.1")


class StoreFailureTests(unittest.TestCase):
    """identity/current is mounted read-only and the store flocks inside it, so
    a read can fail at any time. It must not kill the responder thread."""

    class BoomStore:
        def dinfo(self):
            raise OSError("[Errno 30] Read-only file system: 'identity.lock'")

        def secrets(self):
            raise TimeoutError("identity store lock timeout after 5.0s")

    def setUp(self):
        self.mod = _load_miio_lan()
        self.mod.STORE = self.BoomStore()

    def test_reads_degrade_instead_of_raising(self):
        self.assertEqual(self.mod._dinfo(), {})
        self.assertEqual(self.mod._secrets(), {})
        self.assertEqual(self.mod.did_bytes(), b"\xff\xff\xff\xff")
        self.assertEqual(self.mod.token_bytes(), b"")
        self.assertEqual(self.mod.hello_checksum(), FF16)

    def test_hello_and_info_still_answer(self):
        raw = self.mod.build(0, checksum=self.mod.hello_checksum())
        parsed = parse_hello_reply(raw)
        self.assertIsNotNone(parsed)
        self.assertFalse(parsed["token_present"])
        reply = self.mod.handle_command({"method": "miIO.info", "id": 3})
        self.assertEqual(reply["id"], 3)
        self.assertEqual(reply["result"]["token"], "")

    def test_hello_is_answered_with_the_store_broken(self):
        # The regression: one hello used to take the responder thread down with
        # a NotADirectoryError, and the unit with it.
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        self.addCleanup(server.close)
        self.mod._register(server)
        worker = threading.Thread(target=self.mod.serve, args=(server,), daemon=True)
        worker.start()
        # Cleanups run last-in first-out: close() has to unblock the recvfrom
        # before the join, or the join is the one waiting out its timeout.
        self.addCleanup(worker.join, 5.0)
        self.addCleanup(self.mod.close)

        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(client.close)
        client.settimeout(5.0)
        client.sendto(HELLO, server.getsockname())
        data, _peer = client.recvfrom(1024)
        self.assertEqual(len(data), HEADER)
        self.assertIsNotNone(parse_hello_reply(data))
        self.assertTrue(worker.is_alive())

    def test_non_dict_store_answer_is_ignored(self):
        class OddStore:
            def dinfo(self):
                return ["not", "a", "dict"]

            def secrets(self):
                return None

        self.mod.STORE = OddStore()
        self.assertEqual(self.mod._dinfo(), {})
        self.assertEqual(self.mod._secrets(), {})


class IdentityCacheTests(unittest.TestCase):
    """Answering a hello must not cost several store cycles.

    hello_checksum() read dinfo and secrets, then build() read dinfo again
    for the did and secrets again for the checksum — three or four
    cross-process flock cycles and six file reads for one unauthenticated
    UDP packet, which is both an amplification lever and a source of
    incoherent replies (did from before a concurrent write, token from
    after). identity() takes one snapshot per packet and caches it against
    the store files' stat().
    """

    class CountingStore:
        """Wraps a real store and counts the reads that reach it."""

        def __init__(self, inner):
            self._inner = inner
            self.dinfo_path = inner.dinfo_path
            self.secrets_path = inner.secrets_path
            self.reads = 0

        def dinfo(self):
            self.reads += 1
            return self._inner.dinfo()

        def secrets(self):
            self.reads += 1
            return self._inner.secrets()

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        self.ident = Path(self.tmp.name)
        os.environ["IDENTITY_DIR"] = str(self.ident)
        self.mod = _load_miio_lan()
        self.store = self.CountingStore(self.mod.STORE)
        self.mod.STORE = self.store
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self._restore_env)

    def _restore_env(self):
        if self._ident_env is None:
            os.environ.pop("IDENTITY_DIR", None)
        else:
            os.environ["IDENTITY_DIR"] = self._ident_env

    def _write(self, dinfo, secrets=None):
        self.mod.STORE._inner.save_public(dinfo)
        if secrets:
            self.mod.STORE._inner.save_public(secrets)

    def test_one_hello_reads_the_store_once(self):
        self._write({"did": "1990000423"})
        self.store.reads = 0
        snapshot = self.mod.identity()
        self.mod.build(0, checksum=self.mod.hello_checksum(snapshot), snapshot=snapshot)
        # dinfo + secrets, once each. Previously six.
        self.assertEqual(self.store.reads, 2)

    def test_repeated_packets_do_not_re_read_an_unchanged_store(self):
        self._write({"did": "1990000423"})
        self.mod.identity()
        self.store.reads = 0
        for _ in range(50):
            snapshot = self.mod.identity()
            self.mod.build(0, checksum=self.mod.hello_checksum(snapshot), snapshot=snapshot)
        self.assertEqual(self.store.reads, 0)

    def test_a_write_is_visible_without_an_explicit_invalidation(self):
        # The real path: another process replaces the file, so the inode and
        # mtime change and the fingerprint notices on the next packet.
        self._write({"did": "1990000423"})
        self.assertEqual(self.mod.identity()[0]["did"], "1990000423")
        self._write({"did": "1990000999"})
        self.assertEqual(self.mod.identity()[0]["did"], "1990000999")

    def test_snapshot_is_coherent_across_a_write(self):
        token = "c3" * 16
        self._write({"did": "1990000423"})
        self.mod.STORE._inner.save_public({"token": token})
        snapshot = self.mod.identity()
        # Rewriting identity now must not change the frame already being
        # built from the snapshot in hand.
        self._write({"did": "1990000999"})
        frame = self.mod.build(0, checksum=self.mod.hello_checksum(snapshot),
                               snapshot=snapshot)
        self.assertEqual(parse_hello_reply(frame)["did"], 1990000423)

    def test_callers_cannot_poison_the_cache(self):
        self._write({"did": "1990000423"})
        info, sec = self.mod.identity()
        info["did"] = "666"
        sec["token"] = "poisoned"
        again_info, again_sec = self.mod.identity()
        self.assertEqual(again_info["did"], "1990000423")
        self.assertNotIn("token", again_sec)

    def test_a_store_without_paths_is_never_cached(self):
        # StoreFailureTests uses a stand-in with no dinfo_path; that must
        # read through every time rather than cache a stand-in's answer.
        class Pathless:
            calls = 0

            def dinfo(self):
                type(self).calls += 1
                return {"did": "7"}

            def secrets(self):
                return {}

        self.mod.STORE = Pathless()
        self.assertIsNone(self.mod._store_key())
        self.mod.identity()
        self.mod.identity()
        self.assertEqual(Pathless.calls, 2)

    def test_a_missing_store_is_a_stable_fingerprint(self):
        # No dinfo.json at all: still cacheable, still empty, and still
        # answers a hello with the broadcast did.
        self.assertEqual(self.mod.identity()[0]["did"], "")
        self.store.reads = 0
        self.mod.identity()
        self.assertEqual(self.store.reads, 0)
        self.assertEqual(self.mod.did_bytes(), b"\xff\xff\xff\xff")

    def test_junk_frames_never_reach_the_store(self):
        class ExplodingReads:
            """Real paths (so the fingerprint still works), no reads allowed."""

            def __init__(self, paths):
                self.dinfo_path, self.secrets_path = paths

            def dinfo(self):
                raise AssertionError("a junk frame reached the identity store")

            secrets = dinfo

        self._write({"did": "1990000423"})
        self.mod.identity()  # warm the cache, then forbid any further read
        self.mod.STORE = ExplodingReads(
            (self.store.dinfo_path, self.store.secrets_path)
        )
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        self.addCleanup(sock.close)
        self.mod._register(sock)
        worker = threading.Thread(target=self.mod.serve, args=(sock,), daemon=True)
        worker.start()
        self.addCleanup(worker.join, 5.0)
        self.addCleanup(self.mod.close)

        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(client.close)
        client.settimeout(1.0)
        for junk in (b"", b"x", b"\x21\x31", b"not-a-miio-frame"):
            client.sendto(junk, sock.getsockname())
        client.sendto(HELLO, sock.getsockname())
        data, _peer = client.recvfrom(1024)
        self.assertEqual(parse_hello_reply(data)["did"], 1990000423)
        self.assertTrue(worker.is_alive())


class IdentityTornReadTests(unittest.TestCase):
    """A did from before a write and a token from after describe nobody.

    identity() reads the two halves through two calls, and IdentityStore takes
    a fresh flock for each, so a writer can commit in the gap between them.
    The fingerprint re-stat that follows noticed, but it only decided whether
    to *cache* the pair -- the torn pair was still returned and still went out
    on the wire. The store is driven from inside that gap here so the race is
    a fixture rather than a coin toss.
    """

    class RacingStore:
        """A real store with a writer landing inside every dinfo/secrets gap.

        Real paths, so the fingerprint still works; the writes go through the
        inner store, so they are the same os.replace() a real writer does.
        """

        def __init__(self, inner, writes):
            self._inner = inner
            self.dinfo_path = inner.dinfo_path
            self.secrets_path = inner.secrets_path
            self._writes = list(writes)
            self.reads = 0
            self.commits = 0

        def dinfo(self):
            self.reads += 1
            return self._inner.dinfo()

        def secrets(self):
            self.reads += 1
            if self._writes:
                self._inner.save_public(self._writes.pop(0))
                self.commits += 1
            return self._inner.secrets()

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["IDENTITY_DIR"] = self.tmp.name
        self.mod = _load_miio_lan()
        self.inner = self.mod.STORE
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self._restore_env)

    def _restore_env(self):
        if self._ident_env is None:
            os.environ.pop("IDENTITY_DIR", None)
        else:
            os.environ["IDENTITY_DIR"] = self._ident_env

    def _race(self, writes):
        store = self.mod.STORE = self.RacingStore(self.inner, writes)
        self.mod.invalidate_identity()
        return store

    def test_a_write_between_the_two_reads_is_not_handed_back(self):
        old, new = "a1" * 16, "b2" * 16
        self.inner.save_public({"did": "1990000423", "token": old})
        store = self._race([{"did": "1990000999", "token": new}])

        info, sec = self.mod.identity()

        self.assertEqual(store.commits, 1, "the race did not happen")
        # Either identity whole is fine; one did with the other's token is not.
        self.assertIn((info["did"], sec.get("token")),
                      [("1990000423", old), ("1990000999", new)])

    def test_the_retried_read_is_cached_like_any_other(self):
        self.inner.save_public({"did": "1990000423", "token": "a1" * 16})
        store = self._race([{"did": "1990000999", "token": "b2" * 16}])
        self.mod.identity()
        store.reads = 0

        self.mod.identity()

        # The pair that settled is a snapshot of one instant, so the next
        # packet is entitled to it without touching the store again.
        self.assertEqual(store.reads, 0)

    def test_a_store_rewritten_under_every_read_answers_without_a_token(self):
        # A writer in a loop can keep the fingerprint moving forever. The
        # reply loses its token (the path this module already has for a store
        # with no token); it does not lose the did, which is a whole read.
        churn = [{"did": "1990000423", "token": f"{n:02x}" * 16}
                 for n in range(50)]
        self._race(churn)
        seen = []
        self.mod.packet_log = seen.append

        info, sec = self.mod.identity()

        self.assertEqual(sec, {})
        self.assertEqual(info["did"], "1990000423")
        self.assertEqual(len(seen), 1, seen)
        self.assertIn("two instants", seen[0])

    def test_an_unsettled_read_costs_a_bounded_number_of_store_cycles(self):
        # This runs on an unauthenticated packet path, so "retry until
        # coherent" would hand a writer the responder's receive loop.
        store = self._race([{"did": "1990000423", "token": f"{n:02x}" * 16}
                            for n in range(50)])
        self.mod.packet_log = lambda _msg: None

        self.mod.identity()

        self.assertEqual(store.reads, 2 * self.mod._ID_READ_ATTEMPTS)

    def test_an_unsettled_read_is_not_cached(self):
        store = self._race([{"did": "1990000423", "token": f"{n:02x}" * 16}
                            for n in range(50)])
        self.mod.packet_log = lambda _msg: None
        self.mod.identity()
        store._writes.clear()  # the churn stops; the store is quiet again
        store.reads = 0

        info, sec = self.mod.identity()

        # Nothing coherent was cached, so the next packet reads through and
        # gets its token back rather than inheriting the withheld one.
        self.assertEqual(store.reads, 2)
        self.assertTrue(sec.get("token"))
        self.assertEqual(info["did"], "1990000423")

    def test_a_torn_pair_never_reaches_a_reply(self):
        # End to end: the checksum in a hello reply is built from the header
        # (which carries the did) and the token together, so a pair from two
        # instants makes a frame the App rejects.
        old, new = "a1" * 16, "b2" * 16
        self.inner.save_public({"did": "1990000423", "token": old})
        self._race([{"did": "1990000999", "token": new}])

        snapshot = self.mod.identity()
        frame = self.mod.build(0, checksum=self.mod.hello_checksum(snapshot),
                               snapshot=snapshot)

        did = parse_hello_reply(frame)["did"]
        expected = {1990000423: old, 1990000999: new}[did]
        self.assertEqual(snapshot[1].get("token"), expected)


class ReplyAmplificationTests(unittest.TestCase):
    """A datagram must not buy a reply several times its own size.

    This responder answers to whatever source address the datagram claimed,
    and UDP source addresses cost nothing to forge, so the ratio between a
    request and its reply is the whole of the reflection available here.

    Every field of the reply is bounded — did/model/mac at 128 characters,
    fw_ver at 32, the three netif addresses to dotted quads — except the id,
    which is the only one the sender chooses. `recvfrom(4096)` bounds the
    request, but json.dumps re-encodes a non-ascii character as `\\uXXXX` and
    an astral one as a 12-byte surrogate pair, so a full datagram of U+1F600
    came back about three times larger than it arrived.

    Reachable by any peer on the segment while the store holds an unbound
    identity: hello_checksum() hands the token to whoever sends a 32-byte
    hello ("factory devices leak the token here"), and the token is the whole
    of what the encrypted path checks.
    """

    REQUEST_CAP = 4096  # serve()'s recvfrom()

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self._restore_env)
        os.environ["IDENTITY_DIR"] = self.tmp.name
        self.mod = _load_miio_lan()
        if not self.mod.HAVE_AES:
            self.skipTest("cryptography is not installed in this image")
        self.token = "c3" * 16
        # Unbound on purpose: that is the state in which a hello leaks the
        # token, so the encrypted path below needs nothing this peer was given.
        self.mod.STORE.save_public({"did": "1990000423",
                                    "model": "xiaomi.router.rd08"})
        self.mod.STORE.save_public({"token": self.token})

    def _restore_env(self):
        if self._ident_env is None:
            os.environ.pop("IDENTITY_DIR", None)
        else:
            os.environ["IDENTITY_DIR"] = self._ident_env

    def _responder(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        self.addCleanup(sock.close)
        self.mod._register(sock)
        worker = threading.Thread(target=self.mod.serve, args=(sock,), daemon=True)
        worker.start()
        self.addCleanup(worker.join, 5.0)
        self.addCleanup(self.mod.close)
        return sock, worker

    def _frame(self, request: dict) -> bytes:
        """One encrypted frame carrying `request`, built the way a peer would.

        ensure_ascii=False so a non-ascii id costs its utf-8 width on the way
        in, which is what makes the escaped form on the way out an
        amplification rather than a round trip.
        """
        tok = bytes.fromhex(self.token)
        raw = json.dumps(request, separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
        return self.mod.build(0, self.mod.encrypt(tok, raw))

    def test_a_hello_still_leaks_the_token_this_case_depends_on(self):
        # Not a claim about what is desirable — it is the documented miio
        # behaviour for an unbound device, and it is the reason the bound on
        # the reply cannot be left to authentication.
        self.assertEqual(self.mod.hello_checksum()[:16], bytes.fromhex(self.token))

    def test_a_full_datagram_cannot_buy_a_larger_reply(self):
        sock, worker = self._responder()
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(client.close)
        client.settimeout(3.0)
        # An ascii character costs 1 request byte and comes back as 1, a BMP
        # one costs 3 and came back as 6, an astral one costs 4 and came back
        # as 12. AES-CBC pads to a block, so leave one block of room.
        overhead = len('{"method":"miIO.info","id":""}')
        for name, ch, cost in (("ascii", "a", 1),
                               ("bmp", "\ufffd", 3),
                               ("astral", "\U0001f600", 4)):
            with self.subTest(encoding=name):
                room = self.REQUEST_CAP - self.mod.HEADER - 16 - overhead
                mid = ch * (room // cost)
                frame = self._frame({"method": "miIO.info", "id": mid})
                self.assertLessEqual(len(frame), self.REQUEST_CAP)
                client.sendto(frame, sock.getsockname())
                reply, _peer = client.recvfrom(131072)
                self.assertLessEqual(
                    len(reply), len(frame),
                    f"a {len(frame)}-byte datagram bought a {len(reply)}-byte "
                    f"reply ({len(reply) / len(frame):.2f}x)",
                )
        self.assertTrue(worker.is_alive())

    def test_an_id_a_client_could_correlate_still_comes_back(self):
        # The bound must not cost an ordinary labelled request its label.
        sock, worker = self._responder()
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(client.close)
        client.settimeout(3.0)
        tok = bytes.fromhex(self.token)
        for mid in (7, "req-42", "x" * miio_info.MAX_ID_CHARS):
            with self.subTest(mid=mid if isinstance(mid, int) else len(mid)):
                client.sendto(self._frame({"method": "miIO.info", "id": mid}),
                              sock.getsockname())
                reply, _peer = client.recvfrom(131072)
                body = json.loads(self.mod.decrypt(tok, reply[self.mod.HEADER:]))
                self.assertEqual(body["id"], mid)
        self.assertTrue(worker.is_alive())


class ServeFuzzTests(IdentitySandbox):
    """No datagram may end serve(), and no reply may leave as invalid JSON.

    Every guard in the receive loop is written against a shape someone thought
    of. This asks the complementary question -- whether a shape nobody thought
    of ends the loop -- by driving the real serve() over a real loopback socket
    with a corpus that is generated rather than enumerated.

    What ends the loop is worse than one dropped packet. serve() returning or
    raising kills the worker thread, lan/run.py's _supervise() sees a worker
    exit and returns 1, and the container that goes down carries the mDNS
    advertiser with it -- so one malformed datagram would take the whole LAN
    plane off the segment, and `restart: unless-stopped` would make it a loop
    for as long as the sender keeps sending.

    The token is planted and the identity left unbound on purpose. That is not
    a shortcut past authentication: hello_checksum() hands the token to whoever
    sends a 32-byte hello while the store is unbound ("factory devices leak the
    token here", asserted by ReplyAmplificationTests), so the encrypted branch
    is reachable by any peer on the segment and has to be fuzzed as such.

    Seeded, so a failure is reproducible and the suite's cost is fixed. The
    corpus is deliberately weighted: uniformly random bytes almost never get
    past the four-byte magic, so most of it is mutations of a frame that was
    valid, which is where the parsing actually happens.

    Loopback only, and nothing here reads hub.yaml or the LAN.
    """

    #: Enough that the mutation cases cover each field of the header several
    #: times over, while the class stays around a second. The standalone sweep
    #: this was distilled from ran 60k cases across six seeds with no failure.
    CASES = 1500
    SEED = 20260828

    def setUp(self):
        super().setUp()
        self.mod = _load_miio_lan()
        if not self.mod.HAVE_AES:
            self.skipTest("cryptography is not installed in this image")
        self.token = "c3" * 16
        self.mod.STORE.save_public({"did": "1990000423",
                                    "model": "xiaomi.router.rd08"})
        self.mod.STORE.save_public({"token": self.token})
        self.tok = bytes.fromhex(self.token)
        # The loop logs one line per rejected packet, and the corpus is nearly
        # all rejections.
        for name in ("packet_log", "log"):
            quiet = patch.object(self.mod, name, lambda *a, **k: None)
            quiet.start()
            self.addCleanup(quiet.stop)

    def _responder(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        self.addCleanup(sock.close)
        self.mod._register(sock)
        worker = threading.Thread(target=self.mod.serve, args=(sock,), daemon=True)
        worker.start()
        self.addCleanup(worker.join, 5.0)
        self.addCleanup(self.mod.close)
        return sock, worker

    def _encrypted(self, raw: bytes) -> bytes:
        """A frame whose payload is `raw` encrypted under the planted token."""
        return self.mod.build(0, self.mod.encrypt(self.tok, raw))

    def _corpus(self, rnd):
        magic, header = self.mod.MAGIC, self.mod.HEADER
        cases = [
            b"",
            HELLO,
            HELLO[:-1],
            HELLO + b"\x00",
            magic,
            magic + b"\x00" * (header - len(magic) - 1),
            # A length field that disagrees with the datagram, both ways.
            magic + struct.pack(">HI", 0, 0) + b"\x00" * (header - 10) + b"\x00" * 16,
            magic + struct.pack(">HI", 0xFFFF, 0) + b"\x00" * (header - 10) + b"\x00" * 16,
        ]
        # Requests that parse but whose fields are hostile: the id is the only
        # field a peer chooses, and json.loads accepts literals json.dumps then
        # writes back out.
        for raw in (
            b'{}', b'[]', b'null', b'0', b'"s"', b'{"method":null}',
            b'{"method":123}', b'{"method":{}}', b'{"method":"miIO.info"}',
            b'{"method":"miIO.info","id":Infinity}',
            b'{"method":"miIO.info","id":-Infinity}',
            b'{"method":"miIO.info","id":NaN}',
            b'{"method":"miIO.info","id":[NaN]}',
            b'{"method":"miIO.info","id":{"a":Infinity}}',
            b'{"method":"miIO.info","id":1e400}',
            b'{"method":"miIO.info","id":' + b'9' * 600 + b'}',
            b'{"method":"get_properties","id":true}',
            b'{"method":"set_properties","id":null}',
            b'{"method":"' + b'z' * 2000 + b'","id":1}',
            b'{"method":"\\ud800","id":1}',
            b'{"method":"\xe5\xae\xa2\xe5\x8e\x85","id":1}',
            b'{"method":"a","id":1,"params":' + b'[' * 200 + b']' * 200 + b'}',
            b'{', b'}', b'[' * 1500 + b']' * 1500, b'\xff\xfe\x00\x01',
        ):
            cases.append(self._encrypted(raw))
        # Payloads that are not decryptable at all, including lengths that are
        # not a whole number of AES blocks.
        for n in (1, 15, 16, 17, 31, 4000):
            body = bytes(rnd.getrandbits(8) for _ in range(n))
            cases.append(magic + struct.pack(">HI", header + n, 0)
                         + b"\x00" * (header - 10) + b"\x00" * 16 + body)
        valid = self._encrypted(b'{"method":"miIO.info","id":1}')
        while len(cases) < self.CASES:
            pick = rnd.random()
            if pick < 0.55:
                # Bit-flips in a frame that was valid: header fields, the
                # checksum and the ciphertext all get hit this way.
                buf = bytearray(valid)
                for _ in range(rnd.randint(1, 8)):
                    buf[rnd.randrange(len(buf))] = rnd.getrandbits(8)
                cases.append(bytes(buf))
            elif pick < 0.8:
                # Right magic, arbitrary tail -- past the cheap rejection and
                # into the header parse, at every length including the bound.
                n = rnd.choice([rnd.randint(0, 40), rnd.randint(0, 4090)])
                cases.append(magic + bytes(rnd.getrandbits(8) for _ in range(n)))
            else:
                n = rnd.choice([rnd.randint(0, 64), rnd.randint(0, 4096),
                                rnd.randint(4090, 4200)])
                cases.append(bytes(rnd.getrandbits(8) for _ in range(n)))
        return cases[:self.CASES]

    def test_no_datagram_ends_the_receive_loop(self):
        sock, worker = self._responder()
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(client.close)
        client.settimeout(0.05)
        rnd = random.Random(self.SEED)
        corpus = self._corpus(rnd)
        for index, packet in enumerate(corpus):
            try:
                client.sendto(packet, sock.getsockname())
            except OSError:
                # EMSGSIZE for a datagram past the local limit: the send never
                # reached the responder, so it is not a case.
                continue
            if not worker.is_alive():
                self.fail(
                    f"serve() returned on case {index} of {len(corpus)} "
                    f"({len(packet)} bytes): {packet[:64].hex()}"
                )
            if index % 200 == 0:
                # Drain what has accumulated. Reading every reply would spend
                # the timeout on each of the many packets that earn none.
                while True:
                    try:
                        client.recvfrom(65535)
                    except OSError:
                        break
        # A live thread is not proof it is still serving: it could be parked
        # somewhere that no longer answers. A hello is the cheapest proof.
        client.settimeout(3.0)
        while True:
            try:
                client.recvfrom(65535)
            except OSError:
                break
        client.sendto(HELLO, sock.getsockname())
        reply, _peer = client.recvfrom(65535)
        self.assertEqual(len(reply), self.mod.HEADER)
        self.assertTrue(worker.is_alive(), "serve() should still be running")

    def test_every_reply_is_strict_json(self):
        """A reply carrying `Infinity` is a reply no conforming reader accepts.

        serve() encrypts `json.dumps(handle_command(...))`, and json.dumps
        writes NaN/Infinity by default -- so an id echoed from a request that
        used one of json.loads' extension literals would put a token on the
        wire that is not JSON, and the App could read none of the reply rather
        than the one field it could not use. ot/mock_ot.py had exactly this on
        its TCP replies. message_id() folds them here, which is what this pins:
        checked on what serve() actually sent, decrypted, not on
        handle_command()'s return value.
        """
        sock, worker = self._responder()
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(client.close)
        client.settimeout(3.0)

        def refuse(word):
            raise AssertionError(f"reply carried the extension literal {word!r}")

        for raw in (
            b'{"method":"miIO.info","id":Infinity}',
            b'{"method":"miIO.info","id":-Infinity}',
            b'{"method":"miIO.info","id":NaN}',
            b'{"method":"miIO.info","id":[Infinity]}',
            b'{"method":"get_properties","id":NaN}',
            b'{"method":"set_properties","id":Infinity}',
            b'{"method":"miIO.ota","id":NaN}',
            b'{"method":"miIO.config_router","id":-Infinity}',
            b'{"method":"nobody.knows.this","id":Infinity}',
            b'{"method":"miIO.info","id":1e400}',
            b'{"method":"miIO.info","id":1}',
        ):
            with self.subTest(request=raw[:48]):
                client.sendto(self._encrypted(raw), sock.getsockname())
                reply, _peer = client.recvfrom(65535)
                body = self.mod.decrypt(self.tok, reply[self.mod.HEADER:])
                # parse_constant fires for exactly the three literals RFC 8259
                # does not define; a strict reader is what the App is.
                json.loads(body.rstrip(b"\x00"), parse_constant=refuse)
        self.assertTrue(worker.is_alive())


class ProductionIdentityWithholdTests(unittest.TestCase):
    """A planted production dinfo.json must not be answered on the LAN.

    identity_store refuses to *write* the production DID and mdns_advertise
    refuses to *publish* one in TXT, but the responder read whatever was in
    identity/current and answered every hello with it — did in the frame,
    token in the checksum for an unbound record. On the segment where the
    real CAP lives that is two devices claiming one identity to the App.

    The files are written by hand here on purpose: going through the store is
    the path that already refuses, so it cannot reproduce the bug.
    """

    PROD = "100000001"
    TOKEN = "c3" * 16

    def setUp(self):
        self._ident_env = os.environ.get("IDENTITY_DIR")
        self.tmp = tempfile.TemporaryDirectory()
        self.ident = Path(self.tmp.name)
        os.environ["IDENTITY_DIR"] = str(self.ident)
        self.mod = _load_miio_lan()
        self.mod.lanplane = FakeLanplane(open_gate=False)
        self.logs: list[str] = []
        self.mod._production_log = self.logs.append
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self._restore_env)

    def _restore_env(self):
        if self._ident_env is None:
            os.environ.pop("IDENTITY_DIR", None)
        else:
            os.environ["IDENTITY_DIR"] = self._ident_env

    def _plant(self, did: str) -> None:
        (self.ident / "dinfo.json").write_text(
            json.dumps({"did": did, "model": "xiaomi.router.rd08", "bound": False}),
            encoding="utf-8")
        (self.ident / "secrets.json").write_text(
            json.dumps({"token": self.TOKEN, "bind_key": "bk"}), encoding="utf-8")
        self.mod.invalidate_identity()

    def test_the_production_did_is_answered_as_unbound(self):
        self._plant(self.PROD)
        info, sec = self.mod.identity()
        self.assertEqual(info["did"], "")
        self.assertNotIn("token", sec)
        self.assertNotIn("bind_key", sec)
        # Exactly the shape an unreadable store already produces.
        self.assertEqual(self.mod.did_bytes(), b"\xff\xff\xff\xff")
        self.assertEqual(self.mod.hello_checksum(), FF16)
        frame = self.mod.build(0, checksum=self.mod.hello_checksum())
        self.assertEqual(parse_hello_reply(frame)["did"], 0xFFFFFFFF)
        self.assertTrue(any("production did" in line for line in self.logs))

    def test_every_spelling_int_accepts_is_withheld(self):
        # response_dinfo() emits int(str(did)), so each of these reaches the
        # App as exactly 100000001. lstrip("0") caught only the first.
        for did in ("0100000001", "+100000001", "100_000_001", " 100000001 "):
            with self.subTest(did=did):
                self._plant(did)
                self.assertEqual(self.mod.identity()[0]["did"], "")
                self.assertEqual(self.mod.did_bytes(), b"\xff\xff\xff\xff")

    def test_a_local_did_is_untouched(self):
        self._plant("1990000423")
        info, sec = self.mod.identity()
        self.assertEqual(info["did"], "1990000423")
        self.assertEqual(sec["token"], self.TOKEN)
        self.assertEqual(self.logs, [])
        self.assertEqual(parse_hello_reply(
            self.mod.build(0, checksum=self.mod.hello_checksum()))["did"], 1990000423)

    def test_a_did_that_merely_starts_the_same_is_untouched(self):
        self._plant("1000000010")
        self.assertEqual(self.mod.identity()[0]["did"], "1000000010")

    def test_the_open_gate_is_still_the_escape_hatch(self):
        self._plant(self.PROD)
        self.mod.lanplane = FakeLanplane(open_gate=True)
        info, sec = self.mod.identity()
        self.assertEqual(info["did"], self.PROD)
        self.assertEqual(sec["token"], self.TOKEN)

    def test_flipping_the_gate_does_not_need_an_identity_write(self):
        # The cache is keyed on the store files; the gate lives in hub.yaml.
        # Caching the verdict would mean a flip took effect only after the
        # next identity write.
        self._plant(self.PROD)
        self.assertEqual(self.mod.identity()[0]["did"], "")
        self.mod.lanplane = FakeLanplane(open_gate=True)
        self.assertEqual(self.mod.identity()[0]["did"], self.PROD)
        self.mod.lanplane = FakeLanplane(open_gate=False)
        self.assertEqual(self.mod.identity()[0]["did"], "")

    def test_withholding_does_not_poison_the_cached_identity(self):
        self._plant(self.PROD)
        self.mod.identity()
        self.mod.lanplane = FakeLanplane(open_gate=True)
        # If the scrub had been applied before caching, the did would be gone
        # for good and only a store write could bring it back.
        self.assertEqual(self.mod.identity()[0]["did"], self.PROD)

    def test_the_refusal_line_is_bounded_under_a_flood(self):
        self._plant(self.PROD)
        self.mod._production_log = self.mod.RateLimitedLog(
            self.logs.append, window=3600.0, burst=3)
        for _ in range(500):
            self.mod.identity()
        self.assertEqual(len(self.logs), 3)


class PacketLogTests(IdentitySandbox):
    """Log lines a LAN peer can trigger are bounded in shape and in rate.

    A hello needs no token, so an unauthenticated peer used to write one
    stderr line per datagram straight into the container's log, and the
    method name inside an encrypted frame reached that line verbatim —
    newlines and all.
    """

    def setUp(self):
        super().setUp()
        self.mod = _load_miio_lan()

    def test_safe_flattens_and_bounds_untrusted_text(self):
        safe = self.mod._safe
        # A forged second line is the point of the newline.
        self.assertEqual(safe("get\nprop"), "get.prop")
        self.assertNotIn("\n", safe("a\r\nb\tc\x00d"))
        self.assertEqual(len(safe("x" * 5000)), self.mod._MAX_LOG_FIELD + 3)
        self.assertEqual(safe(""), "?")
        # Non-string methods (a JSON object, a list) name their type only.
        self.assertEqual(safe({"a": 1}), "dict")
        self.assertEqual(safe(["x"]), "list")
        self.assertEqual(safe(12), "12")

    def test_every_character_that_ends_a_line_is_flattened(self):
        # \x00-\x1f\x7f was not the whole set. python — and most of what
        # reads a container log — ends a line at \x85, \u2028 and \u2029 as
        # well, and the method name in a decrypted frame is the peer's to
        # spell.
        safe = self.mod._safe
        for sep in ("\n", "\r", "\v", "\f", "\x1c", "\x1d", "\x1e",
                    "\x85", "\u2028", "\u2029"):
            with self.subTest(sep=repr(sep)):
                out = safe(f"get{sep}[miio-lan] forged")
                self.assertEqual(len(out.splitlines()), 1, repr(out))

    def test_ordinary_text_still_survives(self):
        self.assertEqual(self.mod._safe("miIO.info"), "miIO.info")
        self.assertEqual(self.mod._safe("设备"), "设备")

    def test_unhandled_method_is_sanitized(self):
        seen = []
        self.mod.packet_log = lambda msg: seen.append(msg)
        self.mod.handle_command({"method": "evil\n[miio-lan] forged", "id": 1},
                                ({}, {}))
        self.assertEqual(len(seen), 1)
        self.assertNotIn("\n", seen[0])
        self.assertIn("evil.[miio-lan] forged", seen[0])

    def test_a_hello_flood_writes_a_bounded_number_of_lines(self):
        # End to end through serve(): the rate limit is on the real path, not
        # only on the class.
        seen = []
        self.mod.packet_log = self.mod.RateLimitedLog(seen.append)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        self.addCleanup(sock.close)
        self.mod._register(sock)
        worker = threading.Thread(target=self.mod.serve, args=(sock,), daemon=True)
        worker.start()
        self.addCleanup(worker.join, 5.0)
        self.addCleanup(self.mod.close)

        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(client.close)
        client.settimeout(2.0)
        for _ in range(120):
            client.sendto(HELLO, sock.getsockname())
        # Drain until the responder goes quiet. UDP may drop part of the
        # flood on the loopback queue, which only lowers the line count.
        for _ in range(120):
            try:
                client.recvfrom(1024)
            except OSError:
                break
            client.settimeout(0.3)
        self.assertLessEqual(len(seen), self.mod.RateLimitedLog.BURST)
        self.assertTrue(seen, "the flood should still be visible in the log")
        self.assertTrue(worker.is_alive())


class StopBeforeBindTests(unittest.TestCase):
    """A stop signal that lands while this worker is still starting must not
    leave the port bound with nobody serving it."""

    class NoSockets:
        """socket module stand-in: opening one at all is the failure."""

        AF_INET = socket.AF_INET
        SOCK_DGRAM = socket.SOCK_DGRAM

        def socket(self, *_args, **_kwargs):
            raise AssertionError("no socket may be opened after close()")

    def setUp(self):
        self.mod = _load_miio_lan()
        self._bind_dir = tempfile.TemporaryDirectory()
        os.environ["XH_MIIO_LAN_BIND_STATE"] = str(
            Path(self._bind_dir.name) / "miio-lan.bind"
        )
        self.addCleanup(self._bind_dir.cleanup)
        self.addCleanup(lambda: os.environ.pop("XH_MIIO_LAN_BIND_STATE", None))

    def test_main_opens_no_socket_after_close(self):
        self.mod.close()
        self.mod.socket = self.NoSockets()
        self.mod.main()  # returns instead of binding

    def test_serve_returns_when_already_closed(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        self.mod.close()
        self.mod.serve(sock)  # no recvfrom at all

    def test_close_is_idempotent(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        self.mod._register(sock)
        self.mod.close()
        self.mod.close()  # the socket is handed out once; a second call is a no-op
        self.assertLess(sock.fileno(), 0)

    def test_a_close_racing_the_register_still_releases_the_socket(self):
        # close() ran between the guard above and _register(), so it found
        # nothing to release. Binding anyway would hold the port for the rest
        # of the stop with nobody left to serve it.
        class NeverBind:
            def __init__(self, sock):
                self._sock = sock

            def bind(self, *_args):
                raise AssertionError("bound the port after close()")

            def __getattr__(self, name):
                return getattr(self._sock, name)

        made = []
        real = socket.socket

        def racing(*args, **kwargs):
            sock = NeverBind(real(*args, **kwargs))
            made.append(sock)
            self.mod.close()  # the stop signal arrives exactly here
            return sock

        with patch.object(self.mod.socket, "socket", racing):
            self.mod.main()
        self.assertEqual(len(made), 1)
        self.assertLess(made[0].fileno(), 0, "the raced socket was left open")

    def test_failed_bind_retries_and_reports_unbound(self):
        # A failed bind used to `while not _CLOSED.wait(1.0): pass` and look
        # healthy. It must retry, log, and leave a state the supervisor can
        # read as "54321 not bound" without killing lan/run.py.
        waits = []
        mod = self.mod

        class FailBind:
            AF_INET = socket.AF_INET
            SOCK_DGRAM = socket.SOCK_DGRAM
            SOL_SOCKET = socket.SOL_SOCKET
            SO_REUSEADDR = socket.SO_REUSEADDR
            SO_BROADCAST = socket.SO_BROADCAST
            IPPROTO_IP = socket.IPPROTO_IP

            def __init__(self, *_a, **_k):
                self._closed = False

            def setsockopt(self, *_a, **_k):
                return None

            def bind(self, _addr):
                raise OSError("Address already in use")

            def close(self):
                self._closed = True

            def fileno(self):
                return -1 if self._closed else 3

            def getsockname(self):
                return ("127.0.0.1", 0)

        def wait(timeout=None):
            waits.append(timeout)
            if len(waits) >= 2:
                mod._CLOSED.set()
                return True
            return False

        with patch.object(mod.socket, "socket", FailBind):
            with patch.object(mod._CLOSED, "wait", wait):
                mod.main()
        self.assertGreaterEqual(len(waits), 2)
        self.assertEqual(mod.bind_state(), mod.BIND_STATE_UNBOUND)
        self.assertEqual(mod.BIND_STATE_UNBOUND, "54321 not bound")
        path = Path(os.environ["XH_MIIO_LAN_BIND_STATE"])
        self.assertEqual(path.read_text(encoding="ascii").strip(), "54321 not bound")

    def test_a_recv_error_backoff_waits_on_the_stop_event(self):
        # The backoff between failing reads used to be time.sleep(), so a
        # stop that landed inside one was dead time on the way out with the
        # container's grace period already running.
        mod = self.mod
        waited = []

        class Failing:
            def fileno(self):
                return 3

            def recvfrom(self, _n):
                raise OSError("interface went away")

        def wait(timeout=None):
            waited.append(timeout)
            mod._CLOSED.set()  # the stop signal lands during the backoff
            return True

        with patch.object(mod._CLOSED, "wait", wait):
            mod.serve(Failing())
        self.assertEqual(waited, [0.2], "the backoff did not wait on _CLOSED")


if __name__ == "__main__":
    unittest.main()
