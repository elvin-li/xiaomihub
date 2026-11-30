"""The production gateway is the compiled-in default, so it gets its own floor.

`XiaomiCabBackend()` with no arguments is `192.168.1.202:19553` — the live
Xiaoqiang CAP — and `mesh/meshctl.py` reads the same address out of hub.yaml
when `--host` is absent. That makes "this command opened no socket" and "this
command opened no socket *to production*" the same assertion for every path
that does not name a host, which is most of them.

So the tripwires here are unconditional rather than per-test: `getaddrinfo`,
`socket.create_connection` and `socket.socket.connect` all record the target
and refuse it, and every test fails in cleanup if anything was recorded.
Nothing in this file is allowed to look up production.host, let alone dial
it, and no test opts out.

The other half is what a frame may carry. `production.did` (100000001) is
the identity the whole repo refuses to write to this box — `identity`
`refuse_production: true` in hub.yaml, `xh_refuse_production` in
scripts/lib.sh, `identity_store.is_production_did()` — and the cab_meshd
channel is unauthenticated (see `tls_context`), so it is the last place that
identity should appear. `join` sends one RE_INIT header with an empty body;
these tests are the tripwire for the day somebody adds a TLV body to it.

The offline switches are cleared for the whole file; see
mesh/test_cab_socket.py setUpModule for why. What keeps this suite away from
production is the three unconditional tripwires described above, which is what
it was relying on all along — the switch is a separate and earlier answer, and
under it `detect()` returned [] to cases asserting what a detect payload may
claim. The cases whose subject *is* a switch set it themselves, with
`clear=True`, so they are unaffected by the pin.
"""
import hashlib
import io
import itertools
import json
import os
import socket
import ssl
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from functools import partial
from pathlib import Path
from unittest import mock
from unittest.mock import MagicMock, patch

from mesh import meshctl
from mesh.backends.xiaomi_cab import (
    DEFAULT_PORT,
    MSG_AUTH_REQ,
    OFFLINE_ENV_VARS,
    CabHandshakeProfile,
    XiaomiCabBackend,
    decode_frame,
    tls_context,
)

_MOD = "mesh.backends.xiaomi_cab"
_ROOT = Path(__file__).resolve().parents[1]

# hub.yaml's production block, spelled out here so a test can say "this
# address" without reading the file it is checking.
PROD_HOST = "192.168.1.202"
PROD_DID = "100000001"

_CLEAN_ENV = {name: "" for name in OFFLINE_ENV_VARS}
_ENV_PIN = None


def setUpModule():
    global _ENV_PIN
    _ENV_PIN = patch.dict(os.environ, _CLEAN_ENV, clear=False)
    _ENV_PIN.start()


def tearDownModule():
    _ENV_PIN.stop()


class NeverProductionCase(unittest.TestCase):
    """Base: any name lookup or connect is recorded, refused, and fails."""

    #: set True only in the control tests, which mean to trip the guards.
    allow_reaching = False

    def setUp(self):
        self.reached = []
        for target, attr in (
            (socket, "getaddrinfo"),
            (socket, "create_connection"),
            (socket.socket, "connect"),
        ):
            # staticmethod for socket.socket.connect: in Python 3.14+
            # functools.partial is a descriptor (__get__), so installing a
            # bare partial on a class binds `self` as the first argument.
            fn = partial(self._blocked, attr)
            replacement = staticmethod(fn) if target is socket.socket else fn
            guard = patch.object(target, attr, replacement)
            guard.start()
            self.addCleanup(guard.stop)
        self.addCleanup(self._assert_nothing_reached)

    def _blocked(self, what, *args, **_kwargs):
        # The address is the first argument of all three calls.
        self.reached.append((what, args[0] if args else None))
        raise AssertionError(f"tests must stay offline: {what} was called")

    def _assert_nothing_reached(self):
        if not self.allow_reaching:
            self.assertEqual(self.reached, [], "nothing here may resolve or connect")

    def run_cli(self, argv, env):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict("os.environ", env, clear=True):
            with redirect_stdout(out), redirect_stderr(err):
                code = meshctl.main(argv)
        return code, out.getvalue(), err.getvalue()


class TripwireControlTests(NeverProductionCase):
    """Proves all three guards are live, so "nothing reached" means something.

    Without this the file could pass by patching the wrong names, which is
    the failure mode an offline test suite cannot afford: it would report a
    clean run while a probe went out to the LAN.
    """

    allow_reaching = True

    def test_a_name_lookup_is_recorded_and_refused(self):
        with self.assertRaises(AssertionError):
            socket.getaddrinfo(PROD_HOST, DEFAULT_PORT)
        self.assertEqual(self.reached, [("getaddrinfo", PROD_HOST)])

    def test_create_connection_is_recorded_and_refused(self):
        with self.assertRaises(AssertionError):
            socket.create_connection((PROD_HOST, DEFAULT_PORT), 1.0)
        self.assertEqual(self.reached, [("create_connection", (PROD_HOST, DEFAULT_PORT))])

    def test_a_plain_socket_connect_is_recorded_and_refused(self):
        sock = socket.socket()
        self.addCleanup(sock.close)
        with self.assertRaises(AssertionError):
            sock.connect((PROD_HOST, DEFAULT_PORT))
        self.assertEqual(self.reached, [("connect", (PROD_HOST, DEFAULT_PORT))])

    def test_the_backend_reaches_them_when_nothing_is_pinned(self):
        # The control for every "opens no socket" test below: with no switch
        # set and a host given, the backend really does try.
        with mock.patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(AssertionError):
                XiaomiCabBackend(host="203.0.113.9").detect()
        self.assertEqual(self.reached, [("create_connection", ("203.0.113.9", DEFAULT_PORT))])


class ProductionDefaultTests(NeverProductionCase):
    """The default target is production, and hub.yaml agrees with the code."""

    def test_the_dataclass_default_is_the_production_cap(self):
        # Not an accident to be tidied away: the reason every path below has
        # to be checked is that "no host given" means this address.
        backend = XiaomiCabBackend()
        self.assertEqual(backend.host, PROD_HOST)
        self.assertEqual(backend.port, DEFAULT_PORT)
        self.assertEqual(meshctl.DEFAULT_HOST, PROD_HOST)

    def test_the_three_fallbacks_for_that_address_agree(self):
        # hub.yaml is the source of truth, and each reader carries its own
        # literal for the case the key is missing. Three copies of one
        # address that could disagree is one probe of a box nobody named.
        import mesh_role

        self.assertEqual(meshctl.DEFAULT_CAB_PORT, DEFAULT_PORT)
        self.assertEqual(mesh_role.DEFAULT_CAB_PORT, DEFAULT_PORT)
        with patch.object(mesh_role, "get", side_effect=lambda _k, d="": d):
            host, why_host = mesh_role._cab_host()
            port, why_port = mesh_role._cab_port()
        self.assertEqual((host, why_host), (PROD_HOST, ""))
        self.assertEqual((port, why_port), (DEFAULT_PORT, ""))

    def test_hub_yaml_still_names_that_host_and_did(self):
        # Read as text, not through hubconf: this is a statement about the
        # file the refusals elsewhere in the repo are written against.
        text = (_ROOT / "hub.yaml").read_text(encoding="utf-8")
        self.assertIn(f"host: {PROD_HOST}", text)
        self.assertIn(f'did: "{PROD_DID}"', text)
        self.assertIn("refuse_production: true", text)
        # LAN plane is armed in git (WHC RE / 备). Join still must not
        # dial production: this directory's tripwires, not the file, own that.
        self.assertIn("enabled: true", text)
        self.assertIn("cab_meshd_join: true", text)


class OfflineNeverDialsProductionTests(NeverProductionCase):
    def test_detect_on_the_default_target_opens_nothing_while_pinned(self):
        for name in OFFLINE_ENV_VARS:
            with self.subTest(switch=name):
                with mock.patch.dict("os.environ", {name: "1"}, clear=True):
                    self.assertEqual(XiaomiCabBackend().detect(), [])
                    # The floor, not a default: a caller asking to probe
                    # cannot undo the switch.
                    self.assertEqual(XiaomiCabBackend().detect(offline=False), [])

    def test_join_on_the_default_target_opens_nothing_while_pinned(self):
        for name in OFFLINE_ENV_VARS:
            with self.subTest(switch=name):
                with mock.patch.dict("os.environ", {name: "1"}, clear=True):
                    with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
                        with self.assertRaises(RuntimeError) as err:
                            XiaomiCabBackend().join()
                self.assertIn("join refused", str(err.exception))

    def test_no_tls_context_is_built_on_the_offline_path(self):
        # An unauthenticated context that is never created cannot be handed a
        # socket by mistake.
        with mock.patch.dict("os.environ", {"XH_OFFLINE": "1"}, clear=True):
            with patch(f"{_MOD}.tls_context", side_effect=AssertionError) as ctx:
                self.assertEqual(XiaomiCabBackend().detect(), [])
        ctx.assert_not_called()

    def test_meshctl_detect_without_a_host_reads_hub_yaml_and_stays_off(self):
        # No --host, so production.host is the target. Exit 1 with offline
        # true: we did not look, so no controller may be claimed.
        code, out, err = self.run_cli(["detect"], {"XH_OFFLINE": "1"})
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["nodes"], [])
        self.assertTrue(payload["offline"])
        self.assertIn("XH_OFFLINE", payload["reason"])
        self.assertIn("not detecting", err)

    def test_meshctl_join_without_a_host_is_refused_while_pinned(self):
        for name in OFFLINE_ENV_VARS:
            with self.subTest(switch=name):
                code, out, err = self.run_cli(
                    ["join", "--backend", "xiaomi_cab"], {name: "1"}
                )
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("join refused", err)
                self.assertIn(name, err)

    def test_meshctl_join_without_a_host_is_refused_by_the_gate_too(self):
        # Pin the join gate closed. Checked-in hub.yaml has cab_meshd_join
        # true; the refusal still comes before any backend is built.
        with patch("mesh.meshctl.lanplane.open_gate", return_value=False):
            with patch("mesh.meshctl._backend") as backend:
                code, _out, err = self.run_cli(["join", "--backend", "xiaomi_cab"], {})
        self.assertEqual(code, 2)
        backend.assert_not_called()
        self.assertIn("join refused", err)
        self.assertIn("cab_meshd_join", err)

    def test_role_sync_records_that_it_did_not_look(self):
        # lib/mesh_role.py runs this probe on a timer against the same host.
        # `no_cap` is a claim about the LAN; a pinned box has not earned it.
        import mesh_role

        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "mesh_role.json")
            with mock.patch.dict(
                "os.environ", {"XH_OFFLINE": "1", "MESH_ROLE_PATH": state}, clear=True
            ):
                out = mesh_role.sync()
        self.assertEqual(out["reason"], "offline_not_probed")
        self.assertFalse(out["cap_detected"])

    def test_role_sync_does_not_call_an_injected_probe_either(self):
        # The switch says this process does not go on the wire. A caller's
        # probe callable is still a probe of the LAN, which is the reading
        # try_join already applies to an injected join_fn and the backend to
        # an injected reader/writer.
        import mesh_role

        def probe():
            raise AssertionError("a probe ran while offline")

        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "mesh_role.json")
            with mock.patch.dict(
                "os.environ", {"XH_OFFLINE": "1", "MESH_ROLE_PATH": state}, clear=True
            ):
                out = mesh_role.sync(detect=probe)
        self.assertEqual(out["reason"], "offline_not_probed")
        self.assertFalse(out["cap_detected"])
        # Somebody else's target is not ours to name.
        self.assertEqual(out["cap_address"], "")

    def test_role_sync_still_calls_an_injected_probe_when_nothing_is_pinned(self):
        # The control: the seam works, so the test above is about the switch.
        import mesh_role

        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "mesh_role.json")
            with mock.patch.dict("os.environ", {"MESH_ROLE_PATH": state}, clear=True):
                out = mesh_role.sync(
                    detect=lambda: calls.append("probed") or {"present": False}
                )
        self.assertEqual(calls, ["probed"])
        self.assertEqual(out["reason"], "no_cap")

    def test_role_join_is_refused_before_the_state_file_is_touched(self):
        import mesh_role

        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "mesh_role.json")
            with mock.patch.dict(
                "os.environ",
                {"XH_MESH_OFFLINE": "1", "MESH_ROLE_PATH": state},
                clear=True,
            ):
                with patch.object(mesh_role, "join_gate_open", return_value=True):
                    with self.assertRaises(RuntimeError) as err:
                        mesh_role.try_join()
                self.assertFalse(os.path.exists(state))
        self.assertIn("XH_MESH_OFFLINE", str(err.exception))


class ProductionIdentityTests(NeverProductionCase):
    """The production DID must not cross this channel, in any spelling."""

    def _did_spellings(self):
        n = int(PROD_DID)
        out = [PROD_DID.encode(), PROD_DID.encode("utf-16-le")]
        for fmt in ("<I", ">I", "<Q", ">Q"):
            out.append(struct.pack(fmt, n))
        return out

    def _what_join_writes(self, reply):
        sent = []
        chunks = iter([reply])
        fake_cap_id = b"0123456789abcd\x00\x00"
        profile = CabHandshakeProfile(
            hmac_seed="a" * 32,
            auth_request=b"A" * 163,
            auth_reply=b"\x01" + b"\x00" * 31,
            sync_reply=b"\x01" + b"D" * 28 + b"\x00" * 3,
            expected_cap_id_sha256=hashlib.sha256(fake_cap_id).hexdigest(),
            re_mac="02:00:00:00:00:01",
        )
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.CabHandshakeProfile.load", return_value=profile):
                with mock.patch.dict("os.environ", {}, clear=True):
                    try:
                        XiaomiCabBackend().join(
                            reader=lambda _n: next(chunks, b""), writer=sent.append
                        )
                    except RuntimeError:
                        pass
        return b"".join(sent)

    def test_join_writes_generated_auth_request_and_no_production_identity(self):
        from mesh.backends.xiaomi_cab import MSG_AUTH_REPLY, encode_frame, verify_auth_hmac

        for reply in (encode_frame(MSG_AUTH_REPLY, b""), b"", encode_frame(0x00FF, b"")):
            with self.subTest(reply=reply[:2]):
                written = self._what_join_writes(reply)
                msg_type, body = decode_frame(written)
                self.assertEqual(msg_type, MSG_AUTH_REQ)
                self.assertEqual(len(body), 163)
                self.assertNotEqual(body, b"A" * 163)
                self.assertTrue(verify_auth_hmac(body, "a" * 32, cap=False))
                for spelling in self._did_spellings():
                    self.assertNotIn(spelling, written)

    def test_detect_writes_nothing_at_all(self):
        raw = MagicMock()
        ss = MagicMock()
        ss.cipher.return_value = ("TLS_MOCK", "TLSv1.2", 128)
        ss.version.return_value = "TLSv1.2"
        ctx = MagicMock()
        ctx.wrap_socket.return_value = ss
        with patch(f"{_MOD}.socket.create_connection", return_value=raw):
            with patch(f"{_MOD}.tls_context", return_value=ctx):
                XiaomiCabBackend(host="203.0.113.9").detect()
        ss.sendall.assert_not_called()
        ss.send.assert_not_called()
        ss.write.assert_not_called()
        raw.sendall.assert_not_called()

    def test_no_module_in_this_backend_carries_the_production_did(self):
        # A DID belongs in identity/, gated by lan_plane and refused by
        # identity_store. A copy compiled into the mesh path would be one the
        # gates never see.
        for rel in (
            "mesh/backends/xiaomi_cab.py",
            "mesh/backends/base.py",
            "mesh/backends/openwrt_11s.py",
            "mesh/meshctl.py",
        ):
            with self.subTest(module=rel):
                self.assertNotIn(
                    PROD_DID, (_ROOT / rel).read_text(encoding="utf-8")
                )


class NumericAliasCaveatTests(NeverProductionCase):
    """A recorded caveat: an inet_aton alias of production is dialled as-is.

    "192.168.001.202", "0xc0.0xa8.0x1.0xca" and "3232235978" all resolve to
    192.168.1.202, and safe_host returns an IPv4 address exactly as it was
    written, so the detect payload and `cap_address` report the spelling
    rather than the address. These tests fix that as the known behaviour and
    check the thing that would make it matter: the identity path that has to
    refuse production folds every one of those spellings, so nothing here
    weakens refuse_production.
    """

    ALIASES = ("192.168.001.202", "0xc0.0xa8.0x1.0xca", "0300.0250.01.0312",
               "3232235978", "192.168.1.202.")

    def test_the_backend_reports_the_spelling_it_was_given(self):
        from mesh.backends.xiaomi_cab import address_text, safe_host

        for alias in self.ALIASES:
            with self.subTest(alias=alias):
                host = safe_host(alias)
                if not host:
                    # A trailing root dot is refused by the label grammar,
                    # which is one alias that cannot reach a lookup at all.
                    self.assertTrue(alias.endswith("."))
                    continue
                self.assertEqual(host, alias)
                self.assertIn(alias, address_text(host, DEFAULT_PORT))

    def test_the_identity_refusal_folds_every_one_of_them(self):
        # The floor that actually matters for the production identity: this is
        # what scripts/lib.sh xh_refuse_production reaches through, and it is
        # unaffected by the reporting caveat above.
        import identity_store

        for alias in self.ALIASES + (PROD_HOST, "::ffff:192.168.1.202"):
            with self.subTest(alias=alias):
                self.assertTrue(identity_store.is_production_host(alias))
        for other in ("192.168.1.206", "10.0.0.7", "cap.lan", ""):
            with self.subTest(other=other):
                self.assertFalse(identity_store.is_production_host(other))

    def test_the_caveat_is_written_down_next_to_the_grammar(self):
        from mesh.backends.xiaomi_cab import safe_host

        doc = safe_host.__doc__
        self.assertIn("inet_aton", doc)
        self.assertIn("is_production_host", doc)

    def test_every_spelling_this_backend_would_dial_is_one_identity_folds(self):
        """The caveat above is only acceptable because of this property.

        `safe_host` returns an IPv4 address exactly as written, so any inet_aton
        spelling of the production gateway can reach create_connection here.
        That is allowed — hub.yaml names this host — but only as long as the
        guard that must refuse the production *identity* recognises every one of
        those spellings. The fixed list above is a handful of examples; this
        generates the set: each field of each 1-to-4 field split, in decimal,
        zero-padded decimal, hex and octal.

        Checked against socket.inet_aton rather than against a second parser of
        our own, so the question being asked is "does the resolver read this as
        production", not "do two copies of our arithmetic agree".
        """
        import identity_store
        from mesh.backends.xiaomi_cab import safe_host

        value = int.from_bytes(socket.inet_aton(PROD_HOST), "big")
        spellings = set()
        for fields in (1, 2, 3, 4):
            head = [(value >> (24 - 8 * i)) & 0xFF for i in range(fields - 1)]
            tail = value & ((1 << (32 - 8 * (fields - 1))) - 1)
            reps = []
            for field in head + [tail]:
                forms = {str(field), "0x%x" % field, "0X%X" % field}
                forms.add("0%o" % field if field else "0")
                if field < 100:
                    forms.add("%03d" % field)
                reps.append(sorted(forms))
            for combo in itertools.product(*reps):
                spellings.add(".".join(combo))

        self.assertGreater(len(spellings), 100, "the generator produced too few")
        for spelling in sorted(spellings):
            with self.subTest(spelling=spelling):
                # The premise: the resolver reads this as the production host.
                self.assertEqual(
                    socket.inet_ntoa(socket.inet_aton(spelling)), PROD_HOST
                )
                # The caveat: this backend would dial it, reporting the
                # spelling rather than the address.
                self.assertEqual(safe_host(spelling), spelling)
                # The floor that makes the caveat acceptable.
                self.assertTrue(identity_store.is_production_host(spelling))


class TlsCaveatTests(NeverProductionCase):
    """CERT_NONE is an accepted risk, which means it has to stay documented.

    Not a bug to be closed by turning verification on: cab_meshd presents a
    self-signed certificate this repo has no anchor for, and real
    authentication needs a pinned certificate captured from the device.
    These two tests are a pair — the day that certificate exists, the context
    and the prose change together, and both fail at once rather than the code
    drifting quietly away from the README.
    """

    def test_the_channel_is_encrypted_and_not_authenticated(self):
        ctx = tls_context()
        self.assertEqual(ctx.verify_mode, ssl.CERT_NONE)
        self.assertFalse(ctx.check_hostname)

    def test_the_caveat_is_named_where_a_reader_will_look(self):
        from mesh.backends import xiaomi_cab

        for prose in (xiaomi_cab.__doc__, xiaomi_cab.tls_context.__doc__):
            self.assertIn("CERT_NONE", prose)
            self.assertIn("not", prose.lower())
        self.assertIn("authenticated", xiaomi_cab.__doc__)
        readme = (_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("CERT_NONE", readme)
        self.assertIn("unauthenticated", readme)

    def test_the_handshake_ceiling_is_documented_where_the_risk_is(self):
        # The waiting is bounded — join bounds the whole reply frame, and the
        # socket timeout is a ceiling on the whole handshake and not an idle
        # timer per record fragment. The reason we may not wait longer is the
        # unauthenticated peer, so it belongs in this paragraph rather than in
        # a commit message.
        from mesh.backends import xiaomi_cab

        for doc in (xiaomi_cab.__doc__, xiaomi_cab._handshake.__doc__):
            self.assertIn("handshake", doc)
            self.assertIn("do_handshake()", doc)
        self.assertIn("wrap_socket", xiaomi_cab._handshake.__doc__)
        readme = (_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("wrap_socket", readme)
        self.assertIn("do_handshake()", readme)

    def test_naming_the_ceiling_did_not_start_verifying_the_peer(self):
        # The one thing the handshake bound must not have quietly changed: it
        # decides how long we wait, never who answered. CERT_NONE and the
        # SECLEVEL=0 cipher string are an accepted risk and stay as they are.
        from mesh.backends import xiaomi_cab

        ctx = xiaomi_cab.tls_context()
        self.assertEqual(ctx.verify_mode, ssl.CERT_NONE)
        self.assertFalse(ctx.check_hostname)
        source = (_ROOT / "mesh/backends/xiaomi_cab.py").read_text(encoding="utf-8")
        self.assertIn("SECLEVEL=0", source)
        self.assertIn("CERT_NONE", xiaomi_cab._handshake.__doc__)

    def test_a_detect_result_does_not_claim_the_cap_answered(self):
        # The payload says what answered TLS on an address, and none of its
        # keys may read as "we verified who it was".
        raw = MagicMock()
        ss = MagicMock()
        ss.cipher.return_value = ("TLS_MOCK", "TLSv1.2", 128)
        ss.version.return_value = "TLSv1.2"
        ctx = MagicMock()
        ctx.wrap_socket.return_value = ss
        with patch(f"{_MOD}.socket.create_connection", return_value=raw):
            with patch(f"{_MOD}.tls_context", return_value=ctx):
                nodes = XiaomiCabBackend(host="203.0.113.9").detect()
        detail = nodes[0].detail
        self.assertEqual(
            sorted(detail), ["cipher", "join", "tls", "transport"]
        )
        self.assertEqual(detail["join"], "gated")
        for claim in ("verified", "authenticated", "trusted", "identity"):
            self.assertNotIn(claim, " ".join(map(str, detail)).lower())

    def test_the_peer_certificate_is_never_consulted_for_a_decision(self):
        # getpeercert() on a CERT_NONE context returns None, and treating that
        # as "no certificate, therefore fine" is how an unauthenticated
        # channel starts looking authenticated. The backend does not ask.
        raw = MagicMock()
        ss = MagicMock()
        ss.cipher.return_value = ("TLS_MOCK", "TLSv1.2", 128)
        ss.version.return_value = "TLSv1.2"
        ctx = MagicMock()
        ctx.wrap_socket.return_value = ss
        with patch(f"{_MOD}.socket.create_connection", return_value=raw):
            with patch(f"{_MOD}.tls_context", return_value=ctx):
                XiaomiCabBackend(host="203.0.113.9").detect()
        ss.getpeercert.assert_not_called()


if __name__ == "__main__":
    unittest.main()
