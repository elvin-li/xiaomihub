import importlib.util
import io
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from miio_frame import FF16, HELLO, MAGIC

REPO = Path(__file__).resolve().parents[1]

# Declared for scripts/test-parallel.py, which never runs two modules that name
# the same resource at once. ProbeSinkStatusTests runs the real probe against
# 127.0.0.1:54321 and expects exit 1 because nothing answers there; while
# lib/test_loglimit.py has lan/run.py's responder up on that port, something
# does, and the case read 0.
XH_TEST_EXCLUSIVE = ("udp:54321",)


class _Stdout(io.StringIO):
    """A stdout stand-in the probe's stdout lines actually land in.

    Not `patch("sys.stdout")` with a MagicMock any more. jsonout.write() prefers
    the byte layer -- `sys.stdout.buffer` -- so a document is utf-8 whatever the
    locale says, and a MagicMock grows a `.buffer` attribute on demand: the text
    went to a child mock nobody read and `out.write.call_args_list` came back
    empty. A StringIO has no buffer, which is the "StringIO or a stand-in" case
    jsonout.write() documents and routes through write().
    """


def _printed(out) -> str:
    return out.getvalue()

# The offline floor is read from the environment; a caller that already set it
# would otherwise decide these tests' outcome.
_CLEAN_ENV = {name: "" for name in ("XH_OFFLINE", "XH_MIIO_DISCOVER_OFFLINE")}


def _load_probe():
    spec = importlib.util.spec_from_file_location(
        "miio_probe_under_test", REPO / "lan" / "miio_probe.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ProbePortTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_probe()

    def test_valid_port(self):
        self.assertEqual(self.mod._parse_port("54321"), 54321)
        self.assertEqual(self.mod._parse_port("1"), 1)
        self.assertEqual(self.mod._parse_port("65535"), 65535)

    def test_out_of_range_rejected(self):
        for bad in ("0", "65536", "70000", "-1"):
            with self.assertRaises(ValueError):
                self.mod._parse_port(bad)

    def test_non_numeric_rejected(self):
        with self.assertRaises(ValueError):
            self.mod._parse_port("abc")

    def test_the_spellings_int_folds_are_rejected(self):
        """`miio_probe.py 127.0.0.1 ８０` probed port 80.

        int() takes a leading "+", PEP 515 underscores and non-ascii decimal
        digits, so the port that got the hello was not the port that was
        typed. Same grammar as lan/miio_lan.py _port(), length bound included:
        python refuses to convert a digit run longer than
        sys.int_info.str_digits_check_threshold.
        """
        for bad in ("+54321", "54_321", "\uff18\uff10",
                    "\uff15\uff14\uff13\uff12\uff11", "9" * 5000):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    self.mod._parse_port(bad)

    def test_a_folded_port_is_a_usage_error_not_a_probe(self):
        with patch("socket.socket") as sock:
            rc = self.mod.main(["127.0.0.1", "\uff18\uff10"])
        self.assertEqual(rc, 2)
        sock.assert_not_called()


class ProbeHostTests(unittest.TestCase):
    """The target reaches getaddrinfo(); junk there is a UnicodeError, which is
    not an OSError and used to end the probe in a traceback."""

    def setUp(self):
        self.mod = _load_probe()

    def test_accepts_literals_and_names(self):
        self.assertEqual(self.mod._host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(self.mod._host(" 192.168.1.202 "), "192.168.1.202")
        self.assertEqual(self.mod._host("localhost"), "localhost")
        self.assertEqual(self.mod._host("MiWiFi-RD08-srv.local"), "MiWiFi-RD08-srv.local")
        self.assertEqual(self.mod._host("[::1]"), "::1")

    def test_rejects_anything_that_is_not_a_host(self):
        for bad in ("", "   ", "a b", "192.168.1.202:54321", "http://192.168.1.202",
                    "192.168.1.202/24", "gw\nname", "gw\u00ff", "-gw", "gw-.local",
                    "x" * 254, None, 42):
            with self.subTest(bad=bad):
                self.assertEqual(self.mod._host(bad), "")

    def test_loopback_spellings(self):
        for host in ("127.0.0.1", "127.0.0.53", "localhost", "::1"):
            self.assertTrue(self.mod.is_loopback(host), host)
        for host in ("192.168.1.202", "0.0.0.0", "gw.local"):
            self.assertFalse(self.mod.is_loopback(host), host)

    def test_alternate_inet_aton_spellings_are_not_hosts(self):
        """The name pattern was copied here; the numeric-tail check was not.

        ipaddress refuses these, and a name pattern on its own let all of
        them through as hostnames — so the value reached getaddrinfo, where
        inet_aton reads it as an address, and not as the one that was typed:
        "192.168.010.202" is 192.168.8.202 and "3232235978" is
        192.168.1.202. miio_discover.safe_target() is the grammar for
        exactly this reason.
        """
        for bad in ("3232235978", "192.168.010.202", "0xc0.0xa8.0x1.0xca",
                    "192.168.462", "0300.0250.01.0312", "192.168.1.0x1"):
            with self.subTest(bad=bad):
                self.assertEqual(self.mod._host(bad), "")

    def test_the_loopback_aliases_are_refused_rather_than_called_lan(self):
        """Both of these are 127.0.0.1 to the resolver, neither to ipaddress.

        So is_loopback() said "not loopback" and refusal() answered
        "lan_plane.enabled is false" (exit 3) for a probe of this box — the
        one target this tool documents as always allowed. Refusing the
        spelling keeps that answer about the host: there is one way to write
        the loopback address, and it is accepted.
        """
        for alias in ("2130706433", "127.1", "127.0.1"):
            with self.subTest(alias=alias):
                self.assertEqual(self.mod._host(alias), "")
                with patch("socket.socket") as sock:
                    self.assertEqual(self.mod.main([alias]), 2)
                sock.assert_not_called()


class ProbeRefusalTests(unittest.TestCase):
    """Loopback is always allowed; a LAN target is not, unless the master gate
    is open. scripts/lan.sh refuses the same targets, but running the script
    directly used to walk straight past that."""

    class NoSockets:
        AF_INET = socket.AF_INET
        SOCK_DGRAM = socket.SOCK_DGRAM

        def socket(self, *_args, **_kwargs):
            raise AssertionError("a refused probe must open no socket")

    def setUp(self):
        self.mod = _load_probe()
        env = patch.dict("os.environ", _CLEAN_ENV)
        env.start()
        self.addCleanup(env.stop)
        # Closed-gate fixture: these cases document LAN-target refusal,
        # independent of the checked-in hub.yaml (enabled is true there).
        gate = patch.object(self.mod.lanplane, "enabled", return_value=False)
        gate.start()
        self.addCleanup(gate.stop)

    def test_loopback_is_never_refused(self):
        for host in ("127.0.0.1", "localhost"):
            self.assertEqual(self.mod.refusal(host), "")

    def test_lan_target_refused_while_the_gate_is_closed(self):
        why = self.mod.refusal("192.168.1.202")
        self.assertIn("lan_plane.enabled is false", why)

    def test_offline_floor_refuses_a_lan_target_too(self):
        for var in ("XH_OFFLINE", "XH_MIIO_DISCOVER_OFFLINE"):
            with self.subTest(var=var), patch.dict("os.environ", {var: "1"}):
                self.assertIn("offline", self.mod.refusal("192.168.1.202"))
                self.assertEqual(self.mod.refusal("127.0.0.1"), "")

    def test_main_refuses_without_opening_a_socket(self):
        self.mod.socket = self.NoSockets()
        self.assertEqual(self.mod.main(["192.168.1.202"]), 3)


class ProbeArgvTests(unittest.TestCase):
    class NoSockets:
        AF_INET = socket.AF_INET
        SOCK_DGRAM = socket.SOCK_DGRAM

        def socket(self, *_args, **_kwargs):
            raise AssertionError("a usage error must open no socket")

    def setUp(self):
        self.mod = _load_probe()
        self.mod.socket = self.NoSockets()

    def test_help_exits_zero(self):
        for arg in ("-h", "--help", "help"):
            self.assertEqual(self.mod.main([arg]), 0)

    def test_bad_host_is_a_usage_error(self):
        for bad in ("--broadcast", "192.168.1.202:54321", "a b", ""):
            with self.subTest(bad=bad):
                self.assertEqual(self.mod.main([bad]), 2)

    def test_bad_port_is_a_usage_error(self):
        self.assertEqual(self.mod.main(["127.0.0.1", "99999"]), 2)
        self.assertEqual(self.mod.main(["127.0.0.1", "abc"]), 2)

    def test_extra_argument_is_a_usage_error(self):
        self.assertEqual(self.mod.main(["127.0.0.1", "54321", "extra"]), 2)


class LoopbackTargetTests(unittest.TestCase):
    """The answer scripts/lan.sh asks for instead of keeping its own.

    That layer matched the literal set `127.0.0.1|::1|localhost` and sent
    everything else to the lan_plane gate, while this module treats every
    loopback address it will canonicalize as always allowed. So `xh lan probe
    127.0.0.2` — a loopback alias, the ordinary way to reach a second local
    responder — came back as "lan_plane.enabled is false in hub.yaml", a reason
    about a gate that has nothing to say about loopback, while
    `python3 lan/miio_probe.py 127.0.0.2` sent the hello. `LOCALHOST` was the
    same disagreement one case-fold further on. The docstring at the top of
    lan/miio_probe.py promises the two layers refuse the same targets.
    """

    def setUp(self):
        self.mod = _load_probe()

    def test_it_answers_for_every_loopback_spelling_the_probe_accepts(self):
        for raw, want in (
            ("127.0.0.1", "127.0.0.1"),
            ("127.0.0.2", "127.0.0.2"),
            ("127.0.0.53", "127.0.0.53"),
            ("localhost", "localhost"),
            ("LOCALHOST", "LOCALHOST"),
            ("  127.0.0.2  ", "127.0.0.2"),
            ("::1", "::1"),
            ("[::1]", "::1"),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(self.mod.loopback_target(raw), want)
                self.assertEqual(self.mod.refusal(self.mod._host(raw)), "")

    def test_it_answers_no_for_a_lan_target_or_a_non_host(self):
        for raw in ("192.168.1.202", "gw.local", "0.0.0.0", "",
                    "127.1", "2130706433", "127.000.000.001", None):
            with self.subTest(raw=raw):
                self.assertEqual(self.mod.loopback_target(raw), "")

    def test_it_is_the_same_decision_refusal_makes(self):
        """Not a second opinion: the two agree target by target.

        Pin the master gate closed: with it open a LAN host is allowed
        (refusal "") but is still not a loopback_target, and the two
        answers are supposed to be the same question.
        """
        with patch.object(self.mod.lanplane, "enabled", return_value=False):
            for raw in ("127.0.0.1", "127.0.0.2", "LOCALHOST", "::1",
                        "192.168.1.202", "gw.local"):
                with self.subTest(raw=raw):
                    host = self.mod._host(raw)
                    allowed = bool(host) and self.mod.refusal(host) == ""
                    self.assertEqual(bool(self.mod.loopback_target(raw)), allowed)


class ProbeLoopbackWireTests(unittest.TestCase):
    """The whole probe path against a fake responder on loopback. No LAN."""

    def setUp(self):
        self.mod = _load_probe()
        env = patch.dict("os.environ", _CLEAN_ENV)
        env.start()
        self.addCleanup(env.stop)

    def _responder(self, reply: bytes, then: bytes = b""):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(5.0)
        port = sock.getsockname()[1]

        def serve():
            try:
                _data, peer = sock.recvfrom(1024)
                for out in (reply, then):
                    if out:
                        sock.sendto(out, peer)
            except OSError:
                pass
            finally:
                sock.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5.0)
        self.addCleanup(sock.close)
        return port

    def test_hello_reply_is_decoded(self):
        frame = (MAGIC + b"\x00\x20" + bytes(4)
                 + (1990000423).to_bytes(4, "big") + (7).to_bytes(4, "big") + FF16)
        port = self._responder(frame)
        with patch("sys.stdout", _Stdout()) as out:
            rc = self.mod.main(["127.0.0.1", str(port)])
        self.assertEqual(rc, 0)
        printed = _printed(out)
        self.assertIn("did=1990000423", printed)
        self.assertIn("token=withheld", printed)

    def test_no_reply_is_exit_one(self):
        port = self._responder(b"")
        self.mod.TIMEOUT = 0.3  # keep the suite quick; still a real timeout
        with patch("sys.stdout", _Stdout()):
            self.assertEqual(self.mod.main(["127.0.0.1", str(port)]), 1)

    def test_a_non_miio_datagram_does_not_hide_the_real_reply(self):
        # SO_BROADCAST is set and safe_target() takes a broadcast address, so
        # everything on the segment answers a probe of it. One recvfrom() made
        # whichever non-miio speaker was quickest the whole answer.
        frame = (MAGIC + b"\x00\x20" + bytes(4)
                 + (1990000423).to_bytes(4, "big") + (7).to_bytes(4, "big") + FF16)
        port = self._responder(b"HTTP/1.0 200 OK\r\n", then=frame)
        self.mod.TIMEOUT = 2.0
        with patch("sys.stdout", _Stdout()) as out:
            rc = self.mod.main(["127.0.0.1", str(port)])
        self.assertEqual(rc, 0)
        self.assertIn("did=1990000423", _printed(out))

    def test_only_junk_still_reports_it_as_not_a_frame(self):
        port = self._responder(b"nonsense")
        self.mod.TIMEOUT = 0.3
        with patch("sys.stdout", _Stdout()) as out:
            rc = self.mod.main(["127.0.0.1", str(port)])
        self.assertEqual(rc, 1)
        self.assertIn("not a miio frame", _printed(out))


class ProbeDeadlineTests(unittest.TestCase):
    """The documented 2s bounds the whole read, not one recvfrom().

    A peer sending junk in a loop only spends the budget faster; it cannot
    keep the probe reading.
    """

    def setUp(self):
        self.mod = _load_probe()

    def test_a_flood_of_junk_cannot_outlast_the_deadline(self):
        clock = [100.0]

        class Flooding:
            def settimeout(self, _t):
                pass

            def recvfrom(self, _n):
                clock[0] += 0.01
                return b"junk", ("192.0.2.9", 54321)

        parsed, peer, raw = self.mod.read_reply(
            Flooding(), 0.5, now=lambda: clock[0]
        )
        self.assertIsNone(parsed)
        self.assertEqual(raw, b"junk")
        self.assertEqual(peer[0], "192.0.2.9")
        self.assertLessEqual(clock[0], 100.5 + 0.01)

    def test_nothing_at_all_is_reported_as_no_reply(self):
        class Silent:
            def settimeout(self, _t):
                pass

            def recvfrom(self, _n):
                raise TimeoutError

        self.assertEqual(self.mod.read_reply(Silent(), 0.1), (None, None, None))

    def test_a_zero_budget_reads_nothing(self):
        class Tripwire:
            def settimeout(self, _t):
                pass

            def recvfrom(self, _n):
                raise AssertionError("read past the deadline")

        self.assertEqual(self.mod.read_reply(Tripwire(), 0.0), (None, None, None))


class ProbeLookupBudgetTests(unittest.TestCase):
    """TIMEOUT is the whole probe, and the lookup is part of it.

    sendto((host, port)) resolved the destination itself, inside no budget at
    all: glibc gives a nameserver 5s, twice over, per resolv.conf entry, and
    the 2s this tool documents only started afterwards. Offline by
    construction — getaddrinfo is the fake below, and no socket is real.
    """

    class Sock:
        """Just enough socket for one hello and nothing coming back."""

        timeout = socket.timeout

        def __init__(self):
            self.timeouts: list = []
            self.sent: list = []
            self.reads = 0

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def setsockopt(self, *_args):
            pass

        def settimeout(self, value):
            self.timeouts.append(value)

        def sendto(self, data, dest):
            self.sent.append((data, dest))

        def recvfrom(self, _n):
            self.reads += 1
            raise TimeoutError

    class FakeSocketModule:
        """The module miio_probe reaches through, with a costly resolver."""

        AF_INET = socket.AF_INET
        SOCK_DGRAM = socket.SOCK_DGRAM
        SOL_SOCKET = socket.SOL_SOCKET
        SO_BROADCAST = socket.SO_BROADCAST
        timeout = socket.timeout

        def __init__(self, clock, sock, cost=0.0, error=None):
            self.clock = clock
            self.sock = sock
            self.cost = cost
            self.error = error
            self.asked: list = []
            self.opened = 0

        def getaddrinfo(self, host, port, family, kind):
            self.asked.append((host, port, family, kind))
            self.clock[0] += self.cost
            if self.error is not None:
                raise self.error
            return [(family, kind, socket.IPPROTO_UDP, "", (host, port))]

        def socket(self, family, kind):
            self.opened += 1
            return self.sock

    def setUp(self):
        self.mod = _load_probe()
        self.mod.TIMEOUT = 2.0
        self.clock = [100.0]

    def _run(self, argv, cost=0.0, error=None):
        sock = self.Sock()
        fake = self.FakeSocketModule(self.clock, sock, cost=cost, error=error)
        self.mod.socket = fake
        with patch("sys.stdout", _Stdout()) as out:
            rc = self.mod.main(argv, now=lambda: self.clock[0])
        return rc, _printed(out), sock, fake

    def test_the_lookup_is_charged_against_the_probe_budget(self):
        # 0.5s on the resolver leaves 1.5s of the documented 2s to wait with,
        # rather than 2s starting after however long the lookup took.
        rc, printed, sock, _fake = self._run(["127.0.0.1"], cost=0.5)
        self.assertEqual(rc, 1)
        self.assertIn("no reply", printed)
        self.assertEqual(sock.timeouts, [1.5, 1.5])
        self.assertEqual(self.clock[0], 100.5)

    def test_a_lookup_that_spends_the_budget_opens_no_socket(self):
        rc, printed, _sock, fake = self._run(["127.0.0.1"], cost=5.0)
        self.assertEqual(rc, 1)
        self.assertIn("budget went on the lookup", printed)
        self.assertEqual(fake.opened, 0)

    def test_the_hello_goes_to_the_resolved_address(self):
        # The point of resolving here: sendto() gets a sockaddr, so it has
        # nothing left to look up on the way out.
        rc, _printed, sock, fake = self._run(["127.0.0.1", "54321"])
        self.assertEqual(rc, 1)
        self.assertEqual(sock.sent, [(HELLO, ("127.0.0.1", 54321))])
        self.assertEqual(
            fake.asked,
            [("127.0.0.1", 54321, socket.AF_INET, socket.SOCK_DGRAM)],
        )

    def test_a_lookup_failure_is_one_message_and_exit_one(self):
        for error in (socket.gaierror("Name or service not known"),
                      OSError("resolver unavailable"),
                      UnicodeError("encoding of hostname failed")):
            with self.subTest(error=type(error).__name__):
                rc, printed, sock, _fake = self._run(["127.0.0.1"], error=error)
                self.assertEqual(rc, 1)
                self.assertIn("lookup failed", printed)
                self.assertEqual(sock.sent, [])

    def test_the_broadcast_spellings_still_resolve_to_themselves(self):
        """resolve() runs the real getaddrinfo here, and sends nothing.

        A numeric literal is inet_pton, not a query, so this stays offline.
        The probe socket sets SO_BROADCAST and safe_target() accepts a
        broadcast address — read_reply()'s docstring is about exactly that
        target — so those spellings have to keep reaching sendto(), now as a
        sockaddr rather than as text.
        """
        for host in ("127.0.0.1", "127.0.0.2", "255.255.255.255",
                     "192.168.1.255"):
            with self.subTest(host=host):
                self.assertEqual(self.mod.resolve(host, 54321), (host, 54321))

    def test_an_ipv6_target_is_one_message_and_no_socket(self):
        # safe_target() accepts a v6 literal, bare or bracketed, and the
        # datagram leaves from an AF_INET socket, so it cannot go anywhere.
        # That used to be an OSError at the sendto and is a gaierror at the
        # lookup; either way it is a line and exit 1, never a traceback.
        self.mod.socket = ProbeRefusalTests.NoSockets()
        self.mod.socket.getaddrinfo = socket.getaddrinfo
        for raw in ("::1", "[::1]"):
            with self.subTest(raw=raw), patch("sys.stdout", _Stdout()) as out:
                self.assertEqual(self.mod.main([raw]), 1)
            self.assertIn("lookup failed", _printed(out))

    def test_a_zero_budget_never_reaches_the_wire(self):
        self.mod.TIMEOUT = 0.0
        rc, printed, sock, fake = self._run(["127.0.0.1"])
        self.assertEqual(rc, 1)
        self.assertIn("budget went on the lookup", printed)
        self.assertEqual(fake.opened, 0)
        self.assertEqual(sock.reads, 0)


class ProbeSinkStatusTests(unittest.TestCase):
    """This was the last CLI in lan/ with a guard on neither sink.

    Every line was a bare print(), and the four codes at the top of the file are
    the whole contract: 0 a frame came back, 1 no reply, 2 usage, 3 refused.
    Behind a closed pipe all four became 120 -- CPython's status for a failed
    flush at interpreter shutdown, which replaces the status rather than adding
    to it. stdout to a pipe is block-buffered, so one short line never reaches
    the fd and the interpreter's own flush is the first thing to try.

    scripts/lan.sh runs this module directly (`python3 "$ROOT/lan/miio_probe.py"
    "$target"`), so the status being replaced was the script's answer too.

    Subprocesses, because neither failure exists in-process: a closed pipe needs
    a real fd whose reader is gone, and a stderr of None needs its fd closed
    before exec.
    """

    #: The whole table this file's docstring publishes. 120 is not in it.
    DOCUMENTED = (0, 1, 2, 3)

    PROBE = REPO / "lan" / "miio_probe.py"

    #: One case per documented code. 10.99.99.99 is a LAN target the closed
    #: master gate refuses without a socket -- it is never dialled, and it is
    #: not the address in hub.yaml.
    CASES = (
        (["--help"], 0),
        (["127.0.0.1"], 1),        # nothing answers miio on this box
        (["a", "b", "c"], 2),
        (["10.99.99.99"], 3),
    )

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        (Path(self._tmp.name) / "hub.yaml").write_text(
            "lan_plane:\n  enabled: false\nproduction:\n  host: 192.168.1.202\n",
            encoding="utf-8",
        )

    def _env(self):
        env = dict(os.environ)
        env.update(
            XIAOMIHUB_ROOT=self._tmp.name,
            XIAOMIHUB_LIB=str(REPO / "lib"),
            **_CLEAN_ENV,
        )
        return env

    def test_every_documented_status_survives_a_merged_closed_pipe(self):
        for argv, want in self.CASES:
            with self.subTest(argv=argv):
                read_fd, write_fd = os.pipe()
                os.close(read_fd)
                try:
                    proc = subprocess.run(
                        [sys.executable, str(self.PROBE), *argv],
                        stdout=write_fd, stderr=write_fd, env=self._env(),
                        timeout=120,
                    )
                finally:
                    os.close(write_fd)
                self.assertIn(proc.returncode, self.DOCUMENTED,
                              f"{argv}: {proc.returncode} is not in the exit table")
                self.assertEqual(proc.returncode, want, argv)

    def test_a_refusal_is_not_printed_on_the_result_sink(self):
        """print(file=sys.stderr) is print(file=sys.stdout) when stderr is None.

        print() resolves its destination as `if file is None: file = sys.stdout`,
        and sys.stderr *is* None when fd 2 was closed before exec. stdout is
        where this probe reports its result, so a reader taking the last line got
        "refusing miio probe of ..." on the sink that otherwise carries
        `<ip>:<port> miio len=... did=...`.
        """
        for argv in (["10.99.99.99"], ["a", "b", "c"], ["192.168.1.202:54321"]):
            with self.subTest(argv=argv):
                proc = subprocess.run(
                    ["sh", "-c", 'exec "$@" 2>&-', "sh",
                     sys.executable, str(self.PROBE), *argv],
                    stdout=subprocess.PIPE, env=self._env(), timeout=120,
                )
                self.assertIn(proc.returncode, self.DOCUMENTED)
                self.assertEqual(proc.stdout, b"",
                                 "a refusal was printed as a probe result")

    def test_the_status_is_the_probe_verdict_not_the_write(self):
        """jsonout.write() answers 1, and 1 here means "no reply".

        The distinction only exists on this CLI: exit 1 is a claim about the
        host. So a result line that could not be written must not turn a reply
        that arrived into a report that none did -- the separation
        lib/mesh_role.py main() keeps at the end of a join, and the reason _say()
        drops the return value that lan/miio_scan.py _emit() passes on.
        """
        mod = _load_probe()

        class Gone(io.StringIO):
            def write(self, _text):
                raise BrokenPipeError(32, "Broken pipe")

        frame = (MAGIC + b"\x00\x20" + bytes(4)
                 + (1990000423).to_bytes(4, "big") + (7).to_bytes(4, "big") + FF16)
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(srv.close)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]

        def answer():
            _req, peer = srv.recvfrom(1024)
            srv.sendto(frame, peer)

        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        with patch("sys.stdout", Gone()):
            rc = mod.main(["127.0.0.1", str(port)])
        self.assertEqual(rc, 0, "a reply that arrived was reported as no reply")

    def test_an_open_run_is_unchanged(self):
        """The control: the guards must not cost the output they route."""
        env = self._env()
        help_run = subprocess.run(
            [sys.executable, str(self.PROBE), "--help"],
            capture_output=True, env=env, timeout=120,
        )
        self.assertEqual(help_run.returncode, 0)
        self.assertIn(b"usage: miio_probe.py", help_run.stdout)
        self.assertEqual(help_run.stderr, b"")

        refused = subprocess.run(
            [sys.executable, str(self.PROBE), "10.99.99.99"],
            capture_output=True, env=env, timeout=120,
        )
        self.assertEqual(refused.returncode, 3)
        self.assertEqual(refused.stdout, b"")
        self.assertIn(b"lan_plane.enabled is false", refused.stderr)
        self.assertIn(b"loopback probe is allowed", refused.stderr)


if __name__ == "__main__":
    unittest.main()
