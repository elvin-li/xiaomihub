"""lib/loglines.py: the classifier, the Tee and the ring socket.

The classifier table is built from the live census (supervisor log ~79% mesh
keepalive / ack, hostd log ~62% forwarded MiBeacon frames, ~22% Mesh 2.0
connecting, ~8% ignored production heartbeats) plus the log lines the code can
emit that name neither list; each of those has a decision here.
"""
import io
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import loglines
from loglines import LineRing, LogServer, Tee, is_important

ROUTINE = [
    # HTTP access lines: the path is whatever a LAN peer sent, only the status counts
    '[luci-shim] "GET /identity HTTP/1.1" 200 -\n',
    '[luci-shim] "GET /cgi-bin/luci/api/xqsystem/error HTTP/1.1" 404 -\n',
    '[geek-ui] "GET /failover/restarting HTTP/1.0" 304 -\n',
    # supervisor census
    "[ble-gw] keepalive ack count=12 intvl=60 demoted=0\n",
    "[ble-gw] keepalive ack count=12 intvl=60 demoted=3\n",
    "[ble-gw] mesh keepalive ack count=4\n",
    "[ble-gw] keepalive(first,uptype=1) count=3\n",
    "[ble-gw] keepalive(first,uptype=1) pdid=1371 rssi=-70\n",
    "[ble-gw] keepalive(uptype=2) count=5\n",
    "[ble-gw] mesh keepalive(uptype=2) count=5\n",
    "[ble-gw] offline count=2\n",
    "[ble-gw] ble_event pdid=2 eids=[4106] cnt=1 rssi=-60\n",
    "[ble-gw] Mesh GATT Proxy connected (rssi=-60, mtu=69, filter=blacklist)\n",
    "[ble-gw] Mesh GATT Proxy disconnected\n",
    "[ble-gw] connected miio_client 127.0.0.1:54322 (ble=True mesh=True prov=True)\n",
    "[ble-gw] mesh properties_changed pdid=3 count=1\n",
    "[ble-gw] replied bt_gateway_status -> enable\n",
    "[miot] Primary bt_service accepted BLE keepalive (count=3 demoted=2)\n",
    # hostd census
    "[ble-scan] forwarded 1 MiBeacon frames -> 127.0.0.1:15433\n",
    "[ble-scan] forwarded 4500 MiBeacon frames -> 127.0.0.1:15433\n",
    "[ble-scan] Mesh 2.0 connecting verified 0x1828 GATT Proxy (rssi=-61, candidates=2)\n",
    "[ble-scan] Mesh 2.0 bridge connected -> 127.0.0.1:15434\n",
    "[ble-scan] Mesh 2.0 GATT Proxy session ended: link lost\n",
    "[mdns] ignoring production heartbeat from this box (192.168.1.206)\n",
    "[mdns] ignoring production heartbeat from 192.168.1.50: only production.host (192.168.1.202) may write it\n",
    "[mdns] production heartbeat from 192.168.1.202\n",
    "[miio_lan] hello from 192.168.1.50\n",
    "[miio_lan] udp 0.0.0.0:54321 ready (aes=True)\n",
    "[mdns] answered query from 192.168.1.50\n",
    "[luci] unhandled GET /favicon.ico\n",
    "[apple-hostd] udp 192.168.1.206:54321 <-> 127.0.0.1:15432\n",
    "[apple-hostd] tcp[geek-ui] 192.168.1.206:18086 <-> 127.0.0.1:18086\n",
    # a counter named like a marker, at zero
    "[x] sync done failed=0 errors=0 timeouts=none\n",
    "",
    "\n",
]

IMPORTANT = [
    '[luci-shim] "POST /identity HTTP/1.1" 500 -\n',
    '[geek-ui] "GET /api/peers HTTP/1.1" 401 -\n',
    '[geek-ui] "GET /api/peers HTTP/1.1" 403 -\n',
    # role and election
    "[miot] active gw_role -> primary\n",
    "[miot] HyperConnect role=1 (primary)\n",
    "[miot] HyperConnect role=primary\n",
    "[apple-hostd] negotiated primary=192.168.1.202:18883 inst=hub did=100000001 priority=1.2.3 role=primary\n",
    "[supervisor] mesh RE plane started (tbus 0.0.0.0:784 + mqtt_whc)\n",
    "[apple-hostd] all LAN central hubs departed; awaiting local failover promotion\n",
    "[apple-hostd] all LAN central hubs temporarily absent; holding failover for 12s grace window\n",
    "[apple-hostd] evicted unreachable primary inst=hub ip=192.168.1.202:18883 did=100000001\n",
    "[apple-hostd] revived peer inst=hub ip=192.168.1.202:18883 did=100000001 role=primary\n",
    "[apple-hostd] advertised _miot-central._tcp inst=hub -> 192.168.1.206:18883 (failover/election)\n",
    "[mdns] _miot-central withheld: allow_primary closed\n",
    "[mips] promote to primary\n",
    "[mips] demoted to secondary\n",
    "[mips] masterhub changed\n",
    "[mips] topology updated\n",
    "[central_secondary] connected primary=192.168.1.202:18883 did=100000001 tls=1 sub=1 rc=0\n",
    "[central_secondary] primary moved 192.168.1.202:18883 -> 192.168.1.50:18883; reconnecting\n",
    # lifecycle
    "[supervisor] ot plane started (mock_ot)\n",
    "[supervisor] stopped\n",
    "[apple-hostd] stopped\n",
    "[pack] ot exited 1\n",
    "[pack] restarting exited service mosquitto (level=1, next retry gate 5s)\n",
    "[ota] giving up on pkg after 3 failed attempts; moved to /x\n",
    "[ota] refused or missing OTA package: x\n",
    "[ota] OTA rootfs updated successfully\n",
    "[spec] on-demand OTA starting id=3\n",
    "[apple-hostd] watching /work/data/local/ota-apply.request\n",
    "[run] starting miio_lan + mdns_advertise + mesh_icons\n",
    "[run] received shutdown signal; stopping\n",
    "[run] second signal 15; exiting immediately\n",
    "[bridge] a bridge worker exited; stopping\n",
    "[helper] refusing production DID 100000001; idle (no cloud bind)\n",
    "[x] request rejected: bad token\n",
    # problems
    "Traceback (most recent call last):\n",
    "ValueError: boom\n",
    "[supervisor] ot failed: OSError: [Errno 98] Address already in use\n",
    "[x] bind 0.0.0.0:54321 failed: Address already in use; retrying\n",
    "[x] exception in handler\n",
    "[x] login refused (bad password hash); throttled 30s\n",
    "[x] access denied for foo\n",
    "[x] connect timed out\n",
    "[x] MIPS broker keepalive timeout; reconnecting\n",
    "[ble-gw] keepalive error code=-1 msg=nope\n",
    "[ble-gw] mesh keepalive error code=-2 msg=nope\n",
    "[x] cannot write /work/data/x: disk full\n",
    "[x] certs missing in /work; waiting\n",
    # review R-ramlog Q2: per-event and per-start lines an operator needs
    "[ble-gw] cloud _sync.bt_gateway_changed accepted (role=2)\n",
    "[ble-gw] bt_gateway_enable -> enable\n",
    "[ble-gw] bt_gateway_disable -> disable\n",
    "[mips-bt] registered with Primary bt_service (role=2 gateway_flag=1)\n",
    "[run] exit 3\n",
    "[centralctl] ignoring miIO.reset; will not wipe /data\n",
    "[cloud_ot] identity bound=True has_did=True has_token=True model=x\n",
    "[miio_lan] IDENTITY_DIR is not a usable identity store root: /x; using /y\n",
    "[apple-hostd] registered MiWiFi-RD08-0206.local. -> 192.168.1.206 (_miwifi._tcp)\n",
    "[mdns] not advertising: production instance\n",
    "[central_secondary] allow_primary or mosquitto_18883 is open; passive backup client disabled\n",
    # election lane (opt2/p2-elect-b) and 4d01906 probe diagnostics
    "[apple-hostd] not followed (other family): inst-a, inst-b\n",
    "[apple-hostd] family mid taken from the production hub's TXT (it differs from production.mdns_profile_mid)\n",
    "[apple-hostd] peer inst=hub not listed again after a dns-sd -B restart; treated as Rmv\n",
    "[apple-hostd] tcp[central-tls] listening on 192.168.1.206:18883 -> local broker (gw_role primary)\n",
    "[apple-hostd] tcp[central-tls] closed 192.168.1.206:18883 (gw_role secondary)\n",
    "[apple-hostd] tcp[central-tls] 192.168.1.206:18883 listens only while gw_role is primary\n",
    "[apple-hostd] central-register.json (0x14) predates this hostd and the local broker (127.0.0.1:18884) does not answer; not published until it does\n",
    "[apple-hostd] TCP check of inst=hub 192.168.1.202:18883 succeeds again after 4 failure(s)\n",
    "[apple-hostd] TCP check of inst=hub 192.168.1.202:18883 failed: ECONNREFUSED (nothing listens); 3 in a row\n",
    "[apple-hostd] revive of inst=hub failed 5 times; last failed step: -G no usable IPv4\n",
    "[apple-hostd] resolve of listed inst=hub failed: -L no SRV within 2s\n",
    "[apple-hostd] peer inst=hub did not answer its reconfirmation in 5s; removed\n",
    "[apple-hostd] removed central-register.json left by a previous bridge\n",
    "[apple-hostd] primary inst=hub ip=192.168.1.202:18883 failed 3 TCP checks; asked mDNSResponder to reconfirm 2 record(s), it stays while mDNS lists it\n",
    "[linux-mdns] primary inst=hub ip=192.168.1.202:18883 failed 3 TCP checks; reconfirming its records, it stays while it answers mDNS\n",
    "[apple-hostd] primary inst=hub ip=192.168.1.202:18883 failed 3 TCP checks; no dns_sd API to reconfirm it, it stays while mDNS lists it\n",
    # election fix round (opt2/p2-elect-b 80bafdb, 368e721)
    "[apple-hostd] DNSServiceReconfirmRecord returned rc=-65540 for hub._miot-central._tcp.local. type 33 on interface 4; that record was not reconfirmed\n",
    "[apple-hostd] primary inst=hub: no interface index known from dns-sd -B; nothing to reconfirm, re-resolving every 60s instead\n",
    "[apple-hostd] primary inst=hub ip=192.168.1.202:18883: dns-sd -L found no SRV within 2s while its TCP check fails; treated as Rmv\n",
    # fix A2 (a784117): each counted miss, and the departure after 3 in a row
    "[apple-hostd] primary inst=hub ip=192.168.1.202:18883: dns-sd -L found no SRV within 2s while its TCP check fails (1 of 3 in a row); kept\n",
    "[apple-hostd] primary inst=hub ip=192.168.1.202:18883: dns-sd -L found no SRV within 2s 3 times in a row while its TCP check fails; treated as Rmv\n",
    "[apple-hostd] no live primary: the family mid is the placeholder and production.did was not seen; set production.mdns_profile_mid and production.did in hub.local.yaml\n",
    "[x] sync done failed=2\n",
]


class ClassifierTests(unittest.TestCase):
    def test_routine_table(self):
        for line in ROUTINE:
            with self.subTest(line=line):
                self.assertFalse(is_important(line))

    def test_important_table(self):
        for line in IMPORTANT:
            with self.subTest(line=line):
                self.assertTrue(is_important(line))

    def test_demoted_field_is_not_the_demot_marker(self):
        # `demoted=N` in a keepalive ack is a count of filtered devices, not a
        # role change: with N == 0 and with N > 0, mesh or not, any prefix.
        for n in ("0", "1", "17"):
            for head in ("keepalive ack count=3 intvl=60",
                         "mesh keepalive ack count=3 intvl=60",
                         "Primary bt_service accepted BLE keepalive (count=3"):
                with self.subTest(n=n, head=head):
                    self.assertFalse(is_important("[ble-gw] %s demoted=%s)\n" % (head, n)))
        # The word itself still is the marker.
        self.assertTrue(is_important("[mips] gateway demoted to secondary\n"))
        # A problem word next to an ack is still reported.
        self.assertTrue(is_important("[ble-gw] keepalive ack count=3 demoted=0 error: x\n"))

    def test_ota_is_a_word_not_a_substring(self):
        self.assertTrue(is_important("[x] OTA package unpacked\n"))
        self.assertFalse(is_important("[x] rotate quota note\n"))

    def test_exit_is_a_word_not_a_substring(self):
        self.assertTrue(is_important("[run] exit 1\n"))
        self.assertTrue(is_important("[run] exit\n"))
        self.assertFalse(is_important("[x] existing exitless doorexit2\n"))

    def test_python39_syntax(self):
        # The Mac's /usr/bin/python3 is 3.9: no match statements, no `X | Y`
        # outside annotations (which `from __future__ import annotations` defers).
        import ast
        path = os.path.join(os.path.dirname(os.path.abspath(loglines.__file__)), "loglines.py")
        with open(path) as fh:
            ast.parse(fh.read(), feature_version=(3, 9))


class _Disk:
    def __init__(self, tc):
        self.dir = tempfile.mkdtemp()
        tc.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "x.log")

    def read(self, suffix=""):
        try:
            with open(self.path + suffix) as fh:
                return fh.read()
        except FileNotFoundError:
            return ""


class TeeTests(unittest.TestCase):
    def setUp(self):
        self.disk = _Disk(self)
        self.orig = io.StringIO()
        self.now = [100.0]
        self.tee = Tee(self.orig, self.disk.path, clock=lambda: self.now[0])
        self.addCleanup(self.tee.close_disk)

    def test_every_line_to_original_and_ring_important_to_disk(self):
        for line in ROUTINE[:10] + IMPORTANT[:5]:
            self.tee.write(line)
        want = [ln for ln in ROUTINE[:10] + IMPORTANT[:5] if ln]
        self.assertEqual(self.orig.getvalue(), "".join(ROUTINE[:10] + IMPORTANT[:5]))
        self.assertEqual(self.tee.ring.snapshot(), want)
        self.assertEqual(self.disk.read(), "".join(IMPORTANT[:5]))

    def test_routine_traffic_writes_zero_bytes_to_disk(self):
        for i in range(5000):
            self.tee.write("[ble-gw] keepalive ack count=%d intvl=60 demoted=%d\n" % (i, i % 3))
            self.tee.write("[ble-scan] forwarded %d MiBeacon frames -> 127.0.0.1:15433\n" % i)
        self.assertEqual(self.tee.disk_bytes, 0)
        self.assertFalse(os.path.exists(self.disk.path))

    def test_partial_writes_assemble_into_lines(self):
        self.tee.write("[x] pro")
        self.tee.write("cess failed")
        self.assertEqual(self.disk.read(), "")
        self.tee.write("\n[y] ok\n")
        self.assertEqual(self.disk.read(), "[x] process failed\n")
        self.assertEqual(self.tee.ring.snapshot(), ["[x] process failed\n", "[y] ok\n"])

    def test_print_style_two_writes(self):
        print("[x] boom failed", file=self.tee)
        self.assertEqual(self.disk.read(), "[x] boom failed\n")

    def test_ring_keeps_4000_lines(self):
        for i in range(4100):
            self.tee.write("[x] line %d\n" % i)
        snap = self.tee.ring.snapshot()
        self.assertEqual(len(snap), 4000)
        self.assertEqual(snap[0], "[x] line 100\n")
        self.assertEqual(snap[-1], "[x] line 4099\n")

    def test_rate_limit_and_summary(self):
        for i in range(100):
            self.tee.write("[x] error number %d\n" % i)
        got = self.disk.read().splitlines()
        self.assertEqual(len(got), 60)
        self.assertEqual(got[-1], "[x] error number 59")
        # The ring has all of them.
        self.assertEqual(len(self.tee.ring.snapshot()), 100)
        # Next minute: one summary line for the 40 that were not written, then
        # the new line.
        self.now[0] += 61
        self.tee.write("[x] error again\n")
        got = self.disk.read().splitlines()
        self.assertEqual(len(got), 62)
        self.assertIn("40 important lines not written", got[60])
        self.assertEqual(got[61], "[x] error again")

    def test_summary_written_at_close(self):
        for i in range(70):
            self.tee.write("[x] error %d\n" % i)
        self.tee.close_disk()
        self.assertIn("10 important lines not written", self.disk.read().splitlines()[-1])

    def test_cap_rotates_to_one_dot_one(self):
        d = _Disk(self)
        now = [0.0]
        tee = Tee(io.StringIO(), d.path, per_minute=10 ** 6, cap=2000, clock=lambda: now[0])
        self.addCleanup(tee.close_disk)
        for i in range(100):
            tee.write("[x] error %03d %s\n" % (i, "p" * 40))
            now[0] += 61  # one size check per minute
        total = len(d.read()) + len(d.read(".1"))
        self.assertGreater(len(d.read(".1")), 0)
        self.assertLess(len(d.read()), 2000 + 100)
        self.assertLess(total, 100 * 58)
        self.assertFalse(os.path.exists(d.path + ".2"))
        self.assertTrue(d.read().endswith("error 099 " + "p" * 40 + "\n"))

    def test_size_is_checked_once_per_minute(self):
        d = _Disk(self)
        now = [0.0]
        tee = Tee(io.StringIO(), d.path, per_minute=10 ** 6, cap=100, clock=lambda: now[0])
        self.addCleanup(tee.close_disk)
        for i in range(50):
            tee.write("[x] error %03d %s\n" % (i, "p" * 40))
        self.assertFalse(os.path.exists(d.path + ".1"))  # same minute: no stat, no rotation
        now[0] += 61
        tee.write("[x] error next\n")
        self.assertTrue(os.path.exists(d.path + ".1"))

    def test_failing_disk_write_never_breaks_logging(self):
        bad = os.path.join(self.disk.dir, "missing-dir", "x.log")
        tee = Tee(self.orig, bad, clock=lambda: self.now[0])
        self.addCleanup(tee.close_disk)
        n = tee.write("[x] error one\n")
        tee.write("[x] error two\n")
        self.assertEqual(n, len("[x] error one\n"))
        self.assertEqual(len(tee.ring.snapshot()), 2)
        self.assertIn("error two", self.orig.getvalue())
        # The disk comes back: the next important line lands.
        os.mkdir(os.path.dirname(bad))
        tee.write("[x] error three\n")
        with open(bad) as fh:
            self.assertEqual(fh.read(), "[x] error three\n")

    def test_original_stream_failure_is_raised_after_the_ring_has_it(self):
        class Broken:
            def write(self, _t):
                raise BrokenPipeError()

            def flush(self):
                raise BrokenPipeError()

        tee = Tee(Broken(), self.disk.path)
        self.addCleanup(tee.close_disk)
        with self.assertRaises(BrokenPipeError):
            tee.write("[x] error x\n")
        self.assertEqual(self.disk.read(), "[x] error x\n")

    def test_stream_protocol_delegates(self):
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        f = os.fdopen(w, "w")
        self.addCleanup(f.close)
        tee = Tee(f, None)
        self.assertEqual(tee.fileno(), w)
        self.assertTrue(tee.writable())
        self.assertFalse(tee.isatty())

    def test_threads_never_interleave_inside_a_line(self):
        def spam(tag):
            for i in range(300):
                self.tee.write("[%s] error %d\n" % (tag, i))

        ts = [threading.Thread(target=spam, args=(t,)) for t in "abcd"]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        for ln in self.tee.ring.snapshot():
            self.assertRegex(ln, r"^\[[abcd]\] error \d+\n$")
        self.assertEqual(len(self.tee.ring.snapshot()), 1200)


class TracebackTests(unittest.TestCase):
    """An uncaught exception reaches disk whole: every frame and the final error line."""

    @staticmethod
    def _deep(depth):
        """A function whose call chain has `depth` distinct frames, then raises."""
        ns = {}
        for i in range(depth):
            body = "    return f%d()\n" % (i + 1) if i + 1 < depth else "    raise KeyError('peer_table')\n"
            exec("def f%d():\n%s" % (i, body), ns)
        return ns["f0"]

    def _install(self):
        d = _Disk(self)
        old = (sys.stdout, sys.stderr, sys.excepthook, threading.excepthook)
        sys.stdout, sys.stderr = io.StringIO(), io.StringIO()
        ring, _srv, uninstall = loglines.install(d.path)

        def restore():
            uninstall()
            sys.stdout, sys.stderr, sys.excepthook, threading.excepthook = old

        self.addCleanup(restore)
        return d, ring

    def _run_thread(self, fn):
        t = threading.Thread(target=fn, name="hostd-udp")
        t.start()
        t.join()

    def _check_whole(self, d, depth):
        text = d.read()
        self.assertIn("Exception in thread hostd-udp:", text)
        for i in range(depth):
            self.assertIn(", in f%d\n" % i, text)
        self.assertTrue(text.rstrip().endswith("KeyError: 'peer_table'"), text[-200:])

    def test_a_thread_traceback_of_80_frames_is_whole_on_disk(self):
        d, ring = self._install()
        self._run_thread(self._deep(80))
        self._check_whole(d, 80)
        self.assertEqual(sum(1 for ln in ring.snapshot() if ", in f" in ln), 80)

    def test_the_traceback_lands_when_the_per_minute_limit_is_used_up(self):
        d, _ring = self._install()
        for i in range(120):
            print("[x] error filler %d" % i, file=sys.stderr)
        self.assertEqual(len(d.read().splitlines()), 60 + 0)  # limit reached
        self._run_thread(self._deep(80))
        self._check_whole(d, 80)

    def test_a_block_counts_once_against_the_limit(self):
        d, _ring = self._install()
        self._run_thread(self._deep(80))
        for i in range(59):
            print("[x] error filler %d" % i, file=sys.stderr)
        self.assertNotIn("not written", d.read())  # 1 block + 59 lines = 60

    def test_a_longer_traceback_keeps_its_first_100_and_last_99_lines(self):
        d, ring = self._install()
        self._run_thread(self._deep(250))
        lines = d.read().splitlines()
        self.assertEqual(len(lines), 200)
        self.assertIn("lines omitted", lines[100])
        self.assertEqual(lines[-1], "KeyError: 'peer_table'")
        self.assertEqual(lines[0], "Exception in thread hostd-udp:")
        self.assertGreater(len(ring.snapshot()), 250)  # the ring has every line

    def test_the_main_thread_hook_writes_the_whole_traceback_too(self):
        d, _ring = self._install()
        try:
            self._deep(40)()
        except KeyError:
            sys.excepthook(*sys.exc_info())
        self._check_whole_main(d, 40)

    def _check_whole_main(self, d, depth):
        text = d.read()
        for i in range(depth):
            self.assertIn(", in f%d\n" % i, text)
        self.assertTrue(text.rstrip().endswith("KeyError: 'peer_table'"))

    def test_system_exit_in_a_thread_is_not_a_report(self):
        d, _ring = self._install()
        self._run_thread(lambda: sys.exit(0))
        self.assertEqual(d.read(), "")

    def test_uninstall_restores_the_hooks(self):
        old = (sys.stdout, sys.stderr, sys.excepthook, threading.excepthook)
        sys.stdout, sys.stderr = io.StringIO(), io.StringIO()
        try:
            _r, _s, uninstall = loglines.install(None)
            self.assertIsNot(sys.excepthook, old[2])
            uninstall()
            self.assertIs(sys.excepthook, old[2])
            self.assertIs(threading.excepthook, old[3])
        finally:
            sys.stdout, sys.stderr = old[0], old[1]


class SocketFailureTests(unittest.TestCase):
    def test_a_socket_that_cannot_start_leaves_one_line_on_disk(self):
        d = _Disk(self)
        old = (sys.stdout, sys.stderr, sys.excepthook, threading.excepthook)
        sys.stdout, sys.stderr = io.StringIO(), io.StringIO()
        try:
            too_long = os.path.join(d.dir, "s" * 120 + ".sock")
            _r, server, uninstall = loglines.install(d.path, too_long)
            self.assertIsNone(server)
            uninstall()
        finally:
            sys.stdout, sys.stderr, sys.excepthook, threading.excepthook = old
        lines = d.read().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertIn("log socket failed to start", lines[0])

    def _run_installed(self, d, body: str) -> None:
        """Run `body` after loglines.install(d.path) in a child whose fd 2 IS the disk log."""
        code = (
            "import sys\n"
            "sys.path.insert(0, %r)\n"
            "import loglines\n"
            "_r, _s, uninstall = loglines.install(%r, %r)\n"
        ) % (os.path.dirname(loglines.__file__), d.path,
             os.path.join(d.dir, "s" * 120 + ".sock")) + body + "uninstall()\n"
        with open(d.path, "ab") as disk:
            r = subprocess.run([sys.executable, "-c", code], stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=disk, timeout=60)
        self.assertEqual(r.returncode, 0)

    def test_the_socket_line_is_on_disk_once_when_fd_2_is_the_disk_log(self):
        d = _Disk(self)
        self._run_installed(d, "")
        self.assertEqual(d.read().count("log socket failed to start"), 1)

    def test_an_exception_ignored_in_del_reaches_disk_whole(self):
        d = _Disk(self)
        self._run_installed(d, (
            "class D:\n"
            "    def __del__(self):\n"
            "        raise KeyError('in del')\n"
            "x = D()\n"
            "del x\n"
        ))
        text = d.read()
        self.assertIn("Exception ignored", text)
        self.assertIn("in __del__", text)        # the frame line is routine on its own
        self.assertIn("KeyError: 'in del'", text)


class RepeatAndSizeTests(unittest.TestCase):
    """An identical important line is counted, not written; lines are bounded."""

    def setUp(self):
        self.disk = _Disk(self)
        self.now = [1000.0]
        self.tee = Tee(io.StringIO(), self.disk.path, per_minute=10 ** 6, clock=lambda: self.now[0])
        self.addCleanup(self.tee.close_disk)

    def test_a_line_repeating_every_5_seconds_for_a_day_is_a_few_hundred_bytes_a_hour(self):
        line = "[central_secondary] central_service certs missing in /work/x; waiting\n"
        for _ in range(86400 // 5):
            self.tee.write(line)
            self.now[0] += 5
        self.tee.close_disk()
        lines = self.disk.read().splitlines()
        self.assertLess(len(lines), 2 * (86400 // 600) + 4)   # one per 10 min + its count
        self.assertEqual(lines[0], line.strip())
        self.assertIn("previous line repeated 119 more times", lines[1])
        self.assertLess(len(self.disk.read()), 20000)         # 17280 lines * 70 B = 1.2 MB before
        self.assertEqual(len(self.tee.ring.snapshot()), 4000)  # RAM still has the newest

    def test_the_count_goes_out_with_the_next_different_line(self):
        for _ in range(4):
            self.tee.write("[x] error one\n")
            self.now[0] += 5
        self.tee.write("[x] error two\n")
        lines = self.disk.read().splitlines()
        self.assertEqual(lines[0], "[x] error one")
        self.assertIn("previous line repeated 3 more times", lines[1])
        self.assertEqual(lines[2], "[x] error two")

    def test_the_count_spans_the_repeats_not_the_quiet_time_after_them(self):
        for _ in range(4):                       # t = 0, 5, 10, 15
            self.tee.write("[x] error one\n")
            self.now[0] += 5
        self.now[0] += 3 * 3600                  # the next different line comes hours later
        self.tee.write("[x] error two\n")
        self.assertIn("repeated 3 more times over 15 s", self.disk.read().splitlines()[1])

    def test_the_same_line_after_a_quiet_minute_is_written_again(self):
        self.tee.write("[x] error one\n")
        self.now[0] += 61
        self.tee.write("[x] error one\n")
        self.assertEqual(self.disk.read(), "[x] error one\n[x] error one\n")

    def test_suppressed_lines_do_not_use_up_the_per_minute_limit(self):
        d = _Disk(self)
        tee = Tee(io.StringIO(), d.path, per_minute=5, clock=lambda: self.now[0])
        self.addCleanup(tee.close_disk)
        for _ in range(100):
            tee.write("[x] error same\n")
        tee.write("[x] error other\n")
        self.assertNotIn("not written", d.read())
        self.assertIn("error other", d.read())

    def test_a_count_never_follows_a_line_the_limit_kept_off_disk(self):
        d = _Disk(self)
        tee = Tee(io.StringIO(), d.path, per_minute=2, clock=lambda: self.now[0])
        self.addCleanup(tee.close_disk)
        tee.write("[x] error 1\n")
        tee.write("[x] error 2\n")
        for _ in range(3):
            tee.write("[x] error dropped\n")  # over the limit: RAM only
        self.now[0] += 61
        tee.write("[x] error next\n")
        text = d.read()
        self.assertNotIn("repeated", text)  # "error 2" did not repeat
        self.assertIn("3 important lines not written", text)

    def test_a_crash_dump_after_two_rotations_lands_in_the_live_file(self):
        d = _Disk(self)
        code = (
            "import sys, faulthandler\n"
            "sys.path.insert(0, %r)\n"
            "import loglines\n"
            "tee = loglines.Tee(open(%r, 'w'), %r, cap=50)\n"
            "assert tee.crash_dumps_to_disk()\n"
            "tee._disk.check_s = 0\n"
            "tee._disk._next_check = 0\n"
            "for i in range(6):\n"
            "    tee.write('[x] restarting %%d %%s\\n' %% (i, 'y' * 40))\n"
            "faulthandler._sigsegv()\n"
        ) % (os.path.dirname(loglines.__file__), os.devnull, d.path)
        r = subprocess.run([sys.executable, "-c", code], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        self.assertLess(r.returncode, 0)
        self.assertTrue(os.path.exists(d.path + ".1"))
        self.assertIn("Fatal Python error", d.read())

    def test_an_identical_traceback_block_is_counted_too(self):
        for _ in range(3):
            self.tee.write_block("Traceback (most recent call last):\nKeyError: 'x'\n")
        text = self.disk.read()
        self.assertEqual(text.count("KeyError"), 1)

    def test_a_long_line_is_clipped_in_the_ring_and_on_disk_not_on_the_stream(self):
        orig = io.StringIO()
        tee = Tee(orig, self.disk.path, clock=lambda: self.now[0])
        self.addCleanup(tee.close_disk)
        tee.write("[x] error " + "p" * 20000 + "\n")
        self.assertEqual(len(orig.getvalue()), len("[x] error ") + 20000 + 1)
        ring = tee.ring.snapshot()[0]
        self.assertLess(len(ring), 4200)
        self.assertTrue(ring.endswith("chars]\n"))
        self.assertLess(len(self.disk.read()), 4200)

    def test_a_non_text_write_raises_type_error_like_a_text_stream(self):
        with self.assertRaises(TypeError):
            self.tee.write(b"bytes")
        with self.assertRaises(TypeError):
            self.tee.write(None)


class SocketOwnershipTests(unittest.TestCase):
    def test_close_does_not_remove_a_socket_a_newer_process_bound_at_the_same_path(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "l.sock")
        old = LogServer(LineRing(), path)
        self.assertTrue(old.start())
        os.unlink(path)                      # the new process unlinks the stale one ...
        new = LogServer(LineRing(), path)
        self.assertTrue(new.start())         # ... and binds its own
        self.addCleanup(new.close)
        old.close()                          # the old process exits late
        self.assertTrue(os.path.exists(path))
        s = _ask(path, b"dump\n")
        self.addCleanup(s.close)
        self.assertEqual(_read_all(s), "")


class HourOfTrafficTests(unittest.TestCase):
    """Bytes appended to data/log per simulated hour: before (every line) and after."""

    @staticmethod
    def simulate():
        """One hour at 1 line/s per process: the census mix plus a few incidents."""
        sup, host = [], []
        for i in range(3600):
            r = i % 10
            if r < 8:
                sup.append("[ble-gw] keepalive ack count=%d intvl=60 demoted=%d\n" % (i, i % 4))
            elif r == 8:
                sup.append("[ble-gw] mesh keepalive ack count=%d\n" % i)
            else:
                sup.append("[ble-gw] ble_event pdid=%d eids=[4106] cnt=1 rssi=-60\n" % i)
            if r < 6:
                host.append("[ble-scan] forwarded %d MiBeacon frames -> 127.0.0.1:15433\n" % (i * 100))
            elif r < 8:
                host.append("[ble-scan] Mesh 2.0 connecting verified 0x1828 GATT Proxy (rssi=-61, candidates=2)\n")
            else:
                host.append("[mdns] ignoring production heartbeat from this box (192.0.2.10)\n")
        incidents = [
            "[apple-hostd] evicted unreachable primary inst=hub ip=192.0.2.20:18883 did=100000001\n",
            "[apple-hostd] all LAN central hubs temporarily absent; holding failover for 12s grace window\n",
            "[apple-hostd] all LAN central hubs departed; awaiting local failover promotion\n",
            "[miot] active gw_role -> primary\n",
            "[supervisor] ot failed: OSError: boom\n",
        ]
        return sup, host, incidents

    def test_routine_traffic_writes_zero_bytes_and_every_incident_line_lands(self):
        d = _Disk(self)
        sup, host, incidents = self.simulate()
        tee = Tee(io.StringIO(), d.path, per_minute=60)
        self.addCleanup(tee.close_disk)
        before = 0
        mixed = []
        for i, (a, b) in enumerate(zip(sup, host, strict=False)):
            mixed += [a, b]
            if i in (100, 900, 901, 1800, 2700):
                mixed.append(incidents[[100, 900, 901, 1800, 2700].index(i)])
        for line in mixed:
            before += len(line.encode())  # the old code: every line appended to disk
            tee.write(line)
        after = tee.disk_bytes
        self.assertEqual(after, sum(len(x.encode()) for x in incidents))
        self.assertEqual(d.read(), "".join(incidents))
        self.assertGreater(before, 400000)
        self.assertLess(after, 500)


class InstallTests(unittest.TestCase):
    def test_install_replaces_and_restores_both_streams(self):
        d = _Disk(self)
        old_out, old_err = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = io.StringIO(), io.StringIO()
        fake_out, fake_err = sys.stdout, sys.stderr
        try:
            ring, server, uninstall = loglines.install(d.path)
            self.assertIsNone(server)
            print("[a] hello")
            print("[b] error here", file=sys.stderr)
            self.assertIsInstance(sys.stderr, Tee)
            uninstall()
            self.assertIs(sys.stdout, fake_out)
            self.assertIs(sys.stderr, fake_err)
        finally:
            sys.stdout, sys.stderr = old_out, old_err
        self.assertEqual(ring.snapshot(), ["[a] hello\n", "[b] error here\n"])
        self.assertEqual(d.read(), "[b] error here\n")
        self.assertEqual(fake_out.getvalue(), "[a] hello\n")


def _ask(path, cmd, timeout=5.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(path)
    try:
        s.sendall(cmd)
    except (BrokenPipeError, ConnectionResetError):
        pass  # a refused client: the server has already closed
    return s


def _read_all(s):
    out = b""
    while True:
        try:
            chunk = s.recv(65536)
        except ConnectionResetError:
            chunk = b""
        if not chunk:
            return out.decode()
        out += chunk


class LogServerTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.path = os.path.join(self.d, "l.sock")
        self.ring = LineRing()
        for i in range(5):
            self.ring.add("[x] old %d\n" % i)
        self.srv = LogServer(self.ring, self.path)
        self.assertTrue(self.srv.start())
        self.addCleanup(self.srv.close)

    def test_socket_mode_is_0600(self):
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)

    def test_dump_sends_buffer_then_eof(self):
        s = _ask(self.path, b"dump\n")
        self.addCleanup(s.close)
        self.assertEqual(_read_all(s), "".join("[x] old %d\n" % i for i in range(5)))

    def test_follow_sends_buffer_then_new_lines(self):
        s = _ask(self.path, b"follow\n")
        self.addCleanup(s.close)
        want = "".join("[x] old %d\n" % i for i in range(5)) + "[x] new 1\n[x] new 2\n"
        got = b""
        deadline = time.monotonic() + 5
        self.ring.add("[x] new 1\n")
        self.ring.add("[x] new 2\n")
        while len(got) < len(want) and time.monotonic() < deadline:
            got += s.recv(4096)
        self.assertEqual(got.decode(), want)

    def test_unknown_command_gets_eof(self):
        s = _ask(self.path, b"nope\n")
        self.addCleanup(s.close)
        self.assertEqual(_read_all(s), "")

    def test_fifth_client_is_refused(self):
        held = []
        for _ in range(4):
            s = _ask(self.path, b"follow\n")
            self.addCleanup(s.close)
            held.append(s)
            s.recv(4096)  # the buffered lines: the client is being served
        fifth = _ask(self.path, b"dump\n")
        self.addCleanup(fifth.close)
        self.assertEqual(_read_all(fifth), "")
        # A slot frees up: the next client is served.
        held[0].close()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            s = _ask(self.path, b"dump\n")
            self.addCleanup(s.close)
            got = _read_all(s)
            if got:
                self.assertIn("old 0", got)
                return
            time.sleep(0.05)
        self.fail("no slot freed after a client left")

    def test_a_client_that_does_not_read_never_blocks_logging(self):
        fat = "[x] " + "p" * 3000 + "\n"
        for _ in range(3995):
            self.ring.add(fat)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(s.close)
        s.connect(self.path)
        s.sendall(b"follow\n")  # and never reads
        t0 = time.monotonic()
        tee = Tee(io.StringIO(), None, self.ring)
        for _ in range(3000):
            tee.write(fat)
        self.assertLess(time.monotonic() - t0, 3.0)
        # The server drops that client by itself.
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with self.srv._lock:
                if self.srv._active == 0:
                    break
            time.sleep(0.05)
        with self.srv._lock:
            self.assertEqual(self.srv._active, 0)

    def test_stale_socket_is_unlinked_at_start_and_removed_at_close(self):
        self.srv.close()
        self.assertFalse(os.path.exists(self.path))
        open_stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        open_stale.bind(self.path)
        open_stale.close()  # leaves the socket file behind
        self.assertTrue(os.path.exists(self.path))
        srv = LogServer(self.ring, self.path)
        self.assertTrue(srv.start())
        s = _ask(self.path, b"dump\n")
        self.addCleanup(s.close)
        self.assertIn("old 0", _read_all(s))
        srv.close()
        self.assertFalse(os.path.exists(self.path))

    def test_a_regular_file_at_the_path_is_not_removed(self):
        self.srv.close()
        with open(self.path, "w") as fh:
            fh.write("keep")
        srv = LogServer(self.ring, self.path)
        self.assertFalse(srv.start())
        with open(self.path) as fh:
            self.assertEqual(fh.read(), "keep")


class TeeBufferAndTruncateTests(unittest.TestCase):
    def test_tee_buffer_write_feeds_ring_and_disk(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "test.log")
            ring = LineRing()
            stream = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
            tee = Tee(stream, path, ring)
            self.addCleanup(tee._disk._close_fd)
            n = tee.buffer.write(b"[err] error boom\n")
            tee.buffer.flush()
            self.assertEqual(n, len(b"[err] error boom\n"))
            self.assertIn("[err] error boom\n", ring.snapshot())
            with open(path, encoding="utf-8") as fh:
                self.assertIn("[err] error boom\n", fh.read())

    def test_disk_log_reopens_after_external_truncation_without_nul_hole(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "rot.log")
            disk = loglines._DiskLog(path, check_s=0.0)
            self.addCleanup(disk._close_fd)
            disk.write("[a] error first line\n")
            with open(path, "wb"):
                pass
            disk.write("[b] error second line\n")
            with open(path, "rb") as fh:
                raw = fh.read()
            self.assertNotIn(b"\x00", raw)
            self.assertEqual(raw, b"[b] error second line\n")

    def test_is_important_precheck_and_no_umask_mutation(self):
        from unittest import mock

        self.assertFalse(loglines.is_important("keepalive ack count=3 intvl=60 demoted=2\n"))
        self.assertFalse(loglines.is_important("ordinary debug message without markers\n"))
        self.assertTrue(loglines.is_important("[gw] ERROR failed=2 timeout\n"))
        self.assertTrue(loglines.is_important('"GET /identity HTTP/1.1" 503 -\n'))
        self.assertFalse(loglines.is_important('"GET /error HTTP/1.1" 200 -\n'))

        with tempfile.TemporaryDirectory() as td:
            sock_path = os.path.join(td, "no_umask.sock")
            ring = LineRing()
            srv = LogServer(ring, sock_path)
            with mock.patch.object(loglines.os, "umask", side_effect=AssertionError("umask must not be modified")):
                self.assertTrue(srv.start())
            try:
                self.assertEqual(os.stat(sock_path).st_mode & 0o777, 0o600)
            finally:
                srv.close()


if __name__ == "__main__":
    unittest.main()
