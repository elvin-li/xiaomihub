"""Offline tests for lan/mdns_advertise.py.

Nothing here opens a socket: the advertising cases assert the record table the
module would publish, and the two cases that do call main() run it with
socket.socket() replaced by a tripwire, so an advertiser that decided to join
the multicast group would fail the test instead of touching the LAN.

Every switch the module reads is pinned per test — the offline floor, the
name/port/address overrides and the identity dir — so the suite asserts the same
things under `XH_OFFLINE=1 sh scripts/test.sh` as under a bare run.
"""

import base64
import importlib.util
import io
import json
import os
import random
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import miio_info

REPO = Path(__file__).resolve().parents[1]
ADVERTISE_IP = "192.168.1.206"  # hub.yaml local.host
MIWIFI_HOST = "MiWiFi-RD08-srv"
MIWIFI_NAME = f"{MIWIFI_HOST}.local"
PRODUCTION_INSTANCE = "xiaomi-gateway-hub1-0001"  # hub.yaml production.mdns_instance
CENTRAL_INSTANCE = "xiaomi-gateway-hub1-0001"  # hub.yaml production.central_instance
PRODUCTION_DID = "100000001"  # hub.yaml production.did
PRODUCTION_DID_BE = struct.pack(">I", int(PRODUCTION_DID))
# Live 202 TXT profile=FAAAAAAF9eEBAQIDBAUGBwjAAAAQAAI= — never publish this blob.
PROFILE_202 = base64.b64decode("FAAAAAAF9eEBAQIDBAUGBwjAAAAQAAI=")
SPARE_DID = "200000002"
SPARE_INSTANCE = "xiaomi-gateway-hub1-0002"
# Committed hub.yaml 备 blob: prefix 04, DID 200000002, shared mid,
# priority 160.0.0, tail 10 00 02. Live 主 used prefix 14 on the same body.
SPARE_BACKUP_BLOB = bytes.fromhex("04000000000bebc2020102030405060708a00000100002")
SPARE_BACKUP_B64 = "BAAAAAAL68ICAQIDBAUGBwigAAAQAAI="
TEST_DID = "1990000423"
TEST_INSTANCE = "xiaomi-gateway-hub1-0423"


def _load_mdns():
    spec = importlib.util.spec_from_file_location(
        "mdns_advertise_under_test", REPO / "lan" / "mdns_advertise.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# One import to read the module's own constants; every test gets a fresh module.
_MDNS = _load_mdns()

# Env the module reads, spelled out on every test. Without this the suite would
# assert different things depending on the caller's environment: `XH_OFFLINE=1
# sh scripts/test.sh` would silently turn every advertising case into an idle
# one, and a stray MDNS_IP would move the published address.
ENV_KEYS = (
    "MDNS_INSTANCE",
    "MDNS_HOST",
    "MDNS_SRV_PORT",
    "MDNS_SRV_TARGET",
    "MDNS_PROFILE_ROLE",
    "MDNS_REFLECT_TO",
    "MDNS_REFLECT_BIND",
    "XH_MDNS_OBSERVER_ONLY",
    "XH_PRODUCTION_SEEN_FILE",
    "XH_MDNS_ADVERTISE_PIDFILE",
    "XH_MDNS_OBSERVER_PIDFILE",
    "XH_CENTRAL_HOST",
    "XH_CENTRAL_MDNS",
    "GW_ROLEFILE",
    "MIWIFI_HOSTNAME",
    "MDNS_IP",
    "MIIO_ADVERTISE_IP",
    "IDENTITY_DIR",
)
ENV_ONLINE = {name: "" for name in ENV_KEYS + _MDNS.OFFLINE_ENV_VARS}

# Values a hand-edited hub.yaml, compose file or env could hold. None of them
# may reach inet_aton(), and none may become a second, different host.
BAD_IPS = (
    "",
    "   ",
    "not-an-ip",
    "0.0.0.0",
    "0.1.2.3",
    "255.255.255.255",
    "224.0.0.251",
    "192.168.139.2",
    "192.168.1.202",
    "239.255.255.250",
    "240.0.0.1",
    "192.168.1",
    "192.168.1.206.7",
    "192.168.1.256",
    "192.168.1.-1",
    "192.168.1.2 6",
    "192.168.1.206\n192.168.1.207",
    "192.168.1.206;rm -rf /",
    "192.168.1.206/24",
    "192.168.1.206:80",
    "192.168.001.206",
    "010.001.002.003",
    "0x c0.0xa8.0x01.0xce",
    "::1",
    "localhost",
    "１９２.168.1.206",  # non-ASCII digits int() would still parse
    "9" * 400,
)

# The shapes an operator typo or an injection attempt would put in a name.
# No NUL: os.environ cannot hold one, so that shape is exercised against
# _label() and encode_name() directly instead.
BAD_NAMES = (
    "",
    "   ",
    ".",
    "..",
    "-",
    "a.b.c",
    "host.local",
    "evil._miot-central._tcp.local",
    "name\nversion=evil",
    "name\x7f",
    'na"me',
    "name;rm -rf /",
    "name$(id)",
    "name/../..",
    "名前",
    "n" * 400,
    "\u200b",
)

# Wire pieces for ReplyForFuzzTests, spelled here so the generator stays readable.
_MAX_LABEL = 63  # RFC 1035, and mdns_advertise._MAX_LABEL
_MAX_DATAGRAM = 4096  # more than a 1500-byte segment delivers in one datagram
QTYPES = (
    _MDNS.TYPE_A,
    _MDNS.TYPE_PTR,
    _MDNS.TYPE_TXT,
    _MDNS.TYPE_SRV,
    _MDNS.TYPE_ANY,
    28,  # AAAA, which this responder never holds
    0,
    0xFFFF,
)
# Names in the wire form a hostile query would carry: a bare root, a truncated
# label, pointers into the header and past the end of the datagram.
BOGUS_NAMES = (
    b"\x00",
    b"\x05local\x00",
    b"\xc0\x0c",
    b"\xc0\x00",
    b"\xc0\xff",
    bytes([_MAX_LABEL]) + b"a" * _MAX_LABEL,  # a length with nothing behind it
    b"?" * _MAX_LABEL + b"\x00",
)


def _query(mod, name: str, qtype: int) -> bytes:
    return (
        struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
        + mod.encode_name(name)
        + struct.pack(">HH", qtype, 1)
    )


def _unpack_a(mod, rec: bytes) -> tuple[str, str]:
    name, off = mod.decode_name(rec, 0)
    rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", rec[off:off + 10])
    if rtype != mod.TYPE_A or rdlen != 4:
        raise AssertionError(f"not an A record: type={rtype} rdlen={rdlen}")
    return name, socket.inet_ntoa(rec[off + 10:off + 14])


def _labels(mod, name: str) -> list[bytes]:
    """Wire labels of encode_name(name), so lengths can be asserted."""
    raw = mod.encode_name(name)
    out: list[bytes] = []
    off = 0
    while off < len(raw) and raw[off]:
        size = raw[off]
        out.append(raw[off + 1:off + 1 + size])
        off += 1 + size
    return out


def _txt_strings(mod, rec: bytes) -> list[bytes]:
    """The character-strings of a TXT record, checked against its rdlength."""
    _name, off = mod.decode_name(rec, 0)
    rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", rec[off:off + 10])
    if rtype != mod.TYPE_TXT:
        raise AssertionError(f"not a TXT record: type={rtype}")
    rdata = rec[off + 10:off + 10 + rdlen]
    if len(rdata) != rdlen:
        raise AssertionError("rdlength does not match the record body")
    out: list[bytes] = []
    pos = 0
    while pos < len(rdata):
        size = rdata[pos]
        out.append(rdata[pos + 1:pos + 1 + size])
        pos += 1 + size
    return out


def _txt_record(mod, rdata: bytes) -> bytes:
    return mod.record("x.local", mod.TYPE_TXT, rdata)


def _profile_blob(mod, rec: bytes) -> bytes:
    """Decode the single profile=<std base64> TXT string to the 23-byte blob."""
    strings = _txt_strings(mod, rec)
    if len(strings) != 1:
        raise AssertionError(f"expected one TXT string, got {strings!r}")
    key, sep, value = strings[0].partition(b"=")
    if key != b"profile" or not sep:
        raise AssertionError(f"expected profile=, got {strings[0]!r}")
    blob = base64.b64decode(value, validate=True)
    if len(blob) != 23:
        raise AssertionError(f"profile blob is {len(blob)} bytes, not 23")
    return blob


class _EnvPinned(unittest.TestCase):
    """Fresh module per test, pinned env, and log() captured rather than printed."""

    ENV = ENV_ONLINE

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        env = patch.dict(
            os.environ, dict(self.ENV, XIAOMIHUB_ROOT=str(self.root)), clear=False
        )
        env.start()
        self.addCleanup(env.stop)
        role_dir = self.root / "data" / "local"
        role_dir.mkdir(parents=True)
        self.role_path = role_dir / "mesh_role.json"
        self.mod = _load_mdns()
        self.logs: list[str] = []
        logs = patch.object(self.mod, "log", self.logs.append)
        logs.start()
        self.addCleanup(logs.stop)
        self.addCleanup(self.mod.close)

    def assertLogged(self, needle: str) -> None:
        self.assertTrue(
            any(needle in line for line in self.logs), f"{needle!r} not in {self.logs}"
        )

    def write_role(self, role: str) -> None:
        self.role_path.write_text(
            json.dumps(
                {
                    "role": role,
                    "reason": "test",
                    "updated_at": "",
                    "cap_detected": role == "re",
                    "cap_address": "",
                }
            ),
            encoding="utf-8",
        )

    def write_dinfo(self, **fields) -> None:
        current = self.root / "identity" / "current"
        current.mkdir(parents=True, exist_ok=True)
        (current / "dinfo.json").write_text(json.dumps(fields), encoding="utf-8")

    def run_main_without_sockets(self) -> None:
        """main() with socket.socket() wired to fail, then close() to unpark it.

        The advertiser is expected to idle: opening a socket here means it was
        about to join 224.0.0.251 and answer queries.
        """
        errors: list[BaseException] = []

        def target():
            try:
                self.mod.main()
            except BaseException as exc:  # noqa: BLE001 - handed to the assertion below
                errors.append(exc)

        with patch.object(
            self.mod.socket,
            "socket",
            side_effect=AssertionError("advertiser opened a socket"),
        ):
            worker = threading.Thread(target=target, daemon=True)
            worker.start()
            time.sleep(0.05)
            self.mod.close()
            worker.join(5.0)
        self.assertEqual([str(exc) for exc in errors], [])
        self.assertFalse(worker.is_alive())


class MdnsAdvertiseTests(_EnvPinned):
    def test_hardware_token_from_rd08_model(self):
        self.assertEqual(self.mod.hardware_token("xiaomi.router.rd08"), "RD08")
        self.assertEqual(self.mod.hardware_token(""), "RD08")
        self.assertEqual(
            self.mod.miwifi_hostname(model="xiaomi.router.rd08", override=""),
            MIWIFI_HOST,
        )
        self.assertNotEqual(
            self.mod.miwifi_hostname(model="xiaomi.router.rd08", override=""),
            "MiWiFi-RP02-srv",
        )

    def test_miwifi_hostname_override_strips_local(self):
        self.assertEqual(
            self.mod.miwifi_hostname(override="MiWiFi-CUSTOM-srv.local"),
            "MiWiFi-CUSTOM-srv",
        )
        os.environ["MIWIFI_HOSTNAME"] = "MiWiFi-ENV-srv"
        self.assertEqual(self.mod.miwifi_hostname(), "MiWiFi-ENV-srv")

    def test_answers_empty_when_gates_off(self):
        with patch.object(self.mod.lanplane, "open_gate", return_value=False):
            table = self.mod.answers(ADVERTISE_IP)
            self.assertEqual(table, {})
            self.assertEqual(self.mod.active_flags(), (False, False))
            self.assertEqual(self.mod.announcement(table), b"")
            query = _query(self.mod, MIWIFI_NAME, self.mod.TYPE_A)
            self.assertEqual(self.mod.reply_for(query, table), b"")

    def test_closed_miot_gate_publishes_no_miot_central(self):
        """include_miot=False / closed mdns_miot_central: no _miot-central.

        Competing spare-DID instance xiaomi-gateway-hub1-0002 is what made
        App 网关离线 while Docker netns cannot reach 202. The production
        instance must never appear either.
        """
        self.write_dinfo(did=SPARE_DID)
        table = self.mod.answers(ADVERTISE_IP, include_miot=False)
        blob = b"".join(table.values())
        self.assertEqual(table, {})
        self.assertEqual(self.mod.announcement(table), b"")
        self.assertNotIn(b"_miot-central", blob)
        self.assertNotIn(PRODUCTION_INSTANCE.encode(), blob)
        self.assertNotIn(SPARE_INSTANCE.encode(), blob)

        table = self.mod.answers(
            ADVERTISE_IP,
            include_miot=False,
            include_miwifi=True,
            miwifi_host=MIWIFI_HOST,
        )
        names = {name.lower() for (name, _rtype) in table}
        blob = b"".join(table.values())
        ann = self.mod.announcement(table)
        self.assertNotIn(self.mod.SERVICE.lower(), names)
        self.assertFalse(any("_miot-central" in n for n in names))
        self.assertNotIn(
            f"{PRODUCTION_INSTANCE}.{self.mod.SERVICE}".lower(), names
        )
        self.assertNotIn(f"{SPARE_INSTANCE}.{self.mod.SERVICE}".lower(), names)
        self.assertNotIn(PRODUCTION_INSTANCE.encode(), blob)
        self.assertNotIn(PRODUCTION_INSTANCE.encode(), ann)
        self.assertNotIn(b"_miot-central", blob)
        self.assertNotIn(b"_miot-central", ann)

        with patch.object(self.mod.lanplane, "open_gate") as og:
            og.side_effect = lambda n: n != self.mod.GATE
            miot, _miwifi = self.mod.active_flags()
        self.assertFalse(miot)

    def test_closed_miot_gate_via_hubconf_never_publishes_production_instance(self):
        import hubconf

        orig = hubconf.HUB
        hub = self.root / "hub.yaml"
        hub.write_text(
            "lan_plane:\n"
            "  enabled: true\n"
            "  mdns_miot_central: false\n"
            "  miwifi_discovery: false\n"
            "production:\n"
            "  mdns_instance: xiaomi-gateway-hub1-0001\n",
            encoding="utf-8",
        )
        hubconf.HUB = hub
        hubconf.invalidate_cache()
        self.addCleanup(
            lambda: (setattr(hubconf, "HUB", orig), hubconf.invalidate_cache())
        )
        self.write_dinfo(did=SPARE_DID)
        miot, miwifi = self.mod.active_flags()
        self.assertFalse(miot)
        self.assertFalse(miwifi)
        table = self.mod.answers(
            ADVERTISE_IP, include_miot=miot, include_miwifi=miwifi
        )
        blob = b"".join(table.values())
        ann = self.mod.announcement(table)
        self.assertEqual(table, {})
        self.assertNotIn(b"_miot-central", blob)
        self.assertNotIn(PRODUCTION_INSTANCE.encode(), blob)
        self.assertNotIn(PRODUCTION_INSTANCE.encode(), ann)
        self.assertNotIn(SPARE_INSTANCE.encode(), blob)

    def test_default_miwifi_hostname_is_rd08_srv(self):
        def fake_get(key, default=""):
            if key == "lan_plane.miwifi_hostname":
                return ""
            return _MDNS.get(key, default)

        with patch.object(self.mod, "get", side_effect=fake_get):
            table = self.mod.answers(ADVERTISE_IP, include_miwifi=True)
        self.assertIn((MIWIFI_NAME, self.mod.TYPE_A), table)
        _name, ip = _unpack_a(self.mod, table[(MIWIFI_NAME, self.mod.TYPE_A)])
        self.assertEqual(ip, ADVERTISE_IP)

    def test_miwifi_a_record_when_included(self):
        table = self.mod.answers(
            ADVERTISE_IP, include_miot=False, include_miwifi=True, miwifi_host=MIWIFI_HOST
        )
        self.assertEqual(list(table), [(MIWIFI_NAME, self.mod.TYPE_A)])
        name, ip = _unpack_a(self.mod, table[(MIWIFI_NAME, self.mod.TYPE_A)])
        self.assertEqual(name, MIWIFI_NAME)
        self.assertEqual(ip, ADVERTISE_IP)
        blob = table[(MIWIFI_NAME, self.mod.TYPE_A)]
        self.assertIn(self.mod.encode_name(MIWIFI_NAME), blob)
        self.assertIn(socket.inet_aton(ADVERTISE_IP), blob)
        self.assertNotIn(b"XiaoQiang", blob)
        self.assertNotIn(PRODUCTION_DID.encode(), blob)
        self.assertNotIn(b"02:00:00:00:02:02", blob)

    def test_miwifi_absent_from_miot_only_table(self):
        table = self.mod.answers(ADVERTISE_IP, include_miot=True, include_miwifi=False)
        names = [n for (n, _t) in table]
        self.assertTrue(any("_miot-central" in n for n in names))
        self.assertTrue(all("MiWiFi" not in n for n in names))
        self.assertIn((f"{self.mod.host_name()}.local", self.mod.TYPE_A), table)
        self.assertNotIn((f"{self.mod.production_host()}.local", self.mod.TYPE_A), table)

    def test_reply_for_miwifi_a_query(self):
        table = self.mod.answers(
            ADVERTISE_IP, include_miot=False, include_miwifi=True, miwifi_host=MIWIFI_HOST
        )
        out = self.mod.reply_for(_query(self.mod, MIWIFI_NAME, self.mod.TYPE_A), table)
        self.assertTrue(out)
        self.assertIn(socket.inet_aton(ADVERTISE_IP), out)
        ancount = struct.unpack(">H", out[6:8])[0]
        self.assertEqual(ancount, 1)
        name, off = self.mod.decode_name(out, 12)
        self.assertEqual(name, MIWIFI_NAME)
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", out[off:off + 10])
        self.assertEqual(rtype, self.mod.TYPE_A)
        self.assertEqual(socket.inet_ntoa(out[off + 10:off + 10 + rdlen]), ADVERTISE_IP)

    def test_reply_for_miwifi_case_insensitive(self):
        table = self.mod.answers(
            ADVERTISE_IP, include_miot=False, include_miwifi=True, miwifi_host=MIWIFI_HOST
        )
        out = self.mod.reply_for(
            _query(self.mod, "miwifi-rd08-srv.local", self.mod.TYPE_A), table
        )
        self.assertTrue(out)
        self.assertIn(socket.inet_aton(ADVERTISE_IP), out)

    def test_reply_for_silent_when_miwifi_not_included(self):
        table = self.mod.answers(ADVERTISE_IP, include_miot=True, include_miwifi=False)
        out = self.mod.reply_for(_query(self.mod, MIWIFI_NAME, self.mod.TYPE_A), table)
        self.assertEqual(out, b"")

    def test_decode_name_pointer_loop_terminates(self):
        # 12-byte header, then a compression pointer at offset 12 that
        # points to itself: decode_name must return, not spin forever.
        packet = b"\x00" * 12 + b"\xc0\x0c"
        name, off = self.mod.decode_name(packet, 12)
        self.assertIsInstance(name, str)
        self.assertGreaterEqual(off, 12)
        # Two pointers chasing each other.
        packet = b"\x00" * 12 + b"\xc0\x0e" + b"\xc0\x0c"
        name, _off = self.mod.decode_name(packet, 12)
        self.assertIsInstance(name, str)

    def test_decode_name_truncated_pointer(self):
        packet = b"\x00" * 12 + b"\xc0"  # pointer byte without its low half
        name, off = self.mod.decode_name(packet, 12)
        self.assertEqual(name, "")
        self.assertGreaterEqual(off, 12)

    def test_decode_name_stops_at_the_dns_name_limit(self):
        # 128 labels of 63 bytes is an 8 KiB string out of a 4 KiB datagram,
        # and reply_for() lower()s and looks up one per question.
        label = bytes([63]) + b"a" * 63
        packet = b"\x00" * 12 + label * 130 + b"\x00"
        name, _off = self.mod.decode_name(packet, 12)
        self.assertLessEqual(len(name), self.mod._MAX_NAME)

    def test_reply_for_pointer_loop_query_does_not_hang(self):
        table = self.mod.answers(
            ADVERTISE_IP, include_miot=False, include_miwifi=True, miwifi_host=MIWIFI_HOST
        )
        evil = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + b"\xc0\x0c"
        out = self.mod.reply_for(evil, table)
        self.assertEqual(out, b"")

    def test_packet_names_decodes_compressed_production_ptr(self):
        owner = self.mod.encode_name(self.mod.SERVICE)
        label = PRODUCTION_INSTANCE.encode("ascii")
        target = bytes([len(label)]) + label + b"\xc0\x0c"
        packet = (
            struct.pack(">HHHHHH", 0, 0x8400, 0, 1, 0, 0)
            + owner
            + struct.pack(">HHIH", self.mod.TYPE_PTR, self.mod.CLASS_IN, 120, len(target))
            + target
        )
        names = self.mod.packet_names(packet)
        expected = f"{PRODUCTION_INSTANCE}.{self.mod.SERVICE}".lower()
        self.assertIn(self.mod.SERVICE.lower(), names)
        self.assertIn(expected, names)

    def _production_packet(self, blob=None, *, qr=True, txt=True, ptr=True,
                           raw_txt=None, label=PRODUCTION_INSTANCE):
        """A response shaped like 202's: PTR for the service plus the instance TXT."""
        mod = self.mod
        owner = mod.encode_name(mod.SERVICE)
        inst = mod.encode_name(f"{label}.{mod.SERVICE}")
        flags = 0x8400 if qr else 0x0000
        answers = b""
        count = 0
        if ptr:
            answers += owner + struct.pack(
                ">HHIH", mod.TYPE_PTR, mod.CLASS_IN, 120, len(inst)) + inst
            count += 1
        if txt:
            if raw_txt is None:
                body = b"profile=" + base64.b64encode(
                    PROFILE_202 if blob is None else blob)
                raw_txt = bytes([len(body)]) + body
            answers += inst + struct.pack(
                ">HHIH", mod.TYPE_TXT, mod.CLASS_IN, 120, len(raw_txt)) + raw_txt
            count += 1
        return struct.pack(">HHHHHH", 0, flags, 0, count, 0, 0) + answers
    def test_is_production_response_needs_production_host_and_primary_profile(self):
        packet = self._production_packet()
        self.assertTrue(self.mod.is_production_response(packet, ("192.168.1.202", 5353)))
        # The instance label is not compared: host + profile are what count.
        other_label = self._production_packet(label="xiaomi-gateway-hub1-0003")
        self.assertTrue(
            self.mod.is_production_response(other_label, ("192.168.1.202", 5353)))
    def test_is_production_response_rejects_everything_else(self):
        mod = self.mod
        prod = ("192.168.1.202", 5353)
        backup = bytes([0x04]) + PROFILE_202[1:]
        wrong_mid = PROFILE_202[:9] + b"\x00" * 8 + PROFILE_202[17:]
        wrong_did = PROFILE_202[:5] + struct.pack(">I", 1) + PROFILE_202[9:]
        bad = b"profile=" + b"!!not base64!!"
        short = b"profile=" + base64.b64encode(PROFILE_202[:20])
        cases = {
            "same packet from the old backup .129": (self._production_packet(), ("192.168.1.129", 5353)),
            "same packet from this box": (self._production_packet(), ("192.168.1.206", 5353)),
            "same packet from loopback": (self._production_packet(), ("127.0.0.1", 5353)),
            ".202 with prefix 0x04": (self._production_packet(backup), prod),
            ".202 with the wrong mid": (self._production_packet(wrong_mid), prod),
            ".202 with the wrong DID": (self._production_packet(wrong_did), prod),
            ".202 PTR only, no TXT": (self._production_packet(txt=False), prod),
            ".202 garbage TXT": (self._production_packet(raw_txt=bytes([len(bad)]) + bad), prod),
            ".202 truncated profile": (self._production_packet(raw_txt=bytes([len(short)]) + short), prod),
            ".202 TXT length past rdata": (self._production_packet(raw_txt=b"\x7fprofile=AAAA"), prod),
            ".202 query, not a response": (self._production_packet(qr=False), prod),
            ".202 empty": (b"", prod),
        }
        for name, (packet, peer) in cases.items():
            with self.subTest(name):
                self.assertFalse(mod.is_production_response(packet, peer))
    def test_production_query_asks_for_ptr_and_the_production_txt(self):
        query = self.mod.production_query()
        self.assertEqual(struct.unpack(">HHHHHH", query[:12]), (0, 0, 2, 0, 0, 0))
        name, off = self.mod.decode_name(query, 12)
        self.assertEqual(name, self.mod.SERVICE)
        self.assertEqual(struct.unpack(">HH", query[off:off + 4]),
                         (self.mod.TYPE_PTR, self.mod.CLASS_IN))
        name, off = self.mod.decode_name(query, off + 4)
        self.assertEqual(name, f"{PRODUCTION_INSTANCE}.{self.mod.SERVICE}")
        self.assertEqual(struct.unpack(">HH", query[off:off + 4]),
                         (self.mod.TYPE_TXT, self.mod.CLASS_IN))
    def test_heartbeat_refuses_any_host_but_production_host(self):
        heartbeat = self.root / "observer" / "production.seen"
        os.environ["XH_PRODUCTION_SEEN_FILE"] = str(heartbeat)
        self.mod._write_production_seen("192.168.1.129")
        self.assertFalse(heartbeat.exists())
        self.assertLogged("only production.host")
    def test_observer_heartbeat_is_atomic_and_clearable(self):
        heartbeat = self.root / "observer" / "production.seen"
        os.environ["XH_PRODUCTION_SEEN_FILE"] = str(heartbeat)
        with patch.object(self.mod.time, "time", return_value=1700000000.9):
            self.mod._write_production_seen("192.168.1.202")
        self.assertEqual(heartbeat.read_text(encoding="ascii"), "1700000000 192.168.1.202\n")
        self.assertEqual(list(heartbeat.parent.glob(".*.tmp")), [])
        self.mod._clear_production_seen()
        self.assertFalse(heartbeat.exists())

    def test_second_advertiser_refuses_live_pidfile(self):
        os.environ["XH_MDNS_ADVERTISE_PIDFILE"] = str(
            self.root / "data" / "local" / "mdns-advertise.pid"
        )
        self.assertEqual(self.mod.claim_role(False), "")
        self.addCleanup(self.mod._release_role)
        why = self.mod.claim_role(False)
        self.assertTrue(why)
        self.assertIn("already running", why)

    def test_advertiser_and_observer_use_distinct_pidfiles(self):
        os.environ["XH_MDNS_ADVERTISE_PIDFILE"] = str(
            self.root / "data" / "local" / "mdns-advertise.pid"
        )
        os.environ["XH_MDNS_OBSERVER_PIDFILE"] = str(
            self.root / "data" / "local" / "mdns-observer.pid"
        )
        self.assertEqual(self.mod.claim_role(False), "")
        first_lock = self.mod._ROLE_LOCK
        self.mod._ROLE_LOCK = None
        self.addCleanup(lambda: first_lock.close() if first_lock else None)
        self.assertEqual(self.mod.claim_role(True), "")

    def test_fresh_observer_lease_refuses_even_if_pid_is_dead(self):
        pidfile = self.root / "data" / "local" / "mdns-observer.pid"
        os.environ["XH_MDNS_OBSERVER_PIDFILE"] = str(pidfile)
        pidfile.write_text("999999\n", encoding="ascii")
        lease = pidfile.with_name(pidfile.name + ".lease")
        lease.write_text(f"{int(time.time())} 999999\n", encoding="ascii")
        why = self.mod.claim_role(True)
        self.assertIn("already running", why)
        self.assertIn("lease", why)

    def test_hub_yaml_wins_over_stale_allow_primary_in_policy(self):
        import central_host

        role = self.root / "data" / "local" / "gw_role"
        role.write_text("primary\n", encoding="utf-8")
        policy = self.root / "data" / "local" / "role-policy"
        policy.write_text("PROD_HOST=192.168.1.202\nALLOW_PRIMARY=1\n", encoding="ascii")
        with patch.dict(
            os.environ,
            {
                "GW_POLICY": str(policy),
                "GW_ROLEFILE": str(role),
                "XH_CENTRAL_MDNS": "0",
                "XH_CENTRAL_HOST": "192.168.1.129",
            },
            clear=False,
        ):
            central_host.sync_role_policy(policy, role)
        # gw_role is left for gw_runlevel auto to fuse; the policy follows hub.yaml.
        self.assertEqual(role.read_text(encoding="utf-8").strip(), "primary")
        text = policy.read_text(encoding="ascii")
        self.assertIn("ALLOW_PRIMARY=0", text)
        self.assertIn("PROD_HOST=192.168.1.202", text)

    def test_observer_main_never_builds_local_advertisements(self):
        os.environ["XH_MDNS_OBSERVER_ONLY"] = "1"
        with patch.object(self.mod, "observe_production") as observe:
            with patch.object(
                self.mod, "answers", side_effect=AssertionError("observer advertised")
            ):
                self.mod.main()
        observe.assert_called_once_with()

    def test_main_refuses_a_role_another_live_process_holds(self):
        """The claim is on main()'s path, not in whichever caller remembered it.

        A second advertiser publishing the same profile mid is what makes the
        family's gateways blind, so the refusal has to happen for every caller
        of main(): lan/run.py's worker thread, `python -m lan.mdns_advertise`,
        and this suite. It was dropped once by a merge that rewrote main() to
        return a status -- claim_role() and observer_mode() stayed in the
        module with nothing calling either, every case that reached them
        directly still passed, and the only thing left to notice was a second
        advertiser on the LAN.

        A live pid that is not ours rather than a patched claim_role, so this
        fails when the call goes away and not only when the refusal breaks.
        """
        sibling = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.addCleanup(sibling.kill)
        self.addCleanup(sibling.wait)
        pidfile = self.root / "data" / "local" / "mdns-advertise.pid"
        pidfile.parent.mkdir(parents=True, exist_ok=True)
        pidfile.write_text(f"{sibling.pid}\n", encoding="ascii")

        with patch.object(
            self.mod, "answers",
            side_effect=AssertionError("advertised despite the claim"),
        ):
            self.run_main_without_sockets()

        self.assertLogged("already running")
        # Refusing means not claiming: the pidfile still names the sibling,
        # so a third copy is refused by the same file rather than by ours.
        self.assertEqual(pidfile.read_text(encoding="ascii"), f"{sibling.pid}\n")

    def test_active_flags_miwifi_independent_of_remode(self):
        self.write_role("re")
        with patch.object(self.mod.lanplane, "open_gate") as og:
            og.side_effect = lambda n: n == "miwifi_discovery"
            self.assertEqual(self.mod.active_flags(), (False, True))
            table = self.mod.answers(
                ADVERTISE_IP,
                include_miot=False,
                include_miwifi=True,
                miwifi_host=MIWIFI_HOST,
            )
            self.assertIn((MIWIFI_NAME, self.mod.TYPE_A), table)


class EncodeNameTests(_EnvPinned):
    """encode_name() feeds every record; it must not raise and must stay legal."""

    def test_hostile_names_never_raise(self):
        for name in BAD_NAMES:
            with self.subTest(name=name):
                raw = self.mod.encode_name(name)
                self.assertTrue(raw.endswith(b"\x00"))
                self.assertLessEqual(len(raw), self.mod._MAX_NAME)
                for label in _labels(self.mod, name):
                    self.assertLessEqual(len(label), self.mod._MAX_LABEL)

    def test_overlong_label_is_clamped_not_a_valueerror(self):
        # bytes([len(raw)]) raises above 255; a 400-byte MDNS_INSTANCE must
        # publish a clamped label instead of killing the advertiser.
        labels = _labels(self.mod, "x" * 400)
        self.assertEqual(labels, [b"x" * self.mod._MAX_LABEL])

    def test_overlong_name_is_clamped_to_255_bytes(self):
        raw = self.mod.encode_name(".".join(["label"] * 200))
        self.assertLessEqual(len(raw), self.mod._MAX_NAME)
        self.assertTrue(raw.endswith(b"\x00"))

    def test_empty_labels_are_dropped(self):
        self.assertEqual(_labels(self.mod, "a..b"), [b"a", b"b"])
        self.assertEqual(_labels(self.mod, "."), [])
        self.assertEqual(self.mod.encode_name(""), b"\x00")

    def test_multibyte_label_is_not_split_mid_character(self):
        labels = _labels(self.mod, "é" * 100)
        self.assertEqual(len(labels), 1)
        self.assertLessEqual(len(labels[0]), self.mod._MAX_LABEL)
        labels[0].decode("utf-8")  # a split character would raise here

    def test_round_trip_for_a_normal_name(self):
        name, _off = self.mod.decode_name(self.mod.encode_name(MIWIFI_NAME), 0)
        self.assertEqual(name, MIWIFI_NAME)

    def test_label_sanitizer_drops_control_bytes_and_dots(self):
        # os.environ cannot hold a NUL byte, but a hand-edited hub.yaml can.
        self.assertEqual(self.mod._label("na\x00me\n\x7f"), "name")
        self.assertEqual(self.mod._label("a.b.c"), "a-b-c")
        self.assertEqual(self.mod._label("in  stance", spaces=True), "in stance")
        self.assertEqual(self.mod._label("in stance"), "instance")
        self.assertEqual(self.mod._label("-- name --"), "name")
        self.assertEqual(self.mod._label(None), "")
        self.assertEqual(self.mod._label(42), "")


class RecordTests(_EnvPinned):
    def test_oversized_rdata_is_clamped_to_the_u16_field(self):
        # struct.pack(">H", len) raises above 65535; the record must still be
        # a record, with an rdlength that matches its body.
        rec = self.mod.record("host.local", self.mod.TYPE_TXT, b"x" * 70000)
        _name, off = self.mod.decode_name(rec, 0)
        _rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", rec[off:off + 10])
        self.assertEqual(rdlen, self.mod._MAX_RDATA)
        self.assertEqual(len(rec) - off - 10, rdlen)


class InstanceNameTests(_EnvPinned):
    def test_env_wins_then_did_then_hub_yaml_then_default(self):
        os.environ["MDNS_INSTANCE"] = "from-env"
        self.write_dinfo(did=SPARE_DID)
        self.assertEqual(self.mod.instance_name(), "from-env")
        os.environ["MDNS_INSTANCE"] = ""
        self.assertEqual(self.mod.instance_name(), SPARE_INSTANCE)
        self.assertNotEqual(self.mod.instance_name(), "xiaomihub-local")
        self.assertNotEqual(self.mod.instance_name(), PRODUCTION_INSTANCE)
        self.write_dinfo(did="")
        self.assertEqual(self.mod.instance_name(), "xiaomihub-local")
        with patch.object(self.mod, "get", return_value=""):
            self.assertEqual(self.mod.instance_name(), self.mod.DEFAULT_INSTANCE)

    def test_spare_did_uses_vendor_instance_not_xiaomihub_local(self):
        self.write_dinfo(did=SPARE_DID)
        self.assertEqual(self.mod.instance_name(), SPARE_INSTANCE)
        table = self.mod.answers(ADVERTISE_IP, include_miot=True)
        names = {name.lower() for (name, _rtype) in table}
        self.assertIn(f"{SPARE_INSTANCE}.{self.mod.SERVICE}".lower(), names)
        self.assertNotIn(f"xiaomihub-local.{self.mod.SERVICE}".lower(), names)
        self.assertNotIn(f"{PRODUCTION_INSTANCE}.{self.mod.SERVICE}".lower(), names)

    def test_env_still_wins_over_did_when_it_is_a_legal_label(self):
        self.write_dinfo(did=SPARE_DID)
        os.environ["MDNS_INSTANCE"] = "xiaomihub-local"
        self.assertEqual(self.mod.instance_name(), "xiaomihub-local")

    def test_did_whose_last_four_fold_onto_production_is_skipped(self):
        # 100000001 is not the production DID, but last-4 is 0001.
        self.write_dinfo(did="100000001")
        self.assertNotEqual(self.mod.instance_name().lower(), PRODUCTION_INSTANCE)
        self.assertEqual(self.mod.instance_name(), "xiaomihub-local")

    def test_production_did_does_not_yield_the_production_instance(self):
        self.write_dinfo(did=PRODUCTION_DID)
        self.assertNotEqual(self.mod.instance_name().lower(), PRODUCTION_INSTANCE)
        self.assertEqual(self.mod.instance_name(), "xiaomihub-local")

    def test_hostile_values_become_one_label(self):
        for name in BAD_NAMES:
            with self.subTest(name=name):
                os.environ["MDNS_INSTANCE"] = name
                instance = self.mod.instance_name()
                self.assertNotIn(".", instance)
                self.assertLessEqual(len(instance.encode()), self.mod._MAX_LABEL)
                self.assertNotRegex(instance, r"[\x00-\x1f\x7f]")

    def test_dotted_value_cannot_graft_labels_onto_the_service_name(self):
        os.environ["MDNS_INSTANCE"] = "evil._miot-central._tcp.local"
        table = self.mod.answers(ADVERTISE_IP, include_miot=True)
        srv = [name for (name, rtype) in table if rtype == self.mod.TYPE_SRV]
        self.assertEqual(srv, [f"{self.mod.instance_name()}.{self.mod.SERVICE}"])
        self.assertEqual(srv[0].count(self.mod.SERVICE), 1)

    def test_blank_and_unusable_values_fall_back_to_the_default(self):
        for blank in ("", "   ", ".", "-", "\u200b"):
            with self.subTest(blank=blank):
                os.environ["MDNS_INSTANCE"] = blank
                self.assertEqual(self.mod.instance_name(), self.mod.DEFAULT_INSTANCE)

    def test_production_instance_is_refused_in_every_spelling(self):
        for spelling in (
            PRODUCTION_INSTANCE,
            PRODUCTION_INSTANCE.upper(),
            f"  {PRODUCTION_INSTANCE}  ",
            PRODUCTION_INSTANCE.replace("-", "."),
            f"{PRODUCTION_INSTANCE}.local",
        ):
            with self.subTest(spelling=spelling):
                os.environ["MDNS_INSTANCE"] = spelling
                instance = self.mod.instance_name()
                self.assertNotEqual(instance.lower(), PRODUCTION_INSTANCE)
                self.assertEqual(instance, self.mod.DEFAULT_INSTANCE)

    def test_production_instance_in_hub_yaml_is_refused_too(self):
        def fake_get(key, default=""):
            if key == "lan_plane.mdns_instance":
                return PRODUCTION_INSTANCE
            return _MDNS.get(key, default)

        with patch.object(self.mod, "get", side_effect=fake_get):
            self.assertEqual(self.mod.instance_name(), self.mod.DEFAULT_INSTANCE)

    def test_no_instance_at_all_means_no_miot_records(self):
        # Paranoid hub.yaml: production.mdns_instance is the local default, so
        # there is no name left that would not shadow the live CAP.
        def fake_get(key, default=""):
            if key == "production.mdns_instance":
                return self.mod.DEFAULT_INSTANCE
            return _MDNS.get(key, default)

        with patch.object(self.mod, "get", side_effect=fake_get):
            self.assertEqual(self.mod.instance_name(), "")
            table = self.mod.answers(ADVERTISE_IP, include_miot=True)
            self.assertEqual(table, {})
            self.assertEqual(self.mod.announcement(table), b"")
            self.assertLogged("not advertising _miot-central._tcp.local")

    def test_a_blank_production_instance_still_refuses_the_live_cap_name(self):
        """`production.mdns_instance:` with no value must not open the guard.

        hubconf.get() honours a caller default only for an *absent* key, and
        instance_name() passed none at all, so both spellings below arrived as
        "". The guard then compared every candidate against "" and accepted it,
        and `lan_plane.mdns_instance: xiaomi-gateway-hub1-0001` published the
        live CAP's own instance name from this box — the one record the whole
        function exists to withhold. Same reading identity_store._hub_get gives
        production.did/host: a key present but empty is a config that forgot to
        name production, not one that permits shadowing it.
        """
        for blank in ("", "   "):
            for candidate in (
                PRODUCTION_INSTANCE,
                PRODUCTION_INSTANCE.upper(),
                PRODUCTION_INSTANCE.replace("-", "."),
                f"{PRODUCTION_INSTANCE}.local",
            ):
                with self.subTest(blank=blank, candidate=candidate):
                    def fake_get(key, default="", _b=blank, _c=candidate):
                        if key == "production.mdns_instance":
                            return _b
                        if key == "lan_plane.mdns_instance":
                            return _c
                        return _MDNS.get(key, default)

                    with patch.object(self.mod, "get", side_effect=fake_get):
                        table = self.mod.answers(ADVERTISE_IP, include_miot=True)
                        names = {name.lower() for (name, _rtype) in table}
                        self.assertNotIn(
                            f"{PRODUCTION_INSTANCE}.{self.mod.SERVICE}".lower(), names
                        )
                        self.assertEqual(self.mod.instance_name(), self.mod.DEFAULT_INSTANCE)
                        self.assertEqual(
                            self.mod.production_instance(),
                            self.mod.DEFAULT_PRODUCTION_INSTANCE,
                        )

    def test_a_blank_production_instance_is_refused_via_the_env_override_too(self):
        # MDNS_INSTANCE is read before hub.yaml, so the same fail-open was
        # reachable from the environment the compose unit passes in.
        os.environ["MDNS_INSTANCE"] = PRODUCTION_INSTANCE
        with patch.object(self.mod, "get", return_value=""):
            self.assertEqual(self.mod.instance_name(), self.mod.DEFAULT_INSTANCE)

    def test_production_instance_reports_a_configured_value_verbatim(self):
        def fake_get(key, default=""):
            if key == "production.mdns_instance":
                return "  other-hub  "
            return _MDNS.get(key, default)

        with patch.object(self.mod, "get", side_effect=fake_get):
            self.assertEqual(self.mod.production_instance(), "other-hub")
            # And it is that value, not the built-in one, that is refused.
            os.environ["MDNS_INSTANCE"] = "other-hub"
            self.assertEqual(self.mod.instance_name(), self.mod.DEFAULT_INSTANCE)

    def test_hub_yaml_names_the_production_instance_this_module_defaults_to(self):
        # The fallback is only safe while it is the value hub.yaml documents.
        self.assertEqual(
            self.mod.DEFAULT_PRODUCTION_INSTANCE, PRODUCTION_INSTANCE
        )
        self.assertEqual(self.mod.production_instance(), PRODUCTION_INSTANCE)

    def test_miot_and_miwifi_together_keep_the_miwifi_record(self):
        with patch.object(self.mod, "instance_name", return_value=""):
            table = self.mod.answers(
                ADVERTISE_IP, include_miot=True, include_miwifi=True,
                miwifi_host=MIWIFI_HOST,
            )
        self.assertEqual(list(table), [(MIWIFI_NAME, self.mod.TYPE_A)])


class HostNameTests(_EnvPinned):
    def test_default_and_env_override(self):
        self.assertEqual(self.mod.host_name(), self.mod.DEFAULT_HOSTNAME)
        os.environ["MDNS_HOST"] = "box-1"
        self.assertEqual(self.mod.host_name(), "box-1")

    def test_dotted_local_spelling_is_accepted(self):
        os.environ["MDNS_HOST"] = "box-1.local"
        self.assertEqual(self.mod.host_name(), "box-1")

    def test_hostile_values_become_one_label_or_the_default(self):
        for name in BAD_NAMES:
            with self.subTest(name=name):
                os.environ["MDNS_HOST"] = name
                host = self.mod.host_name()
                self.assertTrue(host)
                self.assertNotIn(".", host)
                self.assertNotIn(" ", host)
                self.assertLessEqual(len(host.encode()), self.mod._MAX_LABEL)

    def test_srv_target_and_a_owner_are_the_same_name(self):
        os.environ["MDNS_PROFILE_ROLE"] = "primary"
        real = self.mod.lanplane.open_gate

        def gated(name):
            if name == "allow_primary":
                return True
            return real(name)

        with patch.object(self.mod.lanplane, "open_gate", side_effect=gated):
            table = self.mod.answers(ADVERTISE_IP, include_miot=True)
            srv = table[(f"{self.mod.instance_name()}.{self.mod.SERVICE}", self.mod.TYPE_SRV)]
            _name, off = self.mod.decode_name(srv, 0)
            target, _end = self.mod.decode_name(srv, off + 10 + 6)
            host = f"{self.mod.host_name()}.local"
            self.assertEqual(target, host)
            name, ip = _unpack_a(self.mod, table[(host, self.mod.TYPE_A)])
            self.assertEqual(name, host)
            self.assertEqual(ip, ADVERTISE_IP)


class SrvPortTests(_EnvPinned):
    def test_env_then_hub_yaml_then_default(self):
        os.environ["MDNS_SRV_PORT"] = "19999"
        self.assertEqual(self.mod.srv_port(), 19999)
        os.environ["MDNS_SRV_PORT"] = ""
        self.assertEqual(self.mod.srv_port(), 18883)  # hub.yaml local.mqtt_lan_port
        self.assertEqual(self.mod.DEFAULT_SRV_PORT, 18883)
        with patch.object(self.mod, "get", return_value="nope"):
            self.assertEqual(self.mod.srv_port(), self.mod.DEFAULT_SRV_PORT)

    def test_malformed_port_falls_back_instead_of_raising(self):
        # int(os.environ[...]) at import time used to make this a crash before
        # the process ever reached a gate check.
        bad = (
            "  ",
            "nope",
            "0",
            "-1",
            "65536",
            "70000",
            "99999999999",
            "18883\nx",
            "180 86",
            "18086;id",
            "0x4676",
            "１８０８６",
        )
        for value in bad:
            with self.subTest(value=value):
                os.environ["MDNS_SRV_PORT"] = value
                self.assertEqual(self.mod.srv_port(), 18883)

    def test_malformed_port_does_not_break_the_import(self):
        os.environ["MDNS_SRV_PORT"] = "nope"
        mod = _load_mdns()
        self.assertEqual(mod.srv_port(), 18883)

    def test_srv_rdata_carries_the_validated_port(self):
        os.environ["MDNS_SRV_PORT"] = "70000"
        table = self.mod.answers(ADVERTISE_IP, include_miot=True)
        srv = table[(f"{self.mod.instance_name()}.{self.mod.SERVICE}", self.mod.TYPE_SRV)]
        _name, off = self.mod.decode_name(srv, 0)
        _prio, _weight, port = struct.unpack(">HHH", srv[off + 10:off + 16])
        self.assertEqual(port, self.mod.srv_port())
        self.assertEqual(port, 18883)


class AdvertiseIpTests(_EnvPinned):
    def test_advertisable_rejects_every_bad_shape(self):
        for bad in BAD_IPS:
            with self.subTest(bad=bad):
                self.assertEqual(self.mod.advertisable(bad), "")
        for bad in (None, 42, ["192.168.1.206"], b"192.168.1.206"):
            with self.subTest(bad=bad):
                self.assertEqual(self.mod.advertisable(bad), "")

    def test_advertisable_keeps_unicast_addresses(self):
        for good in ("1.0.0.1", "10.0.0.1", "127.0.0.1", "192.168.1.206",
                     "172.16.0.1", "223.255.255.254"):
            with self.subTest(good=good):
                self.assertEqual(self.mod.advertisable(good), good)
        self.assertEqual(self.mod.advertisable("  10.9.8.7\t"), "10.9.8.7")

    def test_local_ip_consumes_miio_advertise_ip(self):
        os.environ["MIIO_ADVERTISE_IP"] = "10.9.8.7"
        self.assertEqual(self.mod.local_ip(), "10.9.8.7")
        self.assertEqual(self.mod.local_ip(), miio_info.advertise_ip())

    def test_a_record_never_orbstack_vm_when_hub_is_mac_lan(self):
        lan = "192.168.1.206"
        vm = "192.168.139.2"
        os.environ["MIIO_ADVERTISE_IP"] = vm
        self.assertEqual(miio_info.advertise_ip(), lan)
        self.assertEqual(self.mod.local_ip(), lan)
        self.assertEqual(self.mod.advertisable(vm), "")
        table = self.mod.answers(
            self.mod.local_ip(), include_miwifi=True, miwifi_host=MIWIFI_HOST
        )
        _name, ip = _unpack_a(self.mod, table[(MIWIFI_NAME, self.mod.TYPE_A)])
        self.assertEqual(ip, lan)
        self.assertNotEqual(ip, vm)
        os.environ["MIIO_ADVERTISE_IP"] = lan
        self.assertEqual(self.mod.local_ip(), lan)
        table = self.mod.answers(
            self.mod.local_ip(), include_miwifi=True, miwifi_host=MIWIFI_HOST
        )
        _name, ip = _unpack_a(self.mod, table[(MIWIFI_NAME, self.mod.TYPE_A)])
        self.assertEqual(ip, lan)

    def test_local_ip_is_always_inet_aton_able(self):
        for bad in BAD_IPS:
            with self.subTest(bad=bad):
                os.environ["MIIO_ADVERTISE_IP"] = bad
                os.environ["MDNS_IP"] = bad
                ip = self.mod.local_ip()
                self.assertEqual(socket.inet_ntoa(socket.inet_aton(ip)), ip)
                self.assertEqual(self.mod.advertisable(ip), ip)

    def test_bad_ip_argument_publishes_the_validated_address(self):
        for bad in BAD_IPS + (None, 42, ["192.168.1.206"]):
            with self.subTest(bad=bad):
                table = self.mod.answers(
                    bad, include_miwifi=True, miwifi_host=MIWIFI_HOST
                )
                _name, ip = _unpack_a(self.mod, table[(MIWIFI_NAME, self.mod.TYPE_A)])
                self.assertEqual(ip, ADVERTISE_IP)

    def test_octal_ambiguous_address_is_never_published(self):
        # inet_aton() reads "010.001.002.003" as 8.1.2.3, so publishing those
        # digits would point the App at a host nobody configured. Neither
        # reading may reach the wire.
        table = self.mod.answers(
            "010.001.002.003", include_miwifi=True, miwifi_host=MIWIFI_HOST
        )
        blob = table[(MIWIFI_NAME, self.mod.TYPE_A)]
        self.assertNotIn(socket.inet_aton("010.001.002.003"), blob)
        self.assertNotIn(socket.inet_aton("8.1.2.3"), blob)
        self.assertNotIn(socket.inet_aton("10.1.2.3"), blob)
        self.assertIn(socket.inet_aton(ADVERTISE_IP), blob)
        # The same digits without the leading zeros are unambiguous, so they
        # are published as typed.
        table = self.mod.answers("10.1.2.3", include_miwifi=True, miwifi_host=MIWIFI_HOST)
        _name, ip = _unpack_a(self.mod, table[(MIWIFI_NAME, self.mod.TYPE_A)])
        self.assertEqual(ip, "10.1.2.3")

    def test_no_usable_address_drops_the_a_records_only(self):
        with patch.object(self.mod, "local_ip", return_value="0.0.0.0"):
            table = self.mod.answers("junk", include_miot=True, include_miwifi=True)
        self.assertTrue(table)
        self.assertEqual([n for (n, t) in table if t == self.mod.TYPE_A], [])
        self.assertTrue(self.mod.announcement(table))
        self.assertLogged("no A record")

    def test_a_rdata_is_always_four_bytes(self):
        for candidate in ("192.168.1.206", "junk", "", "0.0.0.0"):
            with self.subTest(candidate=candidate):
                table = self.mod.answers(candidate, include_miwifi=True)
                for (name, rtype), rec in table.items():
                    if rtype == self.mod.TYPE_A:
                        _owner, ip = _unpack_a(self.mod, rec)
                        self.assertEqual(self.mod.advertisable(ip), ip, name)


class TxtTests(_EnvPinned):
    def _blob(self, rdata=None) -> bytes:
        if rdata is None:
            rdata = self.mod.txt_rdata()
        return _profile_blob(self.mod, _txt_record(self.mod, rdata))

    def test_shape_is_one_profile_string(self):
        rec = self.mod.answers(ADVERTISE_IP, include_miot=True)[
            (f"{self.mod.instance_name()}.{self.mod.SERVICE}", self.mod.TYPE_TXT)
        ]
        strings = _txt_strings(self.mod, rec)
        self.assertEqual([s.split(b"=", 1)[0] for s in strings], [b"profile"])
        blob = _profile_blob(self.mod, rec)
        self.assertEqual(blob[:5], b"\x04\x00\x00\x00\x00")
        self.assertEqual(blob[20:23], b"\x10\x00\x02")
        self.assertEqual(blob[9:17], PROFILE_202[9:17])
        self.assertEqual(len(blob), 23)
        self.assertNotEqual(blob, PROFILE_202)

    def test_mdns_profile_role_env_cannot_promote_while_allow_primary_false(self):
        self.assertFalse(self.mod.lanplane.open_gate("allow_primary"))
        os.environ["MDNS_PROFILE_ROLE"] = "primary"
        self.assertEqual(self.mod.profile_prefix(), b"\x04\x00\x00\x00\x00")
        os.environ["MDNS_PROFILE_ROLE"] = "secondary"
        self.assertEqual(self.mod.profile_prefix(), b"\x04\x00\x00\x00\x00")

    def test_mdns_profile_role_env_may_demote_when_allow_primary_open(self):
        real = self.mod.lanplane.open_gate

        def gated(name):
            if name == "allow_primary":
                return True
            return real(name)

        with patch.object(self.mod.lanplane, "open_gate", side_effect=gated):
            os.environ["MDNS_PROFILE_ROLE"] = "primary"
            self.assertEqual(self.mod.profile_prefix(), b"\x14\x00\x00\x00\x00")
            os.environ["MDNS_PROFILE_ROLE"] = "secondary"
            self.assertEqual(self.mod.profile_prefix(), b"\x04\x00\x00\x00\x00")
            os.environ["MDNS_PROFILE_ROLE"] = "blocked-primary"
            self.assertEqual(self.mod.profile_prefix(), b"\x04\x00\x00\x00\x00")
            # No role is not `primary`: 0x14 only at the primary level.
            os.environ["MDNS_PROFILE_ROLE"] = ""
            self.assertEqual(self.mod.profile_prefix(), b"\x04\x00\x00\x00\x00")
            os.environ["MDNS_PROFILE_ROLE"] = "bind"
            self.assertEqual(self.mod.profile_prefix(), b"\x04\x00\x00\x00\x00")

    def test_primary_still_shares_production_family_mid(self):
        os.environ["MDNS_PROFILE_ROLE"] = "primary"
        self.write_dinfo(did=SPARE_DID)
        real = self.mod.lanplane.open_gate

        def gated(name):
            if name == "allow_primary":
                return True
            return real(name)

        with patch.object(self.mod.lanplane, "open_gate", side_effect=gated):
            blob = self._blob()
        self.assertEqual(blob[:5], b"\x14\x00\x00\x00\x00")
        self.assertEqual(blob[9:17], PROFILE_202[9:17])

    def test_gw_role_file_cannot_promote_while_allow_primary_false(self):
        self.assertFalse(self.mod.lanplane.open_gate("allow_primary"))
        path = self.root / "data" / "local" / "gw_role"
        path.write_text("primary\n", encoding="utf-8")
        self.assertEqual(self.mod.profile_prefix(), b"\x04\x00\x00\x00\x00")
        path.write_text("secondary\n", encoding="utf-8")
        self.assertEqual(self.mod.profile_prefix(), b"\x04\x00\x00\x00\x00")
        path.write_text("blocked-primary\n", encoding="utf-8")
        self.assertEqual(self.mod.profile_prefix(), b"\x04\x00\x00\x00\x00")
        os.environ["MDNS_PROFILE_ROLE"] = "primary"
        path.write_text("primary\n", encoding="utf-8")
        self.assertEqual(self.mod.profile_prefix(), b"\x04\x00\x00\x00\x00")

    def test_gw_role_file_may_demote_when_allow_primary_open(self):
        path = self.root / "data" / "local" / "gw_role"
        real = self.mod.lanplane.open_gate

        def gated(name):
            if name == "allow_primary":
                return True
            return real(name)

        with patch.object(self.mod.lanplane, "open_gate", side_effect=gated):
            path.write_text("primary\n", encoding="utf-8")
            self.assertEqual(self.mod.profile_prefix(), b"\x14\x00\x00\x00\x00")
            path.write_text("secondary\n", encoding="utf-8")
            self.assertEqual(self.mod.profile_prefix(), b"\x04\x00\x00\x00\x00")
            path.write_text("blocked-primary\n", encoding="utf-8")
            self.assertEqual(self.mod.profile_prefix(), b"\x04\x00\x00\x00\x00")
            path.write_text("unbind\n", encoding="utf-8")
            self.assertEqual(self.mod.profile_prefix(), b"\x04\x00\x00\x00\x00")
            path.write_text("none\n", encoding="utf-8")
            self.assertEqual(self.mod.profile_prefix(), b"\x04\x00\x00\x00\x00")
            os.environ["MDNS_PROFILE_ROLE"] = "secondary"
            path.write_text("primary\n", encoding="utf-8")
            self.assertEqual(self.mod.profile_prefix(), b"\x04\x00\x00\x00\x00")

    def test_reflect_dest_allows_orbstack_vm(self):
        os.environ["MDNS_REFLECT_TO"] = "192.168.139.2"
        self.assertEqual(self.mod._reflect_dest(), "192.168.139.2")
        os.environ["MDNS_REFLECT_BIND"] = "192.168.139.3"
        self.assertEqual(self.mod._reflect_bind_ip("192.168.139.2"), "192.168.139.3")

    def test_secondary_srv_is_xiaoqiang_without_its_a(self):
        os.environ["MDNS_PROFILE_ROLE"] = "secondary"
        table = self.mod.answers(ADVERTISE_IP, include_miot=True)
        inst = f"{self.mod.instance_name()}.{self.mod.SERVICE}"
        srv = table[(inst, self.mod.TYPE_SRV)]
        _name, off = self.mod.decode_name(srv, 0)
        target, _end = self.mod.decode_name(srv, off + 10 + 6)
        self.assertEqual(target, f"{self.mod.production_host()}.local")
        xq = f"{self.mod.production_host()}.local"
        self.assertNotIn((xq, self.mod.TYPE_A), table)
        own = f"{self.mod.host_name()}.local"
        self.assertIn((own, self.mod.TYPE_A), table)
        _owner, ip = _unpack_a(self.mod, table[(own, self.mod.TYPE_A)])
        self.assertEqual(ip, ADVERTISE_IP)

    def test_profile_embeds_spare_did_mac_lan_and_priority(self):
        mac_lan = "02:00:00:00:02:06"
        wan = "02:00:00:00:02:07"
        self.write_dinfo(did=SPARE_DID, mac_lan=mac_lan, mac=wan)
        blob = self._blob()
        self.assertEqual(blob[:5], b"\x04\x00\x00\x00\x00")
        self.assertEqual(blob[5:9], struct.pack(">I", int(SPARE_DID)))
        # Official 备 copies 主's 8-byte mid, not this box's MAC.
        self.assertEqual(blob[9:17], PROFILE_202[9:17])
        self.assertEqual(blob[17:20], b"\xa0\x00\x00")  # local.priority 160.0.0
        self.assertNotIn(PRODUCTION_DID_BE, blob)
        self.assertNotEqual(blob, PROFILE_202)
        self.assertNotEqual(blob[:5], PROFILE_202[:5])

    def test_committed_hub_yaml_publishes_exact_backup_profile(self):
        """allow_primary false: prefix 04, spare DID, shared mid, 160.0.0.

        Exact 23 bytes and the exact std base64 string the family 中枢
        election reads. Prefix 14 on this body is the competing 主 shape.
        """
        self.write_dinfo(did=SPARE_DID)
        self.assertFalse(self.mod.lanplane.open_gate("allow_primary"))
        blob = self._blob()
        self.assertEqual(len(blob), 23)
        self.assertEqual(blob, SPARE_BACKUP_BLOB)
        self.assertEqual(base64.b64encode(blob).decode("ascii"), SPARE_BACKUP_B64)
        rec = self.mod.answers(ADVERTISE_IP, include_miot=True)[
            (f"{self.mod.instance_name()}.{self.mod.SERVICE}", self.mod.TYPE_TXT)
        ]
        self.assertEqual(_profile_blob(self.mod, rec), SPARE_BACKUP_BLOB)
        strings = _txt_strings(self.mod, rec)
        self.assertEqual(strings, [b"profile=" + SPARE_BACKUP_B64.encode("ascii")])

    def test_backup_srv_is_xiaoqiang_and_never_owns_its_a(self):
        self.write_dinfo(did=SPARE_DID)
        table = self.mod.answers(ADVERTISE_IP, include_miot=True)
        inst = f"{self.mod.instance_name()}.{self.mod.SERVICE}"
        srv = table[(inst, self.mod.TYPE_SRV)]
        _name, off = self.mod.decode_name(srv, 0)
        _prio, _weight, port = struct.unpack(">HHH", srv[off + 10:off + 16])
        target, _end = self.mod.decode_name(srv, off + 10 + 6)
        self.assertEqual(port, 18883)
        self.assertEqual(target, "XiaoQiang.local")
        self.assertEqual(target, f"{self.mod.production_host()}.local")
        self.assertEqual(self.mod.srv_target(), self.mod.production_host())
        xq = f"{self.mod.production_host()}.local"
        self.assertNotIn((xq, self.mod.TYPE_A), table)
        own = f"{self.mod.host_name()}.local"
        self.assertIn((own, self.mod.TYPE_A), table)
        _owner, ip = _unpack_a(self.mod, table[(own, self.mod.TYPE_A)])
        self.assertEqual(ip, ADVERTISE_IP)

    def test_env_xiaoqiang_srv_still_omits_xiaoqiang_a(self):
        os.environ["MDNS_PROFILE_ROLE"] = "primary"
        os.environ["MDNS_SRV_TARGET"] = "XiaoQiang"
        table = self.mod.answers(ADVERTISE_IP, include_miot=True)
        xq = f"{self.mod.production_host()}.local"
        self.assertNotIn((xq, self.mod.TYPE_A), table)
        own = f"{self.mod.host_name()}.local"
        self.assertIn((own, self.mod.TYPE_A), table)

    def test_srv_query_attaches_a_as_additional(self):
        os.environ["MDNS_PROFILE_ROLE"] = "primary"
        self.write_dinfo(did=SPARE_DID)
        real = self.mod.lanplane.open_gate

        def gated(name):
            if name == "allow_primary":
                return True
            return real(name)

        with patch.object(self.mod.lanplane, "open_gate", side_effect=gated):
            table = self.mod.answers(ADVERTISE_IP, include_miot=True)
        inst = f"{self.mod.instance_name()}.{self.mod.SERVICE}"
        out = self.mod.reply_for(_query(self.mod, inst, self.mod.TYPE_SRV), table)
        self.assertTrue(out)
        _id, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", out[:12])
        self.assertEqual(an, 1)
        self.assertGreaterEqual(ar, 1)
        self.assertIn(socket.inet_aton(ADVERTISE_IP), out)

    def test_backup_srv_query_does_not_attach_central_a(self):
        os.environ["MDNS_PROFILE_ROLE"] = "secondary"
        self.write_dinfo(did=SPARE_DID)
        table = self.mod.answers(ADVERTISE_IP, include_miot=True)
        inst = f"{self.mod.instance_name()}.{self.mod.SERVICE}"
        out = self.mod.reply_for(_query(self.mod, inst, self.mod.TYPE_SRV), table)
        self.assertTrue(out)
        xq = f"{self.mod.production_host()}.local"
        self.assertNotIn((xq, self.mod.TYPE_A), table)
        stolen = self.mod.record(xq, self.mod.TYPE_A, socket.inet_aton(ADVERTISE_IP))
        self.assertNotIn(stolen, out)

    def test_hostile_identity_values_are_bounded_and_one_line(self):
        self.write_dinfo(
            did="9" * 4096,
            model="xiaomi.router\x00.rd08\nversion=evil",
            mac="a" * 4096,
            bound=True,
        )
        rdata = self.mod.txt_rdata()
        self.assertLessEqual(len(rdata), self.mod._MAX_TXT_RDATA)
        rec = _txt_record(self.mod, rdata)
        for string in _txt_strings(self.mod, rec):
            self.assertLessEqual(len(string), self.mod._MAX_TXT_STRING)
            self.assertNotRegex(string.decode(), r"[\x00-\x1f\x7f]")
        blob = _profile_blob(self.mod, rec)
        self.assertEqual(blob[5:9], b"\x00\x00\x00\x00")
        self.assertEqual(blob[9:17], PROFILE_202[9:17])

    def test_a_txt_value_holds_no_character_that_ends_a_line(self):
        # \x00-\x1f\x7f was not the whole set: python ends a line at \x85,
        # \u2028 and \u2029 too, and these values reach a log line as well
        # as the wire.
        for sep in ("\x85", "\u2028", "\u2029"):
            with self.subTest(sep=repr(sep)):
                self.write_dinfo(did=TEST_DID,
                                 model=f"xiaomi.router.rd08{sep}version=evil")
                value = self.mod._txt_value(f"a{sep}b")
                self.assertEqual(len(value.splitlines()), 1, repr(value))
                rec = _txt_record(self.mod, self.mod.txt_rdata())
                for string in _txt_strings(self.mod, rec):
                    self.assertEqual(len(string.decode().splitlines()), 1)

    def test_ordinary_identity_values_still_survive(self):
        self.write_dinfo(did=TEST_DID, model="xiaomi.router.rd08")
        self.assertEqual(self.mod._txt_value("客厅路由"), "客厅路由")
        blob = self._blob()
        self.assertEqual(blob[5:9], struct.pack(">I", int(TEST_DID)))

    def test_non_scalar_identity_values_become_empty(self):
        self.write_dinfo(did={"a": 1}, model=["x"])
        blob = self._blob()
        self.assertEqual(blob[5:9], b"\x00\x00\x00\x00")
        strings = _txt_strings(
            self.mod, _txt_record(self.mod, self.mod.txt_rdata())
        )
        self.assertEqual(len(strings), 1)
        self.assertTrue(strings[0].startswith(b"profile="))

    def test_unreadable_identity_store_is_not_fatal(self):
        with patch.object(self.mod.STORE, "dinfo", side_effect=OSError("no store")):
            rdata = self.mod.txt_rdata()
        blob = _profile_blob(self.mod, _txt_record(self.mod, rdata))
        self.assertEqual(blob[5:9], b"\x00\x00\x00\x00")
        self.assertLogged("identity read failed")

    def test_production_did_is_not_published_while_its_gate_is_closed(self):
        self.write_dinfo(did=PRODUCTION_DID, model="xiaomi.router.rd08")
        rdata = self.mod.txt_rdata()
        self.assertNotIn(PRODUCTION_DID.encode(), rdata)
        blob = _profile_blob(self.mod, _txt_record(self.mod, rdata))
        self.assertNotEqual(blob[5:9], PRODUCTION_DID_BE)
        self.assertEqual(blob[5:9], b"\x00\x00\x00\x00")
        self.assertNotEqual(blob, PROFILE_202)
        self.assertLogged("not publishing production did")
        table = self.mod.answers(ADVERTISE_IP, include_miot=True)
        for rec in table.values():
            self.assertNotIn(PRODUCTION_DID.encode(), rec)
            self.assertNotIn(PRODUCTION_DID_BE, rec)

    def test_every_production_did_spelling_is_withheld(self):
        # The guard was `did.lstrip("0") == prod.lstrip("0")`, which caught a
        # leading zero and nothing else. miio reads the did as a number, so
        # "+100000001" and "100_000_001" are the same hub to the App, and a
        # planted dinfo.json is the whole threat here — the spelling is not
        # ours to choose.
        for did in (f"0{PRODUCTION_DID}", f"+{PRODUCTION_DID}",
                    "100_000_001", f" {PRODUCTION_DID} "):
            with self.subTest(did=did):
                self.write_dinfo(did=did, model="xiaomi.router.rd08")
                rdata = self.mod.txt_rdata()
                self.assertNotIn(PRODUCTION_DID.encode(), rdata)
                self.assertNotIn(b"100_000_001", rdata)
                blob = _profile_blob(self.mod, _txt_record(self.mod, rdata))
                self.assertEqual(blob[5:9], b"\x00\x00\x00\x00")
                self.assertNotIn(PRODUCTION_DID_BE, blob)

    def test_local_did_is_published(self):
        self.write_dinfo(did=TEST_DID, model="xiaomi.router.rd08")
        blob = self._blob()
        self.assertEqual(blob[5:9], struct.pack(">I", int(TEST_DID)))
        self.assertEqual(self.mod.instance_name(), TEST_INSTANCE)

    def test_a_did_that_merely_shares_a_prefix_is_still_published(self):
        # Folding must refuse more, not everything: 100000002 is a different
        # device and still fits in a u32 (1000000010 does not).
        did = int(PRODUCTION_DID) - 1
        self.write_dinfo(did=str(did), model="xiaomi.router.rd08")
        blob = self._blob()
        self.assertEqual(blob[5:9], struct.pack(">I", did))
        self.assertNotEqual(blob[5:9], PRODUCTION_DID_BE)

    def test_malformed_priority_falls_back_to_the_default(self):
        with patch.object(self.mod, "get", return_value="\n\x00 "):
            blob = self._blob()
        self.assertEqual(blob[17:20], b"\xa0\x00\x00")


class OfflineTests(_EnvPinned):
    def test_switch_is_spelled_like_the_rest_of_the_repo(self):
        import device_list
        import miio_discover

        self.assertIn("XH_OFFLINE", self.mod.OFFLINE_ENV_VARS)
        self.assertIn("XH_OFFLINE", miio_discover.OFFLINE_ENV_VARS)
        self.assertIn("XH_OFFLINE", device_list.OFFLINE_ENV_VARS)

    def test_truthy_spellings(self):
        for name in self.mod.OFFLINE_ENV_VARS:
            for value in ("1", "true", "TRUE", "yes", " on "):
                with self.subTest(name=name, value=value):
                    with patch.dict(os.environ, {name: value}, clear=False):
                        self.assertTrue(self.mod.offline_mode())

    def test_falsy_spellings(self):
        for name in self.mod.OFFLINE_ENV_VARS:
            for value in ("", "0", "no", "off", "maybe"):
                with self.subTest(name=name, value=value):
                    with patch.dict(os.environ, {name: value}, clear=False):
                        self.assertFalse(self.mod.offline_mode())

    def test_gates_open_but_pinned_offline_advertises_nothing(self):
        for name in self.mod.OFFLINE_ENV_VARS:
            with self.subTest(name=name):
                with patch.dict(os.environ, {name: "1"}, clear=False):
                    with patch.object(self.mod.lanplane, "open_gate", return_value=True):
                        self.assertEqual(self.mod.active_flags(), (False, False))
                        self.assertIn(name, self.mod._idle_why())

    def test_main_opens_no_socket_while_pinned_offline(self):
        with patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            with patch.object(self.mod.lanplane, "open_gate", return_value=True):
                self.run_main_without_sockets()
        self.assertLogged("not advertising: XH_OFFLINE is set")

    def test_offline_is_a_floor_not_a_gate(self):
        # It can only silence the advertiser: with the gates closed, clearing
        # the switch does not arm anything.
        with patch.object(self.mod.lanplane, "open_gate", return_value=False):
            self.assertFalse(self.mod.offline_mode())
            self.assertEqual(self.mod.active_flags(), (False, False))


class TxtRefreshTests(_EnvPinned):
    """The identity changes under a running advertiser; the TXT must follow.

    The record table is built once at startup, but did/model/bound come
    from identity/current/dinfo.json — the identity panel rewrites it, and
    mock_ot flips `bound` the moment the App binds. The advertiser used to
    publish the boot-time snapshot until the container restarted, which
    put it at odds with miio_lan in the same process.
    """

    def setUp(self):
        super().setUp()
        self.write_dinfo(did=TEST_DID, model="xiaomi.router.rd08")
        self.mod.reset_txt_tracking()
        self.table = self.mod.answers(ADVERTISE_IP, include_miot=True)
        self.txt_key = (
            f"{self.mod.instance_name()}.{self.mod.SERVICE}",
            self.mod.TYPE_TXT,
        )

    def _published_blob(self) -> bytes:
        return _profile_blob(self.mod, self.table[self.txt_key])

    def test_an_unchanged_store_is_not_a_change(self):
        self.assertEqual(self._published_blob()[5:9], struct.pack(">I", int(TEST_DID)))
        for _ in range(5):
            self.assertFalse(self.mod.refresh_txt(self.table))
        self.assertEqual(self._published_blob()[5:9], struct.pack(">I", int(TEST_DID)))

    def test_a_new_did_reaches_the_published_record(self):
        self.write_dinfo(did="1990000999", model="xiaomi.router.rd08")
        self.assertTrue(self.mod.refresh_txt(self.table))
        self.assertEqual(
            self._published_blob()[5:9], struct.pack(">I", 1990000999)
        )
        # And it is reported as changed exactly once.
        self.assertFalse(self.mod.refresh_txt(self.table))

    def test_binding_does_not_change_the_profile_blob(self):
        before = self._published_blob()
        self.write_dinfo(did=TEST_DID, model="xiaomi.router.rd08", bound=True)
        self.assertFalse(self.mod.refresh_txt(self.table))
        self.assertEqual(self._published_blob(), before)
        self.assertNotIn(b"bound=", self.table[self.txt_key])

    def test_a_query_after_the_change_is_answered_with_the_new_record(self):
        self.write_dinfo(did="1990000999", model="xiaomi.router.rd08")
        self.mod.refresh_txt(self.table)
        reply = self.mod.reply_for(
            _query(self.mod, self.txt_key[0], self.mod.TYPE_TXT), self.table
        )
        blob = self._published_blob()
        self.assertEqual(blob[5:9], struct.pack(">I", 1990000999))
        self.assertNotEqual(blob[5:9], struct.pack(">I", int(TEST_DID)))
        self.assertIn(b"profile=" + base64.b64encode(blob), reply)

    def test_a_planted_production_did_is_still_withheld_on_refresh(self):
        # The gate is closed, so the refresh path must apply the same
        # withholding the startup path does — otherwise the check could be
        # walked around simply by writing the DID after boot.
        self.write_dinfo(did=PRODUCTION_DID, model="xiaomi.router.rd08")
        self.mod.refresh_txt(self.table)
        self.assertNotIn(PRODUCTION_DID.encode(), self.table[self.txt_key])
        self.assertNotIn(PRODUCTION_DID_BE, self.table[self.txt_key])
        for rec in self.table.values():
            self.assertNotIn(PRODUCTION_DID.encode(), rec)
            self.assertNotIn(PRODUCTION_DID_BE, rec)

    def test_a_store_that_blows_up_keeps_the_last_good_record(self):
        self.write_dinfo(did="1990000999", model="xiaomi.router.rd08")
        with patch.object(
            self.mod, "txt_rdata", side_effect=OSError("store is gone")
        ):
            self.assertFalse(self.mod.refresh_txt(self.table))
        self.assertEqual(
            self._published_blob()[5:9], struct.pack(">I", int(TEST_DID))
        )
        self.assertLogged("txt refresh failed")

    def test_a_miwifi_only_table_has_nothing_to_refresh(self):
        table = self.mod.answers(
            ADVERTISE_IP, include_miot=False, include_miwifi=True,
            miwifi_host=MIWIFI_HOST,
        )
        before = dict(table)
        self.write_dinfo(did="1990000999")
        self.assertFalse(self.mod.refresh_txt(table))
        self.assertEqual(table, before)

    def test_the_refresh_does_not_read_the_store_when_nothing_moved(self):
        reads = []
        real = self.mod.STORE.dinfo

        def counted():
            reads.append(1)
            return real()

        with patch.object(self.mod.STORE, "dinfo", counted):
            self.mod.refresh_txt(self.table)  # establishes the baseline
            reads.clear()
            for _ in range(20):
                self.mod.refresh_txt(self.table)
        # A stat() per call, but the store itself is only read when the
        # fingerprint moves — and it did not. This is the per-query cost,
        # so it has to stay a stat rather than a read plus a JSON parse.
        self.assertEqual(reads, [])

    def test_only_the_txt_record_is_re_announced(self):
        sent = []

        class Sock:
            def sendto(self, data, _addr):
                sent.append(data)

            def fileno(self):
                return 3

        self.write_dinfo(did="1990000999", model="xiaomi.router.rd08")
        self.assertTrue(self.mod.refresh_txt(self.table))
        limiter = self.mod.RecordRateLimit()
        self.assertTrue(self.mod._announce_txt(Sock(), self.table, limiter))
        self.assertEqual(len(sent), 1)
        # One answer record, and it is the TXT.
        self.assertEqual(struct.unpack(">H", sent[0][6:8])[0], 1)
        blob = self._published_blob()
        self.assertEqual(blob[5:9], struct.pack(">I", 1990000999))
        self.assertIn(b"profile=" + base64.b64encode(blob), sent[0])
        # The budget for the other records is untouched: a PTR query still
        # gets answered right after.
        self.assertTrue(
            self.mod.reply_for(
                _query(self.mod, self.mod.SERVICE, self.mod.TYPE_PTR),
                self.table,
                limiter,
            )
        )

    def test_a_flapping_identity_cannot_flood_the_group(self):
        sent = []

        class Sock:
            def sendto(self, data, _addr):
                sent.append(data)

            def fileno(self):
                return 3

        now = [100.0]
        limiter = self.mod.RecordRateLimit(time_fn=lambda: now[0])
        sock = Sock()
        for i in range(40):
            self.write_dinfo(did=f"19900004{i:02d}", model="xiaomi.router.rd08")
            self.mod.reset_txt_tracking()
            if self.mod.refresh_txt(self.table):
                self.mod._announce_txt(sock, self.table, limiter)
            now[0] += 0.01
        # RFC 6762 §6 still applies to the announcement: one per second.
        self.assertEqual(len(sent), 1)

    def test_a_closed_socket_during_re_announce_is_not_a_traceback(self):
        class Closed:
            def sendto(self, *_a):
                raise OSError("closed")

            def fileno(self):
                return -1

        self.write_dinfo(did="1990000999")
        self.mod.refresh_txt(self.table)
        self.assertFalse(
            self.mod._announce_txt(Closed(), self.table, self.mod.RecordRateLimit())
        )


class RecordRateLimitTests(_EnvPinned):
    """RFC 6762 §6: a record goes to the group at most once a second.

    An mDNS answer is multicast, not sent back to the querier, so without
    this one peer looping queries costs every listener on the segment a
    packet each time — and this container a log line each time.
    """

    def setUp(self):
        super().setUp()
        self.table = self.mod.answers(
            ADVERTISE_IP, include_miot=False, include_miwifi=True,
            miwifi_host=MIWIFI_HOST,
        )
        self.query = _query(self.mod, MIWIFI_NAME, self.mod.TYPE_A)

    def _limiter(self, now):
        return self.mod.RecordRateLimit(time_fn=lambda: now[0])

    def test_a_repeated_query_is_answered_once_a_second(self):
        now = [100.0]
        limiter = self._limiter(now)
        self.assertTrue(self.mod.reply_for(self.query, self.table, limiter))
        for _ in range(50):
            now[0] += 0.01
            self.assertEqual(self.mod.reply_for(self.query, self.table, limiter), b"")
        now[0] += self.mod.RECORD_MIN_INTERVAL
        self.assertTrue(self.mod.reply_for(self.query, self.table, limiter))

    def test_the_budget_is_per_record_not_per_responder(self):
        table = self.mod.answers(
            ADVERTISE_IP, include_miot=True, include_miwifi=True,
            miwifi_host=MIWIFI_HOST,
        )
        now = [100.0]
        limiter = self._limiter(now)
        miwifi = _query(self.mod, MIWIFI_NAME, self.mod.TYPE_A)
        service = _query(self.mod, self.mod.SERVICE, self.mod.TYPE_PTR)
        self.assertTrue(self.mod.reply_for(miwifi, table, limiter))
        # Spending the A record must not silence an unrelated PTR.
        self.assertTrue(self.mod.reply_for(service, table, limiter))
        self.assertEqual(self.mod.reply_for(miwifi, table, limiter), b"")

    def test_one_datagram_repeating_a_question_answers_it_once(self):
        doubled = (
            struct.pack(">HHHHHH", 0, 0, 4, 0, 0, 0)
            + (self.mod.encode_name(MIWIFI_NAME) + struct.pack(">HH", self.mod.TYPE_A, 1)) * 4
        )
        out = self.mod.reply_for(doubled, self.table)
        self.assertEqual(struct.unpack(">H", out[6:8])[0], 1)

    def test_startup_announcements_spend_the_budget(self):
        # The three announcements already put every record on the group, so
        # a query arriving right after them is not answered again.
        now = [100.0]
        limiter = self._limiter(now)
        limiter.mark(self.table)
        self.assertEqual(self.mod.reply_for(self.query, self.table, limiter), b"")

    def test_no_limiter_keeps_the_historical_shape(self):
        for _ in range(5):
            self.assertTrue(self.mod.reply_for(self.query, self.table))

    def test_a_differently_cased_query_does_not_buy_a_second_answer(self):
        now = [100.0]
        limiter = self._limiter(now)
        self.assertTrue(self.mod.reply_for(self.query, self.table, limiter))
        shouty = _query(self.mod, MIWIFI_NAME.upper(), self.mod.TYPE_A)
        self.assertEqual(self.mod.reply_for(shouty, self.table, limiter), b"")

    def test_an_answer_that_is_entirely_rate_limited_is_not_sent(self):
        now = [100.0]
        limiter = self._limiter(now)
        self.mod.reply_for(self.query, self.table, limiter)
        out = self.mod.reply_for(self.query, self.table, limiter)
        self.assertEqual(out, b"", "an empty answer must not become a packet")

    def test_the_map_is_bounded_by_the_table(self):
        # Keys come from the answer table, so query volume cannot grow it.
        now = [100.0]
        limiter = self._limiter(now)
        for i in range(500):
            self.mod.reply_for(_query(self.mod, f"host{i}.local", self.mod.TYPE_A),
                               self.table, limiter)
            self.mod.reply_for(self.query, self.table, limiter)
            now[0] += 2.0
        self.assertLessEqual(len(limiter._sent), len(self.table))


class MainIdleTests(_EnvPinned):
    def test_gates_closed_idles_without_a_socket(self):
        with patch.object(self.mod.lanplane, "open_gate", return_value=False):
            self.run_main_without_sockets()
        self.assertLogged("not advertising:")
        self.assertLogged("would publish")

    def test_re_mode_advertises_miot_when_gate_open(self):
        """RE + mdns_miot_central open publishes _miot-central.

        TXT is the vendor profile blob (priority from local.priority),
        and the instance is the DID-derived vendor label, not the live CAP's.
        """
        self.write_role("re")
        with patch.object(self.mod.lanplane, "open_gate") as og:
            og.side_effect = lambda n: n == self.mod.GATE
            miot, miwifi = self.mod.active_flags()
        self.assertTrue(miot)
        self.assertFalse(miwifi)
        self.write_dinfo(did=SPARE_DID, mac_lan="02:00:00:00:02:06")
        table = self.mod.answers(ADVERTISE_IP, include_miot=True)
        self.assertIn((self.mod.SERVICE, self.mod.TYPE_PTR), table)
        self.assertEqual(self.mod.SERVICE, "_miot-central._tcp.local")
        self.assertEqual(self.mod.instance_name(), SPARE_INSTANCE)
        names = {name.lower() for (name, _rtype) in table}
        self.assertNotIn(
            f"{PRODUCTION_INSTANCE}.{self.mod.SERVICE}".lower(), names
        )
        self.assertNotIn(f"xiaomihub-local.{self.mod.SERVICE}".lower(), names)
        rec = table[
            (f"{self.mod.instance_name()}.{self.mod.SERVICE}", self.mod.TYPE_TXT)
        ]
        blob = _profile_blob(self.mod, rec)
        self.assertEqual(blob[5:9], struct.pack(">I", int(SPARE_DID)))
        self.assertEqual(blob[17:20], b"\xa0\x00\x00")
        self.assertNotIn(PRODUCTION_DID.encode(), rec)
        self.assertNotIn(PRODUCTION_DID_BE, rec)

    def test_nothing_publishable_idles_instead_of_binding_5353(self):
        # Gates open, but the only requested record was refused by validation:
        # binding :5353 to answer nothing would be worse than staying idle.
        with patch.object(self.mod.lanplane, "open_gate") as og:
            og.side_effect = lambda n: n == self.mod.MIWIFI_GATE
            with patch.object(self.mod, "local_ip", return_value="0.0.0.0"):
                self.run_main_without_sockets()
        self.assertLogged("nothing publishable")


class StopBeforeBindTests(_EnvPinned):
    """A stop that lands while this worker is still starting.

    close() releases the socket it was handed. One registered after close()
    ran is one it never saw, so :5353 stayed bound with a live multicast
    membership and a thread parked in recvfrom — run.py then waited out its
    whole join timeout and the container held the group until SIGKILL.
    """

    def _open_gates(self):
        return patch.object(self.mod.lanplane, "open_gate", return_value=True)

    def test_main_opens_no_socket_after_close(self):
        # Pin the advertise address: the sandbox root hides hub.yaml's
        # local.host, and the advertise_ip() fallback is _probe_ip(), whose
        # throwaway UDP socket is not the socket this test is about.
        self.mod.close()
        with self._open_gates(), \
                patch.dict(os.environ, {"MIIO_ADVERTISE_IP": ADVERTISE_IP}):
            with patch.object(
                self.mod.socket, "socket",
                side_effect=AssertionError("advertiser opened a socket"),
            ):
                self.mod.main()
        self.assertLogged("stop requested before bind")

    def test_a_close_racing_the_register_still_releases_the_socket(self):
        # close() lands in the window between the check above and the
        # register, so it finds nothing to release: main() has to notice.
        class NeverBind:
            """A real socket, except that binding :5353 fails the test."""

            def __init__(self, sock):
                self._sock = sock

            def bind(self, *_args):
                raise AssertionError("bound :5353 after close()")

            def __getattr__(self, name):
                return getattr(self._sock, name)

        made: list[NeverBind] = []
        real = socket.socket

        def racing(*args, **kwargs):
            sock = NeverBind(real(*args, **kwargs))
            made.append(sock)
            self.mod.close()  # the stop signal arrives exactly here
            return sock

        # Same pin as above: without it the first socket() is _probe_ip()'s,
        # and the race lands on the probe instead of the register.
        with self._open_gates(), \
                patch.dict(os.environ, {"MIIO_ADVERTISE_IP": ADVERTISE_IP}):
            with patch.object(self.mod.socket, "socket", racing):
                self.mod.main()
        self.assertLogged("stop requested during bind")
        self.assertEqual(len(made), 1)
        self.assertLess(made[0].fileno(), 0, "the raced socket was left open")

    def test_close_hands_the_socket_out_once(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.bind(("127.0.0.1", 0))
        self.mod._register(sock)
        self.mod.close()
        self.assertIsNone(self.mod._take())
        self.mod.close()  # a second stop signal is a no-op, not a second poke
        self.assertLess(sock.fileno(), 0)


class MdnsCollisionGuardScopeTests(_EnvPinned):
    """Which of the published names is checked against production, and which is not.

    instance_name() refuses a candidate that folds onto the live CAP's
    _miot-central instance, because hub.yaml names that instance and there is
    something to compare against. The A-record owners have no such value —
    hub.yaml's production.host is an address, not a hostname — so they are
    compared against nothing, and this pins that so the asymmetry is a
    recorded limit rather than a gap someone assumes is covered. See the
    module docstring for why the guard is not invented here.
    """

    def test_the_a_record_owners_are_unguarded_where_the_label_is_not(self):
        """The two halves of one datagram disagree, and only one is checked.

        InstanceNameTests covers the guarded half exhaustively. This is the
        other half, asserted as the *current* behaviour on purpose: an A-record
        owner is whatever MDNS_HOST / lan_plane.miwifi_hostname sanitizes to,
        with nothing to compare it against, so the same value the instance
        label refuses is published as a host name in the same table.

        If a guard is ever added this is the test that has to change, and the
        module docstring says what it would need first: a production hostname
        this repo does not have. Nothing here probes for one.
        """
        os.environ["MDNS_INSTANCE"] = PRODUCTION_INSTANCE
        os.environ["MDNS_HOST"] = PRODUCTION_INSTANCE
        os.environ["MIWIFI_HOSTNAME"] = PRODUCTION_INSTANCE
        table = self.mod.answers(
            ADVERTISE_IP, include_miot=True, include_miwifi=True
        )
        owners = sorted({name for (name, rtype) in table if rtype == self.mod.TYPE_A})
        self.assertEqual(
            owners, [f"{PRODUCTION_INSTANCE}.local"],
            "the A owner is the value the instance label refused",
        )
        # The label beside it in the same table was refused, so this really is
        # an asymmetry between the two and not both halves being open.
        self.assertEqual(self.mod.instance_name(), self.mod.DEFAULT_INSTANCE)
        instances = [name for (name, rtype) in table if rtype == self.mod.TYPE_SRV]
        self.assertEqual(
            instances, [f"{self.mod.DEFAULT_INSTANCE}.{self.mod.SERVICE}"]
        )

    def test_the_srv_target_follows_the_unguarded_host_name(self):
        # Not only the A owner: the SRV rdata points at the same name, so a
        # client that got the guarded instance is still sent to whatever
        # MDNS_HOST said. Recorded for the same reason as above.
        #
        # Pinned to the 主 profile, which is the only role where this is true.
        # A 备 SRV deliberately targets the live 中枢 (production.mdns_host,
        # XiaoQiang today) rather than this box -- see srv_target() and
        # test_backup_srv_is_xiaoqiang_and_never_owns_its_a -- so without the
        # pin this asserts a property the 备 role exists to not have. Both
        # halves of the pin are needed: profile_prefix() reads
        # lan_plane.allow_primary first and MDNS_PROFILE_ROLE may only demote,
        # so the env var alone leaves a closed gate answering 备.
        os.environ["MDNS_PROFILE_ROLE"] = "primary"
        os.environ["MDNS_HOST"] = PRODUCTION_INSTANCE
        with patch.object(self.mod.lanplane, "open_gate", return_value=True):
            self.assertEqual(
                self.mod.srv_target(), PRODUCTION_INSTANCE,
                "the 主 SRV target is not MDNS_HOST; the pin did not take")
            table = self.mod.answers(ADVERTISE_IP, include_miot=True)
        inst = f"{self.mod.instance_name()}.{self.mod.SERVICE}"
        srv = table[(inst, self.mod.TYPE_SRV)]
        self.assertIn(self.mod.encode_name(f"{PRODUCTION_INSTANCE}.local"), srv)


class _NoWaitEvent(threading.Event):
    """A real Event whose wait() does not spend the timeout.

    main() spaces its three startup announcements a second apart and backs off
    on the same event after a recv error. The ordering is what the tests below
    are about; the wall-clock is nine seconds of nothing.
    """

    def wait(self, timeout=None):  # noqa: ARG002 - the point is to ignore it
        return self.is_set()


class _StubMulticastSocket:
    """Stands in for the :5353 socket: binds nothing, joins no group.

    `queries` are handed to recvfrom() in order; once they run out the fd
    reads as closed, which is how the real socket behaves after close().
    """

    def __init__(self, queries=(), fail_recv_with=None, timeouts=0, on_timeout=None):
        self.sent = []
        self.timeouts = timeouts
        self.on_timeout = on_timeout
        self.queries = list(queries)
        self.fail_recv_with = fail_recv_with
        self.closed = False
        self._fd = 11

    def setsockopt(self, *_args):
        pass

    def settimeout(self, _value):
        pass

    def bind(self, _addr):
        pass

    def sendto(self, data, addr):
        self.sent.append((data, addr))
        return len(data)

    def recvfrom(self, _size):
        if self.fail_recv_with is not None:
            raise self.fail_recv_with
        if self.timeouts:
            self.timeouts -= 1
            if self.on_timeout is not None:
                self.on_timeout()
            raise socket.timeout("timed out")
        if not self.queries:
            self._fd = -1
            raise OSError("socket closed")
        return self.queries.pop(0), ("10.0.0.9", 5353)

    def fileno(self):
        return self._fd

    def close(self):
        self.closed = True
        self._fd = -1

    def getsockname(self):
        return ("0.0.0.0", 5353)


class MainExitStatusTests(_EnvPinned):
    """main() has to report a clean stop as a number, on the serving path too.

    Five early returns say 0 and the receive loop said nothing: the function
    fell off its own end after advertising, so `-> int` was false for exactly
    the path the deployed unit takes. It survived on two accidents — lan/run.py
    uses main() as a thread target and drops the value, and SystemExit(None)
    exits 0 — so the status was right for the wrong reason.
    """

    ENV = dict(ENV_ONLINE, MDNS_IP=ADVERTISE_IP)

    def _unbudgeted_limiter(self):
        """RecordRateLimit with no per-record interval.

        The RFC 6762 §6 budget is real and RecordRateLimitTests is what checks
        it. Here it would only get in the way: the three startup announcements
        charge every record, and with no wall-clock between them and the query
        the reply would be withheld — leaving these tests asserting against a
        loop that answered nothing. Patched as the class rather than through
        RECORD_MIN_INTERVAL because that constant is the default argument of
        RecordRateLimit.__init__, bound when the module was defined.
        """
        real = self.mod.RecordRateLimit
        return patch.object(self.mod, "RecordRateLimit", lambda: real(0.0))

    def _serve(self, sock, gates=True, central_gate=True):
        """Run main() to completion against `sock`, and return its status.
        central_gate patches central_gate_why(): True = open, False = closed,
        or a callable for a gate that changes while the loop runs."""
        event = _NoWaitEvent()
        why = central_gate if callable(central_gate) else (
            (lambda: "") if central_gate else (lambda: "test: gate closed"))
        with self._unbudgeted_limiter(), \
             patch.object(self.mod, "central_gate_why", why), \
             patch.object(self.mod, "RECORD_MIN_INTERVAL", 0.0), \
             patch.object(self.mod, "query_log", self.logs.append), \
             patch.object(self.mod, "_CLOSED", event), \
             patch.object(self.mod.lanplane, "open_gate", return_value=gates), \
             patch.object(self.mod.lanplane, "why_closed", return_value=""), \
             patch.object(self.mod.lanplane, "risk", return_value="documented risk"), \
             patch.object(self.mod.socket, "socket", lambda *_a, **_k: sock):
            return self.mod.main()

    def test_a_served_query_then_a_closed_socket_exits_zero(self):
        sock = _StubMulticastSocket(queries=[_query(self.mod, self.mod.SERVICE, self.mod.TYPE_PTR)])
        status = self._serve(sock)
        self.assertIsInstance(status, int)
        self.assertEqual(status, 0)
        # It really got as far as advertising and answering: three startup
        # announcements plus the reply, not an early return before the bind.
        self.assertGreaterEqual(len(sock.sent), 4)
        self.assertEqual(sock.queries, [], "the receive loop never read the query")
        self.assertTrue(sock.closed)
        self.assertLogged("advertising")

    def test_a_stop_that_lands_mid_loop_exits_zero(self):
        # The other way out of the receive loop: _CLOSED rather than a dead fd.
        stopper = _StubMulticastSocket(
            queries=[_query(self.mod, self.mod.SERVICE, self.mod.TYPE_PTR)] * 3
        )
        event_holder = {}

        real_recvfrom = stopper.recvfrom

        def recv_then_stop(size):
            data = real_recvfrom(size)
            event_holder["event"].set()  # the signal arrives between datagrams
            return data

        stopper.recvfrom = recv_then_stop
        event = _NoWaitEvent()
        event_holder["event"] = event
        with self._unbudgeted_limiter(), \
             patch.object(self.mod, "central_gate_why", lambda: ""), \
             patch.object(self.mod, "query_log", self.logs.append), \
             patch.object(self.mod, "_CLOSED", event), \
             patch.object(self.mod.lanplane, "open_gate", return_value=True), \
             patch.object(self.mod.lanplane, "why_closed", return_value=""), \
             patch.object(self.mod.lanplane, "risk", return_value="documented risk"), \
             patch.object(self.mod.socket, "socket", lambda *_a, **_k: stopper):
            status = self.mod.main()
        self.assertIsInstance(status, int)
        self.assertEqual(status, 0)
        self.assertTrue(stopper.closed)

    def test_a_keyboard_interrupt_out_of_the_loop_exits_zero(self):
        sock = _StubMulticastSocket(fail_recv_with=KeyboardInterrupt())
        status = self._serve(sock)
        self.assertIsInstance(status, int)
        self.assertEqual(status, 0)
        self.assertLogged("interrupted")
        self.assertTrue(sock.closed)

    def test_every_early_return_is_an_int_too(self):
        # The five that already were, so a later edit cannot make one of them
        # the odd one out in the other direction.
        self.mod.close()
        with patch.object(
            self.mod.socket, "socket",
            side_effect=AssertionError("advertiser opened a socket"),
        ):
            with patch.object(self.mod.lanplane, "open_gate", return_value=True):
                self.assertEqual(self.mod.main(), 0)
        for argv, expected in ((["--help"], 0), (["-h"], 0), (["nonsense"], 2)):
            with self.subTest(argv=argv):
                with patch.object(self.mod.sys, "stdout", io.StringIO()), \
                     patch.object(self.mod.sys, "stderr", io.StringIO()):
                    status = self.mod.main(argv)
                self.assertIsInstance(status, int)
                self.assertEqual(status, expected)

    def _miot_packets(self, sock):
        return [d for d, _a in sock.sent if b"_miot-central" in d]
    def test_nothing_miot_is_sent_while_the_gate_is_closed(self):
        sock = _StubMulticastSocket(
            queries=[_query(self.mod, self.mod.SERVICE, self.mod.TYPE_PTR)], timeouts=2)
        self.assertEqual(self._serve(sock, central_gate=False), 0)
        self.assertEqual(self._miot_packets(sock), [])
        # The MiWiFi A is not part of the lifecycle and is still announced.
        self.assertTrue(sock.sent)
        self.assertLogged("_miot-central withheld")
    def test_open_then_closed_sends_a_ttl_zero_goodbye_once(self):
        calls = []
        def gate():
            calls.append(1)
            return "" if len(calls) <= 2 else "gw_role is 'unbind', not 'secondary'"
        sock = _StubMulticastSocket(
            queries=[_query(self.mod, self.mod.SERVICE, self.mod.TYPE_PTR)], timeouts=3)
        self.assertEqual(self._serve(sock, central_gate=gate), 0)
        byes = [d for d in self._miot_packets(sock)
                if all(ttl == 0 for _n, _t, ttl in _wire_records(self.mod, d))]
        self.assertEqual(len(byes), 1)
        self.assertLogged("_miot-central withdrawn")
        # After the withdrawal a query for the service is not answered: the
        # query was read (the queue is empty) and nothing followed the goodbye.
        self.assertEqual(sock.queries, [])
        self.assertIs(sock.sent[-1][0], byes[0])
    def _flap(self, jumps):
        """Run main() with the gate open, closed, then open on each later check,
        on a fake monotonic clock that advances by `jumps[i]` before check i."""
        calls = []
        clock = [0.0]
        steps = list(jumps)
        def gate():
            calls.append(1)
            return "gw_role is 'unbind', not 'secondary'" if len(calls) == 2 else ""
        def tick():
            clock[0] += steps.pop(0)
        sock = _StubMulticastSocket(timeouts=len(steps), on_timeout=tick)
        with patch.object(self.mod, "_mono", lambda: clock[0]):
            self.assertEqual(self._serve(sock, central_gate=gate), 0)
        live = [d for d in self._miot_packets(sock)
                if all(ttl > 0 for _n, _t, ttl in _wire_records(self.mod, d))]
        return sock, live
    def test_a_gate_that_flaps_stays_withdrawn_for_the_hold_down(self):
        # Withdrawn at t=10, open again at t=20 and t=30: still held (300 s).
        sock, live = self._flap([10, 10, 10])
        self.assertEqual(len(live), 3, "only the three startup announcements")
        self.assertLogged("flap #1")
        self.assertLogged("stays withheld")
    def test_after_the_hold_down_the_records_come_back_announced_twice(self):
        sock, live = self._flap([10, 10, 400])
        # three at startup, then two spaced announcements on reopen (RFC 6762 8.3)
        self.assertEqual(len(live), 5)
        self.assertLogged("_miot-central published")
    def test_the_hold_down_doubles_and_is_capped(self):
        m = self.mod
        self.assertEqual([m.holddown_s(n) for n in (1, 2, 3)], [300.0, 600.0, 1200.0])
        self.assertEqual(m.holddown_s(10), m.HOLDDOWN_MAX_S)
        self.assertEqual(m.HOLDDOWN_MAX_S, 3600.0)
    def test_sigterm_withdraws_the_records_like_a_close(self):
        # lan.mac_run stops this module with killpg(SIGTERM); the default
        # disposition would kill it before any goodbye went out.
        if threading.current_thread() is not threading.main_thread():
            self.skipTest("signal handlers can only be installed from the main thread")
        before = signal.getsignal(signal.SIGTERM)
        sock = _StubMulticastSocket(
            timeouts=2, on_timeout=lambda: os.kill(os.getpid(), signal.SIGTERM))
        event = _NoWaitEvent()
        with self._unbudgeted_limiter(), \
             patch.object(self.mod, "central_gate_why", lambda: ""), \
             patch.object(self.mod, "query_log", self.logs.append), \
             patch.object(self.mod, "_CLOSED", event), \
             patch.object(self.mod.lanplane, "open_gate", return_value=True), \
             patch.object(self.mod.lanplane, "why_closed", return_value=""), \
             patch.object(self.mod.lanplane, "risk", return_value="documented risk"), \
             patch.object(self.mod.socket, "socket", lambda *_a, **_k: sock):
            status = self.mod.run_as_script([])
        self.assertEqual(status, 0)
        self.assertIs(signal.getsignal(signal.SIGTERM), before, "handler not restored")
        self.assertTrue(sock.closed)
        last = sock.sent[-1][0]
        self.assertTrue(all(ttl == 0 for _n, _t, ttl in _wire_records(self.mod, last)))
        self.assertLogged("interrupted")
    def test_the_observer_unicasts_only_to_production_host(self):
        # Not to whatever host the last heartbeat named (the removed read_seen hint).
        self.seen_hint = self.root / "data" / "local" / "production-central.seen"
        self.seen_hint.parent.mkdir(parents=True, exist_ok=True)
        self.seen_hint.write_text(f"{int(time.time())} 192.168.1.129\n", encoding="ascii")
        os.environ["XH_PRODUCTION_SEEN_FILE"] = str(self.seen_hint)
        sock = _StubMulticastSocket()
        event = _NoWaitEvent()
        with patch.object(self.mod, "observer_enabled", return_value=True), \
             patch.object(self.mod, "_CLOSED", event), \
             patch.object(self.mod, "_wait_for_bind_ip", return_value=True), \
             patch.object(self.mod, "local_ip", return_value="0.0.0.0"), \
             patch.object(self.mod, "query_log", self.logs.append), \
             patch.object(self.mod.socket, "socket", lambda *_a, **_k: sock):
            self.mod.observe_production()
        dests = {addr for _d, addr in sock.sent}
        self.assertEqual(dests, {(self.mod.GROUP, self.mod.MPORT),
                                 (self.mod.production_ip(), self.mod.MPORT)})
    def test_closed_then_open_announces_the_records_again(self):
        calls = []
        def gate():
            calls.append(1)
            return "closed" if len(calls) <= 2 else ""
        sock = _StubMulticastSocket(timeouts=3)
        self.assertEqual(self._serve(sock, central_gate=gate), 0)
        live = [d for d in self._miot_packets(sock)
                if all(ttl > 0 for _n, _t, ttl in _wire_records(self.mod, d))]
        self.assertGreaterEqual(len(live), 1)
        self.assertLogged("_miot-central published")
    def test_stopping_while_served_withdraws_the_records(self):
        sock = _StubMulticastSocket(timeouts=1)
        self.assertEqual(self._serve(sock, central_gate=True), 0)
        last = sock.sent[-1][0]
        self.assertTrue(_wire_records(self.mod, last))
        self.assertTrue(all(ttl == 0 for _n, _t, ttl in _wire_records(self.mod, last)))
    def test_close_sends_the_goodbye_before_the_socket_goes(self):
        sock = _StubMulticastSocket()
        with patch.object(self.mod.lanplane, "open_gate", return_value=True):
            table = self.mod.answers(ADVERTISE_IP, include_miot=True)
        self.mod._arm_goodbye(self.mod.goodbye(table))
        self.mod._register(sock)
        with patch.object(self.mod, "_poke"):
            self.mod.close()
        self.assertTrue(sock.closed)
        self.assertEqual(len(sock.sent), 1)
        self.assertTrue(all(ttl == 0 for _n, _t, ttl in _wire_records(self.mod, sock.sent[0][0])))
    def test_a_failed_bind_is_still_an_exception_and_not_a_status(self):
        # SystemExit(1), not `return 1`: the caller is lan/run.py's supervisor,
        # which watches the thread rather than a return value.
        sock = _StubMulticastSocket()
        sock.bind = lambda _addr: (_ for _ in ()).throw(OSError("address in use"))
        with self.assertRaises(SystemExit) as err:
            self._serve(sock)
        self.assertEqual(err.exception.code, 1)
        self.assertTrue(sock.closed)
        self.assertLogged("bind :5353 failed")


def _wire_records(mod, packet):
    """(owner, rtype, ttl) of every record in a DNS packet built by this module."""
    count = struct.unpack(">HHHHHH", packet[:12])[3]
    off, out = 12, []
    for _ in range(count + struct.unpack(">H", packet[10:12])[0]):
        name, off = mod.decode_name(packet, off)
        rtype, _rclass, ttl, rdlen = struct.unpack(">HHIH", packet[off:off + 10])
        out.append((name.lower(), rtype, ttl))
        off += 10 + rdlen
    return out
class CentralGateTests(_EnvPinned):
    """The _miot-central records follow the factory lifecycle: served only while
    production.host is a visible primary and gw_role is a fresh `secondary`."""
    ENV = dict(ENV_ONLINE, MDNS_IP=ADVERTISE_IP)
    def setUp(self):
        super().setUp()
        self.seen = self.root / "data" / "local" / "production-central.seen"
        self.role = self.root / "data" / "local" / "gw_role"
        os.environ["XH_PRODUCTION_SEEN_FILE"] = str(self.seen)
        os.environ["GW_ROLEFILE"] = str(self.role)
    def beat(self, ip="192.168.1.202", age=0):
        self.seen.write_text(f"{int(time.time()) - age} {ip}\n", encoding="ascii")
    def set_role(self, text="secondary", age=0):
        self.role.write_text(text + "\n", encoding="utf-8")
        if age:
            when = time.time() - age
            os.utime(self.role, (when, when))
    def test_open_for_a_fresh_production_heartbeat_and_a_fresh_secondary(self):
        self.beat()
        self.set_role("secondary")
        self.assertEqual(self.mod.central_gate_why(), "")
        self.assertTrue(self.mod.central_gate_open())
    def test_closed_without_a_fresh_heartbeat_from_production_host(self):
        self.set_role("secondary")
        cases = {
            "absent": lambda: None,
            "stale": lambda: self.beat(age=100),
            "another router": lambda: self.beat(ip="192.168.1.129"),
            "this box": lambda: self.beat(ip="192.168.1.206"),
        }
        for name, arrange in cases.items():
            with self.subTest(name):
                self.seen.unlink(missing_ok=True)
                arrange()
                self.assertFalse(self.mod.central_gate_open())
    def test_closed_unless_gw_role_is_a_fresh_secondary(self):
        self.beat()
        for role in ("unbind", "bind", "none", "blocked-primary", "primary", ""):
            with self.subTest(role=role):
                self.set_role(role)
                self.assertFalse(self.mod.central_gate_open())
        with self.subTest("older than 45 s"):
            self.set_role("secondary", age=60)
            self.assertFalse(self.mod.central_gate_open())
        with self.subTest("missing"):
            self.role.unlink()
            self.assertFalse(self.mod.central_gate_open())
    def test_closed_for_a_malformed_extra_field_or_symlinked_heartbeat(self):
        self.set_role("secondary")
        stamp = int(time.time())
        bad = {
            "garbage": "not a heartbeat\n",
            "empty": "",
            "extra field": f"{stamp} 192.168.1.202 extra\n",
            "non-digit ts": f"x{stamp} 192.168.1.202\n",
            "not an ip": f"{stamp} production\n",
            "two spaces": f"{stamp}  192.168.1.202\n",
        }
        for name, text in bad.items():
            with self.subTest(name):
                self.seen.write_text(text, encoding="ascii")
                self.assertFalse(self.mod.central_gate_open())
        with self.subTest("symlink"):
            real = self.root / "real.seen"
            real.write_text(f"{stamp} 192.168.1.202\n", encoding="ascii")
            self.seen.unlink()
            self.seen.symlink_to(real)
            self.assertFalse(self.mod.central_gate_open())
    def test_closed_for_a_symlinked_or_directory_gw_role(self):
        self.beat()
        real = self.root / "real-role"
        real.write_text("secondary\n", encoding="utf-8")
        with self.subTest("symlink"):
            self.role.unlink(missing_ok=True)
            self.role.symlink_to(real)
            self.assertIn("regular", self.mod.central_gate_why())
        with self.subTest("directory"):
            self.role.unlink()
            self.role.mkdir()
            self.assertIn("regular", self.mod.central_gate_why())
    def test_miot_keys_leave_the_miwifi_record_out(self):
        with patch.object(self.mod.lanplane, "open_gate", return_value=True):
            table = self.mod.answers(ADVERTISE_IP, include_miot=True, include_miwifi=True)
        keys = self.mod.miot_keys(table)
        wifi = (f"{self.mod.miwifi_hostname()}.local", self.mod.TYPE_A)
        self.assertIn(wifi, table)
        self.assertNotIn(wifi, keys)
        self.assertEqual(len(keys), len(table) - 1)
    def test_goodbye_is_the_same_records_with_ttl_zero(self):
        with patch.object(self.mod.lanplane, "open_gate", return_value=True):
            table = self.mod.answers(ADVERTISE_IP, include_miot=True)
        bye = _wire_records(self.mod, self.mod.goodbye(table))
        hello = _wire_records(self.mod, self.mod.announcement(table))
        self.assertEqual([(n, t) for n, t, _ in bye], [(n, t) for n, t, _ in hello])
        self.assertTrue(all(ttl == 0 for _n, _t, ttl in bye))
        self.assertTrue(all(ttl == self.mod.TTL for _n, _t, ttl in hello))
FUZZ_SEED = 20260828  # deterministic: a failure here reproduces on the next run
FUZZ_CASES = 2500
# A ceiling on the ratio, not the bound. The bound is structural and is
# asserted per reply below: a reply is records from the table, each at most
# once, so it cannot be larger than announcing the whole table. This number is
# here to notice a reply that grew without the table growing -- it was measured
# at 8.0 before a _miot-central answer started carrying its SRV/TXT/A in the
# additional section (RFC 6762 §8.4), which is the same table answering a
# 42-byte question with 365 bytes rather than 200. Left above what the shipped
# gates reach so a record a gate adds is not a red suite, and below what a
# reply that repeated itself would score.
FUZZ_MAX_AMPLIFICATION = 12.0


class ReplyForFuzzTests(_EnvPinned):
    """Generated queries against reply_for(), the one parser anyone can reach.

    miio_lan wants the token for anything past a hello and luci_shim wants
    loopback; this responder answers whatever arrives on 224.0.0.251:5353 from
    whoever is on the segment. decode_name()'s own bounds have direct cases
    above (test_decode_name_stops_at_the_dns_name_limit and the two pointer-loop
    cases). What had no case was reply_for() as a whole against a datagram
    nobody wrote by hand, so these assert three properties of the composite:

    survival — reply_for() runs inside the receive loop, so one exception ends
    the advertiser for the whole segment until the supervisor restarts it.

    well-formedness — a reply is a response header whose ancount matches the
    records concatenated behind it, and every one of those is a record this
    table holds. A query cannot make the responder emit anything else.

    amplification — the reply goes back to a source address a querier can spoof.
    The bound holds because a question has to spell out the name it asks for (a
    compression pointer can only reach into the 12-byte header, which holds no
    name) and because `answered` refuses a repeated question, so the largest
    reply is the whole record table however many questions ask for it.
    """

    ENV = dict(ENV_ONLINE, MDNS_IP=ADVERTISE_IP, MIWIFI_HOSTNAME=MIWIFI_HOST)

    def _table(self):
        self.write_dinfo(did="1990000423", model="xiaomi.router.rd08")
        with patch.object(self.mod.lanplane, "open_gate", return_value=True):
            table = self.mod.answers(
                ADVERTISE_IP, include_miot=True, include_miwifi=True
            )
        self.assertTrue(table, "no records to answer with; the fuzz would be vacuous")
        return table

    def _queries(self, names):
        """(description, datagram) pairs: five shapes, seeded, then truncated."""
        rnd = random.Random(FUZZ_SEED)
        header = lambda qd, flags=0: struct.pack(">HHHHHH", 0, flags, qd, 0, 0, 0)
        for index in range(FUZZ_CASES):
            shape = index % 5
            if shape == 0:  # bytes with no structure at all
                size = rnd.choice([rnd.randint(0, 20), rnd.randint(0, 600)])
                query = bytes(rnd.getrandbits(8) for _ in range(size))
            elif shape == 1:  # pointers that chase their own offset
                query = header(rnd.randint(0, 0xFFFF))
                query += b"\xc0\x0c" * rnd.randint(1, 40)
                query += struct.pack(">HH", self.mod.TYPE_ANY, 1)
            elif shape == 2:  # a label chain far past _MAX_NAME
                query = header(64) + b"".join(
                    bytes([_MAX_LABEL]) + b"x" * _MAX_LABEL
                    for _ in range(rnd.randint(1, 200))
                )
                query += b"\x00" + struct.pack(">HH", self.mod.TYPE_ANY, 1)
            elif shape == 3:  # the same real question, claimed many times over
                count = rnd.randint(1, 200)
                query = header(count) + (
                    rnd.choice(names) + struct.pack(">HH", self.mod.TYPE_ANY, 1)
                ) * min(count, 60)
            else:  # real and bogus names mixed, every type we answer and some we do not
                query = header(rnd.randint(0, 0xFFFF), rnd.choice([0, 0x8000, 0x0100]))
                for _ in range(rnd.randint(1, 8)):
                    query += rnd.choice(names + list(BOGUS_NAMES)) + struct.pack(
                        ">HH", rnd.choice(QTYPES), rnd.choice([1, 0x8001])
                    )
            yield f"shape {shape} case {index}", query[:_MAX_DATAGRAM]

    def _assert_well_formed(self, reply, table):
        """A reply is a response header whose counts match the records after it.

        arcount is not zero and is not asserted to be: a _miot-central answer
        carries the SRV/TXT/A a resolver would otherwise ask for next, so the
        additional section is part of a well-formed reply here rather than a
        defect in one. What is asserted is that the two sections together are
        records this table holds, each once, and that the whole reply is
        therefore no larger than announcing the table.
        """
        self.assertGreaterEqual(len(reply), 12)
        _id, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", reply[:12])
        self.assertEqual(flags, 0x8400, "not an authoritative response")
        self.assertEqual((qd, ns), (0, 0))
        self.assertGreaterEqual(an, 1, "a reply with no answers should not be sent")
        self.assertLessEqual(an + ar, len(table),
                             "more records than this table holds")
        # Every record has to be one of ours, concatenated and nothing else.
        self.assertEqual(len(self._split(reply[12:], table)), an + ar)
        self.assertLessEqual(len(reply), len(self.mod.announcement(table)),
                             "a reply larger than the whole record table")

    @staticmethod
    def _split(body, table):
        """The table records `body` is made of, or an assertion failure."""
        found = []
        while body:
            for rec in table.values():
                if body.startswith(rec):
                    found.append(rec)
                    body = body[len(rec):]
                    break
            else:
                raise AssertionError(f"reply holds bytes no record does: {body[:40]!r}")
        return found

    def test_no_generated_query_raises_out_of_the_receive_loop(self):
        table = self._table()
        names = [self.mod.encode_name(name) for (name, _type) in table]
        answered = 0
        for label, query in self._queries(names):
            try:
                reply = self.mod.reply_for(query, table)
            except Exception as exc:  # noqa: BLE001 - that is the whole assertion
                self.fail(f"{label} raised {type(exc).__name__}: {exc}\n{query[:80]!r}")
            if reply:
                answered += 1
                self._assert_well_formed(reply, table)
        # Non-vacuity: a fuzz where nothing matched would pass on the early return.
        self.assertGreater(answered, FUZZ_CASES // 20, "the queries never matched")

    def test_no_generated_query_amplifies_past_its_own_record_table(self):
        table = self._table()
        names = [self.mod.encode_name(name) for (name, _type) in table]
        # The bound the class docstring states, checked rather than trusted:
        # every record at most once, so announcing the whole table is the most
        # a spoofed source can get back however it spells the question.
        cap = len(self.mod.announcement(table))
        worst, worst_case = 0.0, ""
        for label, query in self._queries(names):
            reply = self.mod.reply_for(query, table)
            if not reply or not query:
                continue
            self.assertLessEqual(
                len(reply), cap,
                f"{label}: {len(reply)}B back exceeds the {cap}B record table",
            )
            ratio = len(reply) / len(query)
            if ratio > worst:
                worst, worst_case = ratio, f"{label}: {len(query)}B -> {len(reply)}B"
        self.assertGreater(worst, 0.0, "nothing was answered; nothing was measured")
        self.assertLessEqual(
            worst, FUZZ_MAX_AMPLIFICATION,
            f"a spoofed source would get {worst:.1f}x back ({worst_case})",
        )


if __name__ == "__main__":
    unittest.main()
