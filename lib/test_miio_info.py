import json
import os
import socket
import tempfile
import unittest
from pathlib import Path
from typing import Dict, Optional
from unittest.mock import patch

import hubconf
import miio_info
from hubconf import get
from miio_info import advertise_ip, firmware_ver, info_result

_ADVERTISE_ENV = ("MIIO_ADVERTISE_IP", "MDNS_IP")
_HUB_LOCAL_HOST = "192.168.1.206"
_ORBSTACK_VM_IP = "192.168.139.2"

# Values a hand-edited hub.yaml / compose file could realistically hold, plus
# the shapes an attacker would try. None of them may reach inet_aton().
_BAD_IPS = (
    "",
    "   ",
    "not-an-ip",
    "0.0.0.0",
    "255.255.255.255",
    "224.0.0.251",
    _ORBSTACK_VM_IP,
    "192.168.1.202",
    "0.1.2.3",
    "192.168.1",
    "192.168.1.206.7",
    "192.168.1.256",
    "192.168.1.-1",
    "192.168.1.2 6",
    "192.168.1.206\n192.168.1.207",
    "192.168.1.206;rm -rf /",
    "192.168.1.206/24",
    "192.168.1.206:80",
    "::1",
    "localhost",
    "192.168.1.0206",
    "１９２.168.1.206",  # non-ASCII digits int() would still parse
    "9" * 400,
)


def _restore_env(saved: Dict[str, Optional[str]]) -> None:
    for key, val in saved.items():
        if val is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = val


class MiioInfoTests(unittest.TestCase):
    def _clear_advertise_env(self) -> None:
        saved = {k: os.environ.pop(k, None) for k in _ADVERTISE_ENV}
        self.addCleanup(_restore_env, saved)

    def test_firmware_ver_default(self):
        prev = os.environ.pop("MIIO_FW_VER", None)
        try:
            self.assertEqual(firmware_ver(), "1.1.96")
        finally:
            if prev is not None:
                os.environ["MIIO_FW_VER"] = prev

    def test_advertise_ip_env_wins(self):
        saved = {k: os.environ.pop(k, None) for k in _ADVERTISE_ENV}
        try:
            os.environ["MIIO_ADVERTISE_IP"] = "10.9.8.7"
            self.assertEqual(advertise_ip(), "10.9.8.7")
            os.environ.pop("MIIO_ADVERTISE_IP", None)
            os.environ["MDNS_IP"] = "10.9.8.8"
            self.assertEqual(advertise_ip(), "10.9.8.8")
        finally:
            _restore_env(saved)

    def test_info_result_empty_ip_uses_advertise(self):
        saved = {k: os.environ.pop(k, None) for k in _ADVERTISE_ENV}
        info = {
            "did": "1990000423",
            "model": "xiaomi.router.rd08",
            "mac": "02:00:00:00:04:23",
            "token": "aabbccddeeff00112233445566778899",
        }
        try:
            os.environ["MIIO_ADVERTISE_IP"] = "192.168.1.206"
            reply = info_result(info, "1.1.96", "", "192.168.1.202")
            self.assertEqual(reply["result"]["netif"]["localIp"], "192.168.1.206")
            reply0 = info_result(info, "1.1.96", "0.0.0.0", "192.168.1.202")
            self.assertEqual(reply0["result"]["netif"]["localIp"], "192.168.1.206")
        finally:
            _restore_env(saved)

    def test_advertise_ip_from_hub_local_host(self):
        saved = {k: os.environ.pop(k, None) for k in _ADVERTISE_ENV}
        try:
            self.assertEqual(advertise_ip(), "192.168.1.206")
            self.assertEqual(advertise_ip(), get("local.host"))
            self.assertEqual(advertise_ip(), get("local.mac_host"))
        finally:
            _restore_env(saved)

    def test_info_result_shape(self):
        info = {
            "did": "1990000423",
            "model": "xiaomi.router.rd08",
            "mac": "02:00:00:00:04:23",
            "token": "aabbccddeeff00112233445566778899",
        }
        reply = info_result(info, "1.1.96", "192.168.1.206", "192.168.1.202")
        result = reply["result"]
        dumped = json.dumps(reply)
        self.assertEqual(result["fw_ver"], "1.1.96")
        self.assertEqual(result["netif"]["localIp"], "192.168.1.206")
        self.assertNotEqual(result["netif"]["localIp"], "0.0.0.0")
        self.assertEqual(result["model"], "xiaomi.router.rd08")
        self.assertNotIn("aabbccddeeff00112233445566778899", dumped)
        self.assertEqual(result.get("token") or "", "")


class AdvertiseIpParsingTests(unittest.TestCase):
    """advertise_ip() feeds socket.inet_aton(); it must never return garbage."""

    def setUp(self):
        saved = {k: os.environ.pop(k, None) for k in _ADVERTISE_ENV}
        self.addCleanup(_restore_env, saved)

    def test_malformed_env_falls_through_to_hub_local_host(self):
        for bad in _BAD_IPS:
            with self.subTest(bad=bad):
                os.environ["MIIO_ADVERTISE_IP"] = bad
                self.assertEqual(advertise_ip(), _HUB_LOCAL_HOST)

    def test_malformed_first_env_falls_through_to_second(self):
        os.environ["MIIO_ADVERTISE_IP"] = "not-an-ip"
        os.environ["MDNS_IP"] = "10.9.8.8"
        self.assertEqual(advertise_ip(), "10.9.8.8")

    def test_leading_zero_octets_are_canonicalized(self):
        # inet_aton() would read "010" as octal 8; the advertised address must
        # be the same one an operator typed, not a second, different host.
        os.environ["MIIO_ADVERTISE_IP"] = "192.168.001.206"
        self.assertEqual(advertise_ip(), "192.168.1.206")
        os.environ["MIIO_ADVERTISE_IP"] = "010.001.002.003"
        self.assertEqual(advertise_ip(), "10.1.2.3")

    def test_surrounding_whitespace_tolerated(self):
        os.environ["MIIO_ADVERTISE_IP"] = "  10.9.8.7\t"
        self.assertEqual(advertise_ip(), "10.9.8.7")

    def test_loopback_is_advertisable(self):
        os.environ["MIIO_ADVERTISE_IP"] = "127.0.0.1"
        self.assertEqual(advertise_ip(), "127.0.0.1")

    def test_orbstack_vm_ip_is_skipped_like_unspecified(self):
        """192.168.139.2 is the OrbStack VM; hub.yaml local.host is the Mac LAN.

        Env set to the VM address is skipped, not published. The Mac LAN host
        remains advertisable. Do not refuse 192.168.1.206.
        """
        self.assertEqual(miio_info._advertisable(_ORBSTACK_VM_IP), "")
        self.assertEqual(miio_info._advertisable(_HUB_LOCAL_HOST), _HUB_LOCAL_HOST)
        os.environ["MIIO_ADVERTISE_IP"] = _ORBSTACK_VM_IP
        self.assertEqual(advertise_ip(), _HUB_LOCAL_HOST)
        self.assertNotEqual(advertise_ip(), _ORBSTACK_VM_IP)
        os.environ["MIIO_ADVERTISE_IP"] = _HUB_LOCAL_HOST
        self.assertEqual(advertise_ip(), _HUB_LOCAL_HOST)
        os.environ.pop("MIIO_ADVERTISE_IP", None)
        with patch.object(miio_info, "get", return_value=_ORBSTACK_VM_IP):
            with patch.object(miio_info, "_probe_ip", return_value=_ORBSTACK_VM_IP):
                self.assertEqual(advertise_ip(), miio_info.DEFAULT_ADVERTISE_IP)
                self.assertNotEqual(advertise_ip(), _ORBSTACK_VM_IP)
        reply = info_result({}, "1.1.96", _ORBSTACK_VM_IP, "192.168.1.202")
        self.assertEqual(reply["result"]["netif"]["localIp"], _HUB_LOCAL_HOST)
        reply_ok = info_result({}, "1.1.96", _HUB_LOCAL_HOST, "192.168.1.202")
        self.assertEqual(reply_ok["result"]["netif"]["localIp"], _HUB_LOCAL_HOST)

    def test_production_cap_ip_is_not_advertisable(self):
        """192.168.1.202 is the live CAP. Publishing it as this DID's localIp
        is competing 中枢. Env/hub.yaml set to 202 must fall through to 206.
        """
        cap = "192.168.1.202"
        self.assertEqual(miio_info._advertisable(cap), "")
        self.assertEqual(miio_info._advertisable("192.168.001.202"), "")
        os.environ["MIIO_ADVERTISE_IP"] = cap
        self.assertEqual(advertise_ip(), _HUB_LOCAL_HOST)
        self.assertNotEqual(advertise_ip(), cap)
        os.environ.pop("MIIO_ADVERTISE_IP", None)
        with patch.object(miio_info, "get", return_value=cap):
            self.assertEqual(advertise_ip(), miio_info.DEFAULT_ADVERTISE_IP)
            self.assertNotEqual(advertise_ip(), cap)
        reply = info_result({}, "1.1.96", cap, cap)
        self.assertEqual(reply["result"]["netif"]["localIp"], _HUB_LOCAL_HOST)
        self.assertNotEqual(reply["result"]["netif"]["localIp"], cap)

    def test_advertise_ip_never_orbstack_when_hub_missing(self):
        """Publishable LAN IP is isolated from lan_wanted: missing hub.yaml
        still must not publish 192.168.139.2 when local.host is 192.168.1.206.
        """
        orig = hubconf.HUB
        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)
        tmp = Path(tmpdir.name) / "hub.yaml"
        hubconf.HUB = tmp
        hubconf.invalidate_cache()
        self.addCleanup(lambda: (setattr(hubconf, "HUB", orig), hubconf.invalidate_cache()))
        os.environ["MIIO_ADVERTISE_IP"] = _ORBSTACK_VM_IP
        os.environ["MDNS_IP"] = _ORBSTACK_VM_IP
        self.assertNotEqual(advertise_ip(), _ORBSTACK_VM_IP)
        self.assertEqual(advertise_ip(), miio_info.DEFAULT_ADVERTISE_IP)
        os.environ.pop("MIIO_ADVERTISE_IP", None)
        os.environ.pop("MDNS_IP", None)
        with patch.object(miio_info, "get", return_value=_HUB_LOCAL_HOST):
            self.assertEqual(advertise_ip(), _HUB_LOCAL_HOST)
            self.assertNotEqual(advertise_ip(), _ORBSTACK_VM_IP)

    def test_unicast_range_boundaries(self):
        # 0.x is the unspecified block and 224.x up is multicast/reserved;
        # everything between is an address a client could dial.
        for good in ("1.0.0.1", "223.255.255.254", "10.0.0.1", "172.16.0.1"):
            with self.subTest(good=good):
                os.environ["MIIO_ADVERTISE_IP"] = good
                self.assertEqual(advertise_ip(), good)
        for bad in ("0.255.255.255", "224.0.0.1", "239.255.255.250", "240.0.0.1"):
            with self.subTest(bad=bad):
                os.environ["MIIO_ADVERTISE_IP"] = bad
                self.assertEqual(advertise_ip(), _HUB_LOCAL_HOST)

    def test_result_is_always_inet_aton_able(self):
        for bad in _BAD_IPS:
            with self.subTest(bad=bad):
                os.environ["MIIO_ADVERTISE_IP"] = bad
                os.environ["MDNS_IP"] = bad
                ip = advertise_ip()
                self.assertEqual(socket.inet_ntoa(socket.inet_aton(ip)), ip)

    def test_unusable_hub_local_host_falls_back_to_default_not_probe(self):
        with patch.object(miio_info, "get", return_value="0.0.0.0"):
            with patch.object(miio_info, "_probe_ip", return_value="10.4.5.6"):
                self.assertEqual(advertise_ip(), miio_info.DEFAULT_ADVERTISE_IP)
            with patch.object(miio_info, "_probe_ip", return_value=""):
                self.assertEqual(advertise_ip(), miio_info.DEFAULT_ADVERTISE_IP)

    def test_probe_ip_failure_is_not_fatal(self):
        with patch.object(miio_info, "get", return_value=""):
            with patch.object(miio_info.socket, "socket", side_effect=OSError("no net")):
                self.assertEqual(advertise_ip(), miio_info.DEFAULT_ADVERTISE_IP)

    def test_a_usable_source_never_opens_the_probe_socket(self):
        """The probe is a socket, and this runs per miio hello.

        It used to be the second element of a tuple literal
        (`for candidate in (get("local.host"), _probe_ip())`), so it was
        evaluated on every call even when the env or hub.yaml had already
        given a usable address.
        """
        probes = []

        def counting():
            probes.append(1)
            return "10.4.5.6"

        with patch.object(miio_info, "_probe_ip", counting):
            os.environ["MIIO_ADVERTISE_IP"] = "10.9.8.7"
            self.assertEqual(advertise_ip(), "10.9.8.7")
            os.environ.pop("MIIO_ADVERTISE_IP", None)
            # hub.yaml local.host answers, so the probe is still not needed.
            self.assertEqual(advertise_ip(), _HUB_LOCAL_HOST)
            self.assertEqual(probes, [])
            # An unusable local.host still must not probe: the kernel
            # source address is not an App-visible LAN IP.
            with patch.object(miio_info, "get", return_value="0.0.0.0"):
                self.assertEqual(advertise_ip(), miio_info.DEFAULT_ADVERTISE_IP)
            self.assertEqual(probes, [])

    def test_probe_ip_offline_returns_dotted_quad_or_empty(self):
        # Connecting a UDP socket sends nothing, so this stays offline-safe.
        ip = miio_info._probe_ip()
        self.assertTrue(ip == "" or miio_info._ipv4(ip) == ip, ip)


class FirmwareVerTests(unittest.TestCase):
    def setUp(self):
        prev = os.environ.pop("MIIO_FW_VER", None)
        self.addCleanup(_restore_env, {"MIIO_FW_VER": prev})

    def test_env_value_wins(self):
        os.environ["MIIO_FW_VER"] = "1.2.3"
        self.assertEqual(firmware_ver(), "1.2.3")

    def test_whitespace_is_trimmed(self):
        os.environ["MIIO_FW_VER"] = "  3.0.24  "
        self.assertEqual(firmware_ver(), "3.0.24")

    def test_malformed_env_falls_back_to_default(self):
        # fw_ver lands in a mDNS TXT string and in the miIO.info JSON; a
        # newline or a quote there corrupts the record for every client.
        # os.environ cannot hold a NUL byte, so that shape is exercised
        # against the fw_ver argument instead (see InfoResultMalformedInput).
        bad = (
            "",
            "   ",
            "1.1.96\nversion=evil",
            "1.1.96\r\n",
            'v"1"',
            "1.1.96 beta",
            "-leading-dash",
            "1.1.96;id",
            "版本一",
            "9" * 64,
        )
        for value in bad:
            with self.subTest(value=value):
                os.environ["MIIO_FW_VER"] = value
                self.assertEqual(firmware_ver(), miio_info.DEFAULT_FW_VER)

    def test_the_pattern_is_checked_as_the_whole_value(self):
        # Python's `$` also matches just before a newline that ends the
        # string, so `_FW_VER_RE.match("1.1.96\n")` was true — of a charset
        # written to exclude whitespace entirely. Both callers strip first, so
        # nothing shipped broken here, but the pattern must not be the thing
        # that lets one through: this is the same spelling mistake that did
        # ship in lib/identity_store.py's uci writer.
        for value in ("1.1.96\n", "1.1.96\n\n", "\n1.1.96", "1.1.96 \n"):
            with self.subTest(value=value):
                self.assertIsNone(miio_info._FW_VER_RE.fullmatch(value))
        self.assertIsNotNone(miio_info._FW_VER_RE.fullmatch("1.1.96"))

    def test_a_trailing_newline_never_reaches_the_reply(self):
        for value in ("1.1.96\n", "  1.1.96\n"):
            with self.subTest(value=value):
                result = miio_info.info_result({}, value, "192.168.1.9",
                                               "192.168.1.1")["result"]
                self.assertEqual(result["fw_ver"], "1.1.96")
                self.assertNotIn("\n", result["fw_ver"])


class InfoResultMalformedInputTests(unittest.TestCase):
    def setUp(self):
        saved = {k: os.environ.pop(k, None) for k in _ADVERTISE_ENV}
        self.addCleanup(_restore_env, saved)
        os.environ["MIIO_ADVERTISE_IP"] = "192.168.1.206"

    def test_non_dict_info_does_not_crash(self):
        for info in (None, [], "did", 7, object()):
            with self.subTest(info=info):
                result = info_result(info, "1.1.96", "192.168.1.206", "192.168.1.202")["result"]
                self.assertEqual(result["did"], "")
                self.assertEqual(result["mac"], "")
                self.assertEqual(result["model"], "xiaomi.router.rd08")

    def test_non_scalar_fields_become_empty(self):
        info = {"did": {"a": 1}, "mac": ["x"], "model": None}
        result = info_result(info, "1.1.96", "192.168.1.206", "192.168.1.202")["result"]
        self.assertEqual(result["did"], "")
        self.assertEqual(result["mac"], "")
        self.assertEqual(result["model"], "xiaomi.router.rd08")
        json.dumps(result)

    def test_control_characters_are_stripped(self):
        info = {
            "did": "1990\n000423",
            "mac": "02:00\r:00:00:04:23",
            "model": "xiaomi.router\x00.rd08",
        }
        result = info_result(info, "1.1.96", "192.168.1.206", "192.168.1.202")["result"]
        self.assertEqual(result["did"], "1990000423")
        self.assertEqual(result["mac"], "02:00:00:00:04:23")
        self.assertEqual(result["model"], "xiaomi.router.rd08")
        for value in (result["did"], result["mac"], result["model"]):
            self.assertNotRegex(value, r"[\x00-\x1f\x7f]")

    def test_no_field_can_hold_a_character_that_ends_a_line(self):
        # \x00-\x1f\x7f was not the whole set: python ends a line at \x85,
        # \u2028 and \u2029 too, and these fields are formatted into log lines
        # as well as into the reply, so a hand-edited dinfo.json could forge
        # one. The rest of C1 goes with them.
        for sep in ("\x85", "\u2028", "\u2029", "\x80", "\x9f"):
            with self.subTest(sep=repr(sep)):
                info = {
                    "did": f"1990000423{sep}forged",
                    "mac": f"02:00:00:00:04:23{sep}forged",
                    "model": f"xiaomi.router.rd08{sep}forged",
                }
                result = info_result(
                    info, "1.1.96", "192.168.1.206", "192.168.1.202"
                )["result"]
                for key in ("did", "mac", "model"):
                    value = result[key]
                    self.assertNotIn(sep, value)
                    self.assertEqual(len(value.splitlines()), 1, repr(value))
                    self.assertNotRegex(value, r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

    def test_ordinary_field_text_still_survives(self):
        # The widened class must not eat legitimate values.
        info = {"did": "1990000423", "mac": "02:00:00:00:04:23", "model": "小米路由"}
        result = info_result(info, "1.1.96", "192.168.1.206", "192.168.1.202")["result"]
        self.assertEqual(result["did"], "1990000423")
        self.assertEqual(result["mac"], "02:00:00:00:04:23")
        self.assertEqual(result["model"], "小米路由")

    def test_a_field_of_line_breaks_only_becomes_empty(self):
        # _field() strips after substituting, so a value that is nothing but
        # separators must not leave whitespace standing in the reply.
        info = {"did": "\x85\u2028\u2029", "mac": "\u2029", "model": "\x85"}
        result = info_result(info, "1.1.96", "192.168.1.206", "192.168.1.202")["result"]
        self.assertEqual(result["did"], "")
        self.assertEqual(result["mac"], "")
        self.assertEqual(result["model"], "xiaomi.router.rd08")

    def test_overlong_fields_are_bounded(self):
        info = {"did": "9" * 4096, "mac": "a" * 4096, "model": "m" * 4096}
        result = info_result(info, "1.1.96", "192.168.1.206", "192.168.1.202")["result"]
        for key in ("did", "mac", "model"):
            self.assertLessEqual(len(result[key]), miio_info._MAX_FIELD)

    def test_integer_did_is_stringified(self):
        result = info_result(
            {"did": 1990000423}, "1.1.96", "192.168.1.206", "192.168.1.202"
        )["result"]
        self.assertEqual(result["did"], "1990000423")

    def test_bool_did_is_not_stringified(self):
        result = info_result({"did": True}, "1.1.96", "192.168.1.206", "192.168.1.202")["result"]
        self.assertEqual(result["did"], "")

    def test_malformed_gw_falls_back_to_default(self):
        bad_gws = (
            "",
            "  ",
            "gateway",
            "192.168.1",
            "192.168.1.256",
            None,
            42,
            "10.0.0.1\n192.168.1.1",
            "10.0.0.1\x00",
        )
        for bad in bad_gws:
            with self.subTest(bad=bad):
                result = info_result({}, "1.1.96", "192.168.1.206", bad)["result"]
                self.assertEqual(result["netif"]["gw"], miio_info.DEFAULT_GW)

    def test_surrounding_whitespace_in_gw_is_trimmed(self):
        result = info_result({}, "1.1.96", "192.168.1.206", " 10.0.0.1\n")["result"]
        self.assertEqual(result["netif"]["gw"], "10.0.0.1")

    def test_gw_zero_is_kept_as_no_default_route(self):
        result = info_result({}, "1.1.96", "192.168.1.206", "0.0.0.0")["result"]
        self.assertEqual(result["netif"]["gw"], "0.0.0.0")

    def test_malformed_local_ip_uses_advertise_ip(self):
        for bad in _BAD_IPS + (None, 42, ["192.168.1.206"]):
            with self.subTest(bad=bad):
                result = info_result({}, "1.1.96", bad, "192.168.1.202")["result"]
                self.assertEqual(result["netif"]["localIp"], "192.168.1.206")

    def test_malformed_fw_ver_falls_back_to_default(self):
        for bad in ("", "  ", "1.1.96\nx", "1.1.96\x00", None, 1.196, ["1.1.96"], "9" * 64):
            with self.subTest(bad=bad):
                result = info_result({}, bad, "192.168.1.206", "192.168.1.202")["result"]
                self.assertEqual(result["fw_ver"], miio_info.DEFAULT_FW_VER)

    def test_netif_is_always_json_serializable_dotted_quads(self):
        netif = info_result(
            {"did": "1990000423"}, "junk ver", "junk ip", "junk gw"
        )["result"]["netif"]
        json.dumps(netif)
        for key in ("localIp", "mask", "gw"):
            self.assertEqual(
                socket.inet_ntoa(socket.inet_aton(netif[key])), netif[key], key
            )


class InfoResultEnvelopeTests(unittest.TestCase):
    """The parts of the reply miio_lan fills in or relies on afterwards."""

    def setUp(self):
        saved = {k: os.environ.pop(k, None) for k in _ADVERTISE_ENV}
        self.addCleanup(_restore_env, saved)
        os.environ["MIIO_ADVERTISE_IP"] = "192.168.1.206"

    def test_message_id_defaults_to_one_and_is_echoed(self):
        self.assertEqual(info_result({}, "1.1.96", "192.168.1.206", "192.168.1.202")["id"], 1)
        for mid in (0, 7, 4294967295, "42", -1, 1.5):
            with self.subTest(mid=mid):
                reply = info_result({}, "1.1.96", "192.168.1.206", "192.168.1.202", mid)
                self.assertEqual(reply["id"], mid)

    def test_a_message_id_json_cannot_write_back_falls_back_to_one(self):
        # json.loads accepts Infinity/-Infinity/NaN as extensions, and
        # lan/miio_lan.py takes this argument straight off the request with
        # `req.get("id", 1)`. Echoed, json.dumps wrote the same token back out
        # and the body the responder encrypted was not JSON at all, so the App
        # could read none of the reply. A container hides the same token a
        # level down and is not a correlation id either.
        for mid in (float("inf"), float("-inf"), float("nan"),
                    {"a": 1}, [1, 2], (), None, object()):
            with self.subTest(mid=mid):
                reply = info_result({}, "1.1.96", "192.168.1.206", "192.168.1.202", mid)
                self.assertEqual(reply["id"], 1)

    def test_a_long_string_id_falls_back_to_one_instead_of_being_echoed(self):
        # The id is the only reply field whose size the sender chooses, and the
        # reply goes to a UDP source address that costs nothing to forge. Every
        # other field here is bounded; this one was bounded only by the 4096
        # bytes lan/miio_lan.py reads.
        limit = miio_info.MAX_ID_CHARS
        for mid in ("a" * limit, "\U0001f600" * limit):
            with self.subTest(kept=len(mid)):
                reply = info_result({}, "1.1.96", "192.168.1.206",
                                    "192.168.1.202", mid)
                self.assertEqual(reply["id"], mid)
        for mid in ("a" * (limit + 1), "\U0001f600" * (limit + 1),
                    "x" * 4055):
            with self.subTest(refused=len(mid)):
                reply = info_result({}, "1.1.96", "192.168.1.206",
                                    "192.168.1.202", mid)
                self.assertEqual(reply["id"], 1)

    def test_the_reply_cannot_amplify_the_datagram_that_asked_for_it(self):
        """The bound stated as the property it exists for.

        json.dumps re-encodes a non-ascii character as `\\uXXXX` and an astral
        one as a 12-byte surrogate pair, so the id was where a request bought a
        reply several times its own size. lan/miio_lan.py reads at most
        MAX_REQUEST_BYTES per datagram and answers to whatever source address
        the datagram claimed, so this ratio is the whole of the reflection.
        """
        request_cap = 4096  # lan/miio_lan.py recvfrom()
        # The largest id that fits, in the three encodings that differ: an
        # ascii character costs 1 request byte, a BMP one 3, an astral one 4,
        # and json.dumps writes them back as 1, 6 and 12.
        for name, ch, cost in (("ascii", "a", 1),
                               ("bmp", "\ufffd", 3),
                               ("astral", "\U0001f600", 4)):
            with self.subTest(encoding=name):
                mid = ch * ((request_cap - len('{"id":""}')) // cost)
                reply = info_result({"did": "1990000423", "model": "m",
                                     "mac": "aa:bb:cc:dd:ee:01"},
                                    "1.1.96", "192.168.1.206",
                                    "192.168.1.202", mid)
                size = len(json.dumps(reply, separators=(",", ":")).encode())
                self.assertLess(
                    size, request_cap,
                    f"a {request_cap}-byte datagram bought a {size}-byte reply",
                )

    def test_every_reply_is_standard_json_whatever_the_request_id_was(self):
        # The invariant stated directly, against the encoder lan/miio_lan.py
        # actually uses. parse_constant fires only for the three non-JSON
        # tokens, so it is exactly the check a strict client-side parser makes.
        def refuse(token):
            raise AssertionError(f"reply is not standard JSON: {token}")

        for mid in (1, "42", 0, -7, 1.5, float("inf"), float("nan"),
                    [float("inf")], {"x": float("nan")}, None, True):
            with self.subTest(mid=mid):
                reply = info_result({"did": "1", "mac": "aa:bb:cc:dd:ee:01"},
                                    "1.1.96", "192.168.1.206", "192.168.1.202", mid)
                text = json.dumps(reply, separators=(",", ":"))
                json.loads(text, parse_constant=refuse)
                text.encode("utf-8")

    def test_life_starts_at_zero_for_the_caller_to_stamp(self):
        # miio_lan overwrites result.life with its own stamp; the payload here
        # must not invent a clock of its own.
        self.assertEqual(
            info_result({}, "1.1.96", "192.168.1.206", "192.168.1.202")["result"]["life"], 0
        )

    def test_hw_ver_and_mask_are_fixed(self):
        result = info_result({}, "1.1.96", "192.168.1.206", "192.168.1.202")["result"]
        self.assertEqual(result["hw_ver"], "Linux")
        self.assertEqual(result["netif"]["mask"], "255.255.255.0")

    def test_top_level_keys_are_only_id_and_result(self):
        reply = info_result({}, "1.1.96", "192.168.1.206", "192.168.1.202")
        self.assertEqual(set(reply), {"id", "result"})
        self.assertEqual(set(reply["result"]["netif"]), {"localIp", "mask", "gw"})

    def test_float_did_is_not_stringified(self):
        # A float did would serialize as "1990000423.0"; treat it as absent.
        result = info_result({"did": 1990000423.0}, "1.1.96", "192.168.1.206", "1.2.3.4")["result"]
        self.assertEqual(result["did"], "")

    def test_negative_int_field_still_renders(self):
        result = info_result({"did": -1}, "1.1.96", "192.168.1.206", "1.2.3.4")["result"]
        self.assertEqual(result["did"], "-1")

    def test_blank_model_falls_back_but_blank_did_and_mac_do_not(self):
        result = info_result(
            {"did": "   ", "mac": "", "model": "  "}, "1.1.96", "192.168.1.206", "1.2.3.4"
        )["result"]
        self.assertEqual(result["did"], "")
        self.assertEqual(result["mac"], "")
        self.assertEqual(result["model"], "xiaomi.router.rd08")


def _hub_host(configured=None, *, absent=False):
    """hubconf.get patched the way hubconf.get really answers.

    The caller default comes back only for an *absent* key; a key that is
    present with no value is the empty string. That distinction is the whole
    of production_gateway(), so `return_value=` could not stand in for it —
    the same helper, for the same reason, as lib/test_miio_discover.py _hub().
    """

    def fake(dotted, default=""):
        if dotted != "production.host":
            return default
        return default if absent else configured

    # miio_info binds `get` at import, so the patch goes on the module that
    # reads it, not on hubconf.
    return patch.object(miio_info, "get", side_effect=fake)


class ProductionGatewayTests(unittest.TestCase):
    """netif.gw comes from hub.yaml; a key that names no gateway names none."""

    def _gw(self, configured=None, **kwargs):
        with _hub_host(configured, **kwargs):
            return miio_info.production_gateway()

    def test_a_configured_address_is_reported(self):
        self.assertEqual(self._gw("192.168.9.9"), "192.168.9.9")
        self.assertEqual(self._gw(" 10.0.0.1 "), "10.0.0.1")

    def test_an_absent_key_is_the_documented_default(self):
        # A hub.yaml with no production section is a broken install, not a
        # declaration that this LAN has no gateway.
        self.assertEqual(self._gw(absent=True), miio_info.DEFAULT_GW)

    def test_a_blank_key_is_no_gateway_not_the_documented_default(self):
        """The reproduction: `production.host:` with no value is not the CAP.

        It used to be spelled `get("production.host") or "192.168.1.202"` in
        lan/miio_lan.py — no default passed to get() and one applied after —
        so a key that named no gateway read like a hub.yaml that never
        mentioned one, and the App-visible reply carried the live CAP.
        """
        for configured in ("", "   ", "\n", None):
            with self.subTest(configured=configured):
                gw = self._gw(configured)
                self.assertEqual(gw, miio_info.NO_GATEWAY)
                self.assertNotEqual(gw, miio_info.DEFAULT_GW)

    def test_a_value_that_is_not_a_dotted_quad_is_no_gateway(self):
        # netif.gw is an IPv4 field. A hostname is a legal probe target for
        # the other readers of this key and has no rendering here, and
        # answering with the CAP because hub.yaml named something else is an
        # address nobody wrote.
        for configured in ("xiaoqiang.local", "192.168.1", "192.168.1.256",
                           "http://192.168.1.202/", "192.168.1.202:80",
                           "192.168.1.202 evil", "\u3002192.168.1.202",
                           "１９２.168.1.202", 42):
            with self.subTest(configured=configured):
                self.assertEqual(self._gw(configured), miio_info.NO_GATEWAY)

    def test_leading_zeros_are_normalized_not_refused(self):
        # Same grammar info_result() applies to any other gw: _ipv4() folds
        # "010" to 10 so inet_aton() cannot read it as octal 8 instead.
        self.assertEqual(self._gw("192.168.010.202"), "192.168.10.202")

    def test_the_reply_carries_what_this_function_answers(self):
        # info_result() folds a malformed gw onto DEFAULT_GW, so the guard has
        # to be upstream of it: it must never be handed one to fold.
        with _hub_host(""):
            netif = info_result({}, "1.1.96", "192.168.1.206",
                                miio_info.production_gateway())["result"]["netif"]
        self.assertEqual(netif["gw"], "0.0.0.0")
        self.assertEqual(socket.inet_ntoa(socket.inet_aton(netif["gw"])), netif["gw"])


class InfoResultSecretTests(unittest.TestCase):
    """The miIO.info body is sent to any LAN client; it carries no secret."""

    def setUp(self):
        saved = {k: os.environ.pop(k, None) for k in _ADVERTISE_ENV}
        self.addCleanup(_restore_env, saved)
        os.environ["MIIO_ADVERTISE_IP"] = "192.168.1.206"

    def test_store_secrets_never_reach_the_reply(self):
        secrets = {
            "token": "aabbccddeeff00112233445566778899",
            "miot_key": "0123456789abcdef",
            "bind_key": "bindbindbindbind",
            "partner_id": "partner-secret",
            "country": "cn",
        }
        info = {"did": "1990000423", "model": "xiaomi.router.rd08", **secrets}
        dumped = json.dumps(info_result(info, "1.1.96", "192.168.1.206", "192.168.1.202"))
        for key, val in secrets.items():
            self.assertNotIn(val, dumped, key)
        self.assertNotIn("miot_key", dumped)
        self.assertNotIn("bind_key", dumped)

    def test_result_keys_are_a_fixed_allowlist(self):
        info = {"did": "1990000423", "surprise": "leak-me", "has_key": True}
        result = info_result(info, "1.1.96", "192.168.1.206", "192.168.1.202")["result"]
        self.assertEqual(
            set(result),
            {"did", "model", "mac", "token", "fw_ver", "hw_ver", "life", "netif"},
        )
        self.assertNotIn("leak-me", json.dumps(result))

    def test_token_field_stays_empty_even_when_store_has_one(self):
        info = {"did": "1990000423", "token": "aabbccddeeff00112233445566778899"}
        self.assertEqual(
            info_result(info, "1.1.96", "192.168.1.206", "192.168.1.202")["result"]["token"], ""
        )


if __name__ == "__main__":
    unittest.main()
