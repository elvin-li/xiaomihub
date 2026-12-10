import errno
import fcntl
import json
import math
import multiprocessing
import os
import re
import socket
import stat
import tempfile
import time
import unittest
from pathlib import Path
from threading import Thread
from unittest import mock

import identity_store
from identity_store import (
    LOCK_FILE,
    MAX_JSON_DEPTH,
    MAX_PUBLIC,
    MAX_SECRET,
    MAX_STORE_BYTES,
    IdentityStore,
    production_did,
    production_host,
    production_hostname,
    production_mac,
    read_json,
    write_json,
    write_private,
)


class TokenHandshakeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = IdentityStore(Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def test_first_ntoken_is_written(self):
        reply = self.store.res_ot_config("first-token")
        self.assertEqual(reply["method"], "_internal.res_ot_config")
        self.assertEqual(reply["params"]["token"], "first-token")
        self.assertTrue(self.store.uci_path.is_file())
        text = self.store.uci_path.read_text()
        self.assertIn("option token 'first-token'", text)

    def test_second_ntoken_kept_until_update(self):
        self.store.res_ot_config("keep-me")
        again = self.store.res_ot_config("ignore-me")
        self.assertEqual(again["params"]["token"], "keep-me")
        updated = self.store.token_updated("new-token")
        self.assertEqual(updated["method"], "_internal.token_updated")
        self.assertEqual(updated["params"], "new-token")
        self.assertEqual(self.store.res_ot_config("x")["params"]["token"], "new-token")

    def test_res_ot_config_uid_is_json_int_when_partner_id_is_digits(self):
        self.store.save_public({"partner_id": "42424242"})
        params = self.store.res_ot_config()["params"]
        self.assertEqual(params["uid"], 42424242)
        self.assertIs(type(params["uid"]), int)
        self.assertEqual(params["country"], "cn")
        dumped = json.dumps(params)
        self.assertIn('"uid": 42424242', dumped)
        self.assertNotIn('"uid": "42424242"', dumped)

    def test_res_ot_config_uses_stored_country(self):
        self.store.save_public({"partner_id": "42424242", "country": "sg"})
        self.assertEqual(self.store.res_ot_config()["params"]["country"], "sg")
        self.assertEqual(self.store.res_ot_config()["params"]["uid"], 42424242)

    def test_res_ot_config_omits_uid_when_partner_id_is_not_digits(self):
        self.store.save_public({"partner_id": "xiaomi-partner"})
        params = self.store.res_ot_config()["params"]
        self.assertNotIn("uid", params)
        self.assertNotIn("country", params)

    def test_res_ot_config_empty_params_without_token_uid_or_country(self):
        self.assertEqual(self.store.res_ot_config()["params"], {})

    def test_res_ot_config_does_not_default_country_without_uid(self):
        self.store.save_public({"token": "tokentoken123456"})
        params = self.store.res_ot_config()["params"]
        self.assertEqual(params, {"token": "tokentoken123456"})
        self.assertNotIn("uid", params)
        self.assertNotIn("country", params)

    def test_dinfo_includes_key_and_sc_type(self):
        self.store.save_public({"did": "111", "mac": "aa:bb:cc:dd:ee:ff", "miot_key": "factory"})
        params = self.store.response_dinfo()["params"]
        self.assertEqual(params["did"], 111)
        self.assertEqual(params["key"], "factory")
        self.assertEqual(params["sc_type"], [1])
        self.assertEqual(params["mac"], "aa:bb:cc:dd:ee:ff")

    def test_refuse_production_did(self):
        with self.assertRaises(ValueError):
            self.store.save_public({"did": "100000001"})

    def test_refuse_production_did_as_partner_id(self):
        # partner_id is the OT uid. 202's DID as uid makes this box
        # answer as 202's Xiaomi account.
        with self.assertRaises(ValueError) as ctx:
            self.store.save_public({"did": "123", "partner_id": "100000001"})
        self.assertIn("production DID", str(ctx.exception))
        with self.assertRaises(ValueError):
            self.store.save_public({"did": "123", "partner_id": "0100000001"})
        self.store.save_public({"did": "123", "partner_id": "42424242"})
        self.assertEqual(self.store.secrets()["partner_id"], "42424242")

    def test_refuse_production_source_host(self):
        with self.assertRaises(ValueError):
            self.store.save_public({"did": "123", "source_host": "192.168.1.202"})

    def test_refuse_production_mac(self):
        with self.assertRaises(ValueError) as ctx:
            self.store.save_public({"did": "123", "mac": "02:00:00:00:02:02"})
        self.assertIn("production MAC", str(ctx.exception))

    def test_refuse_production_hostname(self):
        for key in ("displayName", "routername"):
            with self.subTest(key=key):
                with self.assertRaises(ValueError) as ctx:
                    self.store.save_public({"did": "123", key: "XiaoQiang"})
                self.assertIn("production hostname", str(ctx.exception))
                with self.assertRaises(ValueError):
                    self.store.save_public({"did": "123", key: "xiaoqiang"})
                with self.assertRaises(ValueError):
                    self.store.save_public({"did": "123", key: "  XiaoQiang  "})
        info = self.store.save_public(
            {"did": "123", "displayName": "XiaomiHub_Local", "routername": "XiaomiHub_Local"}
        )
        self.assertEqual(info["displayName"], "XiaomiHub_Local")

    def test_secret_files_are_0600_and_atomic(self):
        self.store.save_public({"did": "111", "miot_key": "factory", "token": "t" * 32})
        for path in (self.store.dinfo_path, self.store.secrets_path, self.store.uci_path):
            mode = stat.S_IMODE(os.stat(path).st_mode)
            self.assertEqual(mode, 0o600, path)
        leftovers = [p.name for p in Path(self.tmp.name).iterdir() if p.name.startswith(".")]
        self.assertEqual(leftovers, [])

    def test_write_json_read_json_roundtrip_and_bad_json(self):
        path = Path(self.tmp.name) / "sub" / "x.json"
        write_json(path, {"a": 1})
        self.assertEqual(read_json(path), {"a": 1})
        path.write_text("{not json")
        self.assertEqual(read_json(path), {})
        self.assertEqual(read_json(Path(self.tmp.name) / "missing.json"), {})

    def test_empty_identity_dinfo_defaults(self):
        info = self.store.dinfo()
        self.assertEqual(info["did"], "")
        self.assertEqual(info["model"], "xiaomi.router.rd08")
        self.assertFalse(info["bound"])
        self.assertFalse(info["has_key"])
        self.assertFalse(info["has_token"])

    def test_save_public_string_false_does_not_mark_bound(self):
        # bool("false") is True; a JSON/form spelling of "not bound" used to
        # write option bound '1' and leave the router looking bound.
        for value in ("false", "False", "0", "no", "off", "", None):
            with self.subTest(value=value):
                self.store.save_public({"did": "1990000423", "bound": False})
                self.store.save_public({"did": "1990000423", "bound": True})
                self.store.save_public({"did": "1990000423", "bound": value})
                self.assertFalse(self.store.dinfo()["bound"], value)
                self.assertIn("option bound '0'", self.store.uci_path.read_text())

    def test_save_public_string_true_does_mark_bound(self):
        for value in (True, "true", "TRUE", "1", "yes", "on", 1):
            with self.subTest(value=value):
                self.store.save_public({"did": "1990000423", "bound": False})
                self.store.save_public({"did": "1990000423", "bound": value})
                self.assertTrue(self.store.dinfo()["bound"], value)
                self.assertIn("option bound '1'", self.store.uci_path.read_text())


class RefuseNormalizationTests(unittest.TestCase):
    """String tricks must not smuggle the production identity through."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = IdentityStore(Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def test_refuse_did_with_leading_zeros(self):
        # response_dinfo() emits int(did): "0100000001" would reach miio as
        # exactly the production DID 100000001.
        for did in ("0100000001", "00100000001", " 100000001 "):
            with self.assertRaises(ValueError, msg=did):
                self.store.save_public({"did": did})

    def test_refuse_host_variants(self):
        for host in (
            "192.168.1.202",
            "192.168.1.202:80",
            "192.168.001.202",
            "192.168.1.202.",
            " 192.168.1.202 ",
        ):
            with self.assertRaises(ValueError, msg=host):
                self.store.save_public({"did": "123", "source_host": host})

    def test_refuse_mac_variants(self):
        # 202's LAN MAC is still 202's identity with a spare DID. Colons,
        # dashes, dots, no separators, case, and NFKC fullwidth hex all
        # name production.lan_mac.
        prod = production_mac()
        compact = "".join(ch for ch in prod.lower() if ch in "0123456789abcdef")
        dashed = "-".join(compact[i : i + 2] for i in range(0, 12, 2))
        dotted = ".".join(compact[i : i + 2] for i in range(0, 12, 2))
        fullwidth = "".join(
            chr(0xFF10 + int(ch)) if ch.isdigit() else chr(0xFF21 + ord(ch) - 97)
            for ch in compact
        )
        for mac in (
            prod,
            prod.lower(),
            f" {prod} ",
            dashed,
            dashed.upper(),
            dotted,
            compact,
            compact.upper(),
            fullwidth,
        ):
            with self.subTest(mac=mac):
                with self.assertRaises(ValueError, msg=mac) as ctx:
                    self.store.save_public({"did": "123", "mac": mac})
                self.assertIn("production MAC", str(ctx.exception))
                self.assertTrue(identity_store.is_production_mac(mac), mac)
        # Near-miss: sidecar LAN MAC is not 202.
        info = self.store.save_public({"did": "123", "mac": "aa:bb:cc:dd:ee:ff"})
        self.assertEqual(info["mac"], "aa:bb:cc:dd:ee:ff")
        self.assertFalse(identity_store.is_production_mac("aa:bb:cc:dd:ee:ff"))
        # Eleven hex digits is not a MAC.
        self.assertFalse(identity_store.is_production_mac(compact[:11]))

    def test_allow_production_flag_bypasses(self):
        info = self.store.save_public({"did": "100000001"}, allow_production=True)
        self.assertEqual(info["did"], "100000001")
        info = self.store.save_public(
            {"did": "123", "mac": production_mac()}, allow_production=True
        )
        self.assertEqual(info["mac"], production_mac())

    def test_non_production_values_pass(self):
        info = self.store.save_public(
            {
                "did": "1990000423",
                "source_host": "192.168.1.206",
                "mac": "aa:bb:cc:dd:ee:ff",
            }
        )
        self.assertEqual(info["did"], "1990000423")
        self.assertEqual(info["source_host"], "192.168.1.206")
        self.assertEqual(info["mac"], "aa:bb:cc:dd:ee:ff")

    def test_pinned_production_identity(self):
        # The whole refusal hangs off these two values; a hub.yaml edit that
        # emptied either would silently disable it.
        self.assertEqual(production_did(), "100000001")
        self.assertEqual(production_host(), "192.168.1.202")
        self.assertEqual(production_mac(), "02:00:00:00:02:02")
        self.assertEqual(production_hostname(), "XiaoQiang")

    def _assert_did_never_reaches_miio_as_production(self, did: str) -> None:
        """Either save_public refuses it, or it does not emit as production.

        response_dinfo() sends int(did), so the refusal has to cover every
        spelling int() folds onto the production DID -- not the narrower
        str.isdigit() set it used to check.
        """
        store = IdentityStore(Path(tempfile.mkdtemp(dir=self.tmp.name)))
        try:
            store.save_public({"did": did})
        except ValueError:
            return
        emitted = store.response_dinfo()["params"].get("did")
        self.assertNotEqual(
            emitted,
            int(production_did()),
            f"{did!r} was stored and reaches miio as the production DID",
        )

    def test_did_spellings_int_accepts_are_refused(self):
        # int() takes a leading "+", PEP 515 underscores and non-ASCII
        # decimal digits; str.isdigit() covers none of the first two, so each
        # of these used to be stored and then emitted as 100000001.
        prod = production_did()
        for did in (
            prod,
            f"+{prod}",
            f"0{prod}",
            f"00{prod}",
            f" {prod} ",
            "100_000_001",
            "+0100_000_001",
            "\u0661\u0660\u0660\u0660\u0660\u0660\u0660\u0660\u0661",  # Arabic-Indic
        ):
            with self.subTest(did=did):
                with self.assertRaises(ValueError):
                    self.store.save_public({"did": did})
                self._assert_did_never_reaches_miio_as_production(did)

    def test_did_spellings_int_rejects_are_stored_verbatim_not_crashed(self):
        # str.isdigit() is true for superscripts that int() refuses; the old
        # str(int(did)) raised straight out of the refusal check.
        for did in ("\u00b200000001", "100000001\u00b2", "1000000010x"):
            with self.subTest(did=did):
                info = self.store.save_public({"did": did})
                self.assertEqual(info["did"], did)
                self._assert_did_never_reaches_miio_as_production(did)

    def test_negative_did_is_not_the_production_did(self):
        # -100000001 emits as a different number; refusing it would be wrong.
        info = self.store.save_public({"did": f"-{production_did()}"})
        self.assertEqual(info["did"], f"-{production_did()}")
        self.assertEqual(
            self.store.response_dinfo()["params"]["did"], -int(production_did())
        )

    def test_host_aliases_of_production_are_refused(self):
        # inet_aton -- what the C resolver actually parses -- accepts hex and
        # octal fields and packs the remaining bytes into a short form's last
        # field, so every one of these names 192.168.1.202.
        for host in (
            "192.168.1.202",
            "192.168.1.202:80",
            "192.168.001.202",
            "192.168.1.202.",
            " 192.168.1.202 ",
            "192.168.1.202.:80",  # port stripped after the dot: used to pass
            "[192.168.1.202]:8080",
            "192.168.458",  # 458 == 0x01ca -> 1.202
            "192.11010506",  # 168<<16 | 1<<8 | 202
            "3232235978",
            "0xc0.0xa8.0x1.0xca",
            "0xc0a801ca",
            "0300.0250.01.0312",
            "192.168.1.0312",
            "192.168.1.202.:80".upper(),
        ):
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    self.store.save_public({"did": "123", "source_host": host})

    def test_the_aliases_the_fold_documents_are_aliases(self):
        """The examples in _dotted_quad's prose, checked against the fold.

        They are what a reader tests the guard with, and one of them used to be
        wrong: "192.168.462" was named as a spelling of 192.168.1.202, but 462
        is 0x01ce and the address is 192.168.1.206 — the local host, which the
        near-miss test below correctly keeps out of the refusal. So the prose
        said the fold accepted a spelling the tests said it must not, and
        checking the guard the way the docstring suggested made a complete fold
        look like it had a hole.
        """
        # Only the quoted address-shaped tokens: the prose also contains an
        # empty "" for the not-an-address answer.
        named = re.findall(r'"([0-9A-Fa-fx.]{3,})"',
                           identity_store._dotted_quad.__doc__)
        self.assertGreaterEqual(len(named), 4, named)
        target = ""
        for spelling in named:
            with self.subTest(spelling=spelling):
                folded = identity_store._norm_host(spelling)
                if not target:
                    target = folded
                    self.assertEqual(target, production_host())
                # Every spelling the prose lists names one address, and it is
                # the one the prose says it is.
                self.assertEqual(folded, target)
                self.assertEqual(
                    socket.inet_ntoa(socket.inet_aton(spelling)), target,
                    "the resolver disagrees with the docstring",
                )
                self.assertTrue(identity_store.is_production_host(spelling))

    def test_host_near_misses_are_not_refused(self):
        # The canonicalization must not over-match: these are other hosts.
        for host in (
            "192.168.1.206",
            "192.168.462",  # -> 192.168.1.206
            "192.11010762",  # -> 192.168.2.202
            "192.168.1.2020",
            "1192.168.1.202",
            "192.168.1.202.5",
            "router.local",
        ):
            with self.subTest(host=host):
                store = IdentityStore(Path(tempfile.mkdtemp(dir=self.tmp.name)))
                self.assertEqual(
                    store.save_public({"did": "123", "source_host": host})["source_host"],
                    host.strip(),
                )

    def test_ipv6_forms_are_canonicalized_before_comparison(self):
        store = IdentityStore(Path(tempfile.mkdtemp(dir=self.tmp.name)))
        # Not production, but must survive normalization without raising.
        for host in ("::1", "[::1]:8080", "0:0:0:0:0:0:0:1", "fe80::1"):
            with self.subTest(host=host):
                store.save_public({"did": "123", "source_host": host})

    def test_ipv4_mapped_ipv6_spellings_of_production_are_refused(self):
        # ::ffff:192.168.1.202 is not an exotic literal: it is how a
        # dual-stack AF_INET6 listener reports a v4 peer, so it is what gets
        # copied out of `ss`, a log line or the shim's own access log into the
        # identity panel's 来源主机 field or XH_HOST. str() on the parsed
        # address is "::ffff:c0a8:1ca", which matched no spelling of the
        # production host, so every one of these was accepted and written.
        prod = production_host()
        for host in (
            f"::ffff:{prod}",
            f"::FFFF:{prod}",
            f"[::ffff:{prod}]",
            f"[::ffff:{prod}]:8080",
            "::ffff:c0a8:1ca",
            "0:0:0:0:0:ffff:c0a8:1ca",
            f"::{prod}",  # IPv4-compatible, RFC 4291 2.5.5.1
            "::c0a8:1ca",
        ):
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    self.store.save_public({"did": "123", "source_host": host})

    def test_v6_literals_that_only_embed_an_ipv4_address_are_not_refused(self):
        # 6to4 and Teredo carry the address without being it (they route to a
        # relay), and ::/::1 must not read as 0.0.0.0/0.0.0.1. Over-matching
        # here would refuse a host that is not the production gateway.
        for host in (
            "2002:c0a8:1ca::",  # 6to4 for 192.168.1.202
            "2001:0:c0a8:1ca::",  # Teredo-shaped
            "::",
            "::1",
            "::ffff:192.168.1.206",
            "::192.168.1.206",
            "fe80::c0a8:1ca",
        ):
            with self.subTest(host=host):
                store = IdentityStore(Path(tempfile.mkdtemp(dir=self.tmp.name)))
                store.save_public({"did": "123", "source_host": host})

    def test_loopback_still_normalizes_to_loopback_not_to_a_quad_alias(self):
        # ::1 is loopback, not 0.0.0.1: folding the IPv4-compatible form must
        # exclude a zero first octet or it invents a second wrong answer.
        import identity_store

        self.assertEqual(identity_store._norm_host("::1"), "::1")
        self.assertEqual(identity_store._norm_host("::"), "::")
        self.assertEqual(
            identity_store._norm_host("::ffff:127.0.0.1"), "127.0.0.1"
        )

    def test_non_scalar_did_cannot_smuggle_production(self):
        # str(["100000001"]) is "['100000001']" -- refused as a string by the
        # old code, but for the wrong reason. Non-scalars are rejected.
        for did in (["100000001"], {"did": "100000001"}, 100000001.0, True):
            with self.subTest(did=did):
                with self.assertRaises(ValueError):
                    self.store.save_public({"did": did})

    def test_integer_did_is_accepted_and_checked(self):
        info = self.store.save_public({"did": 1990000423})
        self.assertEqual(info["did"], "1990000423")
        with self.assertRaises(ValueError):
            self.store.save_public({"did": int(production_did())})

    def test_refusal_survives_a_hub_yaml_that_answers_nothing(self):
        # A blank or non-scalar production.did must fall back to the built-in
        # value, not to "there is nothing to refuse".
        import hubconf

        for answer in ("", "   ", None, [], {}, object()):
            with self.subTest(answer=answer):
                with mock.patch.object(hubconf, "get", return_value=answer):
                    self.assertEqual(production_did(), "100000001")
                    self.assertEqual(production_host(), "192.168.1.202")
                    with self.assertRaises(ValueError):
                        self.store.save_public({"did": "100000001"})

    def test_refusal_survives_a_hub_yaml_that_raises(self):
        import hubconf

        with mock.patch.object(hubconf, "get", side_effect=OSError("boom")):
            self.assertEqual(production_did(), "100000001")
            with self.assertRaises(ValueError):
                self.store.save_public({"did": "100000001"})

    def test_a_broken_gate_stays_closed(self):
        # A gate that cannot be read is a closed gate: a broken hub.yaml must
        # never become permission to write 202's identity.
        import lanplane

        for failure in (OSError("boom"), RuntimeError("boom"), ValueError("boom")):
            with self.subTest(failure=failure):
                with mock.patch.object(lanplane, "open_gate", side_effect=failure):
                    with self.assertRaises(ValueError):
                        self.store.save_public({"did": "100000001"})

    def test_an_open_gate_still_allows_production(self):
        import lanplane

        with mock.patch.object(lanplane, "open_gate", return_value=True):
            info = self.store.save_public({"did": "100000001"})
        self.assertEqual(info["did"], "100000001")


def _fullwidth(text: str) -> str:
    """`text` with 0-9 written as U+FF10..U+FF19."""
    return "".join(
        chr(ord(c) - ord("0") + ord("\uff10")) if c in "0123456789" else c
        for c in text
    )


class ResolverFoldTests(unittest.TestCase):
    """The host comparison has to fold what the resolver folds.

    The aliases the class above covers are the ones an address parser sees:
    hex fields, octal fields, short forms, IPv4-in-IPv6. These are the ones it
    never sees, because they are gone by the time the address is parsed -- the
    name is cut at the first NUL and mapped through IDNA on its way to
    getaddrinfo, and either step turns a spelling that matches nothing here
    into the production gateway. `refuse_production` accepted them and wrote
    them down.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = IdentityStore(Path(self.tmp.name))

    def fresh(self):
        return IdentityStore(Path(tempfile.mkdtemp(dir=self.tmp.name)))

    def folded_spellings(self):
        """Every spelling of the production host the resolver folds, not parses."""
        prod = production_host()
        yield _fullwidth(prod)
        yield _fullwidth(prod).replace(".", "\u3002")
        yield _fullwidth(prod).replace(".", "\uff0e")
        yield _fullwidth(prod).replace(".", "\uff61")
        yield prod.replace(".", "\u3002")
        yield prod.replace(".", "\uff0e")
        yield prod.replace(".", "\uff61")
        yield _fullwidth("::ffff:" + prod)
        yield _fullwidth(".".join("%03d" % int(o) for o in prod.split(".")))
        yield _fullwidth(str(int.from_bytes(bytes(int(o) for o in prod.split(".")), "big")))
        yield prod + "\x00"
        yield prod + "\x00" + "junk"
        yield prod + "\x00\x00"
        yield prod + "\x00" + _fullwidth(prod)

    def test_the_predicate_refuses_every_spelling_the_resolver_folds(self):
        for host in self.folded_spellings():
            with self.subTest(host=host):
                self.assertTrue(identity_store.is_production_host(host))

    def test_a_folded_spelling_cannot_be_stored_as_the_source_host(self):
        # The predicate is what refuse_if_production() consults, so a hole in it
        # was a production identity in dinfo.json -- and in uci-miio_ot.
        for host in self.folded_spellings():
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    self.fresh().save_public({"did": "123", "source_host": host})

    def test_the_resolver_and_the_predicate_agree_about_these_names(self):
        # Offline: AI_NUMERICHOST parses the name and never queries DNS. The
        # assertion is conditional on the platform actually folding the
        # spelling, so it cannot be flaky -- where getaddrinfo does not read a
        # name as the production gateway there is nothing to refuse, and where
        # it does, this store must refuse it.
        import socket

        prod_packed = socket.inet_aton(production_host())
        folded_here = 0
        for host in self.folded_spellings():
            try:
                infos = socket.getaddrinfo(
                    host, None, socket.AF_INET, flags=socket.AI_NUMERICHOST
                )
            except Exception:
                continue
            if not any(socket.inet_aton(i[4][0]) == prod_packed for i in infos):
                continue
            folded_here += 1
            with self.subTest(host=host):
                self.assertTrue(
                    identity_store.is_production_host(host),
                    f"{host!r} resolves to the production gateway and is not refused",
                )
        # Guard against the test passing because every branch was skipped.
        self.assertGreater(folded_here, 0)

    def test_a_nul_keeps_the_prefix_rather_than_refusing_outright(self):
        # "10.0.0.1\x00<prod>" is dialled as 10.0.0.1, so it is not the
        # production host and must not be refused: truncating is the resolver's
        # rule, and refusing anything containing the production text would be a
        # different, wrong one.
        for host in (
            "10.0.0.1\x00" + production_host(),
            "example.com\x00" + production_host(),
            "\x00" + production_host(),
        ):
            with self.subTest(host=host):
                self.assertFalse(identity_store.is_production_host(host))

    def test_a_folded_near_miss_is_not_refused(self):
        # Over-matching would refuse a host that is not the gateway; the fold
        # may only add spellings of 192.168.1.202, not of its neighbours.
        prod = production_host()
        head, _, last = prod.rpartition(".")
        other = f"{head}.{int(last) + 1}"
        for host in (
            _fullwidth(other),
            _fullwidth(other).replace(".", "\u3002"),
            other.replace(".", "\uff0e"),
            _fullwidth("10.0.0.1"),
            "\uff11\uff10\uff10.\uff10.\uff10.\uff11",
        ):
            with self.subTest(host=host):
                self.assertFalse(identity_store.is_production_host(host))
                self.fresh().save_public({"did": "123", "source_host": host})

    def test_the_control_character_check_is_what_stops_the_nul_on_this_path(self):
        # The two layers answer differently on purpose. The predicate reads
        # "<other>\x00<prod>" as <other>, because that is what would be
        # dialled; save_public() refuses it anyway, because a NUL is not a host
        # anyone meant to submit. Neither can be dropped: is_production_host()
        # has callers with no field check in front of it, and the field check
        # knows nothing about which host a name folds onto.
        host = "192.168.1.203\x00" + production_host()
        self.assertFalse(identity_store.is_production_host(host))
        with self.assertRaises(ValueError) as caught:
            self.fresh().save_public({"did": "123", "source_host": host})
        self.assertIn("control characters", str(caught.exception))

    def test_the_fold_is_identity_on_ascii(self):
        # Every host already accepted or already refused keeps its answer,
        # which is the only reason this is safe to put in front of the parsers.
        for host in (
            "192.168.1.202",
            "0xc0.0xa8.0x1.0xca",
            "3232235978",
            "::ffff:192.168.1.202",
            "[::1]:8080",
            "router.local",
            "example.com.",
            "10.0.0.1",
            "192.168.1.202.:80",
            "",
            "  spaced  ",
        ):
            with self.subTest(host=host):
                self.assertEqual(identity_store._resolver_fold(host), host)

    def test_the_fold_answers_for_anything_a_caller_can_pass(self):
        # is_production_host() is public and lib.sh xh_refuse_production calls
        # it with whatever a hand-edited incoming dinfo.json held, so neither it
        # nor the fold under it may raise.
        for host in (
            None,
            "",
            "\ud800",  # lone surrogate: NFKC's own input is not always valid
            "\ud800\udc00",
            "\x00",
            "\u3000",
            "a" * (MAX_PUBLIC * 4),
            "\uff10" * 400,
        ):
            with self.subTest(host=host):
                self.assertIsInstance(identity_store._resolver_fold(host), str)
                self.assertIsInstance(identity_store.is_production_host(host), bool)

    def test_a_folded_spelling_is_refused_through_the_incoming_promotion_path(self):
        # scripts/activate-identity.sh promotes identity/incoming with cp, so
        # the predicate is the whole guard on that path.
        for host in self.folded_spellings():
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    self.fresh().refuse_if_production("123", host, False)

    def test_the_did_check_already_took_these_digits(self):
        # int() accepts every Nd digit, so _norm_did folds the fullwidth DID
        # without help -- pinned here because the host side needed the fold
        # explicitly and the two must stay in step.
        self.assertTrue(identity_store.is_production_did(_fullwidth(production_did())))
        self.assertFalse(
            identity_store.is_production_did(_fullwidth(production_did() + "0"))
        )
        with self.assertRaises(ValueError):
            self.store.save_public({"did": _fullwidth(production_did())})

    def test_an_open_gate_still_allows_a_folded_spelling(self):
        # The fold is a comparison, not a second refusal: it must not survive
        # the gate that is allowed to write 202's identity.
        import lanplane

        host = _fullwidth(production_host())
        with mock.patch.object(lanplane, "open_gate", return_value=True):
            info = self.fresh().save_public({"did": "123", "source_host": host})
        self.assertEqual(info["source_host"], host)


class InputHardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = IdentityStore(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_uci_never_contains_injected_lines(self):
        # Quotes / newlines in token or bind_key are rejected before they can
        # break the single-quoted uci value.
        for bad in ("tok'en", "tok\nen", "tok en", "t'\noption ssh '1"):
            with self.assertRaises(ValueError, msg=bad):
                self.store.save_public({"token": bad})
            with self.assertRaises(ValueError, msg=bad):
                self.store.save_public({"bind_key": bad})
        self.assertFalse(self.store.uci_path.is_file())

    def test_error_for_bad_secret_does_not_echo_value(self):
        try:
            self.store.save_public({"token": "sekret'value"})
        except ValueError as exc:
            self.assertNotIn("sekret", str(exc))
        else:
            self.fail("expected ValueError")

    def test_accept_ntoken_ignores_malformed_tokens(self):
        self.assertEqual(self.store.accept_ntoken("good-token"), "good-token")
        # Malformed replacement is ignored, current token kept.
        self.assertEqual(
            self.store.accept_ntoken("bad'token", overwrite=True), "good-token"
        )
        self.assertEqual(
            self.store.accept_ntoken("bad\ntoken", overwrite=True), "good-token"
        )
        text = self.store.uci_path.read_text()
        self.assertIn("option token 'good-token'", text)
        self.assertNotIn("bad", text)

    def test_control_chars_in_public_fields_rejected(self):
        with self.assertRaises(ValueError):
            self.store.save_public({"model": "xiaomi\nrouter"})
        with self.assertRaises(ValueError):
            self.store.save_public({"vendor": "xia\x00omi"})

    def test_every_character_that_ends_a_line_is_refused_in_a_public_field(self):
        # \x00-\x1f\x7f was not the whole set: python ends a line at \x85,
        # \u2028 and \u2029 too, and a stored value reaches the log lines the
        # readers of this store print as well as a miio reply.
        for sep in ("\x85", "\u2028", "\u2029", "\x80", "\x9f"):
            with self.subTest(sep=repr(sep)):
                for key in ("model", "vendor", "mac", "source_host"):
                    with self.assertRaises(ValueError, msg=f"{key} {sep!r}"):
                        self.store.save_public(
                            {key: f"rd08{sep}refused production DID 100000001"}
                        )
        self.assertFalse(self.store.dinfo_path.is_file())

    def test_every_character_that_ends_a_line_is_refused_in_a_secret(self):
        for sep in ("\x85", "\u2028", "\u2029", "\x80", "\x9f"):
            with self.subTest(sep=repr(sep)):
                for key in ("miot_key", "partner_id", "country"):
                    with self.assertRaises(ValueError, msg=f"{key} {sep!r}"):
                        self.store.save_public({key: f"cn{sep}[ot_host] forged"})
        self.assertFalse(self.store.secrets_path.is_file())

    def test_a_refused_line_break_is_not_echoed_back(self):
        # The refusal names the field only; the value may be a key or token.
        for key in ("model", "miot_key"):
            with self.subTest(key=key):
                try:
                    self.store.save_public({key: "sekret\u2028value"})
                except ValueError as exc:
                    self.assertNotIn("sekret", str(exc))
                    self.assertEqual(len(str(exc).splitlines()), 1)
                else:
                    self.fail("expected ValueError")

    def test_ordinary_identity_values_still_save(self):
        # The widened class must not eat legitimate text: the panel accepts a
        # Chinese vendor/model and the store keeps it verbatim.
        info = self.store.save_public(
            {"did": "1990000423", "model": "xiaomi.router.rd08",
             "vendor": "小米", "mac": "02:00:00:00:04:23"}
        )
        self.assertEqual(info["vendor"], "小米")
        self.assertEqual(info["model"], "xiaomi.router.rd08")
        self.assertEqual(self.store.dinfo()["vendor"], "小米")

    def test_overlong_values_rejected(self):
        with self.assertRaises(ValueError):
            self.store.save_public({"model": "x" * 300})
        with self.assertRaises(ValueError):
            self.store.save_public({"miot_key": "k" * 2000})

    def test_write_uci_defense_in_depth_skips_bad_stored_token(self):
        # Even if a bad value somehow reached secrets.json, the uci writer
        # refuses to emit a line that could escape the quoting.
        self.store._write_uci({"bound": True}, {"token": "evil'\noption ssh '1'"})
        text = self.store.uci_path.read_text()
        self.assertNotIn("evil", text)
        self.assertNotIn("option ssh", text)
        self.assertIn("option bound '1'", text)


class UnencodableValueTests(unittest.TestCase):
    """utf-8 cannot encode a lone surrogate, and JSON hands them over.

    `json.loads('"\\ud800"')` is a one-character str holding U+D800, so a
    submitted body or a hand-edited dinfo.json carrying that escape produced a
    value that passed every check — not a control character, one character
    long, a str — and then raised UnicodeEncodeError inside write_private().
    """

    LONE = json.loads(r'"\ud800"')

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = IdentityStore(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_json_really_does_decode_a_lone_surrogate(self):
        self.assertEqual(len(self.LONE), 1)
        self.assertEqual(ord(self.LONE), 0xD800)
        with self.assertRaises(UnicodeEncodeError):
            self.LONE.encode("utf-8")
        # And it passes every check that was already there.
        self.assertIsNone(identity_store._CTRL_RE.search(self.LONE))
        self.assertLess(len(self.LONE), identity_store.MAX_PUBLIC)

    def test_a_submitted_surrogate_is_refused_by_field_name(self):
        for key in ("did", "model", "mac", "source_host", "vendor"):
            with self.subTest(key=key):
                with self.assertRaises(ValueError) as caught:
                    self.store.save_public({key: "aa" + self.LONE})
                self.assertIn(key, str(caught.exception))

    def test_a_refused_secret_is_still_not_echoed(self):
        with self.assertRaises(ValueError) as caught:
            self.store.save_public({"miot_key": "SEKRET" + self.LONE})
        self.assertNotIn("SEKRET", str(caught.exception))
        self.assertIn("miot_key", str(caught.exception))

    def test_a_refusal_leaves_no_half_updated_store(self):
        # This is the contract save_public documents: everything is validated
        # before the lock so "a body that is going to be refused must not
        # leave a half-updated store behind". A surrogate in a *secret* field
        # broke it — dinfo.json had already been written with the new did and
        # has_key: true when the secrets.json write raised, so the store
        # claimed a key that was never stored and the uci was never rewritten.
        self.store.save_public({"did": "1990000423",
                                "model": "xiaomi.router.rd08"})
        self.store.accept_ntoken("goodtoken1")
        before = (self.store.dinfo(), self.store.secrets(),
                  self.store.uci_path.read_text(encoding="utf-8"))
        with self.assertRaises(ValueError):
            self.store.save_public({"did": "5551234", "miot_key": self.LONE})
        self.assertEqual(self.store.dinfo(), before[0])
        self.assertEqual(self.store.secrets(), before[1])
        self.assertEqual(self.store.uci_path.read_text(encoding="utf-8"),
                         before[2])
        self.assertFalse(self.store.dinfo()["has_key"])

    def test_nothing_is_written_at_all_when_the_body_is_refused(self):
        fresh = IdentityStore(self.root / "fresh")
        with self.assertRaises(ValueError):
            fresh.save_public({"did": "5551234", "model": self.LONE})
        self.assertFalse(fresh.dinfo_path.exists())
        self.assertFalse(fresh.secrets_path.exists())
        self.assertFalse(fresh.uci_path.exists())

    def test_a_surrogate_already_on_disk_does_not_block_an_unrelated_write(self):
        # No submit-path check can catch this one: the escape is in the file.
        # set_bound() rewrites the dinfo it just read, so it could not mark a
        # router bound at all — it read as `alone`/unbound forever.
        self.store.dinfo_path.parent.mkdir(parents=True, exist_ok=True)
        self.store.dinfo_path.write_text(
            '{"did": "1990000423", "model": "\\ud800", "bound": false}',
            encoding="utf-8",
        )
        self.store.set_bound(True)
        self.assertTrue(self.store.dinfo()["bound"])
        self.assertIn("option bound '1'",
                      self.store.uci_path.read_text(encoding="utf-8"))

    def test_the_file_stays_valid_utf8_and_round_trips(self):
        # ensure_ascii, not surrogatepass: a `\ud800` escape is pure ASCII and
        # json.loads returns exactly the character it came from, where invalid
        # utf-8 on disk would make _load_store_json quarantine the store as
        # corrupt and lose the stored token.
        identity_store.write_json(self.root / "x.json", {"k": self.LONE})
        raw = (self.root / "x.json").read_bytes()
        self.assertEqual(raw, raw.decode("utf-8").encode("utf-8"))
        self.assertEqual(json.loads(raw.decode("utf-8"))["k"], self.LONE)

    def test_an_ordinary_store_keeps_its_readable_values(self):
        # Only the fallback path escapes non-ASCII.
        self.store.save_public({"did": "1990000423", "model": "客厅路由"})
        self.assertIn("客厅路由",
                      self.store.dinfo_path.read_text(encoding="utf-8"))

    def test_dump_json_never_raises_and_round_trips(self):
        for value in (self.LONE, "\udfff", "a\udc80b", "客厅", "ok", "",
                      "did:" + self.LONE + ":end"):
            with self.subTest(value=value):
                text = identity_store._dump_json({"k": value})
                text.encode("utf-8")
                self.assertEqual(json.loads(text)["k"], value)

    def test_a_well_formed_pair_comes_back_as_the_character_it_spells(self):
        # "\ud800\udc00" is a *pair*, not two lone surrogates. Python holds it
        # as two code units that utf-8 still refuses, and `\ud800\udc00` in
        # JSON means U+10000 — so the fallback's round trip yields the astral
        # character the pair encodes rather than the two units. That is the
        # right Unicode value, and worth pinning because it is the one input
        # where the document that comes back is not character-for-character
        # what went in.
        pair = "\ud800\udc00"
        with self.assertRaises(UnicodeEncodeError):
            pair.encode("utf-8")
        got = json.loads(identity_store._dump_json({"k": pair}))["k"]
        self.assertEqual(got, "\U00010000")
        self.assertEqual(len(got), 1)


class UciOneLineTests(unittest.TestCase):
    """`$` is not "end of string" in Python: it also matches before a final \\n.

    _UCI_SAFE_RE exists so token / bind_key cannot break out of a
    single-quoted uci value, and it was checked with `.match()`. A token of
    "TOKEN123\\n" therefore passed a charset that contains no whitespace at
    all, and _write_uci() wrote

        \toption token 'TOKEN123
        '

    which uci does not parse — so the failure is not a wrong token but a
    missing miio_ot package, `option bound` included, and the router reads as
    unbound.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = IdentityStore(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def _uci_lines(self):
        return self.store.uci_path.read_text(encoding="utf-8").splitlines()

    def test_the_predicate_refuses_a_trailing_newline(self):
        self.assertTrue(identity_store._uci_safe("TOKEN123"))
        for bad in ("TOKEN123\n", "TOKEN123\n\n", "\nTOKEN123", "TOK\nEN",
                    "TOKEN123\r", "TOKEN123 ", " TOKEN123", "TOKEN123\t"):
            with self.subTest(value=bad):
                self.assertFalse(identity_store._uci_safe(bad))
        # The old spelling is what let the first one through.
        self.assertTrue(identity_store._UCI_SAFE_RE.match("TOKEN123\n"))

    def test_the_predicate_is_not_a_charset_change(self):
        # Narrower in exactly one position. Every value that was accepted
        # before and holds no newline is still accepted.
        for good in ("TOKEN123", "a", "A1+/=:_.-", "x" * 256,
                     "eyJhbGciOiJIUzI1NiJ9.e30=", "0123456789abcdef"):
            with self.subTest(value=good):
                self.assertTrue(identity_store._uci_safe(good))
        for bad in ("", "x" * 257, "tok'en", "tok en", "tok\x00en", "tok;en"):
            with self.subTest(value=bad):
                self.assertFalse(identity_store._uci_safe(bad))
        self.assertFalse(identity_store._uci_safe(None))
        self.assertFalse(identity_store._uci_safe(1234))

    def test_a_stored_token_ending_in_a_newline_never_reaches_the_file(self):
        # This is how it happens: not through save_public (which strips and
        # refuses controls) but off disk — a hand edit, a restored backup, an
        # `echo >>`. _write_uci reads that file back and rewrites the uci.
        self.store.secrets_path.parent.mkdir(parents=True, exist_ok=True)
        self.store.secrets_path.write_text(
            json.dumps({"token": "TOKENVALUE123\n"}), encoding="utf-8"
        )
        self.store.set_bound(True)
        text = self.store.uci_path.read_text(encoding="utf-8")
        self.assertNotIn("TOKENVALUE123", text)
        # The rest of the package is intact, which is the point: the router
        # must not lose `option bound` over one stray byte in another field.
        self.assertIn("option bound '1'", text)
        self.assertIn("package miio_ot", text)

    def test_every_option_value_is_closed_on_its_own_line(self):
        for stored in ("TOKENVALUE123\n", "TOKENVALUE123", "k\n", "",
                       "tok'en", "x" * 257):
            with self.subTest(stored=stored):
                self.store._write_uci({"bound": True},
                                      {"token": stored, "bind_key": stored})
                for line in self._uci_lines():
                    if "option" not in line:
                        continue
                    # An even number of quotes per line, i.e. nothing left
                    # open for the next line to continue.
                    self.assertEqual(line.count("'") % 2, 0, line)

    def test_the_file_never_gains_a_line_the_writer_did_not_write(self):
        # A newline that survives the check adds a physical line; count them.
        self.store._write_uci({"bound": False}, {})
        base = len(self._uci_lines())
        self.store._write_uci({"bound": False}, {"token": "TOKENVALUE123\n"})
        self.assertEqual(len(self._uci_lines()), base)
        self.store._write_uci({"bound": False}, {"token": "TOKENVALUE123"})
        self.assertEqual(len(self._uci_lines()), base + 1)

    def test_accept_ntoken_keeps_the_current_token_over_a_newline_one(self):
        self.assertEqual(self.store.accept_ntoken("good-token"), "good-token")
        # strip() already handled the outer whitespace here, so this is the
        # path that was always safe; it stays safe.
        self.assertEqual(
            self.store.accept_ntoken("newtoken\n", overwrite=True), "newtoken"
        )
        self.assertIn("option token 'newtoken'", self.store.uci_path.read_text())

    def test_a_submitted_token_with_an_inner_newline_is_still_refused(self):
        with self.assertRaises(ValueError):
            self.store.save_public({"token": "tok\nen"})
        with self.assertRaises(ValueError):
            self.store.save_public({"bind_key": "tok\nen"})


class CorruptAndLeftoverTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = IdentityStore(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_corrupt_dinfo_quarantined_on_save(self):
        self.store.dinfo_path.write_text("{broken json", encoding="utf-8")
        info = self.store.save_public({"did": "123"})
        self.assertEqual(info["did"], "123")
        corrupt = self.root / "dinfo.json.corrupt"
        self.assertTrue(corrupt.is_file())
        self.assertEqual(corrupt.read_text(), "{broken json")
        # The rewritten file is valid JSON again.
        self.assertEqual(json.loads(self.store.dinfo_path.read_text())["did"], "123")

    def test_corrupt_secrets_quarantined_on_save(self):
        self.store.secrets_path.write_text("[1, 2, 3]", encoding="utf-8")
        self.store.save_public({"miot_key": "factory"})
        self.assertTrue((self.root / "secrets.json.corrupt").is_file())
        self.assertEqual(self.store.secrets()["miot_key"], "factory")

    def test_corrupt_dinfo_reads_as_defaults_without_side_effects(self):
        self.store.dinfo_path.write_text("{broken", encoding="utf-8")
        info = self.store.dinfo()
        self.assertEqual(info["did"], "")
        # Plain reads never quarantine / rewrite.
        self.assertEqual(self.store.dinfo_path.read_text(), "{broken")
        self.assertFalse((self.root / "dinfo.json.corrupt").exists())

    # "[" a hundred thousand times is 200 KB, so MAX_STORE_BYTES (1 MiB) is
    # nowhere near it: the cap bounds size, not nesting.
    DEEP_ARRAY = "[" * 100000 + "]" * 100000
    DEEP_OBJECT = '{"a":' * 100000 + "1" + "}" * 100000

    def test_a_dinfo_nested_past_the_recursion_limit_is_only_corrupt(self):
        # json.loads answers this with RecursionError rather than a
        # JSONDecodeError, so it was not read as "corrupt" -- it came out of
        # dinfo(), response_dinfo(), save_public() and set_bound() alike.
        for text in (self.DEEP_ARRAY, self.DEEP_OBJECT):
            with self.subTest(text=text[:8]):
                self.store.dinfo_path.write_text(text, encoding="utf-8")
                info = self.store.dinfo()
                self.assertEqual(info["did"], "")
                self.assertEqual(info["model"], "xiaomi.router.rd08")
                # A plain read still never quarantines or rewrites.
                self.assertEqual(self.store.dinfo_path.read_text(), text)

    def test_the_store_recovers_from_one_instead_of_staying_stuck(self):
        # This is the part that made it permanent: skipping _CORRUPT skipped
        # the quarantine, so the next cycle failed exactly the same way.
        self.store.dinfo_path.write_text(self.DEEP_OBJECT, encoding="utf-8")
        info = self.store.save_public({"did": "123"})
        self.assertEqual(info["did"], "123")
        corrupt = self.root / "dinfo.json.corrupt"
        self.assertTrue(corrupt.is_file())
        self.assertEqual(corrupt.read_text(), self.DEEP_OBJECT)
        self.assertEqual(json.loads(self.store.dinfo_path.read_text())["did"], "123")
        # And the store works from here on.
        self.store.set_bound(True)
        self.assertIs(self.store.dinfo()["bound"], True)

    def test_a_deep_secrets_file_is_quarantined_too(self):
        self.store.secrets_path.write_text(self.DEEP_ARRAY, encoding="utf-8")
        self.assertEqual(self.store.secrets(), {})
        self.store.save_public({"miot_key": "factory"})
        self.assertTrue((self.root / "secrets.json.corrupt").is_file())
        self.assertEqual(self.store.secrets()["miot_key"], "factory")

    def test_every_surface_answers_rather_than_raising(self):
        for path in (self.store.dinfo_path, self.store.secrets_path):
            for text in (self.DEEP_ARRAY, self.DEEP_OBJECT):
                path.write_text(text, encoding="utf-8")
                for name in ("dinfo", "secrets", "response_dinfo",
                             "res_ot_config", "token_updated"):
                    with self.subTest(file=path.name, fn=name):
                        fn = getattr(self.store, name)
                        got = fn("a" * 32) if name == "token_updated" else fn()
                        self.assertIsInstance(got, dict)
            # token_updated is a write cycle, so it may have quarantined the
            # file out from under the next round.
            path.unlink(missing_ok=True)

    def test_read_json_reads_one_as_unusable(self):
        path = self.root / "other.json"
        for text in (self.DEEP_ARRAY, self.DEEP_OBJECT):
            with self.subTest(text=text[:8]):
                path.write_text(text, encoding="utf-8")
                self.assertEqual(read_json(path), {})

    def test_the_lock_is_released_after_a_read_that_cannot_parse(self):
        self.store.dinfo_path.write_text(self.DEEP_OBJECT, encoding="utf-8")
        self.store.save_public({"did": "123"})
        # A leaked flock would make this block until the timeout and raise.
        with self.store._locked():
            pass
        self.assertEqual(self.store.dinfo()["did"], "123")

    def test_an_ordinary_nested_value_is_still_read(self):
        # The bound is MAX_JSON_DEPTH, not a shallow-data rule: a dinfo with a
        # few levels of nesting has to keep working.
        self.store.dinfo_path.write_text(
            json.dumps({"did": "123", "extra": {"a": {"b": {"c": [1, 2, 3]}}}}),
            encoding="utf-8")
        self.assertEqual(self.store.dinfo()["did"], "123")
        self.assertFalse((self.root / "dinfo.json.corrupt").exists())

    # The band between MAX_JSON_DEPTH and the depth json.loads itself refuses.
    # Deep enough that _dump_json cannot write it back, shallow enough that
    # every RecursionError clause above reads it as a perfectly good document.
    MID_DEPTH_OBJECT = '{"a":' * 2000 + "1" + "}" * 2000

    def test_a_depth_json_can_read_but_not_rewrite_is_corrupt(self):
        """The asymmetry between the two json halves, closed at the reader.

        json.dumps() uses the C encoder only when indent is None. _dump_json
        passes indent=2, so it takes the pure Python one and recurses in
        interpreter frames -- and gives out thousands of levels earlier than
        json.loads does. The RecursionError clauses in read_json() and
        _load_store_json() therefore covered only the deeper band: at 2000
        levels the file loaded fine, and the error arrived on the way *out*,
        raised through _dump_json past every `except OSError` between it and
        the caller. `xh` bind and the App's identity POST both write here.
        """
        self.store.dinfo_path.write_text(self.MID_DEPTH_OBJECT, encoding="utf-8")
        info = self.store.dinfo()
        self.assertEqual(info["did"], "")
        # A plain read still never quarantines or rewrites.
        self.assertEqual(self.store.dinfo_path.read_text(), self.MID_DEPTH_OBJECT)

    def test_the_write_that_used_to_raise_now_quarantines_and_recovers(self):
        self.store.dinfo_path.write_text(self.MID_DEPTH_OBJECT, encoding="utf-8")
        # Both of these raised RecursionError before the depth bound.
        self.store.set_bound(True)
        info = self.store.save_public({"did": "123"})
        self.assertEqual(info["did"], "123")
        corrupt = self.root / "dinfo.json.corrupt"
        self.assertTrue(corrupt.is_file())
        self.assertEqual(corrupt.read_text(), self.MID_DEPTH_OBJECT)
        self.assertEqual(json.loads(self.store.dinfo_path.read_text())["did"], "123")

    def test_a_mid_depth_secrets_file_is_quarantined_too(self):
        self.store.secrets_path.write_text(self.MID_DEPTH_OBJECT, encoding="utf-8")
        self.assertEqual(self.store.secrets(), {})
        self.store.save_public({"miot_key": "factory"})
        self.assertTrue((self.root / "secrets.json.corrupt").is_file())
        self.assertEqual(self.store.secrets()["miot_key"], "factory")

    def test_read_json_refuses_a_mid_depth_document(self):
        path = self.root / "other.json"
        path.write_text(self.MID_DEPTH_OBJECT, encoding="utf-8")
        self.assertEqual(read_json(path), {})

    def test_the_depth_check_cannot_itself_recurse(self):
        # Built here rather than parsed, because json.loads refuses this depth:
        # the point is that the guard has its own explicit stack and does not
        # raise on a document deeper than the interpreter's frame limit.
        deep: dict = {}
        cur = deep
        for _ in range(50000):
            nxt: dict = {}
            cur["a"] = nxt
            cur = nxt
        self.assertTrue(identity_store._json_too_deep(deep))

    def test_the_depth_bound_is_exact_and_counts_containers(self):
        def nest(n):
            return json.loads('{"a":' * n + "1" + "}" * n)

        self.assertFalse(identity_store._json_too_deep(nest(MAX_JSON_DEPTH)))
        self.assertTrue(identity_store._json_too_deep(nest(MAX_JSON_DEPTH + 1)))
        # A list nests the same way a dict does, and answers the same: the
        # bound counts containers, so the scalar a dict has at the bottom and
        # a list does not cannot shift it by one.
        def brackets(n):
            return json.loads("[" * n + "]" * n)

        self.assertFalse(identity_store._json_too_deep(brackets(MAX_JSON_DEPTH)))
        self.assertTrue(identity_store._json_too_deep(brackets(MAX_JSON_DEPTH + 1)))
        # Width is not depth: a wide, flat document is store-shaped.
        wide = {str(i): list(range(100)) for i in range(500)}
        self.assertFalse(identity_store._json_too_deep(wide))

    def test_stale_tmp_files_swept_on_write(self):
        stale = self.root / ".dinfo.json.stale123"
        stale.write_text("half-written")
        old = time.time() - 7200
        os.utime(stale, (old, old))
        fresh = self.root / ".dinfo.json.fresh456"
        fresh.write_text("concurrent writer")
        self.store.save_public({"did": "123"})
        self.assertFalse(stale.exists())
        self.assertTrue(fresh.exists())  # too new: might be a live writer

    def test_write_private_creates_parent_and_0600(self):
        path = self.root / "deep" / "nested" / "file"
        write_private(path, "x")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_store_paths_stay_inside_root(self):
        for p in (self.store.dinfo_path, self.store.secrets_path, self.store.uci_path):
            self.assertEqual(p.parent, self.root)
        with self.assertRaises(ValueError):
            self.store._child("../evil.json")

    def test_concurrent_save_public_keeps_files_consistent(self):
        errors: list[BaseException] = []

        def worker(i: int) -> None:
            try:
                self.store.save_public({"did": f"1990{i:06d}", "token": f"tok{i}"})
            except BaseException as exc:  # noqa: BLE001 - surface in main thread
                errors.append(exc)

        threads = [Thread(target=worker, args=(i,)) for i in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        info = json.loads(self.store.dinfo_path.read_text())
        sec = json.loads(self.store.secrets_path.read_text())
        # All three files come from the same locked write cycle: the uci
        # token must match secrets.json exactly.
        uci = self.store.uci_path.read_text()
        self.assertIn(f"option token '{sec['token']}'", uci)
        self.assertTrue(str(info["did"]).startswith("1990"))
        leftovers = [p.name for p in self.root.iterdir() if p.name.startswith(".")]
        self.assertEqual(leftovers, [])


class StoreRootTests(unittest.TestCase):
    """$IDENTITY_DIR is the one attacker-reachable path in the store."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_root_with_traversal_is_refused(self):
        for root in (
            self.root / ".." / "elsewhere",
            Path("/work/identity/current/../../../etc"),
            Path(".."),
            Path("../../etc"),
        ):
            with self.subTest(root=root):
                with self.assertRaises(ValueError):
                    IdentityStore(root)

    def test_traversal_is_refused_even_when_it_cancels_out(self):
        # normpath would collapse this to a path inside the root; a ".."
        # arriving in $IDENTITY_DIR is a traversal attempt either way.
        with self.assertRaises(ValueError):
            IdentityStore(self.root / "sub" / ".." / "sub")

    def test_empty_or_nul_root_is_refused(self):
        for root in ("", "   ", "/work/identity\x00/current"):
            with self.subTest(root=root):
                with self.assertRaises(ValueError):
                    IdentityStore(root)

    def test_non_path_root_is_refused_as_a_value_error(self):
        # Callers only handle ValueError; a TypeError out of os.fspath would
        # surface as a 500 instead of a rejected config.
        for root in (None, 5, ["/work"], object()):
            with self.subTest(root=root):
                with self.assertRaises(ValueError):
                    IdentityStore(root)

    def test_root_is_pinned_absolute_against_a_later_chdir(self):
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(self.root)
        store = IdentityStore(Path("identity/current"))
        self.assertTrue(store.root.is_absolute())
        store.save_public({"did": "123"})
        os.chdir(tempfile.gettempdir())
        # Still the same directory: the store did not follow the process.
        self.assertEqual(store.dinfo()["did"], "123")
        self.assertTrue((self.root / "identity" / "current" / "dinfo.json").is_file())

    def test_redundant_root_spellings_collapse_to_one_store(self):
        a = IdentityStore(Path(f"{self.root}//sub/./"))
        b = IdentityStore(self.root / "sub")
        self.assertEqual(a.root, b.root)
        a.save_public({"did": "123"})
        self.assertEqual(b.dinfo()["did"], "123")

    def test_every_store_path_stays_directly_under_root(self):
        store = IdentityStore(self.root)
        for path in (store.dinfo_path, store.secrets_path, store.uci_path, store.lock_path):
            self.assertEqual(path.parent, store.root)
        for name in ("../evil.json", "sub/dinfo.json", "dinfo.json/x", "", LOCK_FILE):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    store._child(name)

    def test_writes_land_only_in_root(self):
        store = IdentityStore(self.root / "current")
        store.save_public({"did": "123", "token": "tok-abc", "miot_key": "k"})
        store.set_bound(True)
        outside = sorted(p.name for p in self.root.iterdir())
        self.assertEqual(outside, ["current"])
        self.assertEqual(
            sorted(p.name for p in (self.root / "current").iterdir()),
            sorted(["dinfo.json", "secrets.json", "uci-miio_ot", LOCK_FILE]),
        )


class SymlinkAndOversizeTests(unittest.TestCase):
    """A file planted where a store file belongs is corrupt, never followed."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "current"
        self.store = IdentityStore(self.root)
        self.outside = Path(self.tmp.name) / "outside.json"
        self.outside.write_text('{"did": "100000001", "miot_key": "leaked"}')

    def tearDown(self):
        self.tmp.cleanup()

    def test_symlinked_dinfo_is_not_read(self):
        self.root.mkdir(parents=True, exist_ok=True)
        self.store.dinfo_path.symlink_to(self.outside)
        # Reading through the symlink would import the production DID.
        self.assertEqual(self.store.dinfo()["did"], "")

    def test_symlinked_secrets_is_not_read(self):
        self.root.mkdir(parents=True, exist_ok=True)
        self.store.secrets_path.symlink_to(self.outside)
        self.assertEqual(self.store.secrets(), {})
        self.assertNotIn("key", self.store.response_dinfo()["params"])

    def test_symlinked_store_file_is_quarantined_without_touching_the_target(self):
        self.root.mkdir(parents=True, exist_ok=True)
        self.store.secrets_path.symlink_to(self.outside)
        before = self.outside.read_text()
        self.store.save_public({"did": "123", "miot_key": "mine"})
        # The symlink itself was renamed aside; the file it pointed at is
        # untouched, and never became the store's secrets.
        self.assertTrue((self.root / "secrets.json.corrupt").is_symlink())
        self.assertEqual(self.outside.read_text(), before)
        self.assertFalse(self.store.secrets_path.is_symlink())
        self.assertEqual(self.store.secrets()["miot_key"], "mine")

    def test_oversized_store_file_is_corrupt_not_loaded(self):
        self.root.mkdir(parents=True, exist_ok=True)
        with open(self.store.dinfo_path, "w", encoding="utf-8") as fh:
            fh.write('{"did": "123", "pad": "')
            fh.write("x" * (MAX_STORE_BYTES + 16))
            fh.write('"}')
        self.assertEqual(self.store.dinfo()["did"], "")
        self.store.save_public({"did": "456"})
        self.assertTrue((self.root / "dinfo.json.corrupt").is_file())
        self.assertEqual(self.store.dinfo()["did"], "456")

    def test_read_json_caps_size_and_reads_utf8(self):
        big = Path(self.tmp.name) / "big.json"
        big.write_text('{"a": "' + "x" * (MAX_STORE_BYTES + 16) + '"}')
        self.assertEqual(read_json(big), {})
        # write_private writes utf-8; read_json must not use the locale.
        uni = Path(self.tmp.name) / "uni.json"
        write_json(uni, {"model": "\u5c0f\u7c73\u8def\u7531\u5668"})
        self.assertEqual(read_json(uni)["model"], "\u5c0f\u7c73\u8def\u7531\u5668")

    def test_quarantined_secrets_are_not_world_readable(self):
        self.root.mkdir(parents=True, exist_ok=True)
        self.store.secrets_path.write_text("{broken", encoding="utf-8")
        os.chmod(self.store.secrets_path, 0o644)
        self.store.save_public({"did": "123", "miot_key": "k"})
        corrupt = self.root / "secrets.json.corrupt"
        self.assertEqual(stat.S_IMODE(os.stat(corrupt).st_mode), 0o600)

    def test_fifo_in_place_of_a_store_file_does_not_block(self):
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            os.mkfifo(self.store.dinfo_path)
        except (AttributeError, OSError) as exc:
            self.skipTest(f"mkfifo unavailable: {exc}")
        # A blocking open would hang the reader forever.
        self.assertEqual(self.store.dinfo()["did"], "")


class ReadJsonNeverRaisesTests(unittest.TestCase):
    """read_json() says "{} for anything unusable"; a path can be unusable too.

    The stat was ahead of the try, and Path.is_file() only swallows ENOENT,
    ENOTDIR, EBADF and ELOOP. Everything else came back out of a reader that
    promises it never will — and out of luci/luci_shim.py profile(), which
    calls this on the unauthenticated api/xqsystem/init_info route. See
    lib/test_luci_shim.py for that half.

    The sibling readers are asserted alongside, not because they were broken,
    but because "the file cannot be reached" has to mean one thing across the
    four of them: this is the reader that disagreed.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_directory_that_cannot_be_searched_reads_as_absent(self):
        locked = self.root / "locked"
        locked.mkdir()
        target = locked / "dinfo.json"
        target.write_text('{"did": "123"}', encoding="utf-8")
        os.chmod(locked, 0o000)
        try:
            if os.access(target, os.R_OK):
                # root ignores the mode bits, so there is no EACCES to see.
                self.skipTest("this uid can search a 0000 directory")
            self.assertEqual(read_json(target), {})
        finally:
            os.chmod(locked, 0o700)

    def test_a_real_store_file_behind_that_directory_reads_as_absent(self):
        """The store's own files, over a root whose mode changed under it.

        The store *methods* are a different contract and keep it: dinfo() takes
        the flock first, and _open_lock_file() propagates deliberately ("the
        lock file is not what it should be" has to stop a read-modify-write
        cycle). luci/luci_shim.py store_dinfo() is what absorbs that one. This
        is only about the helper, which promises the opposite.
        """
        root = self.root / "current"
        store = IdentityStore(root)
        store.save_public({"did": "123", "miot_key": "k"})
        os.chmod(root, 0o000)
        try:
            if os.access(store.dinfo_path, os.R_OK):
                self.skipTest("this uid can search a 0000 directory")
            self.assertEqual(read_json(store.dinfo_path), {})
            self.assertEqual(read_json(store.secrets_path), {})
        finally:
            os.chmod(root, 0o700)

    def test_a_path_too_long_to_stat_reads_as_absent(self):
        # ENAMETOOLONG, the other errno Path.is_file() re-raises. $IDENTITY_DIR
        # is hand-edited, so the length of the path is a caller's value.
        self.assertEqual(read_json(self.root / ("a" * 5000)), {})
        self.assertEqual(read_json(Path("/".join(["a"] * 3000))), {})

    def test_a_nul_or_surrogate_in_the_path_reads_as_absent(self):
        # The two non-OSError spellings of "no such file": stat() raises
        # ValueError for the NUL and UnicodeEncodeError for the surrogate.
        for name in ("a\x00b.json", "a\ud800b.json"):
            with self.subTest(name=name.encode("unicode_escape")):
                self.assertEqual(read_json(self.root / name), {})

    def test_the_readable_cases_still_answer(self):
        """The guard must not have turned every read into {}."""
        good = self.root / "good.json"
        write_json(good, {"did": "123"})
        self.assertEqual(read_json(good)["did"], "123")
        self.assertEqual(read_json(self.root / "missing.json"), {})
        self.assertEqual(read_json(self.root), {})  # a directory


class JunkJsonTests(unittest.TestCase):
    """dinfo.json/secrets.json can be hand-edited: nothing read is trusted."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = IdentityStore(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def _plant(self, path: Path, data) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")

    def test_non_scalar_stored_values_never_reach_a_miio_reply(self):
        self._plant(
            self.store.dinfo_path,
            {"did": ["100000001"], "mac": {"a": 1}, "model": [], "vendor": None},
        )
        self._plant(self.store.secrets_path, {"miot_key": {"k": "v"}})
        params = self.store.response_dinfo()["params"]
        for value in params.values():
            self.assertIsInstance(value, (str, int, list), value)
        self.assertNotIn("did", params)
        self.assertNotIn("mac", params)
        self.assertNotIn("key", params)
        # Defaults fill in for the junk, so the reply stays well-formed.
        self.assertEqual(params["model"], "xiaomi.router.rd08")
        self.assertEqual(params["vendor"], "xiaomi")
        self.assertEqual(params["sc_type"], [1])
        # And the reply is JSON-encodable, which is all mock_ot asks of it.
        json.dumps(params)

    def test_dinfo_re_types_stored_values(self):
        self._plant(self.store.dinfo_path, {"did": 1990000423, "mac": ["x"], "bound": "yes"})
        info = self.store.dinfo()
        self.assertEqual(info["did"], "1990000423")
        self.assertEqual(info["mac"], "")
        self.assertIs(info["bound"], True)

    def test_planted_string_false_is_not_bound(self):
        # bool("false") is True. save_public now coerces the incoming flag,
        # but a leftover/hand-edited dinfo.json still went through bool() in
        # dinfo() and in _write_uci, so option bound '1' came back on the
        # next token rewrite.
        for value in ("false", "False", "0", "no", "off", ""):
            with self.subTest(value=value):
                self._plant(
                    self.store.dinfo_path, {"did": 1990000423, "bound": value}
                )
                self.assertIs(self.store.dinfo()["bound"], False, value)
                self.store._write_uci({"bound": value}, {})
                self.assertIn("option bound '0'", self.store.uci_path.read_text())

    def test_accept_ntoken_does_not_revive_planted_false_bound(self):
        self._plant(self.store.dinfo_path, {"did": 1990000423, "bound": "false"})
        self.store.accept_ntoken("tokentoken123456", overwrite=True)
        self.assertIs(self.store.dinfo()["bound"], False)
        self.assertIn("option bound '0'", self.store.uci_path.read_text())

    def test_dinfo_exposes_display_name_and_routername(self):
        self._plant(
            self.store.dinfo_path,
            {
                "did": 1990000423,
                "displayName": "Xiaomi BE6500 Pro",
                "routername": "rd08_minet_0206",
            },
        )
        info = self.store.dinfo()
        self.assertEqual(info["displayName"], "Xiaomi BE6500 Pro")
        self.assertEqual(info["routername"], "rd08_minet_0206")
        self.assertEqual(info["did"], "1990000423")

    def test_stored_values_are_bounded_on_the_way_out(self):
        self._plant(self.store.dinfo_path, {"model": "m" * (MAX_PUBLIC * 4)})
        self._plant(self.store.secrets_path, {"miot_key": "k" * (MAX_SECRET * 4)})
        self.assertEqual(len(self.store.dinfo()["model"]), MAX_PUBLIC)
        self.assertEqual(len(self.store.secrets()["miot_key"]), MAX_SECRET)

    def test_secrets_drops_non_scalar_values(self):
        self._plant(
            self.store.secrets_path,
            {"token": ["tok"], "country": {"c": 1}, "miot_key": "good", "bind_key": 5},
        )
        sec = self.store.secrets()
        self.assertEqual(sec, {"miot_key": "good", "bind_key": "5"})
        self.assertEqual(self.store.res_ot_config()["params"], {})

    def test_res_ot_config_uid_from_numeric_partner_id_on_disk(self):
        self._plant(self.store.secrets_path, {"partner_id": 42424242})
        params = self.store.res_ot_config()["params"]
        self.assertEqual(params["uid"], 42424242)
        self.assertIs(type(params["uid"]), int)
        self.assertEqual(params["country"], "cn")

    def test_non_scalar_stored_token_never_reaches_uci(self):
        self._plant(self.store.secrets_path, {"token": ["evil'\noption ssh '1'"]})
        self.store.set_bound(True)
        text = self.store.uci_path.read_text()
        self.assertNotIn("evil", text)
        self.assertNotIn("option ssh", text)
        self.assertNotIn("option token", text)

    def test_submitted_non_scalars_are_refused_not_stringified(self):
        for key in ("did", "model", "vendor", "mac", "source_host"):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    self.store.save_public({key: ["x"]})
        for key in ("miot_key", "token", "bind_key", "partner_id", "country"):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    self.store.save_public({key: {"x": 1}})
        self.assertFalse(self.store.dinfo_path.exists())

    def test_non_dict_body_is_refused(self):
        for body in ([], "did=1", 5, None):
            with self.subTest(body=body):
                with self.assertRaises(ValueError):
                    self.store.save_public(body)

    def test_non_string_ntoken_is_ignored(self):
        self.assertEqual(self.store.accept_ntoken(["tok"]), "")
        self.assertEqual(self.store.accept_ntoken({"t": 1}, overwrite=True), "")
        self.assertEqual(self.store.token_updated(None)["params"], "")


class ErrorMessageLeakTests(unittest.TestCase):
    """No error out of this module ever carries a stored value."""

    SECRET = "sekret-canary-value"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = IdentityStore(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def _assert_clean(self, exc: BaseException, *needles: str) -> None:
        for text in (str(exc), repr(exc), "".join(map(str, exc.args))):
            for needle in needles:
                self.assertNotIn(needle, text, f"{needle!r} leaked in {text!r}")

    def test_rejected_secret_values_are_never_echoed(self):
        for key in ("token", "bind_key"):
            for bad in (
                f"{self.SECRET}'",
                f"{self.SECRET}\nmore",
                f"{self.SECRET} x",
                f"{self.SECRET}\x00more",
                self.SECRET * 200,
            ):
                with self.subTest(key=key, bad=bad):
                    with self.assertRaises(ValueError) as ctx:
                        self.store.save_public({key: bad})
                    self._assert_clean(ctx.exception, "sekret", "canary")
                    self.assertIn(key, str(ctx.exception))

    def test_rejected_non_uci_secrets_are_never_echoed(self):
        for key in ("miot_key", "partner_id", "country"):
            for bad in (f"{self.SECRET}\nmore", self.SECRET * 200, [self.SECRET]):
                with self.subTest(key=key, bad=bad):
                    with self.assertRaises(ValueError) as ctx:
                        self.store.save_public({key: bad})
                    self._assert_clean(ctx.exception, "sekret", "canary")

    def test_rejected_public_values_are_never_echoed(self):
        for key in ("did", "model", "vendor", "mac", "source_host"):
            for bad in (f"{self.SECRET}\nmore", self.SECRET * 200, {"v": self.SECRET}):
                with self.subTest(key=key, bad=bad):
                    with self.assertRaises(ValueError) as ctx:
                        self.store.save_public({key: bad})
                    self._assert_clean(ctx.exception, "sekret", "canary")

    def test_lock_timeout_never_carries_a_stored_value(self):
        self.store.save_public(
            {"did": "123", "token": self.SECRET, "miot_key": self.SECRET}
        )
        fd = os.open(self.root / LOCK_FILE, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            store = IdentityStore(self.root, lock_timeout=0.05)
            calls = (
                lambda: store.save_public({"did": "1", "token": self.SECRET}),
                lambda: store.accept_ntoken(self.SECRET, overwrite=True),
                lambda: store.token_updated(self.SECRET),
                lambda: store.res_ot_config(self.SECRET),
                store.dinfo,
                store.secrets,
                store.response_dinfo,
                lambda: store.set_bound(True),
            )
            for call in calls:
                with self.assertRaises(TimeoutError) as ctx:
                    call()
                self._assert_clean(ctx.exception, "sekret", "canary")
                self.assertIn(LOCK_FILE, str(ctx.exception) + " in-process")
        finally:
            os.close(fd)

    def test_root_errors_never_carry_a_stored_value(self):
        with self.assertRaises(ValueError) as ctx:
            IdentityStore(self.root / self.SECRET / "..")
        self._assert_clean(ctx.exception, "sekret", "canary")

    def test_upgrade_refusal_never_carries_a_stored_value(self):
        self.store.save_public({"did": "123", "token": self.SECRET})
        with self.store._locked(shared=True):
            with self.assertRaises(RuntimeError) as ctx:
                self.store.save_public({"did": "1", "token": self.SECRET})
            self._assert_clean(ctx.exception, "sekret", "canary")

    def test_stored_secrets_never_appear_in_a_repr_of_the_store(self):
        self.store.save_public({"did": "123", "token": self.SECRET})
        self._assert_clean(RuntimeError(repr(self.store)), "sekret", "canary")


class WriteAtomicityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = IdentityStore(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_write_private_fsyncs_data_before_the_rename(self):
        order: list[str] = []
        real_fsync, real_replace = os.fsync, os.replace

        def fsync(fd):
            order.append("fsync")
            return real_fsync(fd)

        def replace(src, dst):
            order.append("replace")
            return real_replace(src, dst)

        with mock.patch.object(os, "fsync", fsync), mock.patch.object(os, "replace", replace):
            write_private(self.root / "f", "payload")
        # Data fsynced first, then the rename, then the directory: the new
        # name can never reach disk ahead of its contents.
        self.assertEqual(order[:3], ["fsync", "replace", "fsync"])
        self.assertEqual((self.root / "f").read_text(), "payload")

    def test_failed_write_leaves_no_temp_file_and_no_partial_target(self):
        self.store.save_public({"did": "123", "token": "tok-abc"})
        before = self.store.dinfo_path.read_text()
        with mock.patch.object(os, "replace", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.store.save_public({"did": "456"})
        self.assertEqual(self.store.dinfo_path.read_text(), before)
        self.assertEqual([p.name for p in self.root.iterdir() if p.name.startswith(".")], [])

    def test_refused_body_leaves_the_store_untouched(self):
        self.store.save_public({"did": "123", "token": "tok-abc", "miot_key": "k"})
        snapshot = {
            p.name: p.read_bytes() for p in self.root.iterdir() if p.name != LOCK_FILE
        }
        for body in (
            {"did": "100000001", "token": "tok-new"},
            {"did": "456", "token": "bad'token"},
            {"did": "456", "model": ["x"]},
            {"did": "456", "source_host": "192.168.1.202:80"},
        ):
            with self.subTest(body=body):
                with self.assertRaises(ValueError):
                    self.store.save_public(body)
        # A body that is going to be refused must not half-apply: not the
        # public fields, not the secrets, not the uci file.
        self.assertEqual(
            {p.name: p.read_bytes() for p in self.root.iterdir() if p.name != LOCK_FILE},
            snapshot,
        )

    def test_corrupt_dinfo_does_not_desync_uci_from_secrets(self):
        self.store.save_public({"did": "123", "token": "tok-abc", "bound": True})
        self.store.dinfo_path.write_text("{broken", encoding="utf-8")
        # accept_ntoken rewrites uci from dinfo; a silently-empty read would
        # clear "option bound" while dinfo.json still claimed bound.
        self.store.accept_ntoken("tok-new", overwrite=True)
        self.assertTrue((self.root / "dinfo.json.corrupt").is_file())
        uci = self.store.uci_path.read_text()
        self.assertIn("option token 'tok-new'", uci)
        self.assertIn(f"option bound '{1 if self.store.dinfo()['bound'] else 0}'", uci)

    def test_corrupt_secrets_does_not_leave_a_stale_uci_token(self):
        self.store.save_public({"did": "123", "token": "tok-abc"})
        self.store.secrets_path.write_text("{broken", encoding="utf-8")
        self.store.set_bound(True)
        self.assertTrue((self.root / "secrets.json.corrupt").is_file())
        uci = self.store.uci_path.read_text()
        self.assertNotIn("tok-abc", uci)
        self.assertEqual(self.store.secrets(), {})
        self.assertIn("option bound '1'", uci)


def _mp_paired_writer(root: str, idx: int, iterations: int) -> None:
    """Child-process worker: write did + miot_key pairs that must stay matched.

    A reader that sees dinfo.json from one cycle and secrets.json from another
    would observe a did whose key does not match.
    """
    store = IdentityStore(Path(root), lock_timeout=30.0)
    for j in range(iterations):
        n = idx * 100000 + j
        did = f"199{n:07d}"
        store.save_public({"did": did, "miot_key": f"key-{did}"})


def _mp_writer(root: str, idx: int, iterations: int) -> None:
    """Child-process worker: hammer the store like shim/mock_ot would.

    Any exception makes the process exit nonzero, which the test asserts on.
    """
    store = IdentityStore(Path(root), lock_timeout=30.0)
    for j in range(iterations):
        n = idx * 100000 + j
        store.save_public({"did": f"199{n:07d}", "mac": "aa:bb:cc:dd:ee:ff", "token": f"tok{n}"})
        store.accept_ntoken(f"tok{n}", overwrite=True)
        store.set_bound(j % 2 == 0)


def _mp_holder(root: str, held: "multiprocessing.synchronize.Event", release: "multiprocessing.synchronize.Event") -> None:
    """Child-process worker: hold the write lock until told to release."""
    store = IdentityStore(Path(root), lock_timeout=30.0)
    with store._locked():
        held.set()
        release.wait(timeout=30.0)


class LockFilePlantingTests(unittest.TestCase):
    """identity.lock is a fixed leaf name under a writable root.

    dinfo.json and secrets.json have been opened O_NOFOLLOW for a while; the
    lock file was the one that still followed. Both consequences are checked
    here, because the second one is the quiet one:

      * the fchmod landed on whatever the symlink pointed at, so any file this
        uid owns could be forced to 0600 by planting a link to it;
      * the flock landed on that inode too, so a process holding the symlinked
        root and one holding a real lock file excluded nothing. The store would
        have reported the lock as taken while two write cycles ran over
        dinfo/secrets/uci at once.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = self.base / "current"
        self.root.mkdir(parents=True)
        self.store = IdentityStore(self.root, lock_timeout=0.2)

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_symlinked_lock_file_is_refused_not_followed(self):
        victim = self.base / "victim.conf"
        victim.write_text("not the store's to touch\n", encoding="utf-8")
        os.chmod(victim, 0o644)
        (self.root / LOCK_FILE).symlink_to(victim)
        with self.assertRaises(OSError) as ctx:
            with self.store._locked():
                pass
        self.assertEqual(ctx.exception.errno, errno.ELOOP)
        self.assertEqual(stat.S_IMODE(os.stat(victim).st_mode), 0o644)
        self.assertEqual(victim.read_text(encoding="utf-8"), "not the store's to touch\n")

    def test_a_write_cycle_refuses_rather_than_running_unlocked(self):
        # The point of raising: save_public() is a read-modify-write over three
        # files. Proceeding without the lock is worse than failing.
        (self.root / LOCK_FILE).symlink_to(self.base / "elsewhere.lock")
        with self.assertRaises(OSError):
            self.store.save_public({"did": "1990000423"})
        self.assertFalse(self.store.dinfo_path.exists())

    def test_a_dangling_symlink_does_not_get_created_through(self):
        # O_CREAT through a dangling symlink creates the *target*. That is how
        # a file appears outside the root with this uid's ownership.
        target = self.base / "created-outside.lock"
        (self.root / LOCK_FILE).symlink_to(target)
        with self.assertRaises(OSError):
            with self.store._locked():
                pass
        self.assertFalse(target.exists())

    def test_a_fifo_in_place_of_the_lock_file_is_refused(self):
        try:
            os.mkfifo(self.root / LOCK_FILE)
        except (AttributeError, OSError) as exc:
            self.skipTest(f"mkfifo unavailable: {exc}")
        # O_NONBLOCK keeps the open from parking; S_ISREG is what refuses it.
        # flock on a fifo succeeds and excludes nothing useful.
        with self.assertRaises(ValueError) as ctx:
            with self.store._locked():
                pass
        self.assertIn(LOCK_FILE, str(ctx.exception))

    def test_a_directory_in_place_of_the_lock_file_is_refused(self):
        (self.root / LOCK_FILE).mkdir()
        with self.assertRaises(OSError) as ctx:
            with self.store._locked():
                pass
        self.assertEqual(ctx.exception.errno, errno.EISDIR)

    def test_a_refused_lock_does_not_leak_a_descriptor(self):
        try:
            os.mkfifo(self.root / LOCK_FILE)
        except (AttributeError, OSError) as exc:
            self.skipTest(f"mkfifo unavailable: {exc}")
        fd_dir = "/proc/self/fd"
        if not os.path.isdir(fd_dir):
            self.skipTest(f"{fd_dir} unavailable")
        before = len(os.listdir(fd_dir))
        for _ in range(40):
            with self.assertRaises(ValueError):
                with self.store._locked():
                    pass
        self.assertLess(len(os.listdir(fd_dir)) - before, 8)

    def test_the_ordinary_lock_file_is_unchanged_by_all_this(self):
        self.store.save_public({"did": "1990000423"})
        lock = self.root / LOCK_FILE
        self.assertTrue(lock.is_file())
        self.assertFalse(lock.is_symlink())
        self.assertEqual(stat.S_IMODE(os.stat(lock).st_mode), 0o600)
        # A real lock file left world-readable is still tightened on open.
        os.chmod(lock, 0o644)
        with self.store._locked():
            pass
        self.assertEqual(stat.S_IMODE(os.stat(lock).st_mode), 0o600)


class CrossProcessLockTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = IdentityStore(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_lock_file_created_0600_and_not_a_store_file(self):
        self.store.save_public({"did": "123"})
        lock = self.root / LOCK_FILE
        self.assertTrue(lock.is_file())
        self.assertEqual(stat.S_IMODE(os.stat(lock).st_mode), 0o600)
        # The lock file is infrastructure, not request-addressable store data.
        with self.assertRaises(ValueError):
            self.store._child(LOCK_FILE)

    def test_locked_is_reentrant_in_same_thread(self):
        with self.store._locked():
            with self.store._locked():
                info = self.store.save_public({"did": "123"})
        self.assertEqual(info["did"], "123")

    def test_second_instance_blocks_then_proceeds(self):
        # flock is per open-file-description: a second IdentityStore on the
        # same root contends exactly like a separate process would.
        other = IdentityStore(self.root, lock_timeout=0.2)
        with self.store._locked():
            with self.assertRaises(TimeoutError):
                other.save_public({"did": "123"})
        # Lock released: the same call now succeeds.
        self.assertEqual(other.save_public({"did": "123"})["did"], "123")

    def test_timeout_against_foreign_flock_holder(self):
        # Simulate an unrelated process holding the lock file.
        self.root.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.root / LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            store = IdentityStore(self.root, lock_timeout=0.2)
            start = time.monotonic()
            with self.assertRaises(TimeoutError):
                store.accept_ntoken("some-token")
            self.assertLess(time.monotonic() - start, 5.0)
        finally:
            os.close(fd)

    def test_timeout_error_never_contains_token(self):
        self.store.save_public({"token": "sekret-stored-token"})
        fd = os.open(self.root / LOCK_FILE, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            store = IdentityStore(self.root, lock_timeout=0.2)
            try:
                store.save_public({"did": "123", "token": "sekret-new-token"})
            except TimeoutError as exc:
                self.assertNotIn("sekret", str(exc))
                self.assertNotIn("sekret", repr(exc))
            else:
                self.fail("expected TimeoutError")
        finally:
            os.close(fd)

    def test_lock_held_by_child_process_times_out_then_recovers(self):
        held = multiprocessing.Event()
        release = multiprocessing.Event()
        proc = multiprocessing.Process(
            target=_mp_holder, args=(str(self.root), held, release)
        )
        proc.start()
        try:
            self.assertTrue(held.wait(timeout=10.0), "child never took the lock")
            store = IdentityStore(self.root, lock_timeout=0.2)
            with self.assertRaises(TimeoutError):
                store.save_public({"did": "123"})
            release.set()
            proc.join(timeout=10.0)
            self.assertEqual(proc.exitcode, 0)
            # Child exited, kernel dropped its flock: writes work again.
            self.assertEqual(store.save_public({"did": "123"})["did"], "123")
        finally:
            release.set()
            if proc.is_alive():
                proc.terminate()
                proc.join(timeout=10.0)

    def test_multiprocess_writers_keep_files_consistent(self):
        procs = [
            multiprocessing.Process(target=_mp_writer, args=(str(self.root), i, 25))
            for i in range(4)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=120.0)
        self.assertTrue(all(p.exitcode == 0 for p in procs), [p.exitcode for p in procs])
        # All three files must reflect one coherent final write cycle.
        info = json.loads(self.store.dinfo_path.read_text())
        sec = json.loads(self.store.secrets_path.read_text())
        uci = self.store.uci_path.read_text()
        self.assertIn(f"option token '{sec['token']}'", uci)
        self.assertTrue(str(info["did"]).startswith("199"), info["did"])
        self.assertEqual(info["mac"], "aa:bb:cc:dd:ee:ff")
        # No lost-update artifacts: no quarantine files, no temp leftovers.
        names = sorted(p.name for p in self.root.iterdir())
        self.assertNotIn("dinfo.json.corrupt", names)
        self.assertNotIn("secrets.json.corrupt", names)
        self.assertEqual([n for n in names if n.startswith(".")], [])
        self.assertEqual(
            names, sorted(["dinfo.json", "secrets.json", "uci-miio_ot", LOCK_FILE])
        )


class LockTimeoutClampTests(unittest.TestCase):
    """One number feeds two waits, and they disagreed about odd values.

    _locked() passes it to `self._lock.acquire(timeout=...)` for the threads
    sharing the instance, and builds the deadline _flock_with_deadline() polls
    against for the other processes. The only failure its docstring promises is
    TimeoutError, and nothing holding this store catches anything else. What the
    two waits actually did with an odd value, before the clamp:

      nan   ValueError out of the acquire; a deadline that never expires
      inf   OverflowError out of the acquire; a deadline that never expires
      -1    "block forever" to the acquire; a deadline already in the past
      -2    ValueError out of the acquire
      1e9   no error at either wait, and not a timeout by any reading

    The pair that matters most is nan/inf: the exception from the first wait is
    the only thing that ends the call, because the deadline it produced cannot.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_the_clamp_maps_each_odd_value_to_a_usable_wait(self):
        default = identity_store.DEFAULT_LOCK_TIMEOUT
        ceiling = identity_store.MAX_LOCK_TIMEOUT
        cases = (
            (float("nan"), default),
            (float("inf"), default),
            (float("-inf"), default),
            (-1.0, default),
            (-2.0, default),
            ("abc", default),
            (None, default),
            (object(), default),
            # 0 is kept: acquire(timeout=0) plus one LOCK_NB attempt is "tell
            # me now whether the store is busy", and unlike settimeout() it
            # cannot mean "block forever" here.
            (0.0, 0.0),
            (0.25, 0.25),
            (ceiling, ceiling),
            # Capped rather than refused: a caller did choose it.
            (1e9, ceiling),
            # A string that parses is still a number a caller meant.
            ("2.5", 2.5),
        )
        for value, want in cases:
            with self.subTest(value=repr(value)):
                self.assertEqual(identity_store._safe_lock_timeout(value), want)

    def test_a_store_built_with_an_odd_timeout_still_has_a_usable_one(self):
        for value in (float("nan"), float("inf"), -1.0, -2.0, "abc", 1e9):
            with self.subTest(value=repr(value)):
                store = IdentityStore(self.root, lock_timeout=value)
                self.assertTrue(math.isfinite(store.lock_timeout))
                self.assertGreaterEqual(store.lock_timeout, 0.0)
                self.assertLessEqual(
                    store.lock_timeout, identity_store.MAX_LOCK_TIMEOUT
                )

    def test_an_uncontended_lock_is_taken_whatever_the_timeout_said(self):
        # The clamp must not turn a working store into a broken one: with
        # nothing holding the lock, every one of these still writes.
        for value in (float("nan"), float("inf"), -1.0, "abc", 1e9):
            with self.subTest(value=repr(value)):
                store = IdentityStore(self.root, lock_timeout=value)
                self.assertEqual(store.save_public({"did": "123"})["did"], "123")

    def test_a_nan_timeout_ends_in_a_timeouterror_not_a_wait(self):
        """The case the clamp is for: the wait has to end, and end correctly.

        Before it, `acquire(timeout=nan)` raised ValueError -- not the
        TimeoutError this store documents, and not something its callers catch
        -- while the deadline handed to the flock wait could never expire. So
        the ceiling was gone and an unrelated exception type was standing in
        for it.

        The flock is held from a second open file description in this process.
        flock is per-ofd, so that contends exactly as another process would;
        test_timeout_against_foreign_flock_holder uses the same arrangement.
        """
        self.root.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.root / LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            store = IdentityStore(self.root, lock_timeout=float("nan"))
            # The clamp fell back to the default, so bring the wait down to
            # something a test can sit through without changing what is tested.
            store.lock_timeout = 0.2
            start = time.monotonic()
            with self.assertRaises(TimeoutError):
                store.save_public({"did": "123"})
            self.assertLess(time.monotonic() - start, 5.0)
        finally:
            os.close(fd)

    def test_the_per_call_override_is_clamped_too(self):
        # _locked(timeout=...) is a second way into the same deadline, and it
        # took `float(timeout)` with no check at all.
        self.root.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.root / LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            store = IdentityStore(self.root)
            for value in (float("nan"), float("inf"), -1.0):
                with self.subTest(value=repr(value)):
                    start = time.monotonic()
                    with self.assertRaises(TimeoutError):
                        with store._locked(timeout=value):
                            pass
                    # The fallback is DEFAULT_LOCK_TIMEOUT, so this bounds the
                    # wait without asserting the exact number.
                    self.assertLess(
                        time.monotonic() - start,
                        identity_store.DEFAULT_LOCK_TIMEOUT + 5.0,
                    )
        finally:
            os.close(fd)

    def test_a_deadline_that_cannot_expire_is_no_longer_reachable(self):
        # The hang itself, at the wait that had no defence of its own: with a
        # NaN deadline _flock_with_deadline() polls forever, because every
        # comparison against NaN is false and min(_LOCK_POLL, nan) is
        # _LOCK_POLL. Asserted directly so the clamp above is known to be the
        # only thing standing between a caller and this loop.
        self.root.mkdir(parents=True, exist_ok=True)
        holder = os.open(self.root / LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
        waiter = os.open(self.root / LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(holder, fcntl.LOCK_EX)
            store = IdentityStore(self.root)
            done = []

            def wait():
                try:
                    store._flock_with_deadline(
                        waiter, time.monotonic() + float("nan")
                    )
                    done.append("acquired")
                except BaseException as exc:  # noqa: BLE001
                    done.append(type(exc).__name__)

            thread = Thread(target=wait, daemon=True)
            thread.start()
            thread.join(1.0)
            self.assertTrue(
                thread.is_alive(),
                "a NaN deadline used to be unbounded here; if it now ends on "
                "its own, this test is describing behaviour that changed and "
                "the clamp's docstring needs rereading",
            )
            self.assertEqual(done, [])
            # Release so the daemon thread finishes rather than being abandoned
            # mid-poll for the rest of the run.
            fcntl.flock(holder, fcntl.LOCK_UN)
            thread.join(5.0)
            self.assertEqual(done, ["acquired"])
        finally:
            os.close(waiter)
            os.close(holder)


class SharedReadLockTests(unittest.TestCase):
    """Public reads take the write lock in shared mode (fcntl LOCK_SH)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.store = IdentityStore(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_reads_time_out_against_exclusive_writer(self):
        self.store.save_public({"did": "123", "token": "sekret-tok"})
        fd = os.open(self.root / LOCK_FILE, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            reader = IdentityStore(self.root, lock_timeout=0.2)
            for method in (reader.dinfo, reader.secrets, reader.response_dinfo):
                start = time.monotonic()
                with self.assertRaises(TimeoutError) as ctx:
                    method()
                self.assertLess(time.monotonic() - start, 5.0)
                # Timeout message names only the lock file, never a value.
                self.assertNotIn("sekret", str(ctx.exception))
                self.assertNotIn("sekret", repr(ctx.exception))
        finally:
            os.close(fd)

    def test_shared_readers_do_not_block_each_other_but_block_writers(self):
        self.store.save_public({"did": "123", "token": "tok-abc"})
        # Simulate a concurrent reader in another process holding LOCK_SH.
        fd = os.open(self.root / LOCK_FILE, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH)
            other = IdentityStore(self.root, lock_timeout=0.2)
            self.assertEqual(other.dinfo()["did"], "123")
            self.assertEqual(other.secrets()["token"], "tok-abc")
            # The exclusive write lock must still wait for the reader.
            with self.assertRaises(TimeoutError):
                other.save_public({"did": "456"})
        finally:
            os.close(fd)
        # Reader gone: the write succeeds again.
        self.assertEqual(other.save_public({"did": "456"})["did"], "456")

    def test_reads_reentrant_under_held_write_lock(self):
        # save_public returns self.dinfo() inside the exclusive lock; nested
        # shared reads must reuse it instead of deadlocking on a second fd.
        with self.store._locked():
            self.store.save_public({"did": "123", "miot_key": "k"})
            info = self.store.dinfo()
            sec = self.store.secrets()
            params = self.store.response_dinfo()["params"]
        self.assertEqual(info["did"], "123")
        self.assertEqual(sec["miot_key"], "k")
        self.assertEqual(params["did"], 123)

    def test_shared_lock_cannot_upgrade_to_exclusive(self):
        with self.store._locked(shared=True):
            with self.assertRaises(RuntimeError):
                self.store.save_public({"did": "123"})
        # Fully released afterwards: a plain write works.
        self.assertEqual(self.store.save_public({"did": "123"})["did"], "123")

    def test_shared_lock_opens_existing_file_rdonly_without_creat(self):
        self.store.save_public({"did": "123"})
        recorded: list[tuple[str, int]] = []
        real_open = os.open

        def spy(path, flags, *rest):
            recorded.append((os.fspath(path), flags))
            return real_open(path, flags, *rest)

        with mock.patch.object(identity_store.os, "open", spy):
            info = self.store.dinfo()
        self.assertEqual(info["did"], "123")
        lock_flags = [f for p, f in recorded if Path(p).name == LOCK_FILE]
        self.assertEqual(len(lock_flags), 1)
        flags = lock_flags[0]
        self.assertEqual(flags & getattr(os, "O_ACCMODE", 3), os.O_RDONLY)
        self.assertFalse(flags & os.O_RDWR)
        self.assertFalse(flags & os.O_CREAT)
        self.assertTrue(flags & os.O_NOFOLLOW)

    def test_exclusive_lock_still_creates_rdwr(self):
        recorded: list[tuple[str, int]] = []
        real_open = os.open

        def spy(path, flags, *rest):
            recorded.append((os.fspath(path), flags))
            return real_open(path, flags, *rest)

        with mock.patch.object(identity_store.os, "open", spy):
            self.store.save_public({"did": "123"})
        lock_flags = [f for p, f in recorded if Path(p).name == LOCK_FILE]
        self.assertTrue(lock_flags)
        flags = lock_flags[0]
        self.assertTrue(flags & os.O_RDWR)
        self.assertTrue(flags & os.O_CREAT)
        self.assertTrue(flags & os.O_NOFOLLOW)

    def test_shared_lock_missing_does_not_creat(self):
        recorded: list[tuple[str, int]] = []
        real_open = os.open

        def spy(path, flags, *rest):
            recorded.append((os.fspath(path), flags))
            return real_open(path, flags, *rest)

        with mock.patch.object(identity_store.os, "open", spy):
            info = self.store.dinfo()
        self.assertEqual(info["did"], "")
        lock_flags = [f for p, f in recorded if Path(p).name == LOCK_FILE]
        self.assertTrue(lock_flags)
        for flags in lock_flags:
            self.assertFalse(flags & os.O_CREAT)
            self.assertFalse(flags & os.O_RDWR)
        self.assertFalse((self.root / LOCK_FILE).exists())

    def test_shared_lock_missing_on_erofs_does_not_creat(self):
        def fake(path, flags, *rest):
            if flags & os.O_CREAT:
                raise OSError(errno.EROFS, "Read-only file system")
            raise OSError(errno.ENOENT, "No such file")

        with mock.patch.object(identity_store.os, "open", fake):
            info = self.store.dinfo()
        self.assertEqual(info["did"], "")
        self.assertFalse((self.root / LOCK_FILE).exists())

    def test_shared_lock_existing_on_erofs_uses_rdonly(self):
        self.store.save_public({"did": "123"})
        real_open = os.open

        def fake(path, flags, *rest):
            if Path(path).name == LOCK_FILE and (
                flags & os.O_RDWR or flags & os.O_CREAT
            ):
                raise OSError(errno.EROFS, "Read-only file system")
            return real_open(path, flags, *rest)

        with mock.patch.object(identity_store.os, "open", fake):
            info = self.store.dinfo()
        self.assertEqual(info["did"], "123")

    def test_response_dinfo_never_sees_split_did_key_across_processes(self):
        procs = [
            multiprocessing.Process(
                target=_mp_paired_writer, args=(str(self.root), i, 20)
            )
            for i in range(3)
        ]
        for p in procs:
            p.start()
        reader = IdentityStore(self.root, lock_timeout=30.0)
        try:
            deadline = time.monotonic() + 120.0
            checked = 0
            while any(p.is_alive() for p in procs):
                self.assertLess(time.monotonic(), deadline, "writers wedged")
                params = reader.response_dinfo()["params"]
                if "did" in params:
                    # did and key were written in one cycle: the shared-lock
                    # snapshot must never pair a did with a stale key.
                    self.assertEqual(params.get("key"), f"key-{params['did']}")
                    checked += 1
        finally:
            for p in procs:
                p.join(timeout=120.0)
        self.assertTrue(all(p.exitcode == 0 for p in procs), [p.exitcode for p in procs])
        self.assertGreater(checked, 0, "reader never observed a written identity")
        final = reader.response_dinfo()["params"]
        self.assertEqual(final["key"], f"key-{final['did']}")

    def test_read_for_update_propagates_non_enoent_oserror_without_wiping(self):
        self.store.save_public({"did": "keep-did-123"})
        self.store.accept_ntoken("keep-secret-tok", overwrite=True)

        with mock.patch.object(
            identity_store, "_load_store_json", side_effect=OSError(errno.EMFILE, "too many open files")
        ):
            with self.assertRaises(OSError):
                self.store.save_public({"did": "new-did"})
            with self.assertRaises(OSError):
                self.store.accept_ntoken("new-ntoken", overwrite=True)

        self.assertEqual(self.store.dinfo()["did"], "keep-did-123")
        self.assertEqual(self.store.secrets()["token"], "keep-secret-tok")


if __name__ == "__main__":
    unittest.main()
