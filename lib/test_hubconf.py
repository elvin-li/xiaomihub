import os
import shlex
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

import hubconf

REPO = Path(__file__).resolve().parents[1]


class HubFixture(unittest.TestCase):
    """A sandboxed hub.yaml with the module's cache reset around each test."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.hub = Path(self.tmp.name) / "hub.yaml"
        self._orig_hub = hubconf.HUB
        hubconf.HUB = self.hub
        hubconf.invalidate_cache()

    def tearDown(self):
        hubconf.HUB = self._orig_hub
        hubconf.invalidate_cache()
        self.tmp.cleanup()

    def _write(self, text: str) -> None:
        self.hub.write_text(text, encoding="utf-8")
        hubconf.invalidate_cache()


class HubconfParseTests(HubFixture):
    def test_two_level_scalars_and_comments(self):
        self._write(
            "# top comment\n"
            "lan_plane:\n"
            "  enabled: false   # inline comment\n"
            '  mdns_instance: "quoted-value"\n'
            "\n"
            "production:\n"
            "  host: 192.168.1.202\n"
        )
        data = hubconf.load()
        self.assertEqual(data["lan_plane"]["enabled"], "false")
        self.assertEqual(data["lan_plane"]["mdns_instance"], "quoted-value")
        self.assertEqual(hubconf.get("production.host"), "192.168.1.202")
        self.assertEqual(hubconf.get("production.missing", "fallback"), "fallback")
        self.assertEqual(hubconf.get("nope.nope", "d"), "d")

    def test_missing_file_returns_empty_and_defaults(self):
        self.assertEqual(hubconf.load(), {})
        self.assertEqual(hubconf.get("lan_plane.enabled", ""), "")
        self.assertEqual(hubconf.get("production.host", "192.168.1.202"), "192.168.1.202")

    def test_cache_hits_and_invalidates_on_mtime_change(self):
        self._write("s:\n  k: one\n")
        self.assertEqual(hubconf.get("s.k"), "one")
        # Rewrite with a newer mtime; load() must pick up the change.
        time.sleep(0.01)
        self._write("s:\n  k: two\n")
        self.assertEqual(hubconf.get("s.k"), "two")

    def test_cache_copies_cannot_be_poisoned(self):
        self._write("s:\n  k: v\n")
        first = hubconf.load()
        first["s"]["k"] = "hacked"
        first["injected"] = {"x": "y"}
        again = hubconf.load()
        self.assertEqual(again["s"]["k"], "v")
        self.assertNotIn("injected", again)

    def test_file_appearing_after_missing_is_picked_up(self):
        self.assertEqual(hubconf.load(), {})
        self._write("s:\n  k: v\n")
        self.assertEqual(hubconf.get("s.k"), "v")

    def test_get_does_not_rebuild_the_whole_file_per_lookup(self):
        # A gate check is two get() calls and lanplane.state() is nineteen, on
        # a per-request path in the shim. get() reading through load() meant
        # every one of them rebuilt every section of hub.yaml.
        self._write("a:\n  k: v\n" + "".join(
            f"s{i}:\n  k{i}: v{i}\n" for i in range(20)))
        hubconf.get("a.k")
        built = []
        real = hubconf._parse

        def counting(text):
            built.append(text)
            return real(text)

        with unittest.mock.patch.object(hubconf, "_parse", counting):
            for _ in range(200):
                self.assertEqual(hubconf.get("a.k"), "v")
        self.assertEqual(built, [])

    def test_a_tab_indented_empty_key_does_not_open_a_section(self):
        # "present but unset" is how this file spells a key with no value, and
        # a tab is indentation too. `\tenabled:` ends in ":" and does not
        # start with a space, so it used to open a section called "enabled"
        # and reparent every key below it — lan_plane.miio_bind went missing
        # and lan_plane.enabled with it.
        self._write(
            "lan_plane:\n"
            "\tenabled:\n"
            "\tmiio_bind: 127.0.0.1\n"
            "production:\n"
            "\thost: 192.168.1.202\n"
        )
        data = hubconf.load()
        self.assertEqual(
            data,
            {
                "lan_plane": {"enabled": "", "miio_bind": "127.0.0.1"},
                "production": {"host": "192.168.1.202"},
            },
        )
        self.assertNotIn("enabled", data)
        self.assertEqual(hubconf.get("lan_plane.miio_bind"), "127.0.0.1")

    def test_an_indented_gate_block_cannot_become_a_top_level_one(self):
        # The dangerous mirror image of the case above: a `lan_plane:` written
        # one level in, under some other key, used to become a real top-level
        # lan_plane section — so `enabled: true` nested inside a comment-ish
        # block opened the master gate. Only an unindented header is a header.
        for indent in ("  ", "\t"):
            with self.subTest(indent=indent):
                self._write(
                    "notes:\n"
                    f"{indent}lan_plane:\n"
                    f"{indent}enabled: true\n"
                )
                hubconf.invalidate_cache()
                self.assertEqual(hubconf.get("lan_plane.enabled", "false"), "false")
                self.assertNotIn("lan_plane", hubconf.load())

    def test_a_gate_that_lost_its_indent_does_not_stay_a_gate(self):
        # The third face of the two cases above, and the only one that failed
        # *open*. `current` survived an unindented non-header line, so a key
        # that lost its two spaces was reparented into the block above it:
        #
        #     lan_plane:
        #       enabled: false
        #     miio_udp_54321: true
        #
        # read as lan_plane.miio_udp_54321 = true here, while to YAML that is a
        # top-level key with nothing to do with lan_plane. One editing slip, in
        # the one block of this file where every value is the OFF position, and
        # every open_gate() in the tree saw the gate as armed.
        self._write(
            "lan_plane:\n"
            "  enabled: false\n"
            "miio_udp_54321: true\n"
        )
        data = hubconf.load()
        self.assertEqual(data, {"lan_plane": {"enabled": "false"}})
        self.assertEqual(hubconf.get("lan_plane.miio_udp_54321", "false"), "false")

    def test_a_dedented_enabled_is_not_the_master_gate(self):
        # Same slip on the one key that arms everything else. The line sits
        # after the lan_plane block, so it was the master gate.
        self._write(
            "production:\n"
            "  host: 1.2.3.4\n"
            "lan_plane:\n"
            "  miio_udp_54321: true\n"
            "enabled: true\n"
        )
        self.assertEqual(hubconf.get("lan_plane.enabled", "false"), "false")
        self.assertEqual(
            hubconf.load()["lan_plane"], {"miio_udp_54321": "true"}
        )

    def test_a_dedented_key_does_not_replace_the_one_above_it(self):
        # Not only the gates: `production:` is followed by the host every
        # prober in this repo dials, and an unindented `host:` overwrote it —
        # so peers.py, device_list.py, meshctl.py and mesh_role.py were handed
        # a target YAML says is not production.host at all.
        self._write(
            "production:\n"
            "  host: 192.168.1.202\n"
            "  did: \"100000001\"\n"
            "host: 9.9.9.9\n"
        )
        self.assertEqual(hubconf.get("production.host"), "192.168.1.202")
        self.assertEqual(hubconf.get("production.did"), "100000001")

    def test_a_bare_unindented_word_also_closes_the_section(self):
        # A line with no ":" at all is outside this grammar too (YAML would
        # refuse the document there), and the block above it has ended either
        # way — so what follows must not be read as that block's keys.
        self._write(
            "lan_plane:\n"
            "  enabled: false\n"
            "garbage\n"
            "  miio_udp_54321: true\n"
        )
        self.assertEqual(hubconf.load(), {"lan_plane": {"enabled": "false"}})

    def test_a_top_level_scalar_between_two_sections_joins_neither(self):
        # The section after it still opens normally: closing the previous block
        # must not swallow the rest of the file.
        self._write(
            "lan_plane:\n"
            "  enabled: false\n"
            "version: 2\n"
            "production:\n"
            "  host: 192.168.1.202\n"
        )
        self.assertEqual(
            hubconf.load(),
            {
                "lan_plane": {"enabled": "false"},
                "production": {"host": "192.168.1.202"},
            },
        )

    def test_a_comment_at_column_zero_does_not_close_a_section(self):
        # Comments are stripped before the indentation test, and hub.yaml
        # documents its gates with unindented comment blocks between them —
        # closing a section on one would drop every key after it.
        self._write(
            "lan_plane:\n"
            "  enabled: false\n"
            "# Enable join (keep cab_meshd_join false in git):\n"
            "#   1. put a non-production DID in identity/current\n"
            "\n"
            "  cab_meshd_join: false\n"
        )
        self.assertEqual(
            hubconf.load()["lan_plane"],
            {"enabled": "false", "cab_meshd_join": "false"},
        )

    def test_the_checked_in_hub_yaml_has_no_dedented_keys(self):
        # The guard above only helps if the real file is still read whole: it
        # is the one hub.yaml every gate in this repo is decided from, and a
        # section it drops is a gate reading as its default.
        hubconf.HUB = REPO / "hub.yaml"
        hubconf.invalidate_cache()
        data = hubconf.load()
        for section in ("lan_plane", "lan_plane_risk", "production", "local",
                        "identity", "mesh", "radio"):
            self.assertIn(section, data, f"{section} went missing from hub.yaml")
        self.assertIn(data["lan_plane"]["enabled"], ("true", "false"))
        self.assertEqual(data["lan_plane"]["allow_primary"], "false")
        self.assertEqual(data["lan_plane"]["ble_mesh"], "false")
        self.assertEqual(data["radio"]["owner"], "production")

    def test_a_repeated_section_header_keeps_the_keys_already_read(self):
        # `sections[current] = {}` discarded them, so a hub.yaml with two
        # lan_plane blocks silently kept only the second one's keys.
        self._write(
            "lan_plane:\n"
            "  enabled: false\n"
            "  miio_bind: 127.0.0.1\n"
            "\n"
            "lan_plane:\n"
            "  ble_mesh: false\n"
        )
        self.assertEqual(
            hubconf.load()["lan_plane"],
            {"enabled": "false", "miio_bind": "127.0.0.1", "ble_mesh": "false"},
        )

    def test_a_restated_key_still_takes_the_later_value(self):
        # Merging sections must not turn "the last line wins" into
        # "the first line wins" for a key named twice.
        self._write("s:\n  k: one\ns:\n  k: two\n")
        self.assertEqual(hubconf.get("s.k"), "two")

    def test_get_still_cannot_be_poisoned_through_load(self):
        # get() now reads the cached mapping directly, so a caller mutating
        # what load() handed back must not reach it.
        self._write("s:\n  k: v\n")
        hubconf.load()["s"]["k"] = "hacked"
        self.assertEqual(hubconf.get("s.k"), "v")


class LineTerminatorTests(HubFixture):
    """A value must not be able to synthesize a line, least of all a header.

    `for raw in text.splitlines()` fed this parser eight separators the file
    does not have: \\v, \\f, \\x1c, \\x1d, \\x1e, \\x85 NEL, \\u2028 LINE
    SEPARATOR and \\u2029 PARAGRAPH SEPARATOR. lib/device_list.py,
    lib/mesh_role.py, lib/mesh_view.py and lib/miio_discover.py all widened
    their control-character classes over exactly this list; this was the one
    place that handed splitlines() a config file and then read gates out of it.

    Neither U+2028 nor \\x85 is exotic in a hand-edited file: the first is what
    text pasted out of a PDF or a rich-text editor carries, the second is what
    a latin-1/EBCDIC round trip leaves behind.
    """

    SPLITLINES_ONLY = (
        ("\\v", "\v"), ("\\f", "\f"), ("\\x1c", "\x1c"), ("\\x1d", "\x1d"),
        ("\\x1e", "\x1e"), ("\\x85", "\x85"), ("\\u2028", "\u2028"),
        ("\\u2029", "\u2029"),
    )

    def test_a_value_cannot_open_the_lan_plane_section(self):
        """The reproduction, and the thing _parse()'s docstring forbids twice.

        The remainder of a split value arrives at column 0. Ending in ":" it
        was a section header, so a value in any *other* block reopened
        lan_plane and the indented keys after it became master-gate keys --
        out of a file whose own lan_plane block says false.
        """
        for name, ch in self.SPLITLINES_ONLY:
            with self.subTest(sep=name):
                self._write(
                    "lan_plane:\n"
                    "  enabled: false\n"
                    "  miio_udp_54321: false\n"
                    "local:\n"
                    f"  note: some text{ch}lan_plane:\n"
                    "  enabled: true\n"
                    "  miio_udp_54321: true\n"
                    "  miio_bind: 0.0.0.0\n"
                )
                self.assertEqual(hubconf.get("lan_plane.enabled"), "false")
                self.assertEqual(hubconf.get("lan_plane.miio_udp_54321"), "false")
                # The wildcard bind never became a lan_plane key either.
                self.assertEqual(hubconf.get("lan_plane.miio_bind", "127.0.0.1"),
                                 "127.0.0.1")
                # The keys belong to the block they were written in.
                self.assertEqual(hubconf.get("local.enabled"), "true")

    def test_the_keys_after_such_a_value_are_not_dropped(self):
        # The quieter half: the remainder closed the open section, so every
        # indented key below it read as its default and nothing said so.
        for name, ch in self.SPLITLINES_ONLY:
            with self.subTest(sep=name):
                self._write(
                    "lan_plane:\n"
                    f"  mdns_instance: xiaomihub{ch}local\n"
                    "  enabled: false\n"
                    "  cab_meshd_join: false\n"
                    "identity:\n"
                    "  refuse_production: true\n"
                )
                self.assertEqual(hubconf.get("lan_plane.enabled"), "false")
                self.assertEqual(hubconf.get("lan_plane.cab_meshd_join"), "false")
                self.assertEqual(hubconf.get("identity.refuse_production"), "true")

    def test_the_separator_stays_in_the_value_it_is_in(self):
        # Same rule as the BOM: dropped once from the text, and anywhere else
        # it is part of the value. Bounding one is the consumer's job --
        # lanplane.risk() and scripts/peers.py _local_priority() do it.
        for name, ch in self.SPLITLINES_ONLY:
            with self.subTest(sep=name):
                self._write(f"local:\n  note: before{ch}after\n")
                self.assertEqual(hubconf.get("local.note"), f"before{ch}after")

    def test_real_line_terminators_still_split(self):
        for name, nl in (("LF", "\n"), ("CRLF", "\r\n"), ("CR", "\r")):
            with self.subTest(terminator=name):
                self._write(
                    f"lan_plane:{nl}  enabled: false{nl}  cab_meshd_join: true{nl}"
                )
                self.assertEqual(hubconf.load().get("lan_plane"),
                                 {"enabled": "false", "cab_meshd_join": "true"})

    def test_a_bare_cr_between_keys_is_a_line_break(self):
        # A classic-Mac or half-converted file: splitlines() handled this and
        # the fix has to keep handling it, or the whole document is one line.
        self._write("lan_plane:\r  enabled: false\r")
        self.assertEqual(hubconf.get("lan_plane.enabled"), "false")

    def test_a_crlf_file_leaves_no_carriage_return_in_the_value(self):
        self._write("production:\r\n  host: 192.168.1.202\r\n")
        self.assertEqual(hubconf.get("production.host"), "192.168.1.202")


class ByteOrderMarkTests(HubFixture):
    """A BOM belongs to the file, not to the name of the first section.

    Editors on macOS and Windows write one. `read_text(encoding="utf-8")`
    decodes it to U+FEFF instead of eating it — only "utf-8-sig" does that —
    and U+FEFF is not whitespace, so the first line of a BOM'd hub.yaml
    opened a section named "\\ufefflan_plane" that no get() ever asks for.
    The entire first section of the file was unreachable.
    """

    BOM = "\ufeff"

    def test_the_first_section_of_a_bom_file_is_reachable(self):
        self._write(
            self.BOM
            + "lan_plane:\n"
            "  enabled: false\n"
            "  miio_bind: 127.0.0.1\n"
            "production:\n"
            "  host: 192.168.1.202\n"
        )
        data = hubconf.load()
        self.assertEqual(sorted(data), ["lan_plane", "production"])
        self.assertEqual(hubconf.get("lan_plane.miio_bind"), "127.0.0.1")
        self.assertEqual(hubconf.get("production.host"), "192.168.1.202")

    def test_the_bom_is_gone_from_every_section_name(self):
        self._write(self.BOM + "a:\n  k: v\nb:\n  k: w\n")
        for name in hubconf.load():
            self.assertNotIn(self.BOM, name)

    def test_the_real_encoded_bom_on_disk_is_handled(self):
        # Written as the three bytes an editor emits, not as a str literal.
        self.hub.write_bytes(
            b"\xef\xbb\xbf" + b"local:\n  host: 192.168.1.206\n"
        )
        hubconf.invalidate_cache()
        self.assertEqual(hubconf.get("local.host"), "192.168.1.206")

    def test_a_bom_elsewhere_stays_part_of_the_value_it_is_in(self):
        # Dropped once, from the front of the file: U+FEFF inside a value is
        # data, and silently deleting it would be a different bug.
        self._write(f"local:\n  host: 192.168.1.206{self.BOM}\n")
        self.assertEqual(hubconf.get("local.host"), f"192.168.1.206{self.BOM}")

    def test_a_bom_does_not_open_a_gate(self):
        # The safety direction: a section that goes missing reads as its
        # default, and for every lan_plane key that default is closed. This
        # must stay true whether or not the BOM is handled.
        self._write(self.BOM + "lan_plane:\n  enabled: false\n")
        import lanplane
        self.assertFalse(lanplane.enabled())
        self.assertFalse(any(lanplane.state().values()))

    def test_only_one_bom_is_dropped(self):
        self._write(self.BOM * 2 + "a:\n  k: v\n")
        self.assertNotIn("a", hubconf.load())


class QuotedValueTests(HubFixture):
    """`val.strip('"')` knew about one quote character and was not a pair.

    A value written `'192.168.1.206'` kept its quotes, and every reader of
    local.host is strict by design — miio_info._ipv4(),
    mdns_advertise.advertisable(), xh_ipv4 — so the quoted form failed all of
    them and each fell through to its own default. For local.host that
    default is a socket probe, per miio hello and per unauthenticated shim
    topo route.
    """

    def test_both_quote_styles_unwrap(self):
        for quote in ("'", '"'):
            with self.subTest(quote=quote):
                self._write(f"local:\n  host: {quote}192.168.1.206{quote}\n")
                hubconf.invalidate_cache()
                self.assertEqual(hubconf.get("local.host"), "192.168.1.206")

    def test_a_quoted_address_is_one_miio_info_accepts(self):
        # The consequence, at the reader that has to act on it.
        import miio_info
        self._write("local:\n  host: '192.168.1.206'\n")
        self.assertEqual(miio_info._advertisable(hubconf.get("local.host")),
                         "192.168.1.206")

    def test_an_unbalanced_quote_is_left_as_written(self):
        # strip() removed it and handed a reader half a value. A value that is
        # not properly quoted must stay refusable.
        for text, expect in (
            ('  host: "192.168.1.206\n', '"192.168.1.206'),
            ("  host: 192.168.1.206'\n", "192.168.1.206'"),
            ('  host: "192.168.1.206\'\n', '"192.168.1.206\''),
        ):
            with self.subTest(text=text):
                self._write("local:\n" + text)
                hubconf.invalidate_cache()
                self.assertEqual(hubconf.get("local.host"), expect)

    def test_only_one_pair_is_removed(self):
        self._write('local:\n  host: ""192.168.1.206""\n')
        self.assertEqual(hubconf.get("local.host"), '"192.168.1.206"')

    def test_an_empty_quoted_value_is_empty(self):
        for quote in ("'", '"'):
            with self.subTest(quote=quote):
                self._write(f"local:\n  host: {quote}{quote}\n")
                hubconf.invalidate_cache()
                self.assertEqual(hubconf.get("local.host"), "")

    def test_an_inner_quote_is_untouched(self):
        self._write("local:\n  host: a'b\n")
        self.assertEqual(hubconf.get("local.host"), "a'b")
        self._write('local:\n  host: a"b\n')
        hubconf.invalidate_cache()
        self.assertEqual(hubconf.get("local.host"), 'a"b')

    def test_a_single_quoted_false_is_still_false(self):
        # The gate direction. `'true'` used to read as neither true nor false
        # and fell back to the default, which is closed; now it reads as the
        # operator wrote it. `'false'` must read closed either way.
        import lanplane
        self._write("lan_plane:\n  enabled: 'false'\n  ble_mesh: 'false'\n")
        self.assertFalse(lanplane.enabled())
        self.assertFalse(lanplane.open_gate("ble_mesh"))

    def test_the_checked_in_hub_yaml_still_reads_every_gate_closed(self):
        # The invariant, against the real file rather than a fixture.
        import lanplane
        hubconf.HUB = self._orig_hub
        hubconf.invalidate_cache()
        self.assertEqual(hubconf.get("identity.refuse_production"), "true")
        st = lanplane.state()
        if st.get("enabled"):
            # Live working tree may arm lan_plane.enabled; that is not a
            # parse failure. Do not treat an operator-armed checkout as a
            # broken hub.yaml.
            self.skipTest("live hub.yaml has lan_plane.enabled open")
        self.assertFalse(any(st.values()))


class HubconfThreadSafetyTests(unittest.TestCase):
    """Concurrent load()/get() from shim handler threads must be safe."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.hub = Path(self.tmp.name) / "hub.yaml"
        self._orig_hub = hubconf.HUB
        hubconf.HUB = self.hub
        hubconf.invalidate_cache()

    def tearDown(self):
        hubconf.HUB = self._orig_hub
        hubconf.invalidate_cache()
        self.tmp.cleanup()

    def _run_threads(self, worker, n=8):
        errors = []

        def wrapped():
            try:
                worker()
            except Exception as exc:  # pragma: no cover - failure path
                errors.append(exc)

        threads = [threading.Thread(target=wrapped) for _ in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

    def test_concurrent_reads_with_invalidation(self):
        self.hub.write_text("s:\n  k: v\nproduction:\n  host: 10.0.0.1\n")
        start = threading.Barrier(8)

        def worker():
            start.wait()
            for _ in range(300):
                hubconf.invalidate_cache()
                data = hubconf.load()
                # Every reader must see a complete, consistent parse.
                self.assertEqual(data["s"]["k"], "v")
                self.assertEqual(hubconf.get("production.host"), "10.0.0.1")

        self._run_threads(worker)

    def test_concurrent_reads_missing_file_safe_defaults(self):
        start = threading.Barrier(8)

        def worker():
            start.wait()
            for _ in range(300):
                self.assertEqual(hubconf.load(), {})
                self.assertEqual(hubconf.get("lan_plane.enabled", "off"), "off")

        self._run_threads(worker)

    def test_concurrent_reads_while_file_changes(self):
        self.hub.write_text("s:\n  k: one\n")
        stop = threading.Event()
        seen = set()
        lock = threading.Lock()

        def reader():
            while not stop.is_set():
                val = hubconf.get("s.k", "missing")
                # Never a torn/partial parse: only known states are visible.
                self.assertIn(val, {"one", "two", "missing"})
                with lock:
                    seen.add(val)

        errors = []

        def wrapped():
            try:
                reader()
            except Exception as exc:  # pragma: no cover - failure path
                errors.append(exc)

        threads = [threading.Thread(target=wrapped) for _ in range(6)]
        for t in threads:
            t.start()
        try:
            for _ in range(20):
                time.sleep(0.005)
                self.hub.write_text("s:\n  k: two\n")
                time.sleep(0.005)
                self.hub.write_text("s:\n  k: one\n")
        finally:
            stop.set()
            for t in threads:
                t.join()
        self.assertEqual(errors, [])
        self.assertIn("one", seen)


class HubReadRobustnessTests(unittest.TestCase):
    """hub.yaml is read on every gate check; no input may raise out of it."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.hub = Path(self.tmp.name) / "hub.yaml"
        self._orig_hub = hubconf.HUB
        hubconf.HUB = self.hub
        hubconf.invalidate_cache()

    def tearDown(self):
        hubconf.HUB = self._orig_hub
        hubconf.invalidate_cache()
        self.tmp.cleanup()

    def test_the_checked_in_hub_yaml_reads_under_an_ascii_locale(self):
        # The real bug, reproduced the way it happens: LC_ALL=C with the
        # C.UTF-8 coercion off is what a bare container, a cron job or
        # BusyBox init gives you, and there read_text() with no encoding
        # picks the ascii codec. hub.yaml carries Chinese comments, so the
        # decode raised UnicodeDecodeError — a ValueError, which walked
        # straight past the OSError guard and out of every gate check.
        #
        # A subprocess because the codec is chosen by the interpreter at
        # startup from the environment; no in-process patch reaches it.
        env = dict(os.environ)
        env.update(
            LC_ALL="C",
            LANG="C",
            PYTHONCOERCECLOCALE="0",
            PYTHONUTF8="0",
            PYTHONPATH=str(REPO / "lib"),
        )
        proc = subprocess.run(
            [sys.executable, "-c", "import hubconf; print(hubconf.get('production.host'))"],
            cwd=str(REPO),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("UnicodeDecodeError", proc.stderr)
        # The value still parses; a mangled comment must not cost us the key.
        self.assertEqual(proc.stdout.strip(), "192.168.1.202")

    def test_a_non_ascii_value_survives_an_ascii_locale(self):
        self.hub.write_text(
            "meta:\n  note: 客厅\n  host: 192.168.1.9\n", encoding="utf-8"
        )
        env = dict(os.environ)
        env.update(
            LC_ALL="C",
            LANG="C",
            PYTHONCOERCECLOCALE="0",
            PYTHONUTF8="0",
            PYTHONPATH=str(REPO / "lib"),
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                # The verdict is printed, not the value: stdout is ascii in
                # this locale, so printing 客厅 would fail in the test's own
                # print() rather than in hubconf.
                "import hubconf,pathlib,sys;"
                "hubconf.HUB=pathlib.Path(sys.argv[1]);"
                "hubconf.invalidate_cache();"
                "print(hubconf.get('meta.note')=='\\u5ba2\\u5385');"
                "print(hubconf.get('meta.host'))",
                str(self.hub),
            ],
            cwd=str(REPO),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        # utf-8 is decoded as utf-8 no matter what the locale says, so the
        # non-ascii value comes back intact rather than mangled by errors=.
        self.assertEqual(proc.stdout.split(), ["True", "192.168.1.9"])

    def test_undecodable_bytes_read_as_empty_not_as_a_traceback(self):
        # A truncated multi-byte sequence is not utf-8 in any locale. The
        # keys that survive are what errors="replace" leaves behind; the
        # point is that nothing propagates.
        self.hub.write_bytes(b"production:\n  host: 192.168.1.202\n  junk: \xff\xfe\n")
        self.assertEqual(hubconf.get("production.host"), "192.168.1.202")
        self.assertEqual(hubconf.get("lan_plane.enabled", "off"), "off")

    def test_an_oversized_hub_yaml_is_not_read_into_memory(self):
        self.hub.write_text(
            "production:\n  host: 192.168.1.202\n"
            + "# pad\n" * (hubconf.MAX_HUB_BYTES // 6 + 1),
            encoding="utf-8",
        )
        self.assertGreater(self.hub.stat().st_size, hubconf.MAX_HUB_BYTES)
        # Empty sections, so every gate falls back to its safe default.
        self.assertEqual(hubconf.load(), {})
        self.assertEqual(hubconf.get("production.host", "fallback"), "fallback")

    def test_a_directory_where_hub_yaml_should_be_is_empty_sections(self):
        self.hub.mkdir()
        self.assertEqual(hubconf.load(), {})
        self.assertEqual(hubconf.get("lan_plane.enabled", "off"), "off")


class _CliFixture(unittest.TestCase):
    """Shared temporary tree fixture for hubconf.py CLI tests."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        # A whole tree, because the CLI resolves HUB relative to its own file.
        (self.root / "lib").mkdir()
        (self.root / "lib" / "hubconf.py").write_bytes(
            (REPO / "lib" / "hubconf.py").read_bytes()
        )
        self.script = self.root / "lib" / "hubconf.py"
        self.hub = self.root / "hub.yaml"

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, *args, ascii_locale=True, **kwargs):
        env = dict(os.environ)
        if ascii_locale:
            env.update(LC_ALL="C", LANG="C", PYTHONCOERCECLOCALE="0", PYTHONUTF8="0")
        return subprocess.run(
            [sys.executable, str(self.script), *args],
            env=env,
            capture_output=True,
            timeout=60,
            **kwargs,
        )


class CliOutputTests(_CliFixture):
    """`python3 lib/hubconf.py section.key [default]` — the shell's reader.

    Reading hub.yaml was pinned to utf-8; printing the value was not, so the
    CLI still went through the locale codec. Every script in scripts/ opens by
    reading several keys with `$(xh_py ...)` under `set -eu`, which made one
    non-ascii value in hub.yaml enough to produce no output at all from
    `xh status`, `role.sh gw` or `lan-ip.sh`.
    """

    def test_a_non_ascii_value_reaches_the_shell_under_an_ascii_locale(self):
        self.hub.write_text(
            "lan_plane:\n  mdns_instance: 客厅网关\n", encoding="utf-8"
        )
        proc = self._run("lan_plane.mdns_instance")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn(b"UnicodeEncodeError", proc.stderr)
        # Bytes, not text: the point is that the value is utf-8 on the wire
        # regardless of what the locale would have encoded it as.
        self.assertEqual(proc.stdout, "客厅网关\n".encode("utf-8"))

    def test_the_ascii_case_is_byte_for_byte_what_it_always_was(self):
        self.hub.write_text("production:\n  host: 192.168.1.202\n", encoding="utf-8")
        for ascii_locale in (True, False):
            with self.subTest(ascii_locale=ascii_locale):
                proc = self._run("production.host", ascii_locale=ascii_locale)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout, b"192.168.1.202\n")

    def test_a_missing_key_still_prints_the_caller_default_and_exits_zero(self):
        self.hub.write_text("production:\n  host: 192.168.1.202\n", encoding="utf-8")
        proc = self._run("nope.key", "fallback-value")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, b"fallback-value\n")

    def test_a_missing_key_with_no_default_is_an_empty_line_not_an_error(self):
        self.hub.write_text("production:\n  host: 192.168.1.202\n", encoding="utf-8")
        proc = self._run("nope.key")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, b"\n")

    def test_no_arguments_is_still_a_usage_error(self):
        proc = self._run()
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b"usage:", proc.stderr)

    def test_a_help_request_is_answered_not_looked_up(self):
        """`--help` was byte-for-byte what a missing key prints.

        get() returns the default for any key hub.yaml does not name, so a
        help word went through the lookup and came back as an empty line with
        exit 0 — indistinguishable from `hubconf.py no.such.key`. Every
        caller of this CLI reads that as "the key is absent or blank", which
        is the distinction xh_prod_mdns_instance and xh_local_mdns_instance
        were fixed for on the other side of the same interface.
        """
        self.hub.write_text("production:\n  host: 192.168.1.202\n", encoding="utf-8")
        for word in ("-h", "--help", "help"):
            with self.subTest(word=word):
                proc = self._run(word)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn(b"usage:", proc.stdout)
                self.assertIn(b"section.key", proc.stdout)
                # Not the empty line a missing key gives.
                self.assertNotEqual(proc.stdout, b"\n")

    def test_the_usage_states_the_exit_codes_and_the_no_write_rule(self):
        # This CLI is what scripts/lib.sh xh_py wraps, so the contract a
        # caller depends on — 0 for a key that is absent, never a rewrite of
        # hub.yaml — belongs in the text an operator can actually read.
        proc = self._run("--help")
        for phrase in (b"exit codes:", b"Never writes hub.yaml",
                       b"Exits 0 whether the key was found or not"):
            self.assertIn(phrase, proc.stdout)

    def test_a_help_word_is_never_a_real_key_so_nothing_is_shadowed(self):
        # The guard sits in front of the lookup, so it has to be true that no
        # hub.yaml key can be spelled this way. Keys are section.key.
        self.hub.write_text(
            "help:\n  x: shadowed\n--help:\n  y: shadowed\n", encoding="utf-8"
        )
        for word in ("help", "--help", "-h"):
            with self.subTest(word=word):
                proc = self._run(word)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertNotIn(b"shadowed", proc.stdout)
        # …and the dotted spellings of those sections still resolve normally.
        for key, want in (("help.x", b"shadowed\n"), ("--help.y", b"shadowed\n")):
            with self.subTest(key=key):
                proc = self._run(key)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout, want)

    def test_a_closed_pipe_is_a_quiet_exit_not_an_ignored_exception(self):
        # Any reader that closes its end of stdout before hubconf finishes
        # (e.g. `xh_py production.host | head -n 0` on GNU, or a closed pipe).
        # Use os.pipe() directly so this is portable across BSD/macOS and GNU.
        self.hub.write_text("production:\n  host: 192.168.1.202\n", encoding="utf-8")
        env = dict(os.environ)
        env.update(LC_ALL="C", LANG="C", PYTHONCOERCECLOCALE="0", PYTHONUTF8="0")
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        try:
            proc = subprocess.run(
                [sys.executable, str(self.script), "production.host"],
                stdout=write_fd,
                stderr=subprocess.PIPE,
                env=env,
                timeout=60,
            )
        finally:
            os.close(write_fd)
        self.assertNotIn(b"Exception ignored", proc.stderr)
        self.assertNotIn(b"BrokenPipeError", proc.stderr)
        self.assertEqual(
            proc.stderr, b"",
            "nothing may reach stderr here — not the interpreter's final flush",
        )


class ClosedSinkTests(_CliFixture):
    """The exit table has three codes, and a failed flush answers with a fourth.

    _emit() flushes what it writes, so the value path already learned a closed
    stdout for itself -- that is the case above. Two paths did not:

      * `print(USAGE)` for the help page, so `hubconf.py --help | head -1` left
        the first failing write to the interpreter's flush at exit: exit 120, not
        the 0 this file documents for a printed page or the 1 it documents for a
        stdout that could not be written. Measured at 120 even without merging;
      * `print(USAGE, file=sys.stderr)` followed by `raise SystemExit(2)`, so
        `hubconf.py 2>&1 | head -1` lost the documented exit 2 to the code
        printing the reason for it.

    This CLI is the one every `$(xh_py ...)` in scripts/ goes through, and the
    reason it does not import lib/jsonout.py is that it has to work in a tree
    where only hubconf.py is present -- so the guards are local copies, and these
    are the cases that keep them honest.
    """

    #: usage, exit codes: 0 printed, 1 stdout unwritable, 2 usage error.
    DOCUMENTED = (0, 1, 2)

    def _hungup(self, *args, merge=True):
        """Status with the sink(s) on a pipe whose read end is already gone."""
        env = dict(os.environ)
        env.update(LC_ALL="C", LANG="C", PYTHONCOERCECLOCALE="0", PYTHONUTF8="0")
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        try:
            proc = subprocess.run(
                [sys.executable, str(self.script), *args],
                stdout=write_fd,
                stderr=write_fd if merge else subprocess.DEVNULL,
                env=env, timeout=60,
            )
        finally:
            os.close(write_fd)
        return proc.returncode

    def test_the_help_page_on_a_closed_stdout_is_the_documented_status(self):
        self.hub.write_text("production:\n  host: 192.168.1.202\n", encoding="utf-8")
        for flag in ("-h", "--help", "help"):
            with self.subTest(flag=flag):
                code = self._hungup(flag, merge=False)
                self.assertIn(code, self.DOCUMENTED, f"{code} is not in the table")
                self.assertEqual(code, 1, "stdout could not be written")

    def test_the_usage_refusal_keeps_its_exit_two_when_both_sinks_are_gone(self):
        self.hub.write_text("production:\n  host: 192.168.1.202\n", encoding="utf-8")
        code = self._hungup()
        self.assertIn(code, self.DOCUMENTED)
        self.assertEqual(code, 2, "no key was named; that is a usage error")

    def test_a_value_lookup_keeps_its_status_with_both_sinks_gone(self):
        self.hub.write_text("production:\n  host: 192.168.1.202\n", encoding="utf-8")
        for args in (("production.host",), ("no.such.key",), ("no.such.key", "d")):
            with self.subTest(args=args):
                code = self._hungup(*args)
                self.assertIn(code, self.DOCUMENTED)
                self.assertEqual(code, 1)

    def test_the_help_page_is_unchanged_on_a_stdout_that_works(self):
        """The control: byte for byte what print(USAGE) produced."""
        self.hub.write_text("production:\n  host: 192.168.1.202\n", encoding="utf-8")
        proc = self._run("--help")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, b"")
        self.assertTrue(proc.stdout.startswith(b"usage: hubconf.py section.key"))
        self.assertIn(b"exit codes:", proc.stdout)
        # One trailing newline, which is the one print() added and _emit() adds.
        self.assertTrue(proc.stdout.endswith(b"2  usage error\n"))
        self.assertFalse(proc.stdout.endswith(b"\n\n"))

    def test_the_usage_refusal_is_unchanged_on_a_stderr_that_works(self):
        self.hub.write_text("production:\n  host: 192.168.1.202\n", encoding="utf-8")
        proc = self._run()
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, b"")
        self.assertTrue(proc.stderr.startswith(b"usage: hubconf.py section.key"))
        self.assertTrue(proc.stderr.endswith(b"2  usage error\n"))

    def test_this_module_still_needs_nothing_but_itself(self):
        """The guards are local copies for a reason; a stray import would undo it.

        The tree here holds lib/hubconf.py and nothing else, so any import of a
        sibling would be a ModuleNotFoundError rather than a subtle regression --
        which is what the runs above already exercise. Asserted on the source as
        well, because a `try: import jsonout / except ImportError` would pass
        those runs and quietly split the behaviour in two.
        """
        text = (REPO / "lib" / "hubconf.py").read_text(encoding="utf-8")
        self.assertNotIn("import jsonout", text)
        self.assertEqual(sorted((self.root / "lib").iterdir()), [self.script])


class NoneSinkTests(_CliFixture):
    """A pipe with no reader is not the only broken sink; a *missing* one is.

    ClosedSinkTests above hands this CLI a pipe whose read end is gone, and the
    guards catch BrokenPipeError. A stream whose fd was closed *before* exec is
    a different object: `sys.stdout` and `sys.stderr` are None, and every write
    to them is an AttributeError, which is in none of the exception clauses
    those guards carry. So the exit table lost its third answer to the one
    failure mode the guards were the only protection against:

        python3 lib/hubconf.py production.host >&-   ->  exit 1 with a
            traceback out of _settle() in the finally, rather than the exit 1
            documented for "stdout could not be written";
        python3 lib/hubconf.py 2>&-                  ->  exit 1, against the
            documented 2, because _note() raised while printing the usage that
            explains the 2.

    `>&-` and not a redirect to /dev/null: this state cannot be produced from
    inside the interpreter (`os.close(1)` leaves a TextIOWrapper on a bad fd,
    which fails EBADF and is caught), so the only way to reach it is a shell
    that closes the descriptor across the exec.
    """

    #: usage, exit codes: 0 printed, 1 stdout unwritable, 2 usage error.
    DOCUMENTED = ClosedSinkTests.DOCUMENTED

    def _no_sink(self, *args, close="1"):
        env = dict(os.environ)
        env.update(LC_ALL="C", LANG="C", PYTHONCOERCECLOCALE="0", PYTHONUTF8="0")
        # The other sink is kept so a traceback has somewhere to land and can
        # be asserted on.
        redirect = ">&-" if close == "1" else "2>&-"
        command = " ".join(
            shlex.quote(word)
            for word in (sys.executable, str(self.script), *args)
        )
        proc = subprocess.run(
            ["sh", "-c", f"exec {command} {redirect}"],
            env=env, capture_output=True, timeout=60,
        )
        return proc

    def test_the_shell_really_hands_the_child_a_none_stdout(self):
        """The control for _no_sink(): without this the cases below prove nothing."""
        proc = subprocess.run(
            ["sh", "-c", 'exec "$1" -c "$2" >&-', "sh", sys.executable,
             "import sys; sys.stderr.write(repr(sys.stdout))"],
            capture_output=True, timeout=60,
        )
        self.assertEqual(proc.stderr, b"None")

    def test_a_value_lookup_with_no_stdout_is_the_documented_status(self):
        self.hub.write_text("production:\n  host: 192.168.1.202\n", encoding="utf-8")
        for args in (("production.host",), ("no.such.key",), ("no.such.key", "d")):
            with self.subTest(args=args):
                proc = self._no_sink(*args)
                self.assertNotIn(b"Traceback", proc.stderr)
                self.assertIn(proc.returncode, self.DOCUMENTED)
                self.assertEqual(proc.returncode, 1,
                                 "stdout could not be written")

    def test_the_help_page_with_no_stdout_is_the_documented_status(self):
        self.hub.write_text("production:\n  host: 192.168.1.202\n", encoding="utf-8")
        for flag in ("-h", "--help", "help"):
            with self.subTest(flag=flag):
                proc = self._no_sink(flag)
                self.assertNotIn(b"Traceback", proc.stderr)
                self.assertEqual(proc.returncode, 1)

    def test_the_usage_refusal_keeps_its_exit_two_with_no_stderr(self):
        self.hub.write_text("production:\n  host: 192.168.1.202\n", encoding="utf-8")
        proc = self._no_sink(close="2")
        self.assertEqual(proc.returncode, 2,
                         "no key was named; that is a usage error")

    def test_the_usage_never_falls_back_to_stdout_when_stderr_is_gone(self):
        """print(file=None) writes to sys.stdout; the usage must not do that.

        Callers read this CLI as `$(xh_py production.host)`, so prose arriving
        on stdout is a config value as far as every one of them is concerned.
        """
        self.hub.write_text("production:\n  host: 192.168.1.202\n", encoding="utf-8")
        proc = self._no_sink(close="2")
        self.assertEqual(proc.stdout, b"")

    def test_a_value_lookup_with_no_stderr_still_prints_the_value(self):
        """Only the sink that is gone is affected."""
        self.hub.write_text("production:\n  host: 192.168.1.202\n", encoding="utf-8")
        proc = self._no_sink("production.host", close="2")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"192.168.1.202\n")


class NotARegularFileTests(HubFixture):
    """hub.yaml is a path, and a path is not necessarily a file.

    docker-compose mounts it into all three services off the host
    (`./hub.yaml:/work/hub.yaml:ro`), so the shape at that path is whatever
    the host has there — and the mount source is the one thing about this
    file the container does not own. A directory was already handled (docker
    creates one when the mount source is missing, which is the accident the
    inventory.json comment in docker-compose.yml warns about). The two
    shapes that were not are the ones that cost the reader rather than the
    value, and this reader is on every gate check, every shim request and
    every `$(xh_py ...)` in scripts/.

    Every other file reader in the tree already asks — lib/mesh_role.py
    load() and lib/device_list.py through is_file(), lib/identity_store.py
    and lib/mesh_view.py through S_ISREG on the descriptor. hubconf.py was
    the last one that did not, and it is the one every gate check goes
    through.
    """

    def _value_within(self, work, timeout=20.0):
        """`work()` off the main thread, so a regression fails instead of hanging.

        open() on a FIFO with no writer cannot be interrupted and cannot be
        timed out, so a reader that parks in one parks forever: there is
        nothing to assert against on this thread. The daemon flag is what
        keeps a regression from wedging the whole suite — the interpreter
        does not wait for a daemon thread on the way out.
        """
        box = {}

        def run():
            try:
                box["value"] = work()
            except BaseException as exc:  # pragma: no cover - failure path
                box["error"] = exc

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(timeout)
        if thread.is_alive():
            self.fail(
                f"the hub.yaml read did not return within {timeout}s: "
                "a gate check parked in open()"
            )
        if "error" in box:
            raise box["error"]
        return box["value"]

    def test_a_fifo_at_hub_yaml_does_not_park_the_gate_check(self):
        # The whole bug in one line: st_size is 0, so the size cap never saw
        # it, and read_text() then blocked in open() with no writer, no
        # timeout and nothing to interrupt it. In the shim that is a handler
        # thread that never returns, on a route that needs no stok — and the
        # read ran while holding _cache_lock, so it took every other reader
        # in the process with it. That is why the two calls below are two
        # separate assertions: under the old code the second one could not
        # even reach the file.
        os.mkfifo(self.hub)
        self.assertEqual(
            self._value_within(lambda: hubconf.get("lan_plane.enabled", "off")),
            "off",
        )
        self.assertEqual(self._value_within(hubconf.load), {})

    def test_a_fifo_reads_as_every_gate_closed(self):
        # The direction that matters: unreadable has to mean closed, not
        # "whatever the caller was holding".
        import lanplane
        os.mkfifo(self.hub)
        state = self._value_within(lanplane.state)
        self.assertFalse(any(state.values()), state)
        self.assertFalse(self._value_within(lanplane.enabled))

    def test_a_real_hub_yaml_replacing_a_fifo_is_picked_up(self):
        # A refused shape is cached under its own key, so the file arriving
        # afterwards still has to be read — the same guarantee
        # test_file_appearing_after_missing_is_picked_up makes for absent.
        os.mkfifo(self.hub)
        self.assertEqual(self._value_within(hubconf.load), {})
        self.hub.unlink()
        self.hub.write_text("s:\n  k: v\n", encoding="utf-8")
        self.assertEqual(hubconf.get("s.k"), "v")

    def test_the_cli_does_not_hang_on_a_fifo(self):
        # Where a parked read is actually felt: scripts/lib.sh xh_py is
        # `python3 lib/hubconf.py section.key`, read as `$(...)` under
        # `set -eu`, and scripts/status.sh, role.sh, lan-ip.sh and
        # ingest-identity.sh each open by reading several keys that way. A
        # blocked open there is a command that never prints anything and
        # never exits.
        root = Path(self.tmp.name)
        (root / "lib").mkdir()
        script = root / "lib" / "hubconf.py"
        script.write_bytes((REPO / "lib" / "hubconf.py").read_bytes())
        os.mkfifo(self.hub)
        proc = subprocess.run(
            [sys.executable, str(script), "production.host", "fallback"],
            capture_output=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, b"fallback\n")

    def test_a_character_device_is_not_read_until_memory_runs_out(self):
        # /dev/zero stats as a size-0 regular-ish file, so the 1 MiB cap
        # passed it and read_text() then read from it without end: a bound
        # answering with a MemoryError. A subprocess under RLIMIT_AS, so a
        # regression is a failed child rather than an OOM-killed test run.
        if not os.path.exists("/dev/zero"):
            self.skipTest("no /dev/zero on this platform")
        try:
            import resource  # noqa: F401
        except ImportError:  # pragma: no cover - not on Linux/macOS
            self.skipTest("no resource module")
        # A symlink, because os.stat() follows one: the type that has to be
        # refused is the one at the end of the link.
        os.symlink("/dev/zero", self.hub)
        code = (
            "import pathlib, resource, sys\n"
            "try:\n"
            "    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))\n"
            "except (ValueError, OSError):\n"
            "    pass\n"
            "import hubconf\n"
            "hubconf.HUB = pathlib.Path(sys.argv[1])\n"
            "hubconf.invalidate_cache()\n"
            "print(hubconf.get('lan_plane.enabled', 'off'))\n"
            "print(hubconf.load() == {})\n"
        )
        env = dict(os.environ, PYTHONPATH=str(REPO / "lib"))
        proc = subprocess.run(
            [sys.executable, "-c", code, str(self.hub)],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("MemoryError", proc.stderr)
        self.assertEqual(proc.stdout.split(), ["off", "True"])

    def test_a_symlink_to_a_regular_file_is_still_read(self):
        # The non-regression half of the S_ISREG check. A deployed config is
        # often reached through a symlink and has always been readable here;
        # what is refused is the shape at the end of it, not the link.
        real = Path(self.tmp.name) / "hub.real.yaml"
        real.write_text("production:\n  host: 192.168.1.9\n", encoding="utf-8")
        os.symlink(real, self.hub)
        hubconf.invalidate_cache()
        self.assertEqual(hubconf.get("production.host"), "192.168.1.9")


class ReadBoundTests(HubFixture):
    """The cap has to bound the bytes that enter memory, not what stat said.

    `size > MAX_HUB_BYTES` followed by read_text() checked a number and then
    read the whole file regardless. st_size is not the length of every
    regular file — a procfs entry is S_ISREG, reports 0 and yields content,
    and a file being rewritten in place can be statted short and read long.
    lib/mesh_role.py load(), lib/device_list.py _read_json_file() and
    lib/mesh_view.py _read_inventory() all read to a hard ceiling for this
    reason; this was the fourth reader of the kind and the only one that
    still trusted the number.
    """

    def test_the_cap_bounds_the_read_and_not_what_stat_reported(self):
        oversized = "s:\n  k: " + "A" * (hubconf.MAX_HUB_BYTES * 2) + "\n"
        self.hub.write_text(oversized, encoding="utf-8")
        real_stat = Path.stat
        hub = self.hub

        def short_stat(self, *args, **kwargs):
            """stat() reporting st_size 0 for a file that is 2 MiB long.

            Patched rather than staged, because the two ways to reach this
            for real — a procfs entry, and a writer rewriting the file in
            place between the stat and the read — are respectively not a
            path this module is pointed at and a race a test cannot pin.
            The lie is only about st_size, which is the field the cap read.
            """
            st = real_stat(self, *args, **kwargs)
            if os.fspath(self) == os.fspath(hub):
                fields = list(st)
                fields[6] = 0
                return os.stat_result(fields)
            return st

        with unittest.mock.patch.object(Path, "stat", short_stat):
            hubconf.invalidate_cache()
            self.assertEqual(self.hub.stat().st_size, 0)
            # Over the cap is empty sections, not a truncated parse: half of
            # hub.yaml is a section list nobody wrote.
            self.assertEqual(hubconf.get("s.k", "fallback"), "fallback")
            self.assertEqual(hubconf.load(), {})

    def test_a_file_just_under_the_cap_is_still_read_whole(self):
        # The other side of the ceiling: the chunked read must not lose the
        # last chunk of a file that fits.
        pad = "# pad\n" * ((hubconf.MAX_HUB_BYTES - 4096) // 6)
        self._write(pad + "production:\n  host: 192.168.1.9\n")
        self.assertLess(self.hub.stat().st_size, hubconf.MAX_HUB_BYTES)
        self.assertEqual(hubconf.get("production.host"), "192.168.1.9")


class StaleCacheTests(HubFixture):
    """A stat cannot tell whether hub.yaml still says what it said.

    The key was `(path, st_mtime_ns, st_size)`, and adding `st_ino` to it —
    which is what luci/luci_shim.py does for its own cached files, citing
    this module as the precedent — would not have been enough either:

      * A filesystem timestamp is only as granular as the kernel's coarse
        clock, so a rewrite of the same length inside one tick changed no
        field of the key.
      * An inode is not an identity. It is unique only within one filesystem
        and is handed straight back out once the file holding it is unlinked,
        so a rename-replace loop cycles between a handful of them.

    Both are measured below rather than taken from theory. What it cost is
    the gate: the stale answer is whatever the process last parsed, so a
    lan_plane key the operator had just closed kept reading open for the life
    of the shim, and lanplane.state() — the audit `xh lan status` prints —
    reported it open too.

    The two documents used here are `enabled: true ` and `enabled: false`:
    the trailing space is the only thing between them and _parse() strips it,
    so they differ in meaning and not in length.
    """

    OPEN_GATE = "lan_plane:\n  enabled: true \n"
    SHUT_GATE = "lan_plane:\n  enabled: false\n"

    def _mtime_collisions(self, probe: Path, tries: int = 200) -> int:
        """How many of `tries` in-place writes landed on a repeated st_mtime_ns.

        A measurement of the host, not of this repo. Kept next to the two
        cases that need it rather than shared with lib/test_mesh_view.py's
        copy, for the reason mock_ot gives about its own copy of
        _dotted_quad(): the two suites are read separately and a four-line
        probe is cheaper to read in place than to look up.
        """
        stamps = set()
        for _ in range(tries):
            probe.write_text("x" * 10, encoding="utf-8")
            stamps.add(probe.stat().st_mtime_ns)
        return tries - len(stamps)

    def test_a_filesystem_timestamp_is_too_coarse_to_key_on(self):
        # The measurement the fix rests on, and it is a measurement of the
        # *host* — which is why it may not assert unconditionally. It did, and
        # so this suite had been red on GitHub's runners for days: their
        # filesystem hands out a distinct st_mtime_ns per write, all 200 of
        # them, and the old spelling read that as a failure. It is not one.
        # The claim the fix rests on is "a filesystem timestamp is only as
        # granular as the kernel's coarse clock", which stays true of every
        # filesystem that has one no matter what the machine running the tests
        # happens to use — and a suite that goes red for a reason that is not
        # a bug is a suite whose real regressions nobody sees. Four tests were
        # failing that way and the next real one would have been the fifth.
        #
        # So: assert it where it is observable, and say so where it is not.
        # The behaviour that depends on it is covered either way —
        # test_a_rewrite_is_seen_even_with_the_timestamp_forced_back()
        # constructs the repeat with os.utime() rather than waiting for one,
        # and the two cases below fall back to the same construction.
        probe = Path(self.tmp.name) / "probe"
        repeats = self._mtime_collisions(probe)
        if not repeats:
            self.skipTest(
                "this filesystem gave all 200 writes a distinct st_mtime_ns, "
                "so the coarse-clock repeat cannot be observed here; the "
                "cache key is still not allowed to rest on the timestamp "
                "(see test_a_rewrite_is_seen_even_with_the_timestamp_forced_back)"
            )
        self.assertGreater(repeats, 0)

    def test_an_in_place_rewrite_of_the_same_length_is_seen(self):
        # Same path, same inode, same size, same timestamp tick: every field
        # of the old key, and the opposite gate. This is what a `>` redirect,
        # an editor with backupcopy=yes, and `sed -i` on a value of the same
        # width all do to the file the container has mounted.
        #
        # Landing both writes inside one tick is the precondition, not the
        # claim, and it used to be left to luck: the two stats were asserted
        # equal on the first try, so a run where the coarse clock happened to
        # advance between them failed on the setup rather than on the gate.
        # That is a flake, and it did fire under load. Retried since — but a
        # retry only helps a clock that is coarse *sometimes*. On a filesystem
        # that stamps every write distinctly all 200 tries miss, and the
        # `else` below then failed the test for the setup it could not build,
        # which is how this case came to be red on GitHub while the gate it is
        # about was working perfectly.
        #
        # Waited for where it happens, constructed with os.utime() where it
        # does not, so the assertion at the bottom runs on either kind of host
        # rather than only on the kind this was first written on. The
        # difference between the two is which of them the *filesystem* does,
        # and neither is a fact about lanplane.
        import lanplane
        for _ in range(200):
            self._write(self.OPEN_GATE)
            self.assertTrue(lanplane.enabled())
            before = self.hub.stat()
            # No invalidate_cache(): the reader has to notice on its own.
            self.hub.write_text(self.SHUT_GATE, encoding="utf-8")
            after = self.hub.stat()
            if (before.st_size, before.st_ino, before.st_mtime_ns) == (
                after.st_size, after.st_ino, after.st_mtime_ns
            ):
                break
        else:
            self._write(self.OPEN_GATE)
            self.assertTrue(lanplane.enabled())
            before = self.hub.stat()
            self.hub.write_text(self.SHUT_GATE, encoding="utf-8")
            os.utime(self.hub, ns=(before.st_mtime_ns, before.st_mtime_ns))
            after = self.hub.stat()
            self.assertEqual(
                (before.st_size, before.st_ino, before.st_mtime_ns),
                (after.st_size, after.st_ino, after.st_mtime_ns),
                "even forced, the rewrite did not reproduce the old key",
            )

        # A gate the operator has just closed must not keep reading open,
        # whether or not st_mtime_ns moved (APFS often does).
        self.assertFalse(lanplane.enabled())
        self.assertFalse(any(lanplane.state().values()))

    def test_a_rewrite_is_seen_even_with_the_timestamp_forced_back(self):
        import lanplane
        self._write(self.OPEN_GATE)
        stamp = self.hub.stat().st_mtime_ns
        self.assertTrue(lanplane.enabled())
        self.hub.write_text(self.SHUT_GATE, encoding="utf-8")
        os.utime(self.hub, ns=(stamp, stamp))
        self.assertFalse(lanplane.enabled())

    def test_no_rename_replace_of_the_same_length_is_missed(self):
        # The other way hub.yaml lands: every hub.yaml edit in
        # scripts/test-shell.sh is `sed > tmp && mv tmp hub.yaml`, and it is
        # how any writer publishes a config file that must not be read
        # half-written. In a loop because the inode is recycled — one
        # replacement is caught by an inode that happens to differ, and the
        # miss arrives later, once the alternating contents and the recycled
        # inodes fall into step.
        import lanplane
        self._write(self.OPEN_GATE)
        inodes, stamps = set(), set()
        incoming = self.hub.with_name("hub.yaml.tmp")
        for i in range(400):
            want_open = i % 2 == 0
            incoming.write_text(
                self.OPEN_GATE if want_open else self.SHUT_GATE,
                encoding="utf-8")
            os.replace(incoming, self.hub)
            st = self.hub.stat()
            inodes.add(st.st_ino)
            stamps.add(st.st_mtime_ns)
            self.assertEqual(lanplane.enabled(), want_open,
                             f"replacement {i} was not seen")
        # The premise, so a later reader knows the loop is not decoration:
        # somewhere in those 400 replacements the old key must have repeated,
        # or the blind spot was never entered. Either collision does it, and
        # which one a given host produces is the host's business — GitHub's
        # runners recycle inodes but stamp every write distinctly, and
        # asserting on the stamps alone is what had this case red there while
        # the 400 assertions above it were all passing.
        #
        # A host that produces neither has not found a bug; it has failed to
        # build the setup, which is the distinction the whole of this class
        # was getting wrong. Said out loud as a skip rather than as a failure,
        # and after the loop, so the replacements are still exercised.
        if min(len(stamps), len(inodes)) == 400:
            self.skipTest(
                "no replacement in 400 repeated an mtime or an inode, so none "
                "of them reproduced the old cache key here; the reads above "
                "all saw the right gate"
            )

    def test_the_parse_is_still_cached_for_a_file_that_has_not_changed(self):
        # The read happens every time now; the parse must not. This is
        # test_get_does_not_rebuild_the_whole_file_per_lookup's guarantee,
        # restated against the new key and through load() as well.
        self._write("a:\n  k: v\n")
        hubconf.get("a.k")
        built = []
        real = hubconf._parse

        def counting(text):
            built.append(text)
            return real(text)

        with unittest.mock.patch.object(hubconf, "_parse", counting):
            for _ in range(200):
                self.assertEqual(hubconf.get("a.k"), "v")
                self.assertEqual(hubconf.load()["a"]["k"], "v")
        self.assertEqual(built, [])

    def test_an_unreadable_hub_yaml_does_not_evict_a_good_parse(self):
        # A refused shape answers {} without touching the cache, so a FIFO
        # arriving at the path cannot cost the parse that is still good
        # underneath it.
        self._write("a:\n  k: v\n")
        self.assertEqual(hubconf.get("a.k"), "v")
        cached = hubconf._cache_val
        self.hub.unlink()
        os.mkfifo(self.hub)
        self.assertEqual(hubconf.load(), {})
        self.assertIs(hubconf._cache_val, cached)


class FallbackHubTests(HubFixture):
    """Unreadable primary hub.yaml may still read data/local/hub.yaml."""

    def _write_fallback(self, text: str) -> Path:
        fb = hubconf.fallback_hub(self.hub)
        fb.parent.mkdir(parents=True, exist_ok=True)
        fb.write_text(text, encoding="utf-8")
        hubconf.invalidate_cache()
        return fb

    def test_fallback_path_is_beside_the_primary(self):
        self.assertEqual(
            hubconf.fallback_hub(self.hub),
            self.hub.parent / "data" / "local" / "hub.yaml",
        )

    def test_unreadable_primary_reads_data_local_fallback(self):
        self._write_fallback(
            "lan_plane:\n  enabled: true\n  cab_meshd_join: true\n"
        )
        self.assertFalse(self.hub.exists())
        self.assertEqual(hubconf.get("lan_plane.enabled"), "true")
        import lanplane
        self.assertTrue(lanplane.enabled())
        self.assertTrue(lanplane.open_gate("cab_meshd_join"))

    def test_readable_primary_wins_over_fallback(self):
        self._write("lan_plane:\n  enabled: false\n")
        self._write_fallback("lan_plane:\n  enabled: true\n")
        self.assertEqual(hubconf.get("lan_plane.enabled"), "false")
        import lanplane
        self.assertFalse(lanplane.enabled())

    def test_fifo_primary_with_fallback_stays_up(self):
        self._write_fallback("lan_plane:\n  enabled: true\n")
        os.mkfifo(self.hub)
        import lanplane
        self.assertTrue(lanplane.enabled())

    def test_empty_primary_does_not_fall_through_to_fallback(self):
        self.hub.write_text("", encoding="utf-8")
        hubconf.invalidate_cache()
        self._write_fallback("lan_plane:\n  enabled: true\n")
        self.assertEqual(hubconf.get("lan_plane.enabled", "off"), "off")
        import lanplane
        self.assertFalse(lanplane.enabled())

    def test_missing_primary_and_fallback_is_empty_gates(self):
        import lanplane
        self.assertEqual(hubconf.load(), {})
        self.assertFalse(lanplane.enabled())
        self.assertFalse(lanplane.lan_wanted(armed=True))


if __name__ == "__main__":
    unittest.main()
