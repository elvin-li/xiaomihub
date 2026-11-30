import importlib.util
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hubconf
import lanplane

_FALSE = lanplane.FALSE
_BOOL = _FALSE | lanplane.TRUE

REPO = Path(__file__).resolve().parents[1]


def _load_mdns_advertise():
    """lan/mdns_advertise.py, for the checked-in-hub.yaml assertions below.

    By path, the way lib/test_mdns_advertise.py loads it: lan/ is not a
    package and is not on sys.path for this suite.
    """
    spec = importlib.util.spec_from_file_location(
        "mdns_advertise_for_lanplane_tests", REPO / "lan" / "mdns_advertise.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_CLOSED = (
    "allow_primary",
    "allow_production_identity",
    "cab_meshd_join",
    "cab_meshd_cap",
    "ble_mesh",
    "mosquitto_18883",
    "allow_secondary",
    "cloud_ot",
)

# The one LAN face that still blinds 202: a homemade broker on 206:18883.
# Official 备 keeps mosquitto off (uses 主 :18883). 0002 mDNS (TXT 0x04) and
# UDP 54321 are the 备用网关 / RE hello, not a 主 contest.
_COMPETING_FACES = (
    "mosquitto_18883",
)

_STATE_KEYS = {
    "enabled",
    "miio_udp_54321",
    "mdns_miot_central",
    "miwifi_discovery",
    *_CLOSED,
}


class LanplaneTests(unittest.TestCase):
    def test_open_gate_is_bool_function(self):
        self.assertTrue(callable(lanplane.open_gate))
        self.assertIsInstance(lanplane.open_gate("mdns_miot_central"), bool)
        self.assertIsInstance(lanplane.open_gate("miwifi_discovery"), bool)
        self.assertTrue(lanplane.open_gate("miwifi_discovery"))
        self.assertFalse(lanplane.open_gate("allow_primary"))

    def test_state_keys_and_closed_invariants(self):
        st = lanplane.state()
        self.assertTrue(_STATE_KEYS <= set(st))
        if all(st.get(k) is False for k in _CLOSED):
            for k in _CLOSED:
                self.assertFalse(st[k])
        else:
            for k in _CLOSED:
                self.assertIn(k, st)

    def test_checked_in_hub_yaml_gates_are_closed(self):
        # Not an all-false file: enabled / cab_meshd_join / allow_secondary
        # may be on. Only the competing 中枢 faces must stay closed.
        st = lanplane.state()
        for name in _COMPETING_FACES:
            self.assertFalse(st[name], name)
            self.assertFalse(lanplane.open_gate(name), name)
        self.assertEqual(lanplane.bind_addr("mosquitto_18883"), "127.0.0.1")

    def test_competing_central_faces_stay_closed(self):
        """Homemade 206:18883 stays off even when lan_plane.enabled is true.

        Official 备 has no local mosquitto; App talks to 主 :18883.
        """
        for name in _COMPETING_FACES:
            self.assertFalse(lanplane.open_gate(name), name)
            self.assertFalse(lanplane.state()[name], name)

    def test_flag_default_used_when_key_missing(self):
        self.assertFalse(lanplane.flag("no_such_gate_key"))
        self.assertTrue(lanplane.flag("no_such_gate_key", default=True))

    def test_why_closed_names_the_master_gate(self):
        # Live hub.yaml has lan_plane.enabled true (WHC RE). Competing
        # faces name their own key; cab_meshd_join is open so why_closed
        # is empty. Master-gate wording is covered when enabled is false
        # (temp hub in RiskNoteBoundsTests does not load lan_plane).
        self.assertTrue(lanplane.enabled())
        for name in _COMPETING_FACES:
            self.assertEqual(
                lanplane.why_closed(name),
                f"lan_plane.{name} is false in hub.yaml",
                name,
            )
        self.assertEqual(lanplane.why_closed("cab_meshd_join"), "")
        self.assertEqual(
            lanplane.why_closed("no_such_gate_key"),
            "lan_plane.no_such_gate_key is false in hub.yaml",
        )

    def test_why_closed_blames_master_gate_when_enabled_false(self):
        tmp = Path(tempfile.mkdtemp())
        hub = tmp / "hub.yaml"
        hub.write_text(
            "lan_plane:\n  enabled: false\n  miio_udp_54321: true\n",
            encoding="utf-8",
        )
        real = hubconf.HUB
        try:
            hubconf.HUB = hub
            hubconf.invalidate_cache()
            self.assertFalse(lanplane.enabled())
            self.assertEqual(
                lanplane.why_closed("miio_udp_54321"),
                "lan_plane.enabled is false in hub.yaml",
            )
            self.assertEqual(
                lanplane.why_closed("cab_meshd_join"),
                "lan_plane.enabled is false in hub.yaml",
            )
        finally:
            hubconf.HUB = real
            hubconf.invalidate_cache()

    def test_risk_documented_for_dangerous_gates(self):
        for name in (
            "miio_udp_54321",
            "mdns_miot_central",
            "miwifi_discovery",
            "allow_primary",
            "allow_production_identity",
            "mosquitto_18883",
            "cab_meshd_join",
            "cab_meshd_cap",
            "cloud_ot",
        ):
            risk = lanplane.risk(name)
            self.assertIsInstance(risk, str)
            self.assertTrue(risk, f"lan_plane_risk.{name} missing in hub.yaml")
        self.assertEqual(lanplane.risk("no_such_gate_key"), "")

    def test_bind_addr_is_loopback_for_unknown_gate(self):
        self.assertEqual(lanplane.bind_addr("no_such_gate_key"), "127.0.0.1")

    def test_the_checked_in_notes_are_returned_whole(self):
        # The bounds must not clamp what the file actually says today: these
        # are the notes `xh lan status` prints, and they are read as sentences.
        section = hubconf.load().get("lan_plane_risk", {})
        self.assertTrue(section, "lan_plane_risk section missing in hub.yaml")
        for name, value in section.items():
            with self.subTest(name=name):
                self.assertEqual(lanplane.risk(name), value.strip())


class RiskNoteBoundsTests(unittest.TestCase):
    """The one prose value in here goes to a terminal, so it is bounded.

    scripts/lan.sh prints `  <- {risk(k)}` beside every gate that is ON, out of
    a hand-edited file. Nothing else in this module hands back free text.
    """

    def setUp(self):
        # A TemporaryDirectory and not mkdtemp(): each case writes a hub.yaml
        # into this directory, so os.rmdir would not empty it and there was no
        # cleanup at all -- 24 fixture directories per run, one per case, kept
        # for the life of the box.
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self._real_hub = hubconf.HUB
        self.addCleanup(self._restore)

    def _restore(self):
        hubconf.HUB = self._real_hub
        hubconf.invalidate_cache()

    def _risk(self, note: str) -> str:
        hub = self.dir / "hub.yaml"
        hub.write_text(f"lan_plane_risk:\n  miio_udp_54321: {note}\n",
                       encoding="utf-8")
        hubconf.HUB = hub
        hubconf.invalidate_cache()
        return lanplane.risk("miio_udp_54321")

    def test_an_escape_sequence_cannot_rewrite_the_gate_table(self):
        got = self._risk("\x1b[2Jsecond miio responder\x1b[1;31m")
        self.assertNotIn("\x1b", got)
        self.assertEqual(got, "[2Jsecond miio responder[1;31m")

    def test_every_control_character_is_dropped(self):
        # \x00, \x08, \x1b, \x7f and the rest of C1 are what a hand-edited
        # value really can carry: hubconf splits the file on real line
        # terminators, so only \n, \r and \r\n end a value rather than reaching
        # here. Both halves are asserted separately below.
        for ch in ("\x00", "\x07", "\x08", "\x1b", "\x1f", "\x7f", "\x80",
                   "\x9f"):
            with self.subTest(ch=repr(ch)):
                got = self._risk(f"costs{ch}a lot")
                self.assertNotIn(ch, got)
                self.assertEqual(got, "costsa lot")

    def test_a_real_line_ending_cannot_reach_the_note_at_all(self):
        # \n and \r end a line of hub.yaml, so hubconf's parser never hands one
        # over: the value ends there and the rest of the physical line is read
        # as its own line, at column 0, which closes the section.
        for ch in ("\n", "\r"):
            with self.subTest(ch=repr(ch)):
                got = self._risk(f"costs{ch}[ot_host] forged row")
                self.assertNotIn(ch, got)
                self.assertEqual(got, "costs")

    def test_the_rest_of_what_splitlines_breaks_on_is_stripped_here(self):
        """These stay in the value, so this is the bound that holds them.

        `str.splitlines()` breaks on \\v, \\f, \\x1c-\\x1e, \\x85, \\u2028 and
        \\u2029 as well, and hubconf._parse() used it -- so a note carrying one
        was truncated there and this reader never saw it. That truncation was
        the bug, not the bound: it also closed the open section, dropped every
        indented key after it, and let a remainder ending in ":" synthesize a
        `lan_plane:` header. hubconf now splits on real terminators only, so the
        note arrives whole and _CTRL_RE is what keeps it printable.

        Which is the same division of labour the note in hubconf._LINE_RE
        states: the parser reads lines, the consumer bounds what it prints.
        _CTRL_RE has covered all eight since it was written (C0, C1 and the two
        separators), so the character still cannot become a second row of the
        gate table scripts/lan.sh prints -- and the text after it is now
        reported instead of being silently dropped.
        """
        for ch in ("\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028",
                   "\u2029"):
            with self.subTest(ch=repr(ch)):
                got = self._risk(f"costs{ch}[ot_host] forged row")
                self.assertNotIn(ch, got)
                # One line, which is what the table needs: the forged row
                # cannot be a row.
                self.assertEqual(len(got.splitlines()), 1)
                self.assertEqual(got, "costs[ot_host] forged row")

    def test_a_very_long_note_is_clamped_and_says_so(self):
        got = self._risk("x" * 4000)
        self.assertLessEqual(len(got), lanplane.MAX_RISK_CHARS + 3)
        self.assertTrue(got.endswith("..."))

    def test_a_note_at_the_bound_is_left_alone(self):
        note = "y" * lanplane.MAX_RISK_CHARS
        self.assertEqual(self._risk(note), note)

    def test_an_absent_or_blank_note_is_still_empty(self):
        self.assertEqual(self._risk(""), "")
        self.assertEqual(self._risk("   "), "")
        self.assertEqual(lanplane.risk("no_such_gate_key"), "")


class CheckedInHubYamlTests(unittest.TestCase):
    """Offline audit of the checked-in hub.yaml, key by key.

    Unlike the gate tests above (which go through lanplane's master-gate
    logic), these read the raw parsed file so a `true` slipping into any
    lan_plane boolean is caught even if the master gate would mask it.
    """

    def test_every_lan_plane_bool_gate_is_false(self):
        lan_plane = hubconf.load().get("lan_plane", {})
        self.assertTrue(lan_plane, "lan_plane section missing in hub.yaml")
        bools = {k: v.strip().lower() for k, v in lan_plane.items()
                 if v.strip().lower() in _BOOL}
        self.assertTrue(bools, "no boolean gates found under lan_plane")
        # Competing LAN 中枢 faces must be present and false. enabled /
        # cab_meshd_join / allow_secondary / cloud_ot may be true (WHC RE).
        missing = [name for name in _COMPETING_FACES if name not in bools]
        self.assertEqual(missing, [], "competing-face keys missing under lan_plane")
        for name in _COMPETING_FACES:
            self.assertIn(bools[name], _FALSE, f"lan_plane.{name} is {bools[name]!r}")
        # Known keys still have to exist so a rename cannot skip the audit.
        self.assertTrue(_STATE_KEYS <= set(bools),
                        sorted(_STATE_KEYS - set(bools)))

    def test_identity_refuse_production_is_true(self):
        raw = hubconf.get("identity.refuse_production", "").strip().lower()
        self.assertIn(raw, lanplane.TRUE,
                      f"identity.refuse_production is {raw!r} in hub.yaml")

    def test_the_checked_in_miio_bind_is_loopback(self):
        """The one lan_plane value the boolean audit is built to skip.

        miio_bind holds an address, not a flag, so it is in lanplane._SETTINGS
        and test_every_lan_plane_bool_gate_is_false above deliberately does not
        look at it -- which left `miio_bind: 0.0.0.0` in the checked-in file
        passing every test in this repo. hub.yaml's own comment on the key is
        "set 0.0.0.0 only together with enabled".

        bind_addr() does return loopback while the master gate is closed, so
        this is defence in depth rather than the only guard. That is the point:
        it is the value that decides whether the responder leaves loopback the
        moment somebody flips enabled + miio_udp_54321, and a wildcard bind
        already sitting in the file is one gate away from a second miio
        responder on the LAN instead of two.
        """
        raw = hubconf.get("lan_plane.miio_bind", "").strip().strip('"').strip("'")
        local_host = hubconf.get("local.host", "").strip().strip('"').strip("'")
        prod_host = hubconf.get("production.host", "").strip().strip('"').strip("'")
        self.assertTrue(raw, "lan_plane.miio_bind is blank in hub.yaml")
        self.assertNotEqual(raw, "0.0.0.0",
                            "lan_plane.miio_bind must not be wildcard 0.0.0.0")
        self.assertNotEqual(raw, prod_host,
                            "lan_plane.miio_bind must not be production.host")
        self.assertIn(raw, {"127.0.0.1", local_host},
                      f"lan_plane.miio_bind is {raw!r} in hub.yaml")

    def test_the_checked_in_local_instance_is_not_the_production_one(self):
        """hub.yaml says "must differ from production.mdns_instance"; assert it.

        Through the advertiser's own grammar rather than a string compare, for
        the reason scripts/lib.sh xh_local_mdns_instance gives: the collision
        instance_name() refuses is a *folded* one (dots to dashes, a dropped
        trailing .local, case-insensitive), so `xiaomi.gateway.hub1.0001` in
        this file would read as different here and be refused there.

        A collision is not dangerous -- instance_name() withholds the records
        rather than shadow the live CAP -- but it is silent: the sidecar would
        advertise no _miot-central at all, and the key that caused it looks
        fine. Locking the file keeps that from being something to discover.
        """
        with tempfile.TemporaryDirectory() as empty_ident:
            with patch.dict(os.environ, {"IDENTITY_DIR": empty_ident}, clear=False):
                os.environ.pop("MDNS_INSTANCE", None)
                mdns = _load_mdns_advertise()
                published = mdns.instance_name()
        self.assertTrue(published,
                        "hub.yaml publishes no _miot-central instance at all: "
                        "lan_plane.mdns_instance folds onto production's")
        configured = hubconf.get("lan_plane.mdns_instance", "").strip()
        self.assertEqual(published, configured,
                         f"lan_plane.mdns_instance {configured!r} is not what "
                         f"the advertiser would publish ({published!r})")

    def test_the_checked_in_local_host_is_not_the_production_host(self):
        # local.host is what this box advertises as itself. Pointed at the CAP
        # it would publish the live gateway's address as this sidecar's, which
        # is the collision every other guard in this file is about.
        local = hubconf.get("local.host", "").strip().strip('"').strip("'")
        production = hubconf.get("production.host", "").strip()
        self.assertTrue(local, "local.host is blank in hub.yaml")
        self.assertNotEqual(local, production,
                            "local.host is the production gateway in hub.yaml")

    def test_the_audit_reports_every_gate_the_file_names(self):
        # `xh lan status` prints one row per state() entry and nothing else.
        # A gate hub.yaml names, open_gate() honours and this table omits is a
        # gate an operator cannot see is armed.
        section = hubconf.load().get("lan_plane", {})
        gates = {name for name, value in section.items()
                 if value.strip().lower() in _BOOL}
        self.assertTrue(gates, "no boolean gates found under lan_plane")
        self.assertEqual(gates - set(lanplane.state()), set(),
                         "in hub.yaml but missing from the gate audit")

    def test_the_audit_reports_no_gate_the_file_does_not_name(self):
        # The other direction: a row for a key nobody wrote reads as `off` and
        # invites an operator to look for a switch that is not there.
        section = hubconf.load().get("lan_plane", {})
        self.assertEqual(set(lanplane.state()) - set(section), set())


class GateAuditDriftTests(unittest.TestCase):
    """state() is the gate audit, so it has to follow the file, not a list.

    Every assertion here is about a hub.yaml this repo does not check in,
    because the checked-in one happens to agree with lanplane.GATES today.
    That agreement is the thing that can rot.
    """

    def setUp(self):
        # A TemporaryDirectory and not mkdtemp(): each case writes a hub.yaml
        # into this directory, so os.rmdir would not empty it and there was no
        # cleanup at all -- 24 fixture directories per run, one per case, kept
        # for the life of the box.
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self._real_hub = hubconf.HUB
        self.addCleanup(self._restore)

    def _restore(self):
        hubconf.HUB = self._real_hub
        hubconf.invalidate_cache()

    def _hub(self, text):
        hub = self.dir / "hub.yaml"
        hub.write_text(text, encoding="utf-8")
        hubconf.HUB = hub
        hubconf.invalidate_cache()

    def test_a_gate_added_to_the_file_appears_in_the_audit(self):
        self._hub("lan_plane:\n  enabled: true\n  wifi_ap_takeover: true\n")
        st = lanplane.state()
        # open_gate() honours it wherever it is asked, so the audit must too.
        self.assertTrue(lanplane.open_gate("wifi_ap_takeover"))
        self.assertIs(st.get("wifi_ap_takeover"), True)

    def test_an_added_gate_reads_closed_while_the_master_gate_is(self):
        self._hub("lan_plane:\n  enabled: false\n  wifi_ap_takeover: true\n")
        self.assertIs(lanplane.state()["wifi_ap_takeover"], False)

    def test_a_setting_is_not_a_gate_even_when_it_reads_as_one(self):
        # miio_bind holds an address. `off` is a strange thing to write there,
        # but printing an address field as a gate is a wrong answer either way.
        self._hub("lan_plane:\n  enabled: true\n  miio_bind: off\n"
                  "  mdns_instance: no\n  miwifi_hostname: 0\n")
        st = lanplane.state()
        for name in ("miio_bind", "mdns_instance", "miwifi_hostname"):
            self.assertNotIn(name, st)

    def test_an_address_valued_setting_is_never_a_row(self):
        self._hub("lan_plane:\n  enabled: true\n  miio_bind: 0.0.0.0\n")
        self.assertNotIn("miio_bind", lanplane.state())

    def test_the_documented_gates_survive_a_file_that_names_none(self):
        # A missing or truncated hub.yaml must not shorten the audit: the rows
        # are what an operator checks, and every one of them reads closed here.
        self._hub("")
        st = lanplane.state()
        self.assertEqual(set(st), {"enabled", *lanplane.GATES})
        self.assertFalse(any(st.values()))

    def test_a_missing_file_still_lists_every_documented_gate(self):
        hubconf.HUB = self.dir / "not-written.yaml"
        hubconf.invalidate_cache()
        st = lanplane.state()
        self.assertEqual(set(st), {"enabled", *lanplane.GATES})
        self.assertFalse(any(st.values()))

    def test_the_documented_order_is_kept_and_extras_come_last(self):
        # scripts/lan.sh prints the rows in iteration order, so the table an
        # operator has learned to read must not reshuffle when a gate is added.
        self._hub("lan_plane:\n  enabled: false\n  zz_gate: false\n"
                  "  aa_gate: false\n  cab_meshd_join: false\n")
        rows = [name for name in lanplane.state() if name != "enabled"]
        self.assertEqual(rows[:len(lanplane.GATES)], list(lanplane.GATES))
        self.assertEqual(rows[len(lanplane.GATES):], ["aa_gate", "zz_gate"])

    def test_a_gate_is_never_listed_twice(self):
        self._hub("lan_plane:\n  enabled: false\n  cab_meshd_join: true\n"
                  "  ble_mesh: true\n")
        names = lanplane.gate_names()
        self.assertEqual(len(names), len(set(names)))

    def test_a_gate_name_from_the_file_goes_to_a_terminal_too(self):
        # The name is the field to the left of risk() in the same table, out
        # of the same hand-edited file, and scripts/lan.sh prints it as
        # `lan_plane.{k:<18}`. An escape sequence in a hub.yaml key is a legal
        # line, and it redraws the table an operator is reading to decide
        # whether this box is armed.
        self._hub("lan_plane:\n  enabled: true\n"
                  "  \x1b[2J\x1b[1;31mwifi_ap_takeover: true\n")
        for name in lanplane.state():
            self.assertNotIn("\x1b", name)

    def test_no_gate_name_in_the_audit_carries_a_control_character(self):
        # Same class and the same characters as the risk() note beside it:
        # hubconf splits the file into lines first, so the ones python reads
        # as a line ending never reach a key at all -- these are the ones that
        # really do survive into one.
        for ch in ("\x00", "\x07", "\x08", "\x1b", "\x1f", "\x7f", "\x80",
                   "\x9f"):
            with self.subTest(ch=repr(ch)):
                self._hub(f"lan_plane:\n  enabled: true\n  a{ch}b_gate: true\n")
                for name in lanplane.state():
                    self.assertNotIn(ch, name)

    def test_a_space_in_a_gate_name_cannot_split_the_status_line(self):
        # scripts/status.sh prints the whole audit as one line of `k=v` pairs
        # joined by spaces. A key written with a space in it arrived as two
        # fields, so a reader of that line saw a gate named `wifi` and a bare
        # word `ap=1`.
        self._hub("lan_plane:\n  enabled: true\n  wifi ap: true\n")
        st = lanplane.state()
        for name in st:
            self.assertNotIn(" ", name)
        line = " ".join(f"{k}={int(v)}" for k, v in st.items())
        self.assertEqual(len(line.split()), len(st))

    def test_a_hub_yaml_length_gate_name_is_not_a_table_column(self):
        # hub.yaml is capped at MAX_HUB_BYTES, so a 900-character key is a
        # legal line -- and it was 900 characters of one `{k:<18}` column,
        # which takes the alignment out of every other row.
        self._hub(f"lan_plane:\n  enabled: true\n  {'z' * 900}: true\n")
        for name in lanplane.state():
            self.assertLessEqual(len(name), lanplane.MAX_GATE_NAME)

    def test_a_name_at_the_bound_is_a_row_and_one_over_is_not(self):
        at = "g" * lanplane.MAX_GATE_NAME
        over = "h" * (lanplane.MAX_GATE_NAME + 1)
        self._hub(f"lan_plane:\n  enabled: true\n  {at}: true\n"
                  f"  {over}: true\n")
        st = lanplane.state()
        self.assertIn(at, st)
        self.assertNotIn(over, st)

    def test_a_non_ascii_gate_name_is_not_a_row(self):
        self._hub("lan_plane:\n  enabled: true\n  \u6e05\u7a7a_gate: true\n")
        self.assertEqual(
            [n for n in lanplane.state() if not n.isascii()], [])

    def test_a_refused_name_costs_only_its_own_row(self):
        # Dropped, not rewritten: state() looks every name back up through
        # open_gate(), so a name sanitised in place would miss the key it came
        # from and report an armed gate as `off`. The well-named gate beside
        # the bad one still has to read ON, and every row still has to be a
        # key hub.yaml really names.
        self._hub("lan_plane:\n  enabled: true\n  wifi_ap_takeover: true\n"
                  "  \x1b[2Jbad_gate: true\n")
        st = lanplane.state()
        self.assertIs(st.get("wifi_ap_takeover"), True)
        self.assertEqual(len(st), len(lanplane.GATES) + 2)
        # Every *discovered* row is a key hub.yaml really names, spelled the
        # way the file spells it. (The GATES rows are prepended whatever the
        # file says, which is asserted separately above.)
        section = hubconf.load().get("lan_plane", {})
        discovered = set(st) - {"enabled", *lanplane.GATES}
        self.assertEqual(discovered, {"wifi_ap_takeover"})
        self.assertEqual(discovered - set(section), set())
        for name, live in st.items():
            if name != "enabled":
                self.assertIs(live, lanplane.open_gate(name), name)

    def test_every_documented_gate_parses_as_a_gate_name(self):
        # The filter must never be able to empty the table it is filtering:
        # GATES is prepended unconditionally, and the names in it are the
        # shape the grammar describes.
        for name in lanplane.GATES:
            with self.subTest(name=name):
                self.assertRegex(name, lanplane._GATE_NAME_RE)
                self.assertLessEqual(len(name), lanplane.MAX_GATE_NAME)

    def test_the_gate_name_grammar_admits_no_line_ending(self):
        """The grammar has to be checked with fullmatch(), not match().

        Python's `$` matches at the end of the string *and* just before a
        newline that ends it, so `_GATE_NAME_RE.match("wifi_ap_takeover\\n")`
        was a match against a charset that lists no whitespace at all -- and
        this name is printed into a `{k:<18}` column by scripts/lan.sh and into
        a line of space-joined `k=v` pairs by scripts/status.sh, which is the
        reason the grammar exists. The witness on the last line is the old
        behaviour, so the difference between the two calls stays visible rather
        than being a claim in a comment.

        assertRegex is not used here: it searches, so it would pass on every
        one of these regardless of the anchors.
        """
        self.assertIsNotNone(lanplane._GATE_NAME_RE.fullmatch("wifi_ap_takeover"))
        for bad in ("wifi_ap_takeover\n", "wifi_ap_takeover\r",
                    "\nwifi_ap_takeover", "wifi ap", "-leading_dash", ""):
            with self.subTest(name=bad):
                self.assertIsNone(lanplane._GATE_NAME_RE.fullmatch(bad))
        self.assertIsNotNone(lanplane._GATE_NAME_RE.match("wifi_ap_takeover\n"))

    def test_a_name_refused_only_in_its_tail_is_not_a_row(self):
        # Injected at load() rather than written into a hub.yaml fixture:
        # hubconf splits the file into lines before it splits a line on ":", so
        # no key it produces can carry a line ending, and load() is the
        # boundary gate_names() actually reads. The well-formed twin beside it
        # has to still be a row, so this cannot pass by refusing both.
        section = {"enabled": "true", "wifi_ap_takeover": "true",
                   "wifi_ap_takeover\n": "true"}
        with patch.object(lanplane, "load", return_value={"lan_plane": section}):
            names = lanplane.gate_names()
        self.assertIn("wifi_ap_takeover", names)
        self.assertNotIn("wifi_ap_takeover\n", names)

    def test_an_ordinary_added_gate_is_still_discovered(self):
        # So none of the above passes by refusing everything.
        self._hub("lan_plane:\n  enabled: true\n  wifi_ap_takeover: true\n"
                  "  ap2.4g-off: false\n  Gate9: true\n")
        st = lanplane.state()
        for name in ("wifi_ap_takeover", "ap2.4g-off", "Gate9"):
            self.assertIn(name, st, name)

    def test_a_hub_yaml_that_is_not_a_config_is_an_audit_not_a_traceback(self):
        for text in ("lan_plane:\n", "not a config at all\n", "\ufeff\n",
                     "lan_plane:\n  enabled\n", ":\n  : \n"):
            with self.subTest(text=text[:20]):
                self._hub(text)
                st = lanplane.state()
                self.assertTrue({"enabled", *lanplane.GATES} <= set(st))
                self.assertFalse(any(st.values()))


class FixtureCleanupTests(unittest.TestCase):
    """The two classes above leave nothing behind, measured rather than assumed.

    They used `tempfile.mkdtemp()` with no cleanup, and each of their cases
    writes a hub.yaml into the directory it made, so a run left 24 of them --
    every run, for the life of the box. /tmp is a tmpfs on the hub and these
    scripts are exercised there; the suite filling it is the same read-only or
    full-disk condition that lib/device_list.py save() and
    lib/identity_store.py both carry code to survive.

    Checked by running those cases with tempfile pointed at a scratch directory
    and asserting the directory is empty afterwards. `tempfile.tempdir` and not
    TMPDIR because gettempdir() caches its answer on first use, and by now
    something has used it.
    """

    FIXTURE_CLASSES = (RiskNoteBoundsTests, GateAuditDriftTests)

    def test_no_fixture_directory_outlives_the_case_that_made_it(self):
        scratch = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, scratch, True)
        loader = unittest.TestLoader()
        suite = unittest.TestSuite(
            loader.loadTestsFromTestCase(cls) for cls in self.FIXTURE_CLASSES
        )
        with open(os.devnull, "w", encoding="utf-8") as quiet:
            with patch.object(tempfile, "tempdir", scratch):
                result = unittest.TextTestRunner(stream=quiet, verbosity=0).run(suite)
        # The count matters: an empty directory also means "nothing ran".
        self.assertTrue(result.wasSuccessful(), result.errors + result.failures)
        self.assertGreater(result.testsRun, 20, "the fixture cases did not run")
        self.assertEqual(
            sorted(os.listdir(scratch)), [],
            "a hub.yaml fixture directory was left behind",
        )


if __name__ == "__main__":
    unittest.main()
