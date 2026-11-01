"""Offline audit of the files this repo checks in, not of any module's logic.

Several kinds of drift live here, all of them in text rather than in code, so
nothing else in the suite would notice them. The ones the file started with:

  * config.txt is an orphan. It holds an address no code reads, and it says so
    in a `_comment` — a claim that stops being true the moment somebody adds a
    reader, which is exactly the "new default probing" the project forbids.
  * hub.yaml points at four files by repo-relative path. A pointer to
    something that has been moved or deleted reads as configuration rather
    than as a broken link.
  * identity/current and identity/incoming hold the real DID, token and keys.
    "Do not commit them" is a rule about this repository's contents, so it is
    checkable here and nowhere else.
  * thirteen modules strip the same set of control characters from the fields
    they render, and each one spells the set out for itself. Six separate
    commits have fixed a module whose copy had drifted narrow, which is a
    per-module test finding a per-module bug six times over; the thing none of
    them can see is whether all thirteen still agree.
  * a `# shellcheck` directive whose grammar the tool refuses does not disable
    one finding, it stops the file being analysed from that line down. That is
    invisible in ShellCheck's own output, which reports the parse error and no
    other finding for the file, and no suite here runs ShellCheck at all.

The scans added since are of the same kind, each named in its own class, and
one of them is about this suite rather than about the tree: scripts/test.sh
discovers lib/ and mesh/, so a test module written anywhere else is not
skipped or reported, it is absent -- and the run is green. See
SuiteReachabilityTests.

Reads files and asks git what it ignores. Never dials anything, never starts a
process that could — except ShellCheck itself, on a temporary file, and only
where it happens to be installed.
"""
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import hubconf

ROOT = Path(__file__).resolve().parents[1]
CONFIG_TXT = ROOT / "config.txt"

# The address config.txt carries. Historical: a device that used to be
# captured from, and nothing in this repo has any business dialling it.
ORPHAN_IP = "192.168.1.124"

# hub.yaml keys whose value is a path relative to the repo root.
_POINTER_KEYS = ("mesh.survey", "mesh.production_stack", "radio.note")

# hub.yaml keys naming a directory that holds real identity material.
_SECRET_DIR_KEYS = ("identity.incoming", "identity.current", "local.identity_dir")

# Where a reader of config.txt could plausibly be added. Text search rather
# than an import graph, because a shell script can read it too.
_CODE_SUFFIXES = (".py", ".sh", ".yml", ".yaml", ".conf")


def _is_suite(rel: str) -> bool:
    """True for the offline test suite's own files.

    Excluded from both scans below, and for the same reason: a test names the
    thing it is about. This module has to name config.txt and the orphan
    address to check them at all, and it tripped its own scan the moment it
    was committed. Nothing in the suite dials anything -- the offline
    tripwires in lib/test_luci_shim.py and lib/test_device_list.py assert that
    separately -- so a mention here is documentation, not a target.
    """
    name = Path(rel).name
    return name.startswith("test_") or name.startswith("test-")


def _tracked() -> list:
    """Every path git tracks, so this audit follows the index not the disk."""
    out = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z"],
        capture_output=True, text=True, timeout=60, check=True,
    ).stdout
    return [p for p in out.split("\0") if p]


# Shell sources by content rather than by suffix: scripts/xh,
# scripts/gw_runlevel.local and the two S9* init scripts are shell and none of
# them ends in .sh.
_SHELL_HINT_RE = re.compile(r"^#!.*\b(?:ba|da|k|z)?sh\b")


def _shell_sources() -> list:
    """[(path, text)] for every shell script git tracks."""
    found = []
    for rel in _tracked():
        path = ROOT / rel
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:  # pragma: no cover - tracked and readable
            continue
        first = text.split("\n", 1)[0]
        if rel.endswith(".sh") or _SHELL_HINT_RE.match(first):
            found.append((rel, text))
    return found


class ConfigTxtOrphanTests(unittest.TestCase):
    """config.txt says nothing reads it. That is the part worth locking."""

    def setUp(self):
        self.raw = CONFIG_TXT.read_text(encoding="utf-8")
        self.data = json.loads(self.raw)

    def test_it_is_still_parseable_json_with_the_address_it_documents(self):
        self.assertEqual(self.data.get("device_ip_addr"), ORPHAN_IP)

    def test_it_still_carries_the_comment_that_explains_the_orphan(self):
        # The comment is the only thing standing between this file and a
        # reader who assumes an address in a config file is a live target.
        comment = self.data.get("_comment") or ""
        self.assertTrue(comment, "config.txt lost its explanatory _comment")
        self.assertIn(ORPHAN_IP, comment)
        for phrase in ("hub.yaml local.host", "192.168.1.202"):
            self.assertIn(phrase, comment)

    def test_nothing_in_the_repo_reads_config_txt(self):
        """The comment's central claim, checked rather than trusted.

        A reader added here would give an unreferenced file authority over
        what this box dials, out of a value no test covers.
        """
        readers = []
        for rel in _tracked():
            path = ROOT / rel
            if path == CONFIG_TXT or path.suffix not in _CODE_SUFFIXES:
                continue
            if _is_suite(rel):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:  # pragma: no cover - tracked but unreadable
                continue
            if "config.txt" in text:
                readers.append(rel)
        self.assertEqual(readers, [], f"config.txt is read by {readers}")

    def test_the_orphan_address_is_not_a_target_anywhere_in_the_repo(self):
        """192.168.1.124 must not become something this box probes.

        Not a hub.yaml address either: the advertise IP is local.host and the
        gateway is production.host, and an orphan promoted into either of
        those is a new default egress path.
        """
        offenders = []
        for rel in _tracked():
            path = ROOT / rel
            if path == CONFIG_TXT or path.suffix not in _CODE_SUFFIXES:
                continue
            if _is_suite(rel):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:  # pragma: no cover - tracked but unreadable
                continue
            if ORPHAN_IP in text:
                offenders.append(rel)
        self.assertEqual(offenders, [], f"{ORPHAN_IP} appears in {offenders}")

    def test_the_scan_exclusion_does_not_hide_the_shipping_code(self):
        # _is_suite() is an exclusion, so it has to be narrow enough that the
        # scans above still see everything that runs on the box.
        scanned = [rel for rel in _tracked()
                   if (ROOT / rel).suffix in _CODE_SUFFIXES and not _is_suite(rel)]
        for must_scan in ("lib/device_list.py", "lib/miio_discover.py",
                          "luci/luci_shim.py", "scripts/peers.py",
                          "lan/mdns_advertise.py", "hub.yaml",
                          "docker-compose.yml", "scripts/lib.sh"):
            self.assertIn(must_scan, scanned)

    def test_the_orphan_is_neither_the_local_nor_the_production_address(self):
        for key in ("local.host", "local.mac_host", "production.host"):
            value = (hubconf.get(key, "") or "").strip().strip('"')
            self.assertTrue(value, f"hub.yaml {key} is blank")
            self.assertNotEqual(value, ORPHAN_IP, key)


class HubYamlPointerTests(unittest.TestCase):
    """hub.yaml keys whose value is a path into this repo."""

    def test_every_pointer_key_names_a_file_that_is_checked_in(self):
        tracked = set(_tracked())
        for key in _POINTER_KEYS:
            value = (hubconf.get(key, "") or "").strip().strip('"')
            with self.subTest(key=key):
                self.assertTrue(value, f"hub.yaml {key} is blank")
                self.assertIn(value, tracked, f"{key} -> {value} is not tracked")
                self.assertTrue((ROOT / value).is_file(), value)

    def test_a_pointer_value_stays_inside_the_repo(self):
        # These are read by an operator, but "mesh/../../etc/passwd" in a
        # config file is a traversal spelling either way, and the check above
        # would pass for it if git happened to track the resolved path.
        for key in _POINTER_KEYS:
            value = (hubconf.get(key, "") or "").strip().strip('"')
            with self.subTest(key=key):
                self.assertNotIn("..", Path(value).parts)
                self.assertFalse(Path(value).is_absolute())

    def test_the_pointer_key_list_still_matches_the_file(self):
        """So this class cannot pass by checking keys hub.yaml stopped having.

        Any value under mesh: or radio: that looks like a repo-relative path
        to a file has to be in _POINTER_KEYS.
        """
        data = hubconf.load()
        looks_like_path = re.compile(r"^[A-Za-z0-9._/-]+\.(ya?ml|json|conf|template)$")
        found = set()
        for section in ("mesh", "radio"):
            for name, value in (data.get(section) or {}).items():
                text = (value or "").strip().strip('"')
                if looks_like_path.fullmatch(text):
                    found.add(f"{section}.{name}")
        self.assertEqual(found, set(_POINTER_KEYS))


class NoCommittedIdentityTests(unittest.TestCase):
    """The real DID, token and keys must not be in the index.

    hub.yaml names the directories they live in, so the check follows those
    keys rather than a hard-coded pair of paths.
    """

    # Files the identity store and its writers create. Committing any one of
    # them publishes either the bind secret or the production DID.
    _SECRET_NAMES = ("dinfo.json", "secrets.json", "uci-miio_ot",
                     "luci_password", "ntoken", "token")

    def test_the_identity_directories_hold_nothing_git_tracks(self):
        tracked = _tracked()
        for key in _SECRET_DIR_KEYS:
            value = (hubconf.get(key, "") or "").strip().strip('"')
            with self.subTest(key=key):
                self.assertTrue(value, f"hub.yaml {key} is blank")
                prefix = value.rstrip("/") + "/"
                inside = [p for p in tracked if p.startswith(prefix)]
                self.assertEqual(inside, [], f"{key} has tracked files: {inside}")

    def test_git_ignores_those_directories(self):
        # Untracked today is not the same as un-committable tomorrow: without
        # the ignore rule, the next `git add -A` after an ingest picks the
        # store up. Checked against a real file inside each directory,
        # because the .gitignore patterns end in "/" and git can only apply
        # a directory pattern to a path that exists as one.
        #
        # In a scratch repository holding a copy of this one's .gitignore, not
        # in the checkout: the probe used to be written into the checkout's
        # own identity/ and removed again, which in the main tree is the live
        # store the running services read, and which a before/after listing
        # cannot see because the file is gone by the end.
        with tempfile.TemporaryDirectory(prefix="xh-ignore-") as scratch:
            scratch = Path(scratch)
            shutil.copyfile(ROOT / ".gitignore", scratch / ".gitignore")
            init = subprocess.run(["git", "init", "-q", str(scratch)],
                                  capture_output=True, timeout=60)
            self.assertEqual(init.returncode, 0, init.stderr)
            for key in _SECRET_DIR_KEYS:
                value = (hubconf.get(key, "") or "").strip().strip('"')
                probe = scratch / value / "dinfo.json"
                probe.parent.mkdir(parents=True, exist_ok=True)
                probe.write_text("{}\n", encoding="utf-8")
                res = subprocess.run(
                    ["git", "-C", str(scratch), "check-ignore", "-q",
                     str(probe.relative_to(scratch))],
                    capture_output=True, timeout=60,
                )
                with self.subTest(key=key):
                    self.assertEqual(res.returncode, 0,
                                     f"git does not ignore {key} -> {value}")

    def test_no_tracked_file_anywhere_is_named_like_a_secret_store(self):
        # The example files are the deliberate exception and are named for it.
        offenders = [
            rel for rel in _tracked()
            if Path(rel).name in self._SECRET_NAMES
        ]
        self.assertEqual(offenders, [], offenders)
        examples = [rel for rel in _tracked() if ".example." in Path(rel).name]
        self.assertTrue(examples, "the example identity files disappeared")

    def test_the_production_did_is_not_in_a_tracked_identity_file(self):
        # hub.yaml and the README name it deliberately (it is the thing being
        # refused). An identity *store* carrying it would be the live CAP's.
        did = (hubconf.get("production.did", "") or "").strip().strip('"')
        self.assertTrue(did)
        for rel in _tracked():
            if not rel.startswith("identity/"):
                continue
            text = (ROOT / rel).read_text(encoding="utf-8", errors="replace")
            with self.subTest(path=rel):
                self.assertNotIn(did, text)


class ControlCharsetAgreementTests(unittest.TestCase):
    """One charset, thirteen modules, each spelling it out for itself.

    The set is every character python ends a line at, not only the C0 block:
    str.splitlines() also splits on \\x85 NEL, \\u2028 and \\u2029, and so does
    most of what reads a table or a container log. The rest of C1 goes with them
    because nothing legitimate in a device name or an address is in \\x80-\\x9f.

    Six commits have now fixed a module whose copy of this set was the narrow
    `[\\x00-\\x1f\\x7f]` half, or absent: device_list and miio_discover, then
    miio_info, then peers and mesh_role, then mesh_view. Each was found by that
    module's own tests, which is the problem -- a per-module test can only say
    that one module is self-consistent. Whether all thirteen still agree is a
    property of the checked-in text, so it belongs in this file.

    A literal scan, deliberately, rather than importing the thirteen modules and
    comparing the compiled patterns: importing lan/ and ot/ pulls in socket
    setup this file has no business doing, and the thing being checked is what
    the source says.

    Two scans, because the first one is keyed on the constant's *name*: it looks
    for `*CTRL*` or `*CHARSET*`, which is what all thirteen happen to be called
    today and is not a property of anything. A fourteenth module writing
    `_LINE_RE = re.compile(r"[\\x00-\\x1f\\x7f]")`, or compiling one inline
    inside the function that strips with it, is the narrow half back in the tree
    and invisible to a scan that never looks at it -- so the second scan is
    keyed on the pattern body instead, and asks the opposite question: of every
    regex in shipping code that mentions a control character at all, is any of
    them not this set.
    """

    # The one spelling. A module that means this set has to write it this way,
    # which is also what makes the set greppable.
    CANON = r'[\x00-\x1f\x7f-\x9f\u2028\u2029]'

    # Every module that renders or logs a field from an untrusted source and so
    # needs the set. Named rather than discovered: a module dropping its regex
    # would otherwise pass by disappearing from the scan.
    EXPECTED = (
        "lib/device_list.py", "lib/identity_store.py", "lib/lanplane.py",
        "lib/mesh_role.py", "lib/mesh_view.py", "lib/miio_discover.py",
        "lib/miio_info.py", "luci/luci_shim.py", "lan/mdns_advertise.py",
        "lan/miio_lan.py", "ot/mock_ot.py", "scripts/peers.py",
        # The thirteenth, and it was missing from this list while the value
        # scan below happily checked it: the module that prints database
        # plaintext to an operator's terminal was the one module allowed to
        # drop its regex without a test noticing.
        "scripts/decrypt-unqlite-ot.py",
    )

    # Any regex in the tree that mentions a control character, whatever the
    # constant is called and whether it is bound to one at all.
    _ANY_COMPILE_RE = re.compile(
        r"re\.compile\(\s*r?(['\"])(.*?)\1", re.DOTALL)
    # What makes a body one of these rather than an ordinary pattern. The three
    # escapes the narrow half was written with, so a drifted copy is caught by
    # the same trigger as a correct one.
    _CTRL_HINTS = (r"\x00", r"\x1f", r"\x7f", r"\x9f", r"\u2028", r"\u2029")

    def _regex_lines(self):
        """Every `... = re.compile(r"[\\x00...` line, by file."""
        pattern = re.compile(
            r'^_?\w*(?:CTRL|CHARSET)\w*\s*=\s*re\.compile\(\s*r?(["\'])(.*?)\1',
            re.MULTILINE)
        found = {}
        for rel in _tracked():
            if not rel.endswith(".py") or _is_suite(rel):
                continue
            text = (ROOT / rel).read_text(encoding="utf-8", errors="replace")
            for _quote, body in pattern.findall(text):
                found.setdefault(rel, []).append(body)
        return found

    def test_every_module_that_has_the_set_spells_it_the_same_way(self):
        for rel, bodies in sorted(self._regex_lines().items()):
            for body in bodies:
                with self.subTest(path=rel):
                    self.assertEqual(
                        body, self.CANON,
                        f"{rel} has a control-char set of its own: {body!r}")

    def test_every_module_that_needs_the_set_still_has_it(self):
        have = self._regex_lines()
        for rel in self.EXPECTED:
            with self.subTest(path=rel):
                self.assertIn(rel, have,
                              f"{rel} lost its control-char regex")

    def test_the_scan_is_not_silently_matching_nothing(self):
        # The whole class passes vacuously if the pattern above stops matching.
        have = self._regex_lines()
        self.assertGreaterEqual(len(have), len(self.EXPECTED))
        self.assertEqual(set(self.EXPECTED) - set(have), set())

    def test_the_narrow_half_is_what_this_is_guarding_against(self):
        # The set that six commits removed. Asserting it is *not* the canonical
        # one keeps the test honest about which direction the drift went.
        narrow = r'[\x00-\x1f\x7f]'
        self.assertNotEqual(narrow, self.CANON)
        for rel, bodies in self._regex_lines().items():
            for body in bodies:
                with self.subTest(path=rel):
                    self.assertNotEqual(body, narrow, f"{rel} drifted narrow")

    def _control_bodies(self):
        """{path: [body]} for every compiled regex mentioning a control char.

        Keyed on the body and not on the name, so a constant called anything --
        or nothing, compiled inline where it is used -- is in scope.
        """
        found = {}
        for rel in _tracked():
            if not rel.endswith(".py") or _is_suite(rel):
                continue
            text = (ROOT / rel).read_text(encoding="utf-8", errors="replace")
            for _quote, body in self._ANY_COMPILE_RE.findall(text):
                if any(hint in body for hint in self._CTRL_HINTS):
                    found.setdefault(rel, []).append(body)
        return found

    def test_no_regex_anywhere_names_a_narrower_control_set(self):
        """The question the name-keyed scan above cannot ask.

        It finds `*CTRL*` and `*CHARSET*`, which is what these thirteen are
        called and is a fact about nothing. This one starts from every regex in
        shipping code and asks which of them is about control characters, so a
        fourteenth spelled `_LINE_RE`, or compiled inline in the function that
        strips with it, is in scope on the day it is written.
        """
        for rel, bodies in sorted(self._control_bodies().items()):
            for body in bodies:
                with self.subTest(path=rel, body=body):
                    self.assertEqual(
                        body, self.CANON,
                        f"{rel} compiles a control-char set of its own: "
                        f"{body!r} -- the whole set is {self.CANON!r}")

    def test_both_scans_see_the_same_thirteen_modules(self):
        """Neither is a subset of the other by accident.

        If the body scan finds a file the name scan does not, that file holds a
        control-char regex under a name the older scan cannot see, which is the
        gap this pair exists to close. The reverse would mean a `*CTRL*`
        constant that is not about control characters at all.
        """
        by_name = set(self._regex_lines())
        by_body = set(self._control_bodies())
        self.assertEqual(by_body - by_name, set(),
                         "a control-char regex under a name the older scan "
                         "does not look for")
        self.assertEqual(by_name - by_body, set())
        self.assertGreaterEqual(len(by_body), len(self.EXPECTED))

    def test_the_body_scan_sees_the_shapes_it_claims_to(self):
        flagged = (
            '_LINE_RE = re.compile(r"[\\x00-\\x1f\\x7f]")\n',
            'text = re.compile(r"[\\x00-\\x1f]").sub("", text)\n',
            "_X = re.compile('[\\\\x7f-\\\\x9f]')\n",
        )
        clean = (
            f'_CTRL_RE = re.compile(r"{self.CANON}")\n',
            # Not about control characters, so not this scan's business.
            '_DID_RE = re.compile(r"[0-9]{1,20}$")\n',
            '_NAME_RE = re.compile(r"[A-Za-z0-9._-]+")\n',
        )
        for source in flagged:
            with self.subTest(source=source, expect="flagged"):
                bodies = [
                    body for _q, body in self._ANY_COMPILE_RE.findall(source)
                    if any(hint in body for hint in self._CTRL_HINTS)
                ]
                self.assertNotEqual(bodies, [])
                self.assertNotIn(self.CANON, bodies)
        for source in clean:
            with self.subTest(source=source, expect="clean"):
                bodies = [
                    body for _q, body in self._ANY_COMPILE_RE.findall(source)
                    if any(hint in body for hint in self._CTRL_HINTS)
                    and body != self.CANON
                ]
                self.assertEqual(bodies, [])

    def test_the_canonical_set_is_what_the_shipped_modules_compile(self):
        """The literal scan agrees with the pattern a module actually uses.

        Only the lib/ modules are imported here -- they are already imported by
        the rest of this suite -- which is enough to tie the text above to a
        compiled object rather than leaving it a string comparison.
        """
        import device_list
        import identity_store
        import lanplane
        import mesh_role
        import mesh_view
        import miio_discover
        import miio_info

        for name, regex in (
            ("device_list", device_list._LABEL_CTRL_RE),
            ("identity_store", identity_store._CTRL_RE),
            ("lanplane", lanplane._CTRL_RE),
            ("mesh_role", mesh_role._FIELD_CTRL_RE),
            ("mesh_view", mesh_view._FIELD_CTRL_RE),
            ("miio_discover", miio_discover._LABEL_CTRL_RE),
            ("miio_info", miio_info._CTRL_RE),
        ):
            with self.subTest(module=name):
                self.assertEqual(regex.pattern, self.CANON)
                # And it really does drop the characters outside C0.
                for char in ("\x85", "\u2028", "\u2029", "\x80", "\x9f",
                             "\x00", "\n", "\r", "\x1b", "\x7f"):
                    self.assertEqual(regex.sub("", f"a{char}b"), "ab",
                                     f"{name} kept {char!r}")


class ShellCheckDirectiveTests(unittest.TestCase):
    """A `# shellcheck` comment that ShellCheck cannot parse disables the file.

    ShellCheck's directive grammar is `# shellcheck key=value ...`, optionally
    followed by a `#` and free text. A bare word where a `key=value` belongs is
    not ignored and is not a warning about that line: it is SC1072/SC1073, a
    *parse* error, and ShellCheck stops analysing the file there. So the one
    comment written to silence a single finding silences every finding below it.

    scripts/test-init.sh line 1254 was `disable=SC2086 - each entry is a whole
    argument list`, with a hyphen where the reason's `#` belongs. It sat 1254
    lines into a 2202-line file, so roughly the back half of the init suite —
    the gw_runlevel argument cases, the property-service and local-overrides
    sections — had no static analysis at all, and nothing said so: `shellcheck
    scripts/*.sh` exits with the two parse errors and no other finding for that
    file, which reads like a clean file with a nitpick rather than like a file
    that was never checked.

    Demonstrated rather than asserted in the abstract: a five-line script with
    one malformed directive reports SC1072/SC1073 and nothing else, where the
    same script with `# reason` instead of `- reason` reports the five real
    findings it has (see test_a_malformed_directive_is_what_it_looks_like).

    Checked here rather than by running ShellCheck: this suite is offline and
    ShellCheck is not one of this repo's dependencies, and the grammar of a
    checked-in comment is exactly the kind of text-level drift this file exists
    for. No other test in the tree reads these comments at all.
    """

    # After `# shellcheck`, every whitespace-separated token is `key=value`
    # until a `#` starts the trailing comment. Verified against ShellCheck
    # 0.9: `disable=SC2086`, `disable=SC2086 # r`, `disable=SC2086  # r` and
    # `disable=SC2086,SC2034` all parse; `disable=SC2086 - r` and
    # `disable=SC2086 r` are SC1072/SC1073.
    _DIRECTIVE_RE = re.compile(r"^\s*#\s*shellcheck\s+(?P<rest>.*)$")
    _KEY_VALUE_RE = re.compile(r"^[A-Za-z][A-Za-z-]*=\S+$")

    # At module level now: PositionalDefaultTests below reads the same set, and
    # "which files are shell" is not a fact about shellcheck directives.
    def _shell_files(self) -> list:
        return _shell_sources()

    @classmethod
    def _malformed(cls, rest: str) -> str:
        """The first token ShellCheck would refuse in `rest`, or "".

        `rest` is everything after `# shellcheck`. Tokens are read until a `#`,
        which begins the human-readable reason and is not ShellCheck's to
        parse.
        """
        for token in rest.split():
            if token.startswith("#"):
                return ""
            if not cls._KEY_VALUE_RE.match(token):
                return token
        return ""

    def test_every_shellcheck_directive_parses(self):
        checked = 0
        for rel, text in self._shell_files():
            for lineno, line in enumerate(text.split("\n"), 1):
                match = self._DIRECTIVE_RE.match(line)
                if not match:
                    continue
                checked += 1
                bad = self._malformed(match.group("rest"))
                with self.subTest(path=rel, line=lineno):
                    self.assertEqual(
                        bad, "",
                        f"{rel}:{lineno} has {bad!r} where ShellCheck wants "
                        f"key=value (or a '#' to start the reason). This is "
                        f"SC1072/SC1073, which stops the file being analysed "
                        f"from here down, not a warning about this line.",
                    )
        # The scan passes vacuously if the directive pattern stops matching.
        self.assertGreater(checked, 10, "found almost no shellcheck directives")

    def test_the_reason_is_written_the_way_the_grammar_allows(self):
        # The positive form, so the fix is pinned and not just the failure: a
        # directive that carries a reason has to start it with '#'.
        reasons = 0
        for rel, text in self._shell_files():
            for lineno, line in enumerate(text.split("\n"), 1):
                match = self._DIRECTIVE_RE.match(line)
                if not match:
                    continue
                rest = match.group("rest")
                if "#" not in rest:
                    continue
                reasons += 1
                head = rest.split("#", 1)[0]
                with self.subTest(path=rel, line=lineno):
                    self.assertEqual(self._malformed(head), "")
        self.assertGreater(reasons, 0, "no directive carries a reason")

    def test_a_malformed_directive_is_what_it_looks_like(self):
        # The grammar this class encodes, checked against the tool when it is
        # installed rather than trusted. Skipped where it is not: the suite
        # must stay runnable without it.
        shellcheck = shutil.which("shellcheck")
        if shellcheck is None:
            self.skipTest("shellcheck is not installed")
        body = ("#!/bin/sh\n# shellcheck %s\n"
                "echo $one\nx=$(echo `date`)\n")
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "probe.sh"

            def findings(directive: str) -> set:
                script.write_text(body % directive, encoding="utf-8")
                out = subprocess.run(
                    [shellcheck, str(script)], capture_output=True,
                    text=True, timeout=60,
                ).stdout
                return set(re.findall(r"SC\d+", out))

            # The spellings this repo uses parse; the one it used to carry does
            # not, and takes the file's real findings with it.
            for good in ("disable=SC2086", "disable=SC2086  # reason",
                         "disable=SC2086 # reason", "disable=SC1091"):
                with self.subTest(directive=good):
                    self.assertFalse(
                        findings(good) & {"SC1072", "SC1073", "SC1009"},
                        f"{good!r} should parse")
            broke = findings("disable=SC2086 - reason")
            self.assertTrue(broke & {"SC1072", "SC1073"})
            # And what was lost: the real findings the same file reports once
            # the directive parses.
            self.assertTrue(findings("disable=SC2086  # reason") - broke)


class ShellCheckCleanTests(unittest.TestCase):
    """The tool, over every shell script git tracks. Nothing ran it before.

    The class above checks that a `# shellcheck disable=...` comment parses, and
    the tree carries several — scripts/status.sh and scripts/lan.sh each disable
    SC2086 for a deliberate word list. A disable directive is a claim that the
    file was analysed and this one finding is intentional, and nothing here or
    in CI ever analysed anything: the directives were decorative and the twenty
    tracked shell scripts had no lint gate at all.

    They are clean today, which is what makes this checkable rather than a
    project. The whole point is the next finding: unquoted `$VAR` reaching a
    command, `[ x = $y ]`, a `local` in a /bin/sh script, `cd` with no `||`.
    Those are the same class of defect the shell half of this repo keeps being
    fixed for one script at a time.

    Warning severity and above, so style opinions stay out of it. Findings are
    matched by code against ALLOWED rather than suppressed with `-e`, so the
    tool's own output is what this test reads and a *new* code fails even in a
    file that already has an allowed one.

    Skipped where ShellCheck is not installed, like the class above — and
    declared in lib/test_optional_deps.py OPTIONAL_TOOLS, which is what makes
    the skip a failure on CI rather than silence.
    """

    # Why each code is not a finding about this tree. Every one was checked
    # against the site that reports it, and each is the tool not being able to
    # see something rather than a judgement call.
    ALLOWED = {
        # `ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"`, the first line
        # of a dozen scripts here. `CDPATH=` is a var assignment prefixed to a
        # command, which is the documented way to keep a CDPATH in the
        # operator's environment from making `cd ..` print and land somewhere
        # else. ShellCheck reads the space after `=` as a typo'd assignment; it
        # is the shell's own syntax for exactly this.
        "SC1007",
        # scripts/lib.sh assigns constants for the scripts that source it —
        # XH_PRIMARY_PRIORITY is read by scripts/role.sh in five places. A
        # sourced library's variables are unused only within the file.
        "SC2034",
        # scripts/test-shell.sh `_space_char` assigns through `printf -v "$1"`,
        # so the variable it fills is named by a parameter. ShellCheck cannot
        # follow an indirect assignment and reads the later use as unassigned.
        "SC2154",
    }

    # One serial pass over the tracked scripts takes 25 seconds and more, and
    # two cases read it. Cached on the class rather than run per case, and run
    # as one shellcheck process per file, side by side, rather than one process
    # over all of them.
    _scan = None

    # How many scripts one shellcheck process takes. Small enough that the
    # slowest process is not the sum of a dozen, large enough that a shared
    # context is not re-read for each script.
    _FILES_PER_RUN = 4

    # A line that pulls another file in: `. path` or `source path` where a
    # command can start (line start, after `;` `&` `|` `(` `{`, or after
    # then/do/else), or the `# shellcheck source=` / `source-path=` directive
    # that says where a dynamic `. "$ROOT/..."` points. A comment line is not
    # one -- "the first . in scripts/test-shell.sh" is prose -- except for that
    # directive; reading prose as sourcing put the slowest script in every
    # file's run.
    _SOURCING_RE = re.compile(
        r"^\s*#\s*shellcheck\b[^\n]*\bsource(?:-path)?="
        r"|^\s*(?!#)(?:.*?[;&|({]\s*|(?:then|do|else)\s+)?(?:\.|source)\s+\S")

    @classmethod
    def _sourced_by(cls, sources) -> dict:
        """{rel: [other input files it can pull in, transitively]}.

        Not an optimisation detail: ShellCheck's findings for a file depend on
        which other files are on the same command line. When scripts/lib.sh is
        an input, a `. "$ROOT/scripts/lib.sh"` in scripts/test-shell.sh
        resolves to it and the SC2034 "ROOT appears unused" at
        scripts/test-shell.sh:5665 is not reported; with test-shell.sh alone it
        is. (Measured: 38 findings in the serial pass, 39 from one process per
        file.) So a file is checked together with everything it can source, and
        only its own lines are kept. The rule errs towards more files, never
        fewer: a line counts if it sources anything and names the other file
        (the whole word, so `xh_lan_enabled` is not `xh`), whether or not the
        named file is the one it sources. An extra input can only bring a run
        closer to the serial pass, which has all of them.
        """
        by_name: dict = {}
        for rel, _text in sources:
            by_name.setdefault(Path(rel).name, []).append(rel)
        named = {
            name: re.compile(r"(?<![\w.-])" + re.escape(name) + r"(?![\w-])")
            for name in by_name
        }
        direct: dict = {}
        for rel, text in sources:
            found = set()
            for line in text.split("\n"):
                if not cls._SOURCING_RE.search(line):
                    continue
                for name, pattern in named.items():
                    if pattern.search(line):
                        found.update(by_name[name])
            found.discard(rel)
            direct[rel] = found
        closure = {}
        for rel in direct:
            seen, todo = set(), list(direct[rel])
            while todo:
                other = todo.pop()
                if other in seen or other == rel:
                    continue
                seen.add(other)
                todo.extend(direct[other])
            closure[rel] = sorted(seen)
        return closure

    @classmethod
    def _findings(cls):
        """(files, returncode, stdout, stderr) from one scan, or None.

        stdout is what one serial `shellcheck -- <every file>` prints: each
        file's own lines, in the order the files are listed. The returncode is
        the worst of the runs: a file that is only context in one run is the
        subject of another, so 0, 1 and above 1 come out in the same cases.
        """
        if cls._scan is None:
            shellcheck = shutil.which("shellcheck")
            if shellcheck is None:
                return None
            sources = _shell_sources()
            files = [rel for rel, _text in sources]
            context = cls._sourced_by(sources)
            head = [shellcheck, "--severity=warning", "--format=gcc", "--"]

            # Files with the same context share a run, a few at a time: the
            # context is analysed once per run, not once per file (nearly every
            # script sources lib.sh, which would otherwise be read seventeen
            # extra times). Every file in a run has the same context, so each
            # has all of what it can source on the command line with it.
            by_context: dict = {}
            for rel in files:
                by_context.setdefault(tuple(context[rel]), []).append(rel)
            runs = []
            for ctx, members in by_context.items():
                for start in range(0, len(members), cls._FILES_PER_RUN):
                    runs.append((members[start:start + cls._FILES_PER_RUN], ctx))

            def check(run):
                members, ctx = run
                proc = subprocess.run(
                    head + members + [c for c in ctx if c not in members],
                    capture_output=True, text=True, timeout=600, cwd=str(ROOT),
                )
                own = {rel: [] for rel in members}
                for line in proc.stdout.splitlines(keepends=True):
                    path = line.split(":", 1)[0]
                    if path in own:
                        own[path].append(line)
                return {rel: "".join(own[rel]) for rel in members}, proc.returncode, proc.stderr

            # Largest run first, so the longest one starts at once and the
            # rest fill in behind it.
            def weight(run):
                return -sum((ROOT / rel).stat().st_size for rel in run[0])

            runs.sort(key=weight)
            lines_of: dict = {}
            codes, errs = [], []
            with ThreadPoolExecutor(max_workers=min(8, len(runs) or 1)) as pool:
                for own, rc, err in pool.map(check, runs):
                    lines_of.update(own)
                    codes.append(rc)
                    errs.append(err)
            code = max(codes, default=0)
            stdout = "".join(lines_of[rel] for rel in files)
            stderr = "".join(dict.fromkeys(errs))
            cls._scan = (files, code, stdout, stderr)
        return cls._scan

    def test_every_tracked_shell_script_is_shellcheck_clean(self):
        scan = self._findings()
        if scan is None:
            self.skipTest("shellcheck is not installed")
        files, code, stdout, stderr = scan
        # Non-vacuous: an empty list is also a clean one.
        self.assertGreater(len(files), 10, "the shell source scan found almost nothing")
        # Not the exit status alone: 1 means "findings", and whether they matter
        # is decided by their codes below. A status above 1 is the tool refusing
        # to run at all, which is not a clean tree either.
        self.assertLess(code, 2, f"shellcheck could not run: {code}\n{stderr}")
        unexpected = [
            line for line in stdout.splitlines()
            if line.strip() and not any(f"[{c}]" in line for c in self.ALLOWED)
        ]
        self.assertEqual(
            unexpected, [],
            "shellcheck findings this tree does not account for. Fix the "
            "script, or -- if the tool is wrong about it -- add a "
            "`# shellcheck disable=SCxxxx  # reason` at the site, which is the "
            "spelling the class above checks the grammar of. ALLOWED here is "
            "for a code the tool reports across the tree for a reason that is "
            "not about any one line:\n" + "\n".join(unexpected))

    def test_the_reader_would_notice_a_real_finding(self):
        # The assertion above passes on a clean tree and would also pass if the
        # invocation were wrong, so the invocation gets its own fixture: a
        # script with the finding this gate exists to catch.
        shellcheck = shutil.which("shellcheck")
        if shellcheck is None:
            self.skipTest("shellcheck is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "dirty.sh"
            script.write_text("#!/bin/sh\nrm -rf $HOME/$1\n", encoding="utf-8")
            proc = subprocess.run(
                [shellcheck, "--severity=warning", "--format=gcc", "--",
                 script.name],
                capture_output=True, text=True, timeout=60, cwd=tmp,
            )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        codes = set(re.findall(r"\[(SC\d+)\]", proc.stdout))
        self.assertTrue(codes, proc.stdout)
        # And it is not a code the gate above forgives.
        self.assertFalse(codes <= self.ALLOWED, sorted(codes))

    def test_every_allowed_code_is_one_the_tree_actually_reports(self):
        """An allowance for a finding nobody has is a hole with no lock in it.

        Read in the other direction from the gate: each code here was added
        because a specific construct reports it, so a code that stops appearing
        has had its construct removed and the entry should go with it. Failing
        rather than skipping keeps ALLOWED the size of what it excuses.
        """
        scan = self._findings()
        if scan is None:
            self.skipTest("shellcheck is not installed")
        reported = set(re.findall(r"\[(SC\d+)\]", scan[2]))
        for code in sorted(self.ALLOWED):
            with self.subTest(code=code):
                self.assertIn(
                    code, reported,
                    f"{code} is allowed here and nothing reports it any more; "
                    f"drop the entry so the gate stays as narrow as its "
                    f"comment claims")


class ShellTrueQuotingTests(unittest.TestCase):
    """A `shell=True` command built by interpolating an unquoted path.

    Four closed-pipe cases in this suite hand one string to /bin/sh so that a
    real pipeline (`... | head -1`) closes the reader's end. The words in that
    string are paths, and an unquoted path is split by the shell rather than
    run: a checkout under "/Users/me/My Hub" got `python3 /Users/me/My` and a
    parenthesis anywhere in it got `Syntax error: "(" unexpected`.

    Three of the four passed like that, because what they assert is that
    "Exception ignored" and "BrokenPipeError" are *absent* from stderr and a
    child that never started produces neither. So the failure mode is a guard
    that silently stops guarding, on a machine nobody is looking at, and the
    only signal is a path somebody chose months earlier.

    Checked as text rather than by running the suite from such a path: that
    means a second full run of everything, and this is a property of how the
    call is written. The rule is that every interpolation into a `shell=True`
    command goes through shlex.quote() -- a literal command is fine, and so is
    the list form, which never reaches a shell at all.
    """

    _QUOTERS = ("shlex.quote", "shlex.join", "quote")

    @staticmethod
    def _dotted(node) -> str:
        """"shlex.quote" for an Attribute/Name chain, else ""."""
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return ""
        parts.append(node.id)
        return ".".join(reversed(parts))

    def _is_quoted(self, node) -> bool:
        return isinstance(node, ast.Call) and self._dotted(node.func) in self._QUOTERS

    def _unquoted(self, node) -> list:
        """The interpolations in `node` that do not go through shlex.quote()."""
        # A quoted call is clean wherever it sits: an f-string placeholder, a
        # `%` substitution or one side of a concatenation.
        if self._is_quoted(node) or isinstance(node, ast.Constant):
            return []
        if isinstance(node, ast.JoinedStr):
            bad = []
            for piece in node.values:
                if isinstance(piece, ast.FormattedValue):
                    bad.extend(self._unquoted(piece.value))
                else:
                    bad.extend(self._unquoted(piece))
            return bad
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self._unquoted(node.left) + self._unquoted(node.right)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            # "%s -c %s" % (a, b): every substitution is an interpolation.
            right = node.right
            items = right.elts if isinstance(right, ast.Tuple) else [right]
            bad = []
            for item in items:
                bad.extend(self._unquoted(item))
            return bad
        # A name, a call, a join: this reader cannot see what is in it, so it
        # is not something this rule can clear.
        return [node]

    def _shell_true_calls(self) -> list:
        """(rel, lineno, command-node) for every call passing shell=True."""
        found = []
        for rel in _tracked():
            if not rel.endswith(".py"):
                continue
            path = ROOT / rel
            if not path.is_file():
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                if not any(
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                    for kw in node.keywords
                ):
                    continue
                command = next(
                    (kw.value for kw in node.keywords if kw.arg == "args"),
                    node.args[0] if node.args else None,
                )
                found.append((rel, node.lineno, command))
        return found

    def test_every_shell_true_command_quotes_what_it_interpolates(self):
        calls = self._shell_true_calls()
        for rel, lineno, command in calls:
            with self.subTest(path=rel, line=lineno):
                self.assertIsNotNone(
                    command, f"{rel}:{lineno} passes shell=True with no command"
                )
                bad = self._unquoted(command)
                self.assertEqual(
                    [ast.unparse(node) for node in bad], [],
                    f"{rel}:{lineno} interpolates into a shell=True command "
                    f"without shlex.quote(). A path holding a space, a "
                    f"parenthesis or a `$` stops the command being the one "
                    f"that was written.",
                )
        # Vacuous the moment the walk stops finding the calls it is about.
        self.assertGreaterEqual(
            len(calls), 4, "found no shell=True calls; the scan is not working"
        )

    def test_the_scan_reads_the_shapes_it_claims_to(self):
        # The reader above is the whole test, so it gets its own fixture: the
        # forms this repo writes, and the forms that were the bug.
        good = (
            '"echo hi | head -1"',
            'f"{shlex.quote(a)} {shlex.quote(b)} | head -1"',
            'f"{shlex.quote(a)} -c {shlex.quote(s)} | head -c 20"',
            '"%s -c %s" % (shlex.quote(a), shlex.quote(s))',
            '"cat " + shlex.quote(a)',
        )
        bad = (
            'f"{a} {b} | head -1"',
            'f"{shlex.quote(a)} {b} | head -1"',
            'f"{sys.executable} {ROOT / \'scripts\' / \'peers.py\'} | head -1"',
            '"%s -c \\"%s\\"" % (sys.executable, script)',
            '"cat " + a',
            "cmd",
        )
        for source in good:
            with self.subTest(command=source, expect="clean"):
                node = ast.parse(source, mode="eval").body
                self.assertEqual(
                    [ast.unparse(n) for n in self._unquoted(node)], []
                )
        for source in bad:
            with self.subTest(command=source, expect="flagged"):
                node = ast.parse(source, mode="eval").body
                self.assertNotEqual(self._unquoted(node), [])


class AnchoredPatternMatchTests(unittest.TestCase):
    """A `$`-anchored pattern checked with match() rather than fullmatch().

    Python's `$` matches at the end of the string *and* just before a newline
    that ends it, so `re.match(r"^[0-9]+$", "123\\n")` is a match. Every
    anchored pattern in this tree exists to hold a value to a charset -- a did,
    a mac, a hostname, a ROM version, a uci-safe token -- and each of those
    charsets is written to exclude whitespace. Checking one with `match()`
    admits exactly one character it does not list, at the one position where
    a log line, a uci value or an mDNS TXT record is most easily forged.

    This shipped once, in lib/identity_store.py _uci_safe(), where the value
    goes on to be single-quoted in a uci file. The four other sites found with
    it -- lib/miio_discover.py _NAME_RE, luci/luci_shim.py _ROMVERSION_RE,
    _DID_RE and _MAC_RE -- were all reachable only through a caller that
    happens to `.strip()` first, which is why nothing else broke and also why
    a scan is worth more here than a fix: the guards were one edit to a caller
    away from mattering, and nothing said so.

    The rule is that a pattern whose text ends in an anchoring `$` is used with
    fullmatch(), never match(). re.MULTILINE is exempt -- there `$` matches at
    every line end by design, so the choice is the author's and not a slip.
    """

    # How re.MULTILINE can be spelled at a call site.
    _LINE_FLAGS = frozenset({"MULTILINE", "M"})
    # Fewer anchored patterns than this and the reader has stopped reading.
    _MIN_PATTERNS = 10

    @classmethod
    def _literal(cls, node) -> str:
        """`node`'s value when it is statically a string, else "".

        Adjacent string literals are already one Constant by the time this
        reader sees them, which is how lib/miio_discover.py _NAME_RE -- one
        pattern written across two source lines -- is read whole.

        Only the tail of a built pattern decides whether it ends anchored, and
        which operand holds the tail depends on how it was built: for `+` and an
        f-string it is the last piece, and for `%` and `.format()` it is the
        template, because the right-hand side there is the arguments rather than
        the end of the pattern. `%` was the spelling this reader missed --
        lib/lanplane.py builds _GATE_NAME_RE as `r"...{0,%d}$" % (N - 1)` to
        keep the bound and the constant in one place, so the pattern was not a
        Constant, this returned "", and a `.match()` on an anchored pattern sat
        in the tree with a scan over it that could not see it.
        """
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else ""
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return cls._literal(node.right)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            return cls._literal(node.left)
        if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "format"):
            return cls._literal(node.func.value)
        if isinstance(node, ast.JoinedStr) and node.values:
            return cls._literal(node.values[-1])
        return ""

    @staticmethod
    def _ends_anchored(pattern: str) -> bool:
        """True when `pattern` ends in a `$` that anchors.

        r"...\\$" is a literal dollar and anchors nothing, while r"...\\\\$" is
        a literal backslash followed by the anchor. What separates them is the
        parity of the backslash run before the `$`, so count the run rather
        than look at the one character in front of it.
        """
        if not pattern.endswith("$"):
            return False
        body = pattern[:-1]
        return (len(body) - len(body.rstrip("\\"))) % 2 == 0

    @staticmethod
    def _pattern_arg(node: ast.Call):
        """The pattern argument of a re.compile()/re.match() call, or None."""
        for kw in node.keywords:
            if kw.arg == "pattern":
                return kw.value
        return node.args[0] if node.args else None

    def _multiline(self, node: ast.Call, flag_index: int) -> bool:
        """True when the call passes re.MULTILINE, however it spells it.

        `flag_index` is where flags sit positionally -- 1 for re.compile, 2 for
        re.match -- so that the subject string is never mistaken for a flag.
        """
        exprs = list(node.args[flag_index:])
        exprs += [kw.value for kw in node.keywords if kw.arg == "flags"]
        for expr in exprs:
            for sub in ast.walk(expr):
                if isinstance(sub, ast.Attribute) and sub.attr in self._LINE_FLAGS:
                    return True
                if isinstance(sub, ast.Name) and sub.id in self._LINE_FLAGS:
                    return True
        return False

    def _is_anchored_compile(self, node) -> bool:
        """True for `re.compile(<literal ending in an anchoring $>)`."""
        if not (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "compile"):
            return False
        arg = self._pattern_arg(node)
        if arg is None or not self._ends_anchored(self._literal(arg)):
            return False
        return not self._multiline(node, 1)

    def _read(self, source: str, rel: str = "<fixture>") -> tuple:
        """(anchored pattern names, [(lineno, what)] used with match())."""
        tree = ast.parse(source, filename=rel)
        anchored = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                targets, value = [node.target], node.value
            else:
                continue
            if not self._is_anchored_compile(value):
                continue
            anchored.update(t.id for t in targets if isinstance(t, ast.Name))

        offenders = []
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "match"):
                continue
            owner = node.func.value
            if not isinstance(owner, ast.Name):
                continue
            if owner.id in anchored:
                offenders.append((node.lineno, owner.id))
            elif owner.id == "re":
                # re.match(r"...$", text): the pattern is at the call.
                arg = self._pattern_arg(node)
                if (arg is not None
                        and self._ends_anchored(self._literal(arg))
                        and not self._multiline(node, 2)):
                    offenders.append((node.lineno, "re.match"))
        return anchored, sorted(offenders)

    def test_every_anchored_pattern_is_checked_with_fullmatch(self):
        seen = 0
        for rel in _tracked():
            if not rel.endswith(".py"):
                continue
            path = ROOT / rel
            if not path.is_file():
                continue
            anchored, offenders = self._read(
                path.read_text(encoding="utf-8"), rel
            )
            seen += len(anchored)
            for lineno, what in offenders:
                with self.subTest(path=rel, line=lineno, pattern=what):
                    self.fail(
                        f"{rel}:{lineno} checks the `$`-anchored {what} with "
                        f".match(). Python's `$` also matches before a "
                        f"trailing newline, so the charset admits one "
                        f"character it does not list. Use .fullmatch()."
                    )
        # Vacuous the moment the walk stops finding the patterns it is about.
        self.assertGreaterEqual(
            seen, self._MIN_PATTERNS,
            f"found only {seen} anchored patterns; the scan is not working",
        )

    def test_the_scan_reads_the_shapes_it_claims_to(self):
        # The reader above is the whole test, so it gets its own fixture: the
        # shapes this repo writes, and the shapes that were the bug.
        clean = (
            '_RE = re.compile(r"^[0-9]+$")\n_RE.fullmatch(x)\n',
            # No anchor, so match() is the right call and stays uncomplained-of.
            '_RE = re.compile(r"^[0-9]+")\n_RE.match(x)\n',
            # A literal `$`, not an anchor: odd backslash run.
            '_RE = re.compile(r"^cost\\$")\n_RE.match(x)\n',
            # `$` is every line end here by intent.
            '_RE = re.compile(r"^x$", re.MULTILINE)\n_RE.match(x)\n',
            '_RE = re.compile(r"^x$", flags=re.M)\n_RE.match(x)\n',
            're.match(r"^x$", t, re.MULTILINE)\n',
            # search() and sub() are not this rule's business.
            '_RE = re.compile(r"^[0-9]+$")\n_RE.search(x)\n_RE.sub("", x)\n',
            # A pattern this reader cannot resolve is not one it can flag.
            '_RE = re.compile(BUILT)\n_RE.match(x)\n',
        )
        flagged = (
            '_RE = re.compile(r"^[0-9]+$")\n_RE.match(x)\n',
            # Two source lines, one Constant, one anchor.
            '_RE = re.compile(\n    r"^[a-z]+"\n    r"\\.[a-z]+$"\n)\n_RE.match(x)\n',
            # An even backslash run: literal backslash, then the anchor.
            '_RE = re.compile(r"^a\\\\$")\n_RE.match(x)\n',
            're.match(r"^[0-9]+$", t)\n',
            're.match(pattern=r"^[0-9]+$", string=t)\n',
            '_RE: re.Pattern = re.compile(r"^x$")\n_RE.match(x)\n',
            '_RE = re.compile("^x" + "y$")\n_RE.match(x)\n',
            # A flag that is not MULTILINE buys no exemption.
            '_RE = re.compile(r"^x$", re.IGNORECASE)\n_RE.match(x)\n',
            # Built with `%`, which is how lib/lanplane.py keeps a length bound
            # and the constant naming it in one place. The template holds the
            # tail; the right-hand side is the arguments.
            '_RE = re.compile(r"^x{0,%d}$" % (N - 1))\n_RE.match(x)\n',
            '_RE = re.compile("^x{0,{}}$".format(N))\n_RE.match(x)\n',
            # An f-string's last piece is the tail.
            '_RE = re.compile(f"^x{{0,{N}}}$")\n_RE.match(x)\n',
        )
        for source in clean:
            with self.subTest(source=source, expect="clean"):
                self.assertEqual(self._read(source)[1], [])
        for source in flagged:
            with self.subTest(source=source, expect="flagged"):
                self.assertNotEqual(self._read(source)[1], [])


class WallClockDurationTests(unittest.TestCase):
    """A duration measured on time.time(), which steps.

    time.time() is a calendar reading and time.monotonic() is an elapsed-seconds
    counter. Subtracting two calendar readings to get a duration is only correct
    while nothing moves the calendar, and something does: ntpd steps rather than
    slews once the offset passes 128ms, systemd-timesyncd steps on first sync, a
    suspended VM is corrected on resume, and a box with no RTC -- a router, which
    is what this sidecar sits beside -- boots near the epoch and is corrected by
    decades as soon as it has a network.

    This shipped in luci/luci_shim.py, where STOK_TTL was the one bounded window
    in the file not on the monotonic clock. All three uses of the stamp broke
    when the calendar moved: a backward step extended a live session by exactly
    the size of the step (7200s of TTL, 12240s of real validity), a forward step
    expired every session at once with no time elapsed, and the `min()` that
    evicts the oldest token picked the newest instead, because after a step the
    stamps no longer rise with age.

    The rule is that a duration -- an interval this process measures -- is read
    on time.monotonic(). Two kinds of reading are on the calendar clock instead,
    because in both the value belongs to a clock that is not this process's:

    * compared against a filesystem timestamp. st_mtime is itself a calendar
      reading, so a stale-file sweep must use the same clock the kernel stamped
      the file with, and monotonic() there would be the mirror of this bug.
    * published for somebody else to read, across a process or a network. See
      _CALENDAR_STAMPS: a monotonic clock means nothing outside the boot that
      started it, so a lease a sibling pid namespace has to age, a heartbeat
      that survives a reboot, and a timestamp Xiaomi's cloud checks against its
      own clock all have to be stamped on the calendar.

    The suite is exempt for the usual reason: a test names the clock it is about.
    """

    # The three stale-tmp sweeps: identity_store, mesh_role, device_list. Fewer
    # readings than this tree-wide and the reader has stopped reading.
    _MIN_READINGS = 3
    # 27 shipping modules today. Enough that a broken _tracked() or suffix
    # filter cannot pass, with room for one to be split or retired.
    _MIN_FILES = 20

    # The second exemption, named rather than discovered. The reader cannot see
    # that `<ts> <ip>` in a heartbeat file was written by the other side of a
    # pid namespace, and it must stay blind to that: an unnamed scope with a
    # wall-clock reading in it is still a duration bug and still fails.
    #
    # Where one of these scopes also measures an interval of its own, it already
    # uses monotonic() for it -- refresh_role_lease throttles its own writes on
    # monotonic() and stamps the file it publishes with time.time(). The pairing
    # is asserted against the scan below, so a renamed scope cannot leave an
    # entry here covering nothing.
    _CALENDAR_STAMPS = {
        "lan/mdns_advertise.py": {
            "_lease_held_by_other": "age of a lease a sibling pid namespace wrote",
            "refresh_role_lease": "the stamp published into that lease",
            "_write_production_seen": "the heartbeat another process ages",
        },
        "lib/central_host.py": {
            "seen_fresh": "age of that heartbeat, written by mdns_advertise",
        },
        "ot/centralctl_peer.py": {
            "write_request": "ts in the request file ota_apply consumes",
        },
        "ot/cloud_bind.py": {
            "build_payload": "time in _sync.device_bind, read by the cloud",
        },
        "ot/ble_gateway.py": {
            "serve_forever": "gwts/ts unix stamp in _async.ble_event and _sync.ble_keep_alive",
        },
    }
    # A filesystem timestamp: the first exemption, and the one the reader can
    # see for itself. st_mtime_ns and friends included.
    _FS_TIME_ATTRS = ("st_mtime", "st_ctime", "st_atime", "st_birthtime")
    _FS_TIME_CALLS = ("getmtime", "getctime", "getatime")

    @staticmethod
    def _own(node):
        """`node`'s descendants, not descending into a nested function.

        A reading belongs to the scope that will run it, so a helper defined
        inside a sweep does not inherit the sweep's stat() call and a sweep does
        not inherit a helper's.
        """
        nested = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
        stack = list(ast.iter_child_nodes(node))
        while stack:
            child = stack.pop()
            yield child
            if isinstance(child, nested):
                continue
            stack.extend(ast.iter_child_nodes(child))

    @staticmethod
    def _is_wall_clock(node) -> bool:
        """True for a `time.time()` call."""
        return (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "time"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "time")

    def _is_fs_time(self, node) -> bool:
        """True for a read of a timestamp the filesystem stamped."""
        if isinstance(node, ast.Attribute):
            name = node.attr
            if name.endswith("_ns"):
                name = name[: -len("_ns")]
            return name in self._FS_TIME_ATTRS
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            return node.func.attr in self._FS_TIME_CALLS
        return False

    def _read(self, source: str, rel: str = "<fixture>") -> tuple:
        """(readings seen, [(lineno, scope)] that measure against no mtime)."""
        tree = ast.parse(source, filename=rel)
        scopes = [tree]
        scopes += [n for n in ast.walk(tree)
                   if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef,
                                     ast.Lambda))]
        seen = 0
        offenders = []
        for scope in scopes:
            own = list(self._own(scope))
            readings = [n for n in own if self._is_wall_clock(n)]
            seen += len(readings)
            if not readings or any(self._is_fs_time(n) for n in own):
                continue
            name = getattr(scope, "name", None)
            if name is None:
                name = "<module>" if scope is tree else "<lambda>"
            offenders += [(n.lineno, name) for n in readings]

        for node in ast.walk(tree):
            # `from time import time` puts the reading behind a bare name, out
            # of reach of the walk above. Import the module instead.
            if isinstance(node, ast.ImportFrom) and node.module == "time":
                for alias in node.names:
                    if alias.name == "time":
                        seen += 1
                        offenders.append((node.lineno, "from time import time"))
        return seen, sorted(offenders)

    def _shipping_python(self):
        """Tracked shipping .py files that are present, as (rel, source)."""
        for rel in _tracked():
            if not rel.endswith(".py") or _is_suite(rel):
                continue
            path = ROOT / rel
            if path.is_file():
                yield rel, path.read_text(encoding="utf-8")

    def _unexempted_readings(self) -> dict:
        """{rel: [scope]} holding a wall-clock reading no fs timestamp excuses."""
        found: dict[str, list] = {}
        for rel, source in self._shipping_python():
            scopes = {scope for _, scope in self._read(source, rel)[1]}
            if scopes:
                found[rel] = sorted(scopes)
        return found

    def test_no_shipping_duration_is_measured_on_the_wall_clock(self):
        seen = files = 0
        for rel, source in self._shipping_python():
            files += 1
            found, offenders = self._read(source, rel)
            seen += found
            allowed = self._CALENDAR_STAMPS.get(rel, {})
            for lineno, scope in offenders:
                if scope in allowed:
                    continue
                with self.subTest(path=rel, line=lineno, scope=scope):
                    self.fail(
                        f"{rel}:{lineno} reads time.time() in {scope}(), which "
                        f"compares against no filesystem timestamp and publishes "
                        f"nothing for another clock to read. The wall clock "
                        f"steps, so a duration measured on it is wrong by the "
                        f"size of the step. Use time.monotonic()."
                    )
        self.assertGreaterEqual(
            files, self._MIN_FILES,
            f"scanned only {files} files; the walk is not reaching the tree",
        )
        # Vacuous the moment the reader stops finding the readings it clears.
        self.assertGreaterEqual(
            seen, self._MIN_READINGS,
            f"found only {seen} wall-clock readings; the reader is not working",
        )

    def test_the_calendar_stamp_allowance_names_scopes_that_exist(self):
        """The allowance and the readings in the tree are the same set.

        An entry whose scope was renamed would cover nothing and the reading it
        was written for would fail on its own -- unless that reading had moved
        too, into a scope this test does not name. Comparing the two sets is
        what keeps an exemption from outliving the code it excuses, and from
        being granted to code nobody has read.
        """
        self.assertEqual(
            self._unexempted_readings(),
            {rel: sorted(scopes)
             for rel, scopes in self._CALENDAR_STAMPS.items()},
            "the calendar-stamp allowance has drifted from the wall-clock "
            "readings in the tree",
        )

    def test_the_scan_reads_the_shapes_it_claims_to(self):
        # The reader is the whole test, so it gets the shapes this repo writes
        # and the shape that was the bug.
        clean = (
            # The stale-tmp sweep: a calendar reading against a calendar stamp.
            "def sweep(p):\n"
            "    now = time.time()\n"
            "    for e in p.iterdir():\n"
            "        if now - e.stat().st_mtime > AGE:\n"
            "            e.unlink()\n",
            "def sweep(p):\n"
            "    now = time.time()\n"
            "    if now - os.path.getmtime(p) > AGE:\n"
            "        pass\n",
            "def sweep(p):\n"
            "    now = time.time()\n"
            "    if now - p.stat().st_mtime_ns / 1e9 > AGE:\n"
            "        pass\n",
            # An interval on the right clock is not this rule's business.
            "def wait():\n"
            "    deadline = time.monotonic() + TTL\n"
            "    while time.monotonic() < deadline:\n"
            "        pass\n",
            # A calendar reading is fine where a calendar value is wanted.
            "def stamp():\n"
            "    return datetime.fromtimestamp(x).isoformat()\n",
        )
        flagged = (
            # The bug: a TTL against a calendar reading.
            "def valid(tok):\n"
            "    return time.time() - _born[tok] <= TTL\n",
            # A module-level reading has no mtime to be about either.
            "STARTED = time.time()\n",
            # The stat() belongs to a nested helper, not to this scope.
            "def outer():\n"
            "    now = time.time()\n"
            "    def inner(p):\n"
            "        return p.stat().st_mtime\n"
            "    return now\n",
            # ... and the mirror: the reading is the helper's.
            "def outer(p):\n"
            "    age = p.stat().st_mtime\n"
            "    def inner():\n"
            "        return time.time()\n"
            "    return inner, age\n",
            # Behind a bare name, where the walk cannot see the module.
            "from time import time\n\ndef valid(t):\n    return time() - t < TTL\n",
            "def sweep(p):\n"
            "    now = time.time()\n"
            "    if now - p.stat().st_size > AGE:\n"
            "        pass\n",
        )
        for source in clean:
            with self.subTest(source=source, expect="clean"):
                self.assertEqual(self._read(source)[1], [])
        for source in flagged:
            with self.subTest(source=source, expect="flagged"):
                self.assertNotEqual(self._read(source)[1], [])


class InventoryCapAgreementTests(unittest.TestCase):
    """One file, four readers, four constants naming its bound.

    inventory.json is generated on the host, mounted read-only, and read by
    lib/device_list.py, lib/mesh_view.py, lib/miio_discover.py and
    luci/luci_shim.py -- two of them within a single devicelist request. Each
    spells its own cap, and one of them has already drifted: _load_inventory()
    read the file under MAX_STORE_BYTES, the eight-times-larger cap for
    device_list.json, so a file between the two bounds was listed by
    `xh devices` and shown as empty by the LuCI mesh panel, the shim's
    devicelist route and `xh lan scan` alike.

    device_list's comment names all four, and the test written beside that fix
    checks three: the shim, whose own comment says "Matches
    mesh_view._INVENTORY_MAX_BYTES", was the one left out -- so the reader that
    had no bound at all before that commit was also the reader with no
    assertion that it kept one. A per-module test cannot see this; agreement
    between four modules is a property of the checked-in text, which is what
    this file is for.

    A literal scan, like ControlCharsetAgreementTests above and for the same
    reason: importing luci/ pulls in the shim's whole module graph, and what is
    being checked is what the source says. The three lib modules are imported
    at the end anyway, to tie the text to a value.
    """

    # The one spelling. 1 MiB, written as a shift, which is how all four have
    # always written it -- so a `1048576` here is drift even at the same value.
    CANON = "1 << 20"

    # Every reader of inventory.json. Named rather than discovered: a module
    # dropping its cap would otherwise pass by leaving the scan.
    EXPECTED = ("lib/device_list.py", "lib/mesh_view.py",
                "lib/miio_discover.py", "luci/luci_shim.py")

    # `MAX_INVENTORY_BYTES` in two of them, `_INVENTORY_MAX_BYTES` in a third:
    # the words are the same and the order is not, so the pattern cannot ask
    # for one arrangement.
    _ASSIGN_RE = re.compile(
        r"^([A-Z0-9_]*INVENTORY[A-Z0-9_]*BYTES)\s*=\s*([^#\n]+)",
        re.MULTILINE)

    def _caps(self) -> dict:
        """{path: [(name, value text)]} for every inventory byte cap in the tree."""
        found: dict[str, list] = {}
        for rel in _tracked():
            if not rel.endswith(".py") or _is_suite(rel):
                continue
            text = (ROOT / rel).read_text(encoding="utf-8", errors="replace")
            for name, value in self._ASSIGN_RE.findall(text):
                found.setdefault(rel, []).append((name, value.strip()))
        return found

    def test_every_reader_of_the_inventory_caps_it_the_same_way(self):
        for rel, entries in sorted(self._caps().items()):
            for name, value in entries:
                with self.subTest(path=rel, name=name):
                    self.assertEqual(
                        value, self.CANON,
                        f"{rel} {name} has a bound of its own: {value}")

    def test_every_reader_of_the_inventory_still_has_a_cap(self):
        have = self._caps()
        for rel in self.EXPECTED:
            with self.subTest(path=rel):
                self.assertIn(rel, have, f"{rel} lost its inventory cap")

    def test_the_scan_is_not_silently_matching_nothing(self):
        # The whole class passes vacuously if the pattern stops matching.
        have = self._caps()
        self.assertEqual(set(self.EXPECTED) - set(have), set())
        self.assertGreaterEqual(len(have), len(self.EXPECTED))

    def test_the_snapshot_cap_is_not_what_the_inventory_gets(self):
        """The drift that happened, in the direction it happened in.

        device_list.json is this repo's own file and gets a larger bound;
        inventory.json is the host's. Naming both here keeps the test honest
        about which one was wrong rather than only that they differ.
        """
        import device_list

        self.assertLess(device_list.MAX_INVENTORY_BYTES,
                        device_list.MAX_STORE_BYTES)
        for rel, entries in self._caps().items():
            for name, value in entries:
                with self.subTest(path=rel, name=name):
                    self.assertNotIn("MAX_STORE_BYTES", value,
                                     f"{rel} {name} took the snapshot bound")

    def test_the_scanned_text_is_the_value_the_modules_hold(self):
        """The literal above agrees with what a reader actually compares to.

        Only the lib/ modules, as in ControlCharsetAgreementTests: they are
        already imported by the rest of this suite. luci_shim stays a text
        match, which is what the scan is for.
        """
        import device_list
        import mesh_view
        import miio_discover

        expected = 1 << 20
        for name, value in (
            ("device_list", device_list.MAX_INVENTORY_BYTES),
            ("mesh_view", mesh_view._INVENTORY_MAX_BYTES),
            ("miio_discover", miio_discover._MAX_INVENTORY_BYTES),
        ):
            with self.subTest(module=name):
                self.assertEqual(value, expected)

    def test_the_reader_sees_the_spellings_it_claims_to(self):
        # Both name orders, and a drifted value it must not call canonical.
        fixture = (
            "MAX_INVENTORY_BYTES = 1 << 20\n"
            "_INVENTORY_MAX_BYTES = 1 << 20  # trailing comment\n"
            "_MAX_INVENTORY_BYTES = 1048576\n"
            "MAX_STORE_BYTES = 8 * 1024 * 1024\n"
        )
        pairs = self._ASSIGN_RE.findall(fixture)
        self.assertEqual([name for name, _ in pairs],
                         ["MAX_INVENTORY_BYTES", "_INVENTORY_MAX_BYTES",
                          "_MAX_INVENTORY_BYTES"])
        self.assertEqual([value.strip() for _, value in pairs],
                         ["1 << 20", "1 << 20", "1048576"])


class FieldCapAgreementTests(unittest.TestCase):
    """One bound on a rendered text field, seven modules, five names for it.

    A did, a model, a device name, a mesh reason, a TXT value and a dotted
    priority are the same kind of thing: a short identifier that came out of a
    file this repo does not own, and goes into a JSON document, a table column,
    a log line or a DNS record. Every one of them is clamped to 128 characters,
    and every module declares that for itself under a name of its own --
    `_MAX_FIELD` in lib/miio_info.py and lib/mesh_role.py, `_MAX_LABEL` in
    lib/device_list.py, lib/miio_discover.py and lib/mesh_view.py,
    `_MAX_TXT_VALUE` in lan/mdns_advertise.py, `MAX_PRIORITY_CHARS` in
    scripts/peers.py.

    Five of those seven say in a comment that they are the same bound as one of
    the others, by module and by name. Nothing checks it, and the consequences
    of drift are not abstract: lib/mesh_view.py and lib/device_list.py render
    the same inventory.json fields into one LuCI response, so two bounds is one
    name truncated two ways in a single document; and scripts/peers.py
    _local_priority() promises in so many words that "the two readers answer
    with the same string" as the advertiser's TXT record, which is only true
    while these two numbers are one number. That is the inventory byte cap one
    class above, which diverged for exactly this reason and was found by hand.

    Named pairs rather than a scan by value or by name, because both would be
    wrong here. `_MAX_LABEL` is 128 in three modules and 63 in
    lan/mdns_advertise.py, where it is an RFC 1035 label and has no business
    following the others; and 128 is also `MAX_FORM_FIELDS` in the shim and
    `_MAX_NAME_LABELS` in the advertiser, neither of which is a character
    bound at all. So the family is enumerated, the look-alikes are enumerated
    beside it, and a declaration that is in neither list fails: a new module
    joining this family has to say which it is.
    """

    # {group: (value, ((path, constant), ...))}
    GROUPS = {
        "one rendered text field": (128, (
            ("lib/miio_info.py", "_MAX_FIELD"),
            ("lib/mesh_role.py", "_MAX_FIELD"),
            ("lib/device_list.py", "_MAX_LABEL"),
            ("lib/miio_discover.py", "_MAX_LABEL"),
            ("lib/mesh_view.py", "_MAX_LABEL"),
            ("lan/mdns_advertise.py", "_MAX_TXT_VALUE"),
            ("scripts/peers.py", "MAX_PRIORITY_CHARS"),
        )),
        # An address in any spelling a source may use: a dotted quad is 15
        # characters, an IPv6 literal 45, a DNS name 253. mesh_view's comment
        # names device_list's as the same bound, for the same reason as above:
        # one request renders both.
        "one address field": (255, (
            ("lib/device_list.py", "_MAX_ADDR"),
            ("lib/mesh_view.py", "_MAX_ADDR"),
        )),
    }

    # Same words, deliberately not the same bound. Listed so the scan below can
    # insist every declaration is classified, and so that a change to one of
    # these is a change to a test that says why it is different.
    UNRELATED = (
        # An RFC 1035 label, which the wire decides and this repo does not.
        ("lan/mdns_advertise.py", "_MAX_LABEL", 63),
        # The same wire bound in the module that encodes an A/PTR/SRV query
        # for the production 中枢: _encode_name() truncates each label to it
        # before it goes on the socket. Same words, same value, and still not
        # the family above -- those bound a field this repo renders to a client,
        # and nothing renders a DNS label.
        ("lib/central_host.py", "_MAX_LABEL", 63),
        # A count of labels in a name, not a length. 128 by coincidence.
        ("lan/mdns_advertise.py", "_MAX_NAME_LABELS", 128),
        # A count of form fields in a POST body. 128 by coincidence too, which
        # is why a scan by value would be worse than no scan.
        ("luci/luci_shim.py", "MAX_FORM_FIELDS", 128),
        # Tighter on purpose: this one bounds a value inside a log line rather
        # than a field a client is served.
        ("lan/miio_lan.py", "_MAX_LOG_FIELD", 64),
        # A progress line's share of one database value. A mac is 17 characters
        # and a model 18, so nothing this tool reports is near either bound.
        ("scripts/decrypt-unqlite-ot.py", "MAX_SHOWN_CHARS", 96),
        # A sentence, not an identifier.
        ("lib/lanplane.py", "MAX_RISK_CHARS", 160),
    )

    # Every module constant in the tree whose name claims to bound a field, a
    # label, an address, a value or a count of characters, and whose value is a
    # plain integer. Not `= 0xFFFF` or `= 1 << 20`: those are wire widths and
    # file sizes, which is a different family with a scan of its own above.
    _CENSUS_RE = re.compile(
        r"^(_?[A-Z][A-Z0-9_]*(?:FIELD|LABEL|ADDR|CHARS|VALUE)[A-Z0-9_]*)"
        r"\s*=\s*(\d+)",
        re.MULTILINE)

    def _declared(self) -> dict:
        """{(path, name): int} for every such constant in shipping code."""
        found = {}
        for rel in _tracked():
            if not rel.endswith(".py") or _is_suite(rel):
                continue
            text = (ROOT / rel).read_text(encoding="utf-8", errors="replace")
            for name, value in self._CENSUS_RE.findall(text):
                found[(rel, name)] = int(value)
        return found

    def _value_of(self, rel: str, name: str):
        """`name`'s integer value in `rel`, or None if it is not declared."""
        text = (ROOT / rel).read_text(encoding="utf-8", errors="replace")
        found = re.search(rf"^{re.escape(name)}\s*=\s*(\d+)", text, re.MULTILINE)
        return int(found.group(1)) if found else None

    def test_every_module_in_a_group_holds_the_group_s_bound(self):
        for group, (expected, members) in self.GROUPS.items():
            for rel, name in members:
                with self.subTest(group=group, path=rel, name=name):
                    self.assertEqual(
                        self._value_of(rel, name), expected,
                        f"{rel} {name} has a bound of its own, and {group} is "
                        f"rendered by every module in this list")

    def test_every_named_cap_is_still_declared(self):
        """Non-vacuous: a module that dropped its cap must not pass by leaving."""
        declared = self._declared()
        for _group, (_expected, members) in self.GROUPS.items():
            for rel, name in members:
                with self.subTest(path=rel, name=name):
                    self.assertIn((rel, name), declared,
                                  f"{rel} lost {name}")

    def test_a_look_alike_keeps_its_own_bound(self):
        """The same name meaning something else must not follow the family.

        `_MAX_LABEL` is 63 in lan/mdns_advertise.py and 128 in three lib
        modules, which is the case that makes a scan by name wrong; 128 is also
        a count of form fields and a count of DNS labels, which is the case
        that makes a scan by value wrong.
        """
        for rel, name, expected in self.UNRELATED:
            with self.subTest(path=rel, name=name):
                self.assertEqual(self._value_of(rel, name), expected)

    def test_no_declaration_is_left_unclassified(self):
        """A new one has to say whether it joins a family or not.

        The hole every scan in this file has: a module added later declares its
        own bound, nobody adds it to the list, and the class goes on passing
        about the modules it already knew. Here the census is the tree, so an
        unlisted declaration is a failure rather than an absence.
        """
        known = {(rel, name)
                 for _group, (_expected, members) in self.GROUPS.items()
                 for rel, name in members}
        known |= {(rel, name) for rel, name, _value in self.UNRELATED}
        stray = {pair for pair in self._declared() if pair not in known}
        self.assertEqual(
            stray, set(),
            "declared a field bound nobody classified: add it to GROUPS if it "
            "is the same bound as the others, or to UNRELATED with the reason "
            "it is not")

    def test_the_census_is_finding_the_declarations_it_claims_to(self):
        declared = self._declared()
        # 16 today across twelve modules. Floors: below these the census has
        # stopped seeing the constants this class is about, and everything else
        # here passes about a tree it is no longer reading.
        self.assertGreaterEqual(len(declared), 16)
        self.assertGreaterEqual(len({rel for rel, _name in declared}), 12)

    def test_the_scanned_text_is_the_value_the_modules_hold(self):
        """The text above agrees with what a clamp actually applies.

        lib/ only, as in the two classes above: those modules are imported by
        the rest of this suite anyway, and luci/, lan/ and scripts/ stay a text
        match, which is what a scan of checked-in files is for.
        """
        import device_list
        import mesh_role
        import mesh_view
        import miio_discover
        import miio_info

        for label, value in (
            ("miio_info._MAX_FIELD", miio_info._MAX_FIELD),
            ("mesh_role._MAX_FIELD", mesh_role._MAX_FIELD),
            ("device_list._MAX_LABEL", device_list._MAX_LABEL),
            ("miio_discover._MAX_LABEL", miio_discover._MAX_LABEL),
            ("mesh_view._MAX_LABEL", mesh_view._MAX_LABEL),
        ):
            with self.subTest(constant=label):
                self.assertEqual(value, 128)
        self.assertEqual(device_list._MAX_ADDR, 255)
        self.assertEqual(mesh_view._MAX_ADDR, 255)

    def test_the_reader_sees_the_shapes_it_claims_to(self):
        fixture = (
            "_MAX_FIELD = 128\n"
            "_MAX_LABEL = 63          # RFC 1035 label\n"
            "MAX_FORM_FIELDS = 128\n"
            "MAX_PRIORITY_CHARS = 128\n"
            "_MAX_TXT_VALUE = 128     # trailing comment\n"
            "_MAX_ADDR = 255\n"
            # Not an integer literal, so not a bound this census can compare.
            "_MAX_RDATA = 0xFFFF\n"
            # Indented: an attribute or a local, not a module constant.
            "    _MAX_FIELD = 4\n"
        )
        self.assertEqual(
            self._CENSUS_RE.findall(fixture),
            [("_MAX_FIELD", "128"), ("_MAX_LABEL", "63"),
             ("MAX_FORM_FIELDS", "128"), ("MAX_PRIORITY_CHARS", "128"),
             ("_MAX_TXT_VALUE", "128"), ("_MAX_ADDR", "255")])


class TruthFlagAgreementTests(unittest.TestCase):
    """One switch, ten modules, four names for the set that decides it.

    `XH_OFFLINE=1` is what the README calls a floor: it is how an operator says
    this box may not put a packet on the LAN, and it is the answer to the one
    thing this project forbids by default -- probing the live gateway. Ten
    python modules decide it, each carrying its own copy of the four truthy
    words, and they carry it under four different names: `_TRUE_FLAGS` in six,
    `TRUE` in lanplane, `_OFFLINE_TRUE` in mesh_role, `_TRUE` in the shim.

    What a disagreement costs is on record. scripts/lib.sh xh_offline() read the
    value untrimmed while every python reader read `.strip().lower()`, so
    `XH_OFFLINE=" 1"` -- the spelling an env file or a `read` produces -- was
    offline to `xh devices` and `xh peers` and online to the curl in
    `xh status`: the operator set the floor, watched two commands honour it, and
    the live gateway was probed anyway. A floor that half the readers apply is
    worse than no floor, because it is the half that reports.

    mesh/test_cab_offline.py asserts this agreement for four of the ten, by
    name, from the backend's own suite. The three that were outside it are the
    interesting ones: miio_discover and peers.py, which are the two modules that
    actually open the socket, and the shim -- and the shim is outside a
    name-based check *because* its constant is spelled `_TRUE`. So the scan is
    by shape rather than by name, and it lives here for the reason the control
    charset and the inventory cap do: agreement across ten modules is a property
    of the checked-in text, and no one module's tests can see it.

    Two things are checked, and the second is the one with a live failure mode:
    every copy of the set is the same four words, and every membership test
    against one of them is made on a value that has been trimmed and folded. A
    reader added later that forgets `.strip()` is the shell bug again, in python.
    """

    CANON = frozenset({"1", "true", "yes", "on"})

    # Every module that decides an offline floor or a hub.yaml gate from an
    # environment variable or a config value. Named as well as scanned, so a
    # module that drops its copy cannot pass by leaving the scan.
    EXPECTED = (
        "lan/mdns_advertise.py", "lan/miio_lan.py", "lib/device_list.py",
        "lib/lanplane.py", "lib/mesh_role.py", "lib/mesh_view.py",
        "lib/miio_discover.py", "luci/luci_shim.py",
        "mesh/backends/xiaomi_cab.py", "scripts/peers.py",
    )

    @staticmethod
    def _members(node) -> frozenset | None:
        """The strings in a set/frozenset/tuple/list literal, or None."""
        if isinstance(node, ast.Call):
            name = node.func
            called = getattr(name, "id", None) or getattr(name, "attr", None)
            if called != "frozenset" or len(node.args) != 1 or node.keywords:
                return None
            node = node.args[0]
        if not isinstance(node, (ast.Set, ast.Tuple, ast.List)):
            return None
        out = set()
        for element in node.elts:
            if not isinstance(element, ast.Constant) or not isinstance(
                    element.value, str):
                return None
            out.add(element.value)
        return frozenset(out)

    def _sets(self) -> dict:
        """{path: [(name, members)]} for every truthy-word set in the tree.

        Found by content and not by name: "true" is in it, which is what makes
        it this set rather than any other frozenset of strings. That is the
        whole reason the shim's `_TRUE` was outside the existing check.
        """
        found: dict[str, list] = {}
        for rel in _tracked():
            if not rel.endswith(".py") or _is_suite(rel):
                continue
            tree = ast.parse((ROOT / rel).read_text(encoding="utf-8",
                                                    errors="replace"))
            for node in ast.walk(tree):
                if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                    continue
                members = self._members(node.value)
                if members is None or "true" not in members:
                    continue
                targets = ([node.target] if isinstance(node, ast.AnnAssign)
                           else node.targets)
                for target in targets:
                    if isinstance(target, ast.Name):
                        found.setdefault(rel, []).append(
                            (target.id, members))
        return found

    def test_every_module_that_decides_the_floor_reads_the_same_four_words(self):
        for rel, entries in sorted(self._sets().items()):
            for name, members in entries:
                with self.subTest(path=rel, name=name):
                    self.assertEqual(
                        members, self.CANON,
                        f"{rel} {name} has a truth set of its own: "
                        f"{sorted(members)}")

    def test_every_module_that_needs_the_set_still_has_it(self):
        have = self._sets()
        for rel in self.EXPECTED:
            with self.subTest(path=rel):
                self.assertIn(rel, have, f"{rel} lost its truth set")

    def test_the_scan_is_not_silently_matching_nothing(self):
        have = self._sets()
        self.assertEqual(set(self.EXPECTED) - set(have), set())
        self.assertGreaterEqual(len(have), len(self.EXPECTED))

    def test_the_scan_reaches_the_name_that_was_outside_the_old_check(self):
        # By shape, so the shim's `_TRUE` is in it -- the concrete reason this
        # is not a list of names.
        shim = dict(self._sets())["luci/luci_shim.py"]
        self.assertIn("_TRUE", [name for name, _ in shim])

    def _unnormalised(self, source: str, rel: str = "<fixture>") -> tuple:
        """(membership tests seen, [(lineno, name)] made on a raw value).

        A value is normalised when the expression it is read from trims and
        folds -- `os.environ.get(n, "").strip().lower()` -- or when it is a
        local that was assigned from such an expression, which is how
        lanplane.flag() spells it. Anything else reaches the set with whatever
        whitespace and case the environment had.
        """
        tree = ast.parse(source)
        names = {name for name, _ in self._sets().get(rel, [])}
        if not names:  # a fixture names its own set
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign):
                    members = self._members(node.value)
                    if members and "true" in members:
                        names |= {t.id for t in node.targets
                                  if isinstance(t, ast.Name)}

        def folded(node) -> bool:
            """True when `node` is an expression chain that strips and lowers."""
            seen = set()
            while isinstance(node, ast.Call):
                func = node.func
                if not isinstance(func, ast.Attribute):
                    break
                seen.add(func.attr)
                node = func.value
            return {"strip", "lower"} <= seen

        clean_locals = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and folded(node.value):
                clean_locals |= {t.id for t in node.targets
                                 if isinstance(t, ast.Name)}

        seen, bad = 0, []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Compare):
                continue
            if not (len(node.ops) == 1 and isinstance(node.ops[0], ast.In)):
                continue
            right = node.comparators[0]
            if not (isinstance(right, ast.Name) and right.id in names):
                continue
            seen += 1
            left = node.left
            if folded(left):
                continue
            if isinstance(left, ast.Name) and left.id in clean_locals:
                continue
            bad.append((node.lineno, right.id))
        return seen, bad

    def test_every_membership_test_is_made_on_a_trimmed_folded_value(self):
        total = 0
        for rel in self.EXPECTED:
            source = (ROOT / rel).read_text(encoding="utf-8", errors="replace")
            seen, bad = self._unnormalised(source, rel)
            total += seen
            with self.subTest(path=rel):
                self.assertEqual(
                    bad, [],
                    f"{rel} tests the switch against an untrimmed value at "
                    f"{[line for line, _ in bad]} -- that is scripts/lib.sh's "
                    f"xh_offline bug, in python")
                self.assertGreater(seen, 0, f"{rel} reads its set nowhere")
        # One reader per module at least, and the shim has two.
        self.assertGreaterEqual(total, len(self.EXPECTED) + 1)

    def test_the_normalisation_scan_sees_the_shapes_it_claims_to(self):
        header = '_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})\n'
        clean = (
            'def f(n):\n'
            '    return os.environ.get(n, "").strip().lower() in _TRUE_FLAGS\n',
            'def f(n):\n'
            '    return (os.environ.get(n) or "").strip().lower() in _TRUE_FLAGS\n',
            # The two-step spelling lanplane.flag() uses.
            'def f(n):\n'
            '    raw = get(n, "").strip().lower()\n'
            '    return raw in _TRUE_FLAGS\n',
        )
        flagged = (
            'def f(n):\n'
            '    return os.environ.get(n, "").lower() in _TRUE_FLAGS\n',
            'def f(n):\n'
            '    return os.environ.get(n, "").strip() in _TRUE_FLAGS\n',
            'def f(n):\n'
            '    return os.environ.get(n, "") in _TRUE_FLAGS\n',
            'def f(n):\n'
            '    raw = get(n, "")\n'
            '    return raw in _TRUE_FLAGS\n',
        )
        for body in clean:
            with self.subTest(source=body, expect="clean"):
                seen, bad = self._unnormalised(header + body)
                self.assertEqual(bad, [])
                self.assertEqual(seen, 1)
        for body in flagged:
            with self.subTest(source=body, expect="flagged"):
                seen, bad = self._unnormalised(header + body)
                self.assertEqual(seen, 1)
                self.assertNotEqual(bad, [])


class UnboundedFileReadTests(unittest.TestCase):
    """No shipping module reads a whole file. Six commits got here.

    Every file this repo reads comes from somewhere it does not control:
    inventory.json and platform.conf are mounted off the host, dinfo.json and
    secrets.json can be hand-edited or restored from a backup, hub.yaml is
    configuration, and an UnQLite database is pulled off a router. So a read has
    to carry a byte cap, and the caps were all there -- expressed as
    `stat().st_size > cap`, checked before a read that then took whatever was on
    disk when it ran.

    That is a bound on a number, not on the bytes entering the process, and it
    is wrong in two states that are not contrived: st_size is not the length of
    every regular file (a procfs entry is S_ISREG, reports 0 and yields
    content), and a file rewritten in place can be statted short and read long.
    Six commits have moved a reader from one form to the other -- hubconf,
    identity_store, mesh_role, device_list (twice), mesh_view, miio_discover,
    the decrypt tool, and finally the shim's two host-mounted files. Each was
    found by reading that module.

    They are all converted now, so the property is checkable rather than
    aspirational, and this is the shape it takes: the whole-file readers do not
    appear in shipping code at all. `read_text()` and `read_bytes()` name a path
    and return its contents; `.read()`, `.readline()` and `.readlines()` with no
    argument do the same to a stream; `json.load(f)` does it and parses. A cap
    that has to be applied afterwards is a cap that was not applied, because by
    then the bytes are in memory -- which is exactly what the six commits were
    about.

    A module that needs one of these needs a capped helper instead, and the tree
    has four: identity_store.read_json() and _load_store_json(),
    device_list._read_json_file(), mesh_view._read_inventory(),
    luci_shim._read_capped().
    """

    # Reads a named path whole.
    _WHOLE_FILE = ("read_text", "read_bytes")
    # Reads a stream to EOF when called with no argument.
    _TO_EOF = ("read", "readline", "readlines")

    def _offenders(self, source: str) -> list:
        """[(lineno, what)] for every unbounded read in `source`."""
        found = []
        for node in ast.walk(ast.parse(source)):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = getattr(func, "attr", None) or getattr(func, "id", None)
            if name in self._WHOLE_FILE:
                found.append((node.lineno, f"{name}() reads the named file whole"))
            elif name in self._TO_EOF and not node.args and not node.keywords:
                found.append((node.lineno, f"{name}() with no size reads to EOF"))
            elif (name == "load" and isinstance(func, ast.Attribute)
                    and getattr(func.value, "id", None) == "json"):
                found.append((node.lineno, "json.load() reads the stream whole"))
        return found

    def _capped(self, source: str) -> int:
        """How many reads in `source` do carry a bound.

        The denominator for the assertion below: a scan that found no unbounded
        read because it found no read at all would pass, and this file has
        already had one class go vacuous that way.
        """
        count = 0
        for node in ast.walk(ast.parse(source)):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = getattr(func, "attr", None) or getattr(func, "id", None)
            if name in self._TO_EOF and node.args:
                count += 1
            elif (name == "read" and isinstance(func, ast.Attribute)
                    and getattr(func.value, "id", None) == "os"):
                count += 1
        return count

    def _shipping(self):
        for rel in _tracked():
            if not rel.endswith(".py") or _is_suite(rel):
                continue
            yield rel, (ROOT / rel).read_text(encoding="utf-8", errors="replace")

    def test_no_shipping_module_reads_a_file_without_a_bound(self):
        for rel, source in self._shipping():
            with self.subTest(path=rel):
                found = self._offenders(source)
                self.assertEqual(
                    found, [],
                    f"{rel}: {found} -- use a capped reader, and put the cap "
                    f"on the read rather than on what stat() said")

    def test_the_scan_is_looking_at_reads_at_all(self):
        files, capped = 0, 0
        for _rel, source in self._shipping():
            files += 1
            capped += self._capped(source)
        # 27 shipping modules today, and the capped reads are the eight or so
        # helpers plus their chunk loops. Floors, not counts.
        self.assertGreaterEqual(files, 20)
        self.assertGreaterEqual(capped, 8)

    def test_the_named_capped_readers_are_all_still_there(self):
        """The four helpers a module is meant to use instead.

        Named, because "no unbounded reads" is satisfied by a tree that reads
        nothing, and the point is that these files are read -- through one of
        these.
        """
        wanted = {
            "lib/identity_store.py": ("def read_json", "def _load_store_json"),
            "lib/device_list.py": ("def _read_json_file",),
            "lib/mesh_view.py": ("def _read_inventory",),
            "luci/luci_shim.py": ("def _read_capped",),
        }
        for rel, signatures in wanted.items():
            source = (ROOT / rel).read_text(encoding="utf-8", errors="replace")
            for signature in signatures:
                with self.subTest(path=rel, reader=signature):
                    self.assertIn(signature, source,
                                  f"{rel} lost {signature}")

    def test_the_scan_sees_the_shapes_it_claims_to(self):
        flagged = (
            'x = Path(p).read_text(encoding="utf-8")\n',
            "x = Path(p).read_bytes()\n",
            "with open(p) as f:\n    x = f.read()\n",
            "with open(p) as f:\n    x = f.readline()\n",
            "with open(p) as f:\n    x = f.readlines()\n",
            "with open(p) as f:\n    x = json.load(f)\n",
        )
        clean = (
            "with open(p) as f:\n    x = f.read(cap + 1)\n",
            "with open(p) as f:\n    x = f.readline(cap)\n",
            "x = os.read(fd, 65536)\n",
            "x = json.loads(raw.decode('utf-8'))\n",
            # Not a file read: a socket handler's own bounded read.
            "x = self.rfile.read(length)\n",
        )
        for source in flagged:
            with self.subTest(source=source, expect="flagged"):
                self.assertNotEqual(self._offenders(source), [])
        for source in clean:
            with self.subTest(source=source, expect="clean"):
                self.assertEqual(self._offenders(source), [])


class SuppressionReportedTests(unittest.TestCase):
    """A limiter nobody flushes goes silent about the number that matters.

    lib/loglimit.py keeps the first `burst` lines of each window and turns the
    rest into a count, and the count is emitted by the call that closes the
    window -- which is what lets the class run without a thread. The last
    window is closed by no call: a flood that stops, and a worker that is
    stopped while one is running, both leave the count in the object. The log
    then showed twenty lines of a flood and never said whether there were
    twenty-one or two hundred thousand, which is the whole question, because
    one line per datagram is a shape a chatty Bonjour network and a peer
    pointing at :54321 share.

    flush_all() closes it. The drift this guards is not that: it is the next
    limiter. Four modules build seven of these as module globals, and an
    eighth added later -- a second crash_log, a limiter for a new route -- is
    registered automatically but only reported if that module's shutdown path
    calls flush_all() at all. So the rule is per module and not per limiter:
    construct one anywhere in a file and that file's shutdown has to flush.

    In a `finally`, because the paths that most need the count are the ones
    that did not finish. luci_shim's serve_forever() ends in a
    KeyboardInterrupt, the LAN workers' receive loops end when close() pulls
    the socket out from under a recvfrom(), and mock_ot's wait() ends on a
    SIGTERM handler. A flush after the `try` reports the tidy shutdown and
    loses exactly the flood that caused the untidy one.
    """

    _CLASS = "RateLimitedLog"
    _FLUSH = "flush_all"

    def _shipping(self):
        for rel in _tracked():
            if not rel.endswith(".py") or _is_suite(rel):
                continue
            yield rel, (ROOT / rel).read_text(encoding="utf-8", errors="replace")

    def _builds(self, source: str) -> list:
        """[lineno] for every RateLimitedLog(...) construction in `source`."""
        return [
            node.lineno
            for node in ast.walk(ast.parse(source))
            if isinstance(node, ast.Call)
            and (getattr(node.func, "id", None) == self._CLASS
                 or getattr(node.func, "attr", None) == self._CLASS)
        ]

    def _flushes(self, source: str, *, in_finally: bool) -> list:
        """[lineno] for every flush_all() call, optionally only in a finally.

        `in_finally` walks the finalbody of each Try rather than the module,
        so a flush placed after the try -- which the interesting shutdowns
        never reach -- does not count as one.
        """
        tree = ast.parse(source)
        if in_finally:
            roots = [stmt for node in ast.walk(tree)
                     if isinstance(node, ast.Try) for stmt in node.finalbody]
        else:
            roots = [tree]
        found = []
        for root in roots:
            for node in ast.walk(root):
                if (isinstance(node, ast.Call)
                        and getattr(node.func, "id", None) == self._FLUSH):
                    found.append(node.lineno)
        return found

    def test_every_module_that_builds_a_limiter_flushes_on_the_way_out(self):
        builders = 0
        for rel, source in self._shipping():
            built = self._builds(source)
            if not built:
                continue
            builders += 1
            with self.subTest(path=rel):
                self.assertNotEqual(
                    self._flushes(source, in_finally=True), [],
                    f"{rel} builds a rate limiter at {built} and never calls "
                    f"{self._FLUSH}() from a finally, so whatever its last "
                    f"window suppressed is a number nobody is ever told")
        # lan/miio_lan.py, lan/mdns_advertise.py, luci/luci_shim.py,
        # ot/mock_ot.py. A floor, not a count -- but below it the scan has
        # stopped finding the modules it is about.
        self.assertGreaterEqual(builders, 4)

    def test_the_scan_is_counting_the_limiters_it_claims_to(self):
        """Seven today. Vacuous if the constructor is ever renamed."""
        total = sum(len(self._builds(source)) for _rel, source in self._shipping())
        self.assertGreaterEqual(total, 7)

    def test_loglimit_itself_is_not_asked_to_flush_itself(self):
        """The module that defines both is not a builder and needs no finally.

        A `def flush_all` is not a call to one, and lib/loglimit.py constructs
        nothing, so it must not be swept up by either half of the scan.
        """
        source = (ROOT / "lib/loglimit.py").read_text(encoding="utf-8")
        self.assertEqual(self._builds(source), [])
        self.assertEqual(self._flushes(source, in_finally=False), [])
        self.assertIn(f"def {self._FLUSH}", source)

    def test_the_scan_sees_the_shapes_it_claims_to(self):
        built = "log = RateLimitedLog(emit)\n"
        flushed_in_finally = "try:\n    serve()\nfinally:\n    flush_all()\n"
        cases = (
            (built, 1, 0, 0),
            ("log = loglimit.RateLimitedLog(emit)\n", 1, 0, 0),
            (flushed_in_finally, 0, 1, 1),
            # After the try, not in it: the shutdowns that matter never
            # arrive here, so this is not a flush for the purposes above.
            ("try:\n    serve()\nexcept OSError:\n    pass\nflush_all()\n",
             0, 1, 0),
            ("def flush_all():\n    pass\n", 0, 0, 0),
        )
        for source, builds, flushes, finals in cases:
            with self.subTest(source=source):
                self.assertEqual(len(self._builds(source)), builds)
                self.assertEqual(
                    len(self._flushes(source, in_finally=False)), flushes)
                self.assertEqual(
                    len(self._flushes(source, in_finally=True)), finals)


class PositionalDefaultTests(unittest.TestCase):
    """`${1:-status}` rewrites a blank word into a real subcommand.

    A blank word is a word. `xh lan ""` is an argv that said something, and
    `${1:-status}` cannot tell it from an argv that said nothing -- so the
    single spelling of "the subcommand I meant to pass is missing" was silently
    replaced by whichever default the slot carried, and the command that ran was
    not the command on the line. Eight commits are about exactly this, and the
    ones that matter are the ones where the default mutates:

      * `xh mesh ""` ran `meshctl detect` -- a cab_meshd TLS probe of
        production.host, the one thing in that branch that leaves the box;
      * `xh ip ""` ran the status report, which hands local.host to ping and arp;
      * `xh luci ""` and `xh identity ""` arrived at their scripts spelled
        `start`, and composed the shim up;
      * `xh lan probe ""` sent a miio hello to 127.0.0.1 and reported the reply
        under a target nobody typed;
      * `xh clean ""` brought the core three up and took the LAN plane down.

    In every case the python layer under the same word disagreed --
    `mesh_role.py join ""` and `miio_probe.py ""` both answer "unexpected
    argument ''" and exit 2 -- so two readers of one command line meant
    different things, and the wrapper was the permissive one.

    The fix each time was to count: `[ $# -eq 0 ]` decides whether a word was
    passed, and a word that was passed is then checked. Every shipping script
    has been converted, so this locks the shape rather than describing it. The
    empty-default form `${1:-}` stays legal: it substitutes nothing for nothing,
    which is what lib.sh's value helpers mean by it, and it is only a hazard
    when a non-empty default is put behind it.
    """

    # ${1:-x}, ${1-x}, and the $@/$* forms, which substitute for a null $@ --
    # and one blank argument makes $@ null.
    _DEFAULT_RE = re.compile(r"\$\{([0-9]+|@|\*)(:?-)([^}]*)\}")
    # `[ $# -eq 0 ]`, `[ $# -gt 1 ]`, `[ $# -le 1 ]`: the shape that replaced it.
    _COUNT_RE = re.compile(r"\[\s+\$#\s+-")
    # `name() {`, optionally with a trailing comment. Every function in these
    # files is written this way and closed by a `}` in column 0; the indented
    # `}` that do appear belong to embedded awk programs.
    _FUNC_OPEN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*\(\)\s*\{")

    def _shipping(self) -> list:
        return [(rel, text) for rel, text in _shell_sources()
                if not _is_suite(rel)]

    def _offenders(self, text: str) -> list:
        """[(lineno, expansion)] for every non-empty default on the script's argv.

        Top level only. `$1` at the top level of a shell script is argv[1] and
        nothing else, so a blank one is a word an operator typed -- which is the
        whole hazard, and where all eight of these lived. Inside a function `$1`
        is what another line of the same file passed, and the two that survive
        the rule are exactly that: lan.sh bad_usage() takes the usage function to
        call as `${3:-usage}`, and lib.sh xh_refuse_production() reads its allow
        flag as `${3:-0}` -- both defaulting toward the safe answer, both handed
        literals by their callers.

        The limit is real and worth naming: a dispatcher written inside a
        function would not be seen here. Nothing in the tree does that, and the
        count belongs at the top level regardless, because that is where "$@"
        arrives.
        """
        found = []
        in_function = False
        for lineno, line in enumerate(text.split("\n"), 1):
            if in_function:
                if line.rstrip() == "}":
                    in_function = False
                continue
            if self._FUNC_OPEN_RE.match(line):
                in_function = True
                continue
            if line.lstrip().startswith("#"):
                # A comment, and every one of these files explains the bug it
                # no longer has. Only whole-line comments: a trailing `#` after
                # code is not something this reader can split on safely.
                continue
            for slot, form, default in self._DEFAULT_RE.findall(line):
                if default:
                    found.append((lineno, "${%s%s%s}" % (slot, form, default)))
        return found

    def test_no_shipping_script_defaults_a_positional_to_a_real_word(self):
        for rel, text in self._shipping():
            with self.subTest(path=rel):
                found = self._offenders(text)
                self.assertEqual(
                    found, [],
                    f"{rel}: {found} -- count with `[ $# -eq 0 ]` instead, so a "
                    f"blank word stays a word")

    def test_the_counted_form_is_what_the_scripts_actually_use(self):
        """The scan is not passing because nothing dispatches.

        Every script with a subcommand slot reads $# now, so the count of
        `[ $# -` tests is the evidence the conversion happened rather than that
        the expansions were deleted along with the dispatch.
        """
        counted = sum(len(self._COUNT_RE.findall(text))
                      for _rel, text in self._shipping())
        files = len(self._shipping())
        self.assertGreaterEqual(files, 10, "the shell scan found no scripts")
        self.assertGreaterEqual(counted, 15)

    def test_the_empty_default_is_still_allowed_and_still_used(self):
        # ${1:-} is the legal form and lib.sh is full of it; a scan that flagged
        # it would be unlandable, so the distinction is asserted rather than
        # assumed.
        empties = 0
        for _rel, text in self._shipping():
            for _slot, _form, default in self._DEFAULT_RE.findall(text):
                if not default:
                    empties += 1
        self.assertGreater(empties, 10)

    def test_the_scan_sees_the_shapes_it_claims_to(self):
        flagged = (
            'sub="${1:-start}"\n',
            'CMD="${1-status}"\n',
            'case "${1:-detect}" in a) ;; esac\n',
            'target="${1:-127.0.0.1}"\n',
            'set -- "${@:-start}"\n',
        )
        clean = (
            'sub="${1:-}"\n',
            'printf "%s" "${2:-}"\n',
            'if [ $# -eq 0 ]; then sub=detect; else sub="$1"; shift; fi\n',
            'case "${1:-}" in -h|--help) usage; exit 0 ;; esac\n',
            # The comment every one of these files carries about the old form.
            '# The count, not `${1:-status}`: a blank word is a word.\n',
            # A function's own parameter, which is not the script's argv. Both
            # survivors in the tree are this shape; see _offenders.
            'bad_usage() {\n  "${3:-usage}" >&2\n  exit 2\n}\n',
            'xh_allow() {\n  [ "${3:-0}" = 1 ] && return 0\n}\n',
        )
        for source in flagged:
            with self.subTest(source=source, expect="flagged"):
                self.assertNotEqual(self._offenders(source), [])
        for source in clean:
            with self.subTest(source=source, expect="clean"):
                self.assertEqual(self._offenders(source), [])


class SuiteReachabilityTests(unittest.TestCase):
    """A test file the runner does not discover is a test that never runs.

    scripts/test.sh is two `unittest discover` calls, one rooted at lib/ and
    one at mesh/. Discovery is per-directory, so a test module written anywhere
    else is not reported as skipped, not counted, and not a failure -- it is
    simply absent, and the run is green. `ot/test_zzz.py` holding a `self.fail`
    was verified to leave `sh scripts/test.sh` exiting 0.

    That is a gap of exactly the kind this suite exists to close, and it is the
    one gap no other test in the tree can see: every other module is checked by
    a test, and this checks that the checks are reached. ot/mock_ot.py,
    lan/*.py, luci/luci_shim.py and scripts/*.py are all tested from lib/ by
    convention, so the invariant is not "tests live next to their module" but
    "every tracked test module is under a root the runner discovers".

    Both halves are read out of scripts/test.sh rather than restated here --
    the roots and the glob -- so adding a third discover call to the runner
    widens this scan with it, and dropping one narrows it. A pattern is part of
    it because `-p 'test_*.py'` does not match `*_test.py`: a module named the
    other way round would sit inside lib/ and still never run.
    """

    RUNNER = ROOT / "scripts" / "test.sh"
    # `python3 -m unittest discover -s "$ROOT/lib" -p 'test_*.py' -q`
    _DISCOVER_RE = re.compile(
        r"""unittest\s+discover\s+-s\s+"\$ROOT/([^"]+)"\s+-p\s+'([^']+)'""")
    # Anything that looks like a unittest module to a human reader, so a file
    # the runner's glob would miss is still caught by the scan.
    _TESTISH_RE = re.compile(r"^(?:test_.*|.*_test)\.py$")

    def _runner_text(self) -> str:
        return self.RUNNER.read_text(encoding="utf-8")

    def _roots(self) -> list:
        """[(dir, glob)] for every discover call in scripts/test.sh."""
        return self._DISCOVER_RE.findall(self._runner_text())

    def _tracked_test_modules(self) -> list:
        return [rel for rel in _tracked()
                if self._TESTISH_RE.match(Path(rel).name)]

    def test_the_runner_still_has_discover_calls_to_read(self):
        # Without this the two scans below pass by finding nothing to check,
        # which is the failure mode of every scan in this file.
        roots = self._roots()
        self.assertGreaterEqual(
            len(roots), 2,
            f"could not parse discover roots out of {self.RUNNER}: {roots}")
        for directory, glob in roots:
            with self.subTest(root=directory):
                self.assertTrue((ROOT / directory).is_dir(),
                                f"{directory} is not a directory")
                self.assertIn("*", glob)

    @staticmethod
    def _unreachable(modules, roots) -> list:
        """The modules no discover call in `roots` would collect.

        A module is reachable when its directory IS a root and its name matches
        that root's glob. A subdirectory of a root counts as unreachable even
        though discover recurses into a package: nothing here puts a test
        module in one, and a scan that is too strict only costs a move.
        """
        unreachable = []
        for rel in modules:
            parent = str(Path(rel).parent)
            if not any(parent == directory
                       and Path(rel).match(glob)
                       for directory, glob in roots):
                unreachable.append(rel)
        return unreachable

    def test_every_tracked_test_module_is_under_a_discovered_root(self):
        roots = self._roots()
        unreachable = self._unreachable(self._tracked_test_modules(), roots)
        self.assertEqual(
            unreachable, [],
            f"{unreachable}: not discovered by {self.RUNNER} "
            f"(roots {roots}) -- move the file under one of those "
            f"directories, or add a discover call for its own")

    def test_each_discovered_root_actually_holds_tests(self):
        # A root that has gone empty is a discover call whose absence nobody
        # would notice, and the pair above would still agree.
        for directory, glob in self._roots():
            with self.subTest(root=directory):
                found = [rel for rel in self._tracked_test_modules()
                         if str(Path(rel).parent) == directory
                         and Path(rel).match(glob)]
                self.assertTrue(found, f"{directory} holds no test modules")

    # Loads each root whole, then one file at a time, in a fresh interpreter
    # (importing every test module here would leave them in this process).
    # Nothing is run: countTestCases() on the loaded suite.
    _EQUIVALENCE_PROBE = (
        "import json, sys, unittest\n"
        "from pathlib import Path\n"
        "out = {}\n"
        "for directory, glob in json.loads(sys.argv[1]):\n"
        "    d = Path(sys.argv[2]) / directory\n"
        "    whole = unittest.TestLoader().discover(str(d), glob)\n"
        "    parts = {p.name: unittest.TestLoader().discover(str(d), p.name)\n"
        "             .countTestCases()\n"
        "             for p in sorted(d.glob(glob)) if p.is_file()}\n"
        "    out[directory] = [whole.countTestCases(), parts]\n"
        "print(json.dumps(out))\n")

    def test_running_a_root_a_module_at_a_time_loses_no_case(self):
        """scripts/test-parallel.py runs each module on its own; none may shrink.

        A module that loads under the whole root and not alone -- one that
        leans on a sibling having put a name on sys.path or in sys.modules
        first -- would drop out of a per-module run as a failed import or as
        fewer cases, and the root's total would still be a plausible number.
        So the case count `discover` finds for each root has to equal the sum
        of what each of its files yields by itself.
        """
        roots = self._roots()
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(
            [str(ROOT / "lib"), str(ROOT)])
        res = subprocess.run(
            [sys.executable, "-c", self._EQUIVALENCE_PROBE,
             json.dumps(roots), str(ROOT)],
            capture_output=True, text=True, timeout=300, env=env,
            cwd=str(ROOT))
        self.assertEqual(res.returncode, 0, res.stderr)
        counts = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertEqual(sorted(counts), sorted(d for d, _g in roots))
        for directory, (whole, parts) in counts.items():
            with self.subTest(root=directory):
                self.assertTrue(parts, f"{directory} holds no test modules")
                self.assertGreater(whole, 0)
                self.assertEqual(
                    sum(parts.values()), whole,
                    f"{directory}: the root loads {whole} cases whole but its "
                    f"modules load {sum(parts.values())} one by one: {parts}")

    def test_the_scan_sees_a_module_outside_every_root(self):
        """The reachability scan flags a module no discover call collects.

        The fixtures used to be fixed paths -- ot/test_zzz.py,
        lan/test_run_extra.py, scripts/test_peers_cli.py -- the files verified
        to be skipped when scripts/test.sh had only lib/ and mesh/. Each of
        those directories has since become a root, so each fixture became a
        module the runner does collect, and the assertion that it "should not be
        discoverable" failed three times for being right about the runner and
        wrong about its own fixture. So they are derived from the roots now:
        a directory that is not one, and for each root a name its glob misses.
        Adding or dropping a discover call moves the fixtures with it.

        The unit under test is _unreachable(), the function the whole-tree
        scan above calls, rather than a second copy of its predicate here; and
        the controls are modules the same function must pass, one in each
        root, so a scan that flagged everything would not pass either.
        """
        roots = self._roots()
        directories = [directory for directory, _glob in roots]
        self.assertGreaterEqual(len(roots), 2)

        stray_dir = "unrooted"
        self.assertNotIn(stray_dir, directories)
        outside = [f"{stray_dir}/test_zzz.py"]
        misses_glob = []
        for directory, glob in roots:
            name = "zzz_test.py"
            # A glob that matches the name (`*.py`) would collect it, so it is
            # not a fixture for this root.
            if not Path(f"{directory}/{name}").match(glob):
                misses_glob.append(f"{directory}/{name}")
        self.assertTrue(
            misses_glob, f"every glob in {roots} collects zzz_test.py")
        # Looks like a test to a reader (the scan's own filter) in every case.
        for rel in outside + misses_glob:
            self.assertTrue(self._TESTISH_RE.match(Path(rel).name), rel)

        flagged = self._unreachable(outside + misses_glob, roots)
        for rel in outside + misses_glob:
            with self.subTest(rel=rel):
                self.assertIn(rel, flagged,
                              f"{rel} is in no discovered root but was not flagged")

        # Controls: a name each root's own glob collects, in that root.
        for directory, glob in roots:
            with self.subTest(control=directory):
                rel = f"{directory}/test_zzz.py"
                self.assertTrue(Path(rel).match(glob), rel)
                self.assertEqual(self._unreachable([rel], roots), [])

    # The two shell runners and what each one calls itself in its own output.
    _SHELL_RUNNERS = (("scripts/test-shell.sh", "shell tests:"),
                      ("scripts/test-init.sh", "init tests:"))
    _MIN_RE = re.compile(r"^MIN_ASSERTIONS=([0-9]+)$")

    def test_each_shell_runner_refuses_to_report_on_a_truncated_source(self):
        """A cut file runs the cases above the cut and exits with the last one.

        For a `pass` that is 0, and the final `[ "$FAIL" -eq 0 ]` cannot say
        otherwise because a truncation is the case where that line is one of
        the missing ones. `head -1500 scripts/test-shell.sh` was verified to
        report success having run a third of the suite.

        So each runner checks its own source for the call that ends it, from
        the top where a cut cannot remove the check -- and this asserts the
        check is there and that the thing it looks for really is the last
        line, which is the only placement that makes it true.
        """
        for rel, _label in self._SHELL_RUNNERS:
            with self.subTest(runner=rel):
                text = (ROOT / rel).read_text(encoding="utf-8")
                lines = text.splitlines()
                self.assertIn(
                    "grep -q '^_runner_complete$' \"$0\"", text,
                    f"{rel} does not check its own source for the end")
                body = [line for line in lines if line.strip()]
                self.assertEqual(
                    body[-1], "_runner_complete",
                    f"{rel} must end with the bare call the guard looks for")
                # Exactly one call site, so the guard cannot be satisfied by a
                # second one left somewhere in the middle.
                self.assertEqual(
                    [line for line in lines if line == "_runner_complete"],
                    ["_runner_complete"], f"{rel} has more than one call")

    def test_each_shell_runner_carries_a_floor_on_its_own_assertions(self):
        """Deleting cases leaves the tally reachable, so the tally must object.

        The truncation guard covers a file cut short; a block of cases removed
        from the middle still reaches the bottom and still reports 0. The floor
        is what notices, and a floor of 1 would be the same hole with a number
        in it -- so the value is asserted, not only its presence.
        """
        for rel, label in self._SHELL_RUNNERS:
            with self.subTest(runner=rel):
                lines = (ROOT / rel).read_text(encoding="utf-8").splitlines()
                floors = [int(m.group(1)) for m in
                          (self._MIN_RE.match(line) for line in lines) if m]
                self.assertEqual(len(floors), 1,
                                 f"{rel}: expected one MIN_ASSERTIONS, got {floors}")
                self.assertGreaterEqual(
                    floors[0], 400,
                    f"{rel}: a floor this low would pass a gutted suite")
                self.assertIn('-lt "$MIN_ASSERTIONS"', "\n".join(lines),
                              f"{rel} declares a floor but never tests it")
                self.assertIn(label, "\n".join(lines))

    def test_the_runner_fails_the_build_rather_than_reporting(self):
        # `set -e` is what makes the first discover call's failure the
        # script's status; without it the lib suite could fail and test.sh
        # still exit 0 on the second one.
        lines = [line.strip() for line in self._runner_text().splitlines()]
        self.assertIn("set -eu", lines,
                      f"{self.RUNNER} does not stop on the first failure")

    # The lowest share of its root's real case count a MIN_<SUITE>_TESTS may
    # be. Half: the 679 of 2296 cases whose loss went unnoticed was 30%, and
    # the floors in scripts/test.sh are set far closer than this -- the share is
    # what stops one drifting to a number a gutted suite still meets.
    _FLOOR_MIN_SHARE = 0.5

    # Cases `discover` loads per root, in a fresh interpreter: importing every
    # test module here would leave them in this process. Nothing is run.
    _COUNT_PROBE = (
        "import json, sys, unittest\n"
        "from pathlib import Path\n"
        "out = {}\n"
        "for directory, glob in json.loads(sys.argv[1]):\n"
        "    d = Path(sys.argv[2]) / directory\n"
        "    out[directory] = unittest.TestLoader().discover(\n"
        "        str(d), glob).countTestCases()\n"
        "print(json.dumps(out))\n")
    _counts_cache: dict = {}

    def _case_counts(self) -> dict:
        """{root directory: case count discover loads for it}, once per run."""
        roots = self._roots()
        key = json.dumps(roots)
        if key not in self._counts_cache:
            env = dict(os.environ)
            env["PYTHONPATH"] = os.pathsep.join(
                [str(ROOT / "lib"), str(ROOT)])
            res = subprocess.run(
                [sys.executable, "-c", self._COUNT_PROBE, key, str(ROOT)],
                capture_output=True, text=True, timeout=300, env=env,
                cwd=str(ROOT))
            self.assertEqual(res.returncode, 0, res.stderr)
            self._counts_cache[key] = json.loads(
                res.stdout.strip().splitlines()[-1])
        return self._counts_cache[key]

    # MIN_LIB_TESTS / MIN_MESH_TESTS in scripts/test.sh, one per discover call.
    _PY_FLOOR_RE = re.compile(r"^MIN_([A-Z0-9_]+)_TESTS=([0-9]+)$")

    def test_the_python_runner_carries_a_floor_on_each_suite_it_runs(self):
        """The largest of the three runners was the one with no floor at all.

        The scans above are about a test module that is in the tree and not
        discovered. This is about one that is not in the tree: `unittest
        discover` collects whatever it finds, runs it, and answers a suite that
        lost a third of its files exactly the way it answers a whole one.
        Measured with lib/test_luci_shim.py, lib/test_luci_shim_security.py and
        lib/test_device_list.py deleted -- 679 of 2296 cases gone, every case
        there is about the shim's request handling and its security posture --
        `sh scripts/test.sh` printed "Ran 1617 tests", then "OK", and exited 0.

        The two shell runners have carried MIN_ASSERTIONS for this since they
        were cut short once; test_each_shell_runner_carries_a_floor_on_its_own_assertions
        is the same check for them. Nothing else in the tree can notice this
        one: test_every_tracked_test_module_is_under_a_discovered_root reads
        `git ls-files`, and a deleted file is not tracked.

        One floor per discover call, because a single number for both suites
        would be met by either one of them alone.

        How low a floor may sit is measured against the suite it guards, not
        against a number. This used to demand every floor be >= 150, which was
        written when the only roots were lib/ and mesh/ and was true of both. It
        stopped being a rule about gutted suites the day a root with 39 real
        cases was added (lan/, then ot/ with ~130 and scripts/ with ~8): no
        honest floor for those clears 150, and a floor above the real count
        fails every run of scripts/test.sh. So each floor has to sit between a
        share of the case count `unittest discover` loads for its root and
        that count itself. Above the count is a floor that fails the build as
        it stands; below the share is one that a suite can lose half its
        modules and still meet. The count is the loader's, read in a fresh
        interpreter, so a module deleted from the tree lowers it and a floor
        left behind then exceeds it.
        """
        text = self._runner_text()
        lines = text.splitlines()
        floors = dict(
            (m.group(1), int(m.group(2)))
            for m in (self._PY_FLOOR_RE.match(line) for line in lines) if m
        )
        roots = [directory for directory, _glob in self._roots()]
        self.assertEqual(
            sorted(floors), sorted(root.upper() for root in roots),
            f"{self.RUNNER}: one MIN_<SUITE>_TESTS per discover root, got "
            f"{sorted(floors)} for roots {roots}")
        counts = self._case_counts()
        for suite, floor in floors.items():
            with self.subTest(suite=suite):
                real = counts[suite.lower()]
                self.assertGreater(
                    real, 0, f"{suite.lower()}/ loads no test cases at all")
                self.assertLessEqual(
                    floor, real,
                    f"MIN_{suite}_TESTS={floor} is above the {real} cases "
                    f"{suite.lower()}/ loads: a module went missing, or the "
                    f"floor was set past the suite")
                self.assertGreaterEqual(
                    floor, real * self._FLOOR_MIN_SHARE,
                    f"MIN_{suite}_TESTS={floor} is under "
                    f"{self._FLOOR_MIN_SHARE:.0%} of the {real} cases "
                    f"{suite.lower()}/ loads, so it would pass a suite that "
                    f"lost half of them -- raise it with the suite")
                # Declared and compared: a floor nothing reads is a comment.
                self.assertIn(f'"$MIN_{suite}_TESTS"', text,
                              f"MIN_{suite}_TESTS is declared but never used")
        self.assertIn('-lt "$2"', text,
                      f"{self.RUNNER} declares floors but compares none")
        # The count is unittest's own, not a tally kept here: nothing else
        # knows how many cases the loader produced.
        self.assertIn("^Ran ", text,
                      f"{self.RUNNER} does not read the run's own case count")
        # A run whose size cannot be read is a refusal rather than a zero, or
        # the floor becomes a check that an unparsed number is large enough.
        self.assertIn('-z "$_sf_ran"', text,
                      f"{self.RUNNER} treats an unreadable count as a pass")


class RunnerEnvironmentTests(unittest.TestCase):
    """A suite whose result depends on the caller's environment is not a result.

    Both runners clear a list of names before their first case, because every
    name on it is read by something under test and reaches the child through
    the same `env` the cases use -- where it either overrides what a case set
    or supplies what a case deliberately left unset. Measured on a clean tree,
    `XH_OFFLINE=1 bash scripts/test-shell.sh` reported 19 failures and
    `LUCI_BIND=0.0.0.0 sh scripts/test.sh` reported 1. scripts/test-env.sh
    says the rest.

    The list is only as good as its last update, and the failure mode is
    silent: a module grows a new switch, nobody adds it, and the suite goes
    back to being decided by whoever ran it. So this reads the names out of
    the shipping tree and checks the list still covers them. It is the same
    shape as every other scan here -- find the thing in the source, compare it
    against the declaration -- and it has the same weakness, which
    test_the_scan_still_sees_the_names_it_was_written_for exists to close.
    """

    ENV_SH = ROOT / "scripts" / "test-env.sh"
    _RUNNERS = ("scripts/test.sh", "scripts/test-shell.sh",
                "scripts/test-init.sh")

    # os.environ.get("NAME") / os.getenv("NAME") / os.environ["NAME"].
    _PY_READ_RE = re.compile(
        r'os\.environ\.get\(\s*["\']([A-Za-z_]\w*)["\']'
        r'|os\.getenv\(\s*["\']([A-Za-z_]\w*)["\']'
        r'|os\.environ\[\s*["\']([A-Za-z_]\w*)["\']')

    # ${NAME:-default}, ${NAME-x}, ${NAME:=x}, ${NAME:?x}, ${NAME:+x}. A bare
    # $NAME is not a read from the environment in any script here -- it is a
    # local the script assigned a few lines up -- and matching it turned up 28
    # loop variables and function locals. A parameter expansion with a default
    # is how these scripts read something they did not set.
    _SH_READ_RE = re.compile(r'\$\{([A-Z][A-Z0-9_]{2,})(?::?[-=?+])')

    # The namespaces this repo puts its own variables in. Needed because the
    # two patterns above see a name only where it is spelled at the call:
    # device_list.py reads its switches out of `OFFLINE_ENV_VARS =
    # ("XH_OFFLINE", "XH_DEVICE_LIST_OFFLINE")` and mdns_advertise.py reads
    # its root as `_env_dir("IDENTITY_DIR")`, so the two names that cost the
    # most to miss are exactly the two a call-site scan cannot see. Matching
    # the quoted literal catches both. Prose is not matched: a docstring says
    # `XH_OFFLINE=1`, which is not a bare quoted name.
    _NAMESPACES = ("XH_", "GW_", "LUCI_", "MOCK_OT_", "MDNS_", "MIIO_",
                   "MIWIFI_", "XIAOMIHUB_", "XQ_", "MESH_", "SIDECAR_",
                   "IDENTITY_", "EXTERNAL_", "PLATFORM_")
    _PY_LITERAL_RE = re.compile(
        r'["\']((?:' + "|".join(_NAMESPACES) + r')[A-Z0-9_]+)["\']')

    # Detected by the scan and deliberately not on the list, each for a reason
    # that has to stay true -- test_the_exemptions_are_still_earned checks
    # that the scan still sees them, so one that stops being read has to be
    # removed from here rather than sitting on as cover for a future name.
    _EXEMPT = {
        # Both runners already handle it by name and in opposite directions:
        # test-shell.sh unsets it, test.sh sets it to the tree under test.
        # Clearing it from the shared list would undo the second one.
        "PYTHONPATH",
        # Shell locals, assigned from a command substitution earlier in the
        # same script and then printed as `${DID:-empty}` for the case where
        # that substitution came back empty. Not reads of the environment.
        "DID", "LOCAL_HOST", "MAC_HOST",
        # scripts/ingest-identity.sh exports both itself, immediately before
        # the embedded python that reads them, and unsets them after. A
        # caller's value is overwritten before any read.
        "XH_PROD_DID", "XH_PROD_HOST",
    }

    def _listed(self) -> set:
        """The names scripts/test-env.sh declares."""
        text = self.ENV_SH.read_text(encoding="utf-8")
        match = re.search(r'XH_TEST_ENV="(.*?)"', text, re.S)
        self.assertIsNotNone(
            match, f"could not find XH_TEST_ENV in {self.ENV_SH}")
        return set(match.group(1).split())

    def _read_names(self) -> dict:
        """{name: {path, ...}} for every environment name the tree reads."""
        found = {}
        for rel in _tracked():
            path = ROOT / rel
            if not path.is_file() or _is_suite(rel):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:  # pragma: no cover - tracked and readable
                continue
            for match in self._PY_READ_RE.finditer(text):
                name = match.group(1) or match.group(2) or match.group(3)
                found.setdefault(name, set()).add(rel)
            if rel.endswith(".py"):
                for match in self._PY_LITERAL_RE.finditer(text):
                    found.setdefault(match.group(1), set()).add(rel)
            first = text.split("\n", 1)[0]
            if rel.endswith(".sh") or _SHELL_HINT_RE.match(first):
                for match in self._SH_READ_RE.finditer(text):
                    found.setdefault(match.group(1), set()).add(rel)
        return found

    def test_both_runners_source_the_shared_list(self):
        """Two copies would drift, and the one that drifted would go green."""
        for rel in self._RUNNERS:
            with self.subTest(runner=rel):
                text = (ROOT / rel).read_text(encoding="utf-8")
                self.assertIn(
                    "scripts/test-env.sh", text,
                    f"{rel} does not source the shared environment list")
                self.assertNotIn(
                    'XH_TEST_ENV="', text,
                    f"{rel} declares its own copy of the list")

    def test_the_shared_list_clears_what_it_declares(self):
        """Declaring the names without unsetting them would read as done."""
        text = self.ENV_SH.read_text(encoding="utf-8")
        self.assertIn("unset $XH_TEST_ENV", text,
                      f"{self.ENV_SH} names the variables but clears none")

    def test_every_name_the_shipping_tree_reads_is_cleared(self):
        listed = self._listed()
        uncovered = sorted(set(self._read_names()) - listed - self._EXEMPT)
        self.assertEqual(
            uncovered, [],
            f"{uncovered}: read from the environment by the shipping tree and "
            f"not cleared by {self.ENV_SH}, so a caller who exports one "
            f"decides the suite -- add each to XH_TEST_ENV")

    def test_the_scan_still_sees_the_names_it_was_written_for(self):
        """The failure mode of every scan in this file: finding nothing.

        A regex that stops matching turns the check above into a check that
        an empty set is empty. The floor catches wholesale breakage and the
        named controls catch the narrower kind -- one pattern going stale
        while the others still match. Both indirect readers are in the list
        on purpose: they are what the literal pattern is for.
        """
        found = self._read_names()
        self.assertGreaterEqual(
            len(found), 100,
            f"the scan found only {len(found)} names; it used to find 126, so "
            f"a pattern has gone stale rather than the tree having shrunk")
        for name, why in (
                ("XH_OFFLINE", "read via device_list.OFFLINE_ENV_VARS"),
                ("IDENTITY_DIR", "read via mdns_advertise._env_dir"),
                ("LUCI_BIND", "read at a call site in luci/luci_shim.py"),
                ("MOCK_OT_PORTS", "read at a call site in ot/mock_ot.py"),
                ("XQ_STOK", "the stok the device list sends"),
                ("SSHPASS", "read as ${SSHPASS:-} by ingest-identity.sh")):
            with self.subTest(name=name):
                self.assertIn(name, found, f"{name} not seen: {why}")

    def test_the_exemptions_are_still_earned(self):
        """An exemption for a name nobody reads is cover for the next one."""
        found = self._read_names()
        stale = sorted(self._EXEMPT - set(found))
        self.assertEqual(
            stale, [],
            f"{stale}: exempted here but no longer read by the shipping tree "
            f"-- drop them from _EXEMPT")
        # And none of them quietly became listed too, which would mean the
        # exemption and the list disagree about the same name.
        both = sorted(self._EXEMPT & self._listed())
        self.assertEqual(
            both, [],
            f"{both}: both exempted and listed; decide which one is true")

    def test_the_list_is_not_quietly_emptied(self):
        # `XH_TEST_ENV=""` satisfies every scan above by having nothing to
        # check, and `unset` with no arguments is a successful no-op.
        listed = self._listed()
        self.assertGreaterEqual(
            len(listed), 110,
            f"XH_TEST_ENV names only {len(listed)} variables; the tree reads "
            f"more than that")
        for name in ("XH_OFFLINE", "IDENTITY_DIR", "LUCI_PORT", "LUCI_BIND"):
            with self.subTest(name=name):
                self.assertIn(name, listed)


if __name__ == "__main__":
    unittest.main()
