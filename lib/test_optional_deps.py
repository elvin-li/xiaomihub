"""What is missing here is allowed to skip a test. What is missing in CI is not.

Nothing this repo deploys needs a package outside the standard library —
ot/mock_ot.py says so in its docstring, and lan/miio_lan.py imports
`cryptography` behind a try so the sidecar still starts in a bare image. The
tests are the other side of that: ten of them exercise code paths that only
exist when an optional package is installed, and every one of them calls
`skipTest` when it is not.

That is right for a developer's box and wrong for the machine that is supposed
to be checking the work, because a skip is not a failure and nobody counts
them. On this repo's runners `cryptography` and `PyYAML` are not installed, so
the AES round trip, the PKCS#7 padding refusals and the two compose files'
agreement with a real YAML parser have not been checked by anything for as
long as the workflow has existed. The suite said OK, thirteen times quieter
than it looked.

So the workflow installs them and sets XH_REQUIRE_OPTIONAL=1, and this module
turns that variable into a failure when one of them is missing anyway. Without
it — a checkout, a bare container, `sh scripts/test.sh` on the hub itself —
this file skips like everything else, because the deployed code genuinely does
not need any of it.

Add a name to OPTIONAL — or to OPTIONAL_TOOLS, for something that is a binary
rather than an import — when a test starts skipping on the absence of one. The
lists are what CI promises to provide; a test that skips on something not named
in either is skipping in CI too, and
test_every_skip_names_something_this_file_declares is what turns that sentence
from a note into a failure. It was a note, and shellcheck was already the
counterexample: lib/test_checked_in_config.py checks its directive grammar
against the real tool "rather than trusted", the ubuntu-latest runner image
happens to ship one, and nothing here said so — so the day that image drops it,
the case goes quiet exactly the way the AES round trip did.
"""
from __future__ import annotations

import ast
import importlib
import importlib.util
import os
import re
import shutil
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

# (import name, what it is for, the tests that go quiet without it)
OPTIONAL = (
    ("cryptography", "miio AES-128-CBC token crypto",
     "lib/test_miio_lan.py: encrypt/decrypt round trip, PKCS#7 refusals, "
     "the token-carrying handshake"),
    ("yaml", "a second opinion on docker-compose.yml",
     "lib/test_compose_lan_profile.py and lib/test_compose_hub_keys.py: the "
     "hand-rolled compose reader is compared against a real parser"),
)

# The same promise for a program on PATH. requirements-dev.txt cannot install
# one, so these come from the runner image: ubuntu-latest ships shellcheck, and
# naming it here is what makes that a checked fact rather than a lucky one.
# Probed with shutil.which(), which is how the tests that skip on them ask.
OPTIONAL_TOOLS = (
    ("shellcheck", "the parser this repo's `# shellcheck` directive grammar is "
     "written against",
     "lib/test_checked_in_config.py: the malformed-directive case, which is "
     "the only thing in the tree that checks that grammar against the tool "
     "instead of restating it"),
    ("openssl", "mint loopback TLS cert for central-pass splice test",
     "lib/test_central_pass.py: TlsSpliceTests.test_tls_through_splice_completes"),
)

# What a skip message calls a thing versus what this file declares it as.
# PyYAML installs as `yaml`, and the skip messages say PyYAML.
_ALIASES = {"pyyaml": "yaml"}

# `skipTest("<name> is not installed")` and the three other spellings the tree
# uses. Only "installed" and "available", because they are what a *dependency*
# skip says: "mkfifo unavailable: [Errno 1]" in lib/test_identity_store.py is a
# filesystem that will not hold a fifo, not a package anybody could install,
# and it is spelled as one word for that reason.
_SKIP_RE = re.compile(
    r"""^(?P<name>[A-Za-z][A-Za-z0-9_.+-]*)\s
        (?:is\s)?not\s(?:installed|available)""",
    re.VERBOSE,
)

_TRUE = frozenset({"1", "true", "yes", "on"})
REQUIRE_ENV = "XH_REQUIRE_OPTIONAL"


def required() -> bool:
    """True when a missing optional package is a failure rather than a skip.

    Same spelling as every other switch in this repo (XH_OFFLINE and friends):
    trimmed, case-folded, and the same four truthy words.
    """
    return (os.environ.get(REQUIRE_ENV, "") or "").strip().lower() in _TRUE


def _missing() -> list[tuple[str, str, str]]:
    """Every declared optional that is not here, packages and tools alike.

    find_spec() raises rather than answering for a name that is not importable
    at all -- a package whose parent is absent (ModuleNotFoundError) or one
    whose own __init__ fails (any exception, ValueError for a broken spec). All
    of those are "not usable by the tests that need it", which is the question,
    so they are missing rather than an error out of this helper.
    """
    out = []
    for entry in OPTIONAL:
        try:
            found = importlib.util.find_spec(entry[0]) is not None
        except (ImportError, ValueError):
            found = False
        if not found:
            out.append(entry)
    out.extend(entry for entry in OPTIONAL_TOOLS
               if shutil.which(entry[0]) is None)
    return out


class OptionalPackagesTests(unittest.TestCase):
    def test_ci_has_the_packages_its_skipped_tests_need(self):
        missing = _missing()
        if not required():
            if missing:
                self.skipTest(
                    f"{REQUIRE_ENV} is not set and "
                    + ", ".join(name for name, _, _ in missing)
                    + " is not installed; the tests that need it will skip"
                )
            return
        if missing:
            self.fail(
                f"{REQUIRE_ENV} is set, so this run is supposed to be the one "
                "that checks everything, and these are not installed:\n"
                + "\n".join(f"  {name} — {why}\n    without it: {lost}"
                            for name, why, lost in missing)
            )

    def test_the_aes_path_is_the_one_being_exercised(self):
        # find_spec() answers "importable", and lan/miio_lan.py asks a narrower
        # question: it imports three names out of
        # cryptography.hazmat.primitives.ciphers behind a try, and sets
        # HAVE_AES from whether that worked. A wheel that installs but cannot
        # load its backend satisfies the check above and still leaves every
        # crypto test skipping, which is the failure this file exists to
        # notice rather than a new one.
        if importlib.util.find_spec("cryptography") is None:
            if required():
                self.skipTest("reported by the case above")
            self.skipTest("cryptography not installed")
        spec = importlib.util.spec_from_file_location(
            "miio_lan_optional_dep_probe", REPO / "lan" / "miio_lan.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertTrue(
            mod.HAVE_AES,
            "cryptography is importable but lan/miio_lan.py did not get AES "
            "out of it, so every test guarded on HAVE_AES is skipping",
        )

    def test_the_switch_reads_like_every_other_one_in_this_repo(self):
        saved = os.environ.get(REQUIRE_ENV)

        def restore():
            if saved is None:
                os.environ.pop(REQUIRE_ENV, None)
            else:
                os.environ[REQUIRE_ENV] = saved

        self.addCleanup(restore)
        for raw in ("1", " 1 ", "true", "TRUE", "Yes", "on"):
            os.environ[REQUIRE_ENV] = raw
            self.assertTrue(required(), raw)
        for raw in ("", " ", "0", "no", "off", "1 1"):
            os.environ[REQUIRE_ENV] = raw
            self.assertFalse(required(), raw)
        os.environ.pop(REQUIRE_ENV, None)
        self.assertFalse(required())

    def test_every_optional_name_is_one_a_test_actually_skips_on(self):
        # The list is a promise to CI, so a name nobody skips on is a package
        # installed there for no reason — and, read the other way, a reminder
        # to add the name when a new skip appears.
        haystack = "\n".join(
            path.read_text(encoding="utf-8", errors="replace")
            for path in sorted((REPO / "lib").glob("test_*.py"))
        )
        for name, _why, _lost in OPTIONAL + OPTIONAL_TOOLS:
            with self.subTest(package=name):
                self.assertIn(
                    name, haystack,
                    f"nothing under lib/ mentions {name}",
                )

    def test_every_skip_names_something_this_file_declares(self):
        """The direction the docstring promised and nothing checked.

        The case above reads the list and looks for a skip; this reads the
        skips and looks for the list, which is the half that catches a *new*
        one. shellcheck was already sitting in that gap: the malformed-directive
        case in lib/test_checked_in_config.py is the only thing that checks this
        repo's `# shellcheck` grammar against a real parser instead of
        restating it, it skips when the binary is absent, and nothing declared
        the binary — so it was running on CI only because ubuntu-latest happens
        to ship one.

        Read out of the syntax tree rather than by grepping the text, so a
        message in a comment or a docstring is not a declaration, and only a
        literal reaches this. A message built with a format string (mkfifo's
        `f"mkfifo unavailable: {exc}"`) is a JoinedStr and not a Constant, and
        those are not dependency skips anyway; the pattern is worded for the
        two verbs a dependency skip uses.
        """
        declared = {name.lower() for name, _w, _l in OPTIONAL + OPTIONAL_TOOLS}
        seen = 0
        for path in sorted((REPO / "lib").glob("test_*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"),
                             filename=str(path))
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and node.func.attr == "skipTest"
                        and node.args
                        and isinstance(node.args[0], ast.Constant)
                        and isinstance(node.args[0].value, str)):
                    continue
                match = _SKIP_RE.match(node.args[0].value.strip())
                if not match:
                    continue
                raw = match.group("name").lower()
                name = _ALIASES.get(raw, raw)
                seen += 1
                with self.subTest(path=path.name, line=node.lineno, skip=raw):
                    self.assertIn(
                        name, declared,
                        f"{path.name}:{node.lineno} skips when {raw} is "
                        f"absent, and neither OPTIONAL nor OPTIONAL_TOOLS "
                        f"names it — so it skips on CI too, silently, which "
                        f"is what this module exists to notice. Add it to "
                        f"whichever list it belongs in (and to "
                        f"requirements-dev.txt if pip can install it).",
                    )
        # Non-vacuous in the direction that matters: a scan that finds no skips
        # passes on a tree where every one of them is undeclared.
        self.assertGreaterEqual(
            seen, 5, "no dependency skips found; the reader is not working")

    def test_the_skip_reader_tells_a_dependency_skip_from_a_platform_one(self):
        # The pattern is the whole test, so it gets its own fixture. Left
        # column: what a skip on a missing dependency says in this tree. Right:
        # what is not one.
        for good, want in (("PyYAML not installed", "pyyaml"),
                           ("cryptography not installed", "cryptography"),
                           ("shellcheck is not installed", "shellcheck"),
                           ("cryptography is not installed in this image",
                            "cryptography"),
                           ("docker not available", "docker")):
            with self.subTest(message=good):
                match = _SKIP_RE.match(good)
                self.assertIsNotNone(match)
                self.assertEqual(match.group("name").lower(), want)
        for bad in ("mkfifo unavailable: [Errno 1] Operation not permitted",
                    "reported by the case above",
                    "XH_REQUIRE_OPTIONAL is not set and yaml is not installed",
                    "not installed"):
            with self.subTest(message=bad):
                self.assertIsNone(_SKIP_RE.match(bad))

    def test_the_alias_table_names_a_package_this_file_declares(self):
        # An alias for something nobody declares silently accepts a skip this
        # module is meant to refuse.
        declared = {name for name, _w, _l in OPTIONAL + OPTIONAL_TOOLS}
        for spelling, name in _ALIASES.items():
            with self.subTest(alias=spelling):
                self.assertIn(name, declared)


if __name__ == "__main__":
    unittest.main()
