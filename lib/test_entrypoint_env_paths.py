"""A blank path-valued env var is not an unset one, in all six entrypoints.

lib/test_entrypoint_lib_path.py fixed that reading for XIAOMIHUB_LIB and named
the shape it belongs to ("`.get(name, default)` returns the empty string for a
set-but-blank value and Path("") is Path(".")"), but it pins
`XIAOMIHUB_ROOT=str(ROOT)` in every subprocess it starts, so the siblings of
that variable were never read at all:

  * luci/luci_shim.py, lan/mdns_advertise.py, lan/miio_lan.py,
    lan/miio_scan.py and lan/miio_probe.py all wrote
    `Path(os.environ.get("XIAOMIHUB_ROOT", Path(__file__).resolve().parents[1]))`.
    `XIAOMIHUB_ROOT=` therefore made ROOT the cwd, so `ROOT / "lib"` was a
    relative "lib" and the XIAOMIHUB_LIB fallback behind it pointed at
    nothing — the exact ModuleNotFoundError that chain exists to prevent,
    from any directory but the checkout. Three of the five are compose
    entrypoints, and lan/run.py imports both LAN workers in one try block, so
    that is the whole LAN plane crash-looping;
  * where the import did survive (a cwd that happens to hold a lib/), it was
    worse than a crash: CURRENT, PLATFORM and inventory.json silently moved to
    the cwd, so the panel wrote an identity and the responder answered hellos
    out of a store nothing else reads;
  * ot/mock_ot.py has no ROOT, and reads `IDENTITY_DIR` and `EXTERNAL_DIR` the
    same way. There the quiet version is the only version: `IDENTITY_DIR=` put
    the whole store in the cwd, so the helper's ntoken persisted to a
    dinfo.json/secrets.json miot_central never reads, and `EXTERNAL_DIR=` put
    the two stub unix sockets there as well.

All of these are compose `environment:` values, which is where a blank comes
from: an env file written without one, or a `${VAR-}` where `${VAR:-}` was
meant — the same source as the blank LUCI_BIND that bound every interface.

lib/mesh_role.py repo_root() and state_path() already read their two path
variables as `(os.environ.get(name) or "").strip()`; this asserts the other
seven readers now agree with them.

Each probe runs from a directory that is not the checkout and with PYTHONPATH
scrubbed, because scripts/test.sh exports PYTHONPATH=lib:ROOT — with it
inherited every one of these imports succeeds whatever sys.path the module
builds, and a relative path resolved against the checkout would look correct.

RefusedStoreRootTests at the bottom is the same variable reaching the same
place through a value that is present rather than blank: IdentityStore refuses
a root with a ".." component, and the four entrypoints that hold a store built
one in their module body, so `IDENTITY_DIR=/work/identity/../current` was a
ValueError out of the import rather than a refusal anybody could read.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Path-valued attribute each entrypoint exposes, and which env var sets it.
# Only what the module actually defines: mock_ot has no ROOT, and the two CLIs
# read no identity directory.
ENTRYPOINTS = {
    "luci/luci_shim.py": {
        "ROOT": "XIAOMIHUB_ROOT",
        "CURRENT": "IDENTITY_DIR",
        "PLATFORM": "PLATFORM_CONF",
    },
    "lan/mdns_advertise.py": {"ROOT": "XIAOMIHUB_ROOT", "CURRENT": "IDENTITY_DIR"},
    "lan/miio_lan.py": {"ROOT": "XIAOMIHUB_ROOT", "CURRENT": "IDENTITY_DIR"},
    "lan/miio_scan.py": {"ROOT": "XIAOMIHUB_ROOT"},
    "lan/miio_probe.py": {"ROOT": "XIAOMIHUB_ROOT"},
    "ot/mock_ot.py": {"IDENTITY": "IDENTITY_DIR", "EXTERNAL": "EXTERNAL_DIR"},
}

# Spellings of "somebody set this variable and gave it nothing". A shell that
# expanded an unset value, an env file with a bare `NAME=`, a CI variable
# pasted as whitespace.
BLANK_VALUES = ("", " ", "  \t ")

# The default this repo ships for each variable, for the modules that do not
# derive it from ROOT. mock_ot's defaults are the compose mount paths, and it
# is the absoluteness that matters here, not that they exist on this box.
_MOCK_OT_DEFAULTS = {"IDENTITY": "/work/identity/current", "EXTERNAL": "/work/external"}

_MARKER = "XH_PATHS "

# mock_ot logs to stdout by design (scripts/status.sh reads it through
# `docker logs 2>/dev/null`), so the payload is marked rather than assumed to
# be the only thing printed.
_PROBE = """\
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("under_test", {path!r})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
print({marker!r} + json.dumps(
    {{name: str(getattr(mod, name)) for name in {names!r}}}
))
"""


def _run(relative: str, env_overrides: dict, cwd: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    for name in ("XIAOMIHUB_ROOT", "XIAOMIHUB_LIB", "IDENTITY_DIR",
                 "EXTERNAL_DIR", "PLATFORM_CONF"):
        env.pop(name, None)
    # Ephemeral / harmless values for the ports these modules resolve at
    # import, so nothing here can take a real one.
    env["LUCI_PORT"] = "0"
    env["MIIO_LAN_PORT"] = "0"
    for name, value in env_overrides.items():
        env[name] = value
    probe = _PROBE.format(
        path=str(ROOT / relative),
        marker=_MARKER,
        names=sorted(ENTRYPOINTS[relative]),
    )
    return subprocess.run(
        [sys.executable, "-c", probe],
        env=env,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=60,
    )


def _paths(done: subprocess.CompletedProcess) -> dict:
    for line in done.stdout.splitlines():
        if line.startswith(_MARKER):
            return json.loads(line[len(_MARKER):])
    raise AssertionError(f"no probe output\nstdout: {done.stdout}\nstderr: {done.stderr}")


class BlankEnvPathTests(unittest.TestCase):
    def setUp(self):
        # Not the checkout, and not a parent of it: a relative "lib",
        # "identity/current" or "." resolved here names nothing real, which is
        # what makes the assertions below able to fail.
        self.away = tempfile.mkdtemp()
        self.addCleanup(os.rmdir, self.away)

    def _expected(self, relative: str, attr: str) -> str:
        if attr == "ROOT":
            return str(ROOT)
        if attr == "CURRENT":
            return str(ROOT / "identity" / "current")
        if attr == "PLATFORM":
            return str(ROOT / "platform.conf")
        return _MOCK_OT_DEFAULTS[attr]

    def test_a_blank_value_falls_back_to_the_default(self):
        for relative, attrs in ENTRYPOINTS.items():
            for blank in BLANK_VALUES:
                env = {name: blank for name in attrs.values()}
                with self.subTest(module=relative, value=blank):
                    done = _run(relative, env, self.away)
                    self.assertEqual(
                        done.returncode, 0,
                        f"{relative} with {sorted(attrs.values())} = {blank!r}:"
                        f"\n{done.stderr}",
                    )
                    self.assertNotIn("ModuleNotFoundError", done.stderr)
                    got = _paths(done)
                    for attr in attrs:
                        self.assertEqual(
                            got[attr], self._expected(relative, attr),
                            f"{relative} {attr} with {attrs[attr]}={blank!r}",
                        )

    def test_a_blank_value_never_resolves_into_the_cwd(self):
        """The failure mode, stated as itself rather than via the default.

        Path("") is the cwd, and every one of these paths is then read or
        written: an assertion on the default alone would still pass if a
        future reader swapped one hard-coded fallback for another.
        """
        for relative, attrs in ENTRYPOINTS.items():
            with self.subTest(module=relative):
                done = _run(relative, {name: "" for name in attrs.values()}, self.away)
                self.assertEqual(done.returncode, 0, done.stderr)
                for attr, value in _paths(done).items():
                    path = Path(value)
                    self.assertTrue(path.is_absolute(), f"{relative} {attr}={value!r}")
                    self.assertFalse(
                        str(path) == self.away or self.away in path.parents,
                        f"{relative} {attr} landed in the cwd: {value!r}",
                    )

    def test_a_usable_value_still_wins(self):
        """The override is the point of the variable; keep it working.

        Asserted against a real directory that is not the checkout, so a
        reader that ignored the variable entirely would fail here.
        """
        for relative, attrs in ENTRYPOINTS.items():
            for attr, name in attrs.items():
                with self.subTest(module=relative, var=name):
                    elsewhere = tempfile.mkdtemp()
                    self.addCleanup(os.rmdir, elsewhere)
                    # ROOT is what puts lib/ on sys.path, so pointing it away
                    # from the checkout needs XIAOMIHUB_LIB to carry the import.
                    env = {name: elsewhere}
                    if attr == "ROOT":
                        env["XIAOMIHUB_LIB"] = str(ROOT / "lib")
                    done = _run(relative, env, self.away)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertEqual(_paths(done)[attr], elsewhere)

    def test_a_padded_but_usable_value_names_the_directory_it_meant(self):
        """`IDENTITY_DIR=" /work/identity/current"` is that directory.

        Same reading xh_offline in scripts/lib.sh gives a padded value: the
        space came from the file or the paste, not from the operator, and
        Path(" /x") is a directory whose name starts with a space.
        """
        for relative, attrs in ENTRYPOINTS.items():
            for attr, name in attrs.items():
                with self.subTest(module=relative, var=name):
                    elsewhere = tempfile.mkdtemp()
                    self.addCleanup(os.rmdir, elsewhere)
                    env = {name: f"  {elsewhere}\t"}
                    if attr == "ROOT":
                        env["XIAOMIHUB_LIB"] = str(ROOT / "lib")
                    done = _run(relative, env, self.away)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertEqual(_paths(done)[attr], elsewhere)

    def test_the_reading_this_is_about(self):
        """The one-line premise above, asserted rather than remembered."""
        os.environ["XH_BLANK_PATH_PROBE"] = ""
        self.addCleanup(os.environ.pop, "XH_BLANK_PATH_PROBE", None)
        self.assertEqual(os.environ.get("XH_BLANK_PATH_PROBE", "/work"), "")
        self.assertEqual(Path(""), Path("."))
        self.assertFalse(Path("").is_absolute())


ENTRYPOINT_STORES = {
    "luci/luci_shim.py": "CURRENT",
    "lan/mdns_advertise.py": "CURRENT",
    "lan/miio_lan.py": "CURRENT",
    "ot/mock_ot.py": "IDENTITY",
}

# Spellings of $IDENTITY_DIR that IdentityStore._normalize_root refuses. Only
# the ".." ones are reachable through an environment variable — execve strings
# are NUL-terminated, so a NUL cannot arrive this way — and they are ordinary:
# a hand-edited compose file, or a relative path from a wrapper that cd'd.
REFUSED_ROOTS = (
    "/work/identity/../current",
    "/work/../identity/current",
    "../identity/current",
    "..",
)


class RefusedStoreRootTests(unittest.TestCase):
    """A store root the store refuses is a fallback, not an import traceback.

    The refusal itself is right and stays: `..` in $IDENTITY_DIR is a traversal
    attempt and must not become the store root. What was wrong is where it
    landed. All four of these entrypoints construct an IdentityStore in their
    module *body*, so a refused value raised ValueError out of the import
    before any of the module's own code ran — under compose a container
    crash-looping on a traceback with no line naming the value, and for the two
    LAN workers the whole plane, because lan/run.py imports them in one try.

    That is the failure lib/test_entrypoint_lib_path.py and the class above
    exist to prevent, arrived at through the same variable by a value that is
    present rather than blank.
    """

    def setUp(self):
        self.away = tempfile.mkdtemp()
        self.addCleanup(os.rmdir, self.away)

    def _default(self, relative: str) -> str:
        if relative == "ot/mock_ot.py":
            return _MOCK_OT_DEFAULTS["IDENTITY"]
        return str(ROOT / "identity" / "current")

    def test_a_refused_root_falls_back_instead_of_raising(self):
        for relative, attr in ENTRYPOINT_STORES.items():
            for value in REFUSED_ROOTS:
                with self.subTest(module=relative, value=value):
                    done = _run(relative, {"IDENTITY_DIR": value}, self.away)
                    self.assertEqual(
                        done.returncode, 0,
                        f"{relative} with IDENTITY_DIR={value!r}:\n{done.stderr}",
                    )
                    self.assertNotIn("Traceback", done.stderr)
                    self.assertEqual(
                        _paths(done)[attr], self._default(relative),
                        f"{relative} {attr} with IDENTITY_DIR={value!r}",
                    )

    def test_the_fallback_says_which_variable_it_refused(self):
        """A silent fallback is the outcome the blank-value class also refuses.

        The panel writes identity and the responder answers hellos out of this
        directory, so "not the one you configured" has to be readable in the
        container log. Bounded, and through ascii(), for the reason
        luci_shim._port() bounds what it prints.
        """
        for relative in ENTRYPOINT_STORES:
            with self.subTest(module=relative):
                done = _run(relative, {"IDENTITY_DIR": "../identity/current"}, self.away)
                self.assertEqual(done.returncode, 0, done.stderr)
                said = done.stderr + done.stdout  # mock_ot logs to stdout
                self.assertIn("IDENTITY_DIR", said)
                self.assertIn("../identity/current", said)

    def test_a_long_refused_root_is_not_a_long_log_line(self):
        for relative in ENTRYPOINT_STORES:
            with self.subTest(module=relative):
                value = "/work/" + "a" * 4000 + "/../current"
                done = _run(relative, {"IDENTITY_DIR": value}, self.away)
                self.assertEqual(done.returncode, 0, done.stderr)
                said = done.stderr + done.stdout
                self.assertNotIn("a" * 200, said)

    def test_the_store_still_refuses_the_root_itself(self):
        """The fallback must not have been implemented by relaxing the store."""
        import identity_store

        # The raw string, not Path(value): Path("") is Path(".") and would
        # normalize to the cwd, which is the blank-value bug next door rather
        # than this refusal.
        for value in REFUSED_ROOTS + ("", "  ", "/work/\x00x"):
            with self.subTest(value=value):
                self.assertIsNone(identity_store.usable_root(value))
                with self.assertRaises(ValueError):
                    identity_store.IdentityStore(value)

    def test_usable_root_pins_a_root_it_accepts(self):
        import identity_store

        root = identity_store.usable_root(f"{self.away}//./")
        self.assertEqual(root, Path(self.away))
        self.assertTrue(root.is_absolute())
        self.assertEqual(identity_store.IdentityStore(root).root, root)


class MeshRoleAlreadyAgreesTests(unittest.TestCase):
    """lib/mesh_role.py is the reader the seven above were brought in line with.

    Kept here so the two halves of the invariant are asserted together: if
    someone ever "simplifies" repo_root() back to `.get(name, default)`, this
    fails next to the entrypoints that copied it.
    """

    def test_blank_root_and_state_path_fall_back(self):
        import mesh_role

        for value in BLANK_VALUES:
            with self.subTest(value=value):
                os.environ["XIAOMIHUB_ROOT"] = value
                os.environ["MESH_ROLE_PATH"] = value
                self.addCleanup(os.environ.pop, "XIAOMIHUB_ROOT", None)
                self.addCleanup(os.environ.pop, "MESH_ROLE_PATH", None)
                self.assertEqual(mesh_role.repo_root(), ROOT)
                self.assertEqual(
                    mesh_role.state_path(), ROOT / "data" / "local" / "mesh_role.json"
                )


if __name__ == "__main__":
    unittest.main()
