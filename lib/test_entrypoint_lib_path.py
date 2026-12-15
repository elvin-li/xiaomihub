"""XIAOMIHUB_LIB is read at import by six modules; all six must survive it.

Each sidecar puts lib/ on its own sys.path before importing anything from it,
and each reads XIAOMIHUB_LIB to do so. Three of them — lan/miio_lan.py,
lan/miio_scan.py and lan/miio_probe.py — keep the module's own ROOT/lib on the
path behind the environment value, with the comment saying why: "a stale value
in the environment is not a bare ImportError". The other three read it and
hoped:

  * luci/luci_shim.py and lan/mdns_advertise.py wrote
    `sys.path.insert(0, os.environ.get("XIAOMIHUB_LIB") or ROOT / "lib")`, so
    XIAOMIHUB_LIB=/work (a plausible slip for /work/lib), or a renamed volume,
    or a compose file edited without the mount, was ModuleNotFoundError at
    import. Both are compose entrypoints, so that is a container crash-looping
    on a traceback;
  * ot/mock_ot.py checked `Path(os.environ.get("XIAOMIHUB_LIB", "/work/lib"))`
    with is_dir(), which is the right idea and the wrong reading of `.get`: a
    set-but-blank value comes back as "", Path("") is Path("."), and is_dir()
    is true for whatever the cwd happens to be. So XIAOMIHUB_LIB= put the cwd
    on sys.path, skipped the fallback the check exists to reach, and ended in
    ModuleNotFoundError anyway. Same "empty is not unset" shape as the blank
    LUCI_BIND next door.

lan/run.py names this exact hazard in its own docstring and imports
mdns_advertise and miio_lan in one try block, so the worker without the guard
took down the worker with it: a stale XIAOMIHUB_LIB was the whole LAN plane
exiting 1, not one unit degrading.

The child runs with PYTHONPATH scrubbed and from a directory that is not lib/,
because scripts/test.sh exports PYTHONPATH=lib:ROOT — with it inherited every
one of these imports succeeds no matter what sys.path the module builds, and
the test would be asserting nothing.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Every module that assembles its own sys.path at import time. The first three
# are compose entrypoints (crash loop); the rest are CLIs that would answer a
# request for a device list with a traceback.
ENTRYPOINTS = (
    "luci/luci_shim.py",
    "lan/mdns_advertise.py",
    "ot/mock_ot.py",
    "lan/miio_lan.py",
    "lan/miio_scan.py",
    "lan/miio_probe.py",
)

# Values a hand-edited compose file, a renamed volume, or a shell that expanded
# an unset variable produces. None of them is a lib directory, and none of them
# is a reason for the sidecar not to start.
HOSTILE_VALUES = (
    "/nonexistent-xiaomihub-lib",   # renamed volume, typo in the mount
    str(ROOT),                      # /work rather than /work/lib
    "",                             # LUCI_BIND's bug: blank is not unset
    "   ",                          # the same, out of an env file
)

# Modules that live in lib/. Whichever one the entrypoint pulled in says which
# lib/ it actually imported from, which is the question sys.path[0] only looks
# like it answers: several of these modules put further paths on sys.path of
# their own on the way in.
_LIB_MODULES = ("identity_store", "hubconf", "lanplane", "miio_discover",
                "miio_frame", "loglimit")

_PROBE = """\
import importlib.util, sys
spec = importlib.util.spec_from_file_location("under_test", {path!r})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
for _name in {names!r}:
    _seen = sys.modules.get(_name)
    if _seen is not None:
        print(_seen.__file__)
        break
"""


def _import_module(relative: str, lib_value: str | None) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["XIAOMIHUB_ROOT"] = str(ROOT)
    # Ephemeral / harmless values for the ports these modules resolve at import.
    env["LUCI_PORT"] = "0"
    env["MIIO_LAN_PORT"] = "0"
    if lib_value is None:
        env.pop("XIAOMIHUB_LIB", None)
    else:
        env["XIAOMIHUB_LIB"] = lib_value
    probe = _PROBE.format(path=str(ROOT / relative), names=_LIB_MODULES)
    return subprocess.run(
        [sys.executable, "-c", probe],
        env=env,
        # Not lib/: `python3 -c` puts the cwd at sys.path[0], which would
        # import hubconf for free and hide exactly what is being tested.
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )


class EntrypointLibPathTests(unittest.TestCase):
    def test_an_unusable_xiaomihub_lib_still_imports(self):
        for relative in ENTRYPOINTS:
            for value in HOSTILE_VALUES:
                with self.subTest(module=relative, xiaomihub_lib=value):
                    done = _import_module(relative, value)
                    self.assertEqual(
                        done.returncode, 0,
                        f"{relative} with XIAOMIHUB_LIB={value!r}:\n{done.stderr}",
                    )
                    self.assertNotIn("ModuleNotFoundError", done.stderr)

    def test_an_unset_xiaomihub_lib_still_imports(self):
        for relative in ENTRYPOINTS:
            with self.subTest(module=relative):
                done = _import_module(relative, None)
                self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_usable_xiaomihub_lib_still_wins(self):
        """The override is the point of the variable; keep it in front.

        The fallback goes on the path *behind* the environment value, so a
        deployment that really does keep lib/ somewhere else still imports
        from there — asserted against a copy, since pointing XIAOMIHUB_LIB at
        the fallback's own directory would prove nothing either way.
        """
        elsewhere = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, elsewhere, True)
        lib_copy = elsewhere / "lib"
        shutil.copytree(
            ROOT / "lib", lib_copy,
            ignore=shutil.ignore_patterns("test_*.py", "__pycache__"),
        )
        for relative in ENTRYPOINTS:
            with self.subTest(module=relative):
                done = _import_module(relative, str(lib_copy))
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertTrue(
                    done.stdout.strip().startswith(str(lib_copy)),
                    f"{relative} imported {done.stdout.strip()!r}, "
                    f"not the XIAOMIHUB_LIB it was given",
                )

    def test_the_blank_reading_that_broke_mock_ot(self):
        """`os.environ.get(name, default)` does not fall back for "".

        The one-line premise under the mock_ot case above, asserted rather
        than remembered — and Path("") really is the cwd.
        """
        os.environ["XH_BLANK_PROBE"] = ""
        self.addCleanup(os.environ.pop, "XH_BLANK_PROBE", None)
        self.assertEqual(os.environ.get("XH_BLANK_PROBE", "/work/lib"), "")
        self.assertEqual(Path(""), Path("."))
        self.assertTrue(Path("").is_dir())


if __name__ == "__main__":
    unittest.main()
