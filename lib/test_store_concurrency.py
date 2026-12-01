"""Can a reader in another process ever see a torn shared state file?

Three JSON documents are shared between the sidecar's containers and CLIs:
`data/local/mesh_role.json`, `data/local/device_list.json` and the identity
store under `identity/current`. Every writer claims atomicity the same way --
mkstemp, fsync, os.replace -- and each says in its own docstring what the
alternative cost: lib/mesh_role.py save() records that a reader landing mid
write got a truncated file, load() turned the JSONDecodeError into
default_state(), and the panel reported `alone` for a router that was an RE,
permanently if the window closed on a crash.

Those docstrings are the only thing holding the property. The unit tests around
them exercise one process at a time, which is the one arrangement in which a
non-atomic write also passes: `write_text()` is perfectly safe until somebody
reads it while it happens. So this asks the question from the reader's side and
from another process, which is where the answer differs.

Real processes rather than threads, because the sharing being tested is between
containers -- separate interpreters, separate file descriptors, no GIL
serialising anything, and in identity_store's case an flock that only means
something across processes.

Everything here runs against a temporary directory. No LAN, no checkout, no
hub.yaml.
"""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

#: How long the children overlap. Long enough that each writer lands hundreds
#: of replaces under each reader -- the floors below assert that it did -- and
#: short enough to stay a unit test. The standalone sweep this was distilled
#: from ran 3-4s and read 62k times without a tear.
OVERLAP = 1.2

#: Below these the run proved nothing: a reader that never read while a writer
#: was writing cannot have seen a tear, so it would pass vacuously. Set far
#: under what an idle box does (thousands) so this is a floor and not a
#: throughput assertion that a loaded CI machine would fail.
MIN_READS = 50
MIN_WRITES = 20

_PRELUDE = """
import json, os, sys, time
from pathlib import Path
sys.path[:0] = [{lib!r}]
root = Path({root!r})
os.environ["XIAOMIHUB_ROOT"] = str(root)
os.environ["IDENTITY_DIR"] = str(root / "identity" / "current")
os.environ["XH_OFFLINE"] = "1"
deadline = time.monotonic() + {overlap!r}
"""

# Each child loops until the shared deadline and prints one summary line. A
# reader exits non-zero the moment it sees something that is not a whole
# document, and prints what it saw -- the bytes are the evidence, and a count
# alone would not say whether the file was truncated or invalid.
_WORKERS = {
    "role_writer": """
import mesh_role
p = root / "data" / "local" / "mesh_role.json"
n = 0
while time.monotonic() < deadline:
    mesh_role.save({"role": "re" if n % 2 else "cap", "reason": "w%d" % n}, path=p)
    n += 1
print("writes=%d" % n)
""",
    "role_reader": """
p = root / "data" / "local" / "mesh_role.json"
reads = 0
while time.monotonic() < deadline:
    try:
        raw = p.read_bytes()
    except FileNotFoundError:
        continue
    reads += 1
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        print("TORN after %d reads: %s: %d bytes %r" % (reads, type(exc).__name__, len(raw), raw[:120]))
        raise SystemExit(1)
    if not isinstance(doc, dict) or "role" not in doc:
        print("SHAPE after %d reads: %r" % (reads, raw[:120]))
        raise SystemExit(1)
print("reads=%d" % reads)
""",
    "devices_writer": """
import device_list
p = root / "data" / "local" / "device_list.json"
n = 0
while time.monotonic() < deadline:
    rows = [{"ip": "10.0.0.5", "name": "d%d" % n}] * (n % 9)
    device_list.save({"ok": True, "count": len(rows), "devices": rows}, path=p)
    n += 1
print("writes=%d" % n)
""",
    "devices_reader": """
p = root / "data" / "local" / "device_list.json"
reads = 0
while time.monotonic() < deadline:
    try:
        raw = p.read_bytes()
    except FileNotFoundError:
        continue
    reads += 1
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        print("TORN after %d reads: %s: %d bytes %r" % (reads, type(exc).__name__, len(raw), raw[:120]))
        raise SystemExit(1)
    if not isinstance(doc, dict) or "devices" not in doc:
        print("SHAPE after %d reads: %r" % (reads, raw[:120]))
        raise SystemExit(1)
print("reads=%d" % reads)
""",
    # reset() globs mesh_*.json and unlinks what it finds. The temp files are
    # dot-prefixed so that this cannot delete a write that is in progress; the
    # comment in save() says so, and running the two together is what checks it.
    "role_resetter": """
import mesh_role
p = root / "data" / "local" / "mesh_role.json"
n = 0
while time.monotonic() < deadline:
    mesh_role.reset(path=p)
    n += 1
print("resets=%d" % n)
""",
    "ident_writer": """
from identity_store import IdentityStore
store = IdentityStore(root / "identity" / "current")
n = 0
while time.monotonic() < deadline:
    store.save_public({"did": "1990000423", "model": "m%d" % n})
    n += 1
print("writes=%d" % n)
""",
    # The store's own reader: dinfo() must never answer with half a document.
    # It takes the flock, so this covers the locked path only -- which is why
    # ident_raw_reader below exists as well.
    "ident_reader": """
from identity_store import IdentityStore
store = IdentityStore(root / "identity" / "current")
reads = 0
while time.monotonic() < deadline:
    info = store.dinfo()
    if not isinstance(info, dict):
        print("SHAPE: %r" % (info,))
        raise SystemExit(1)
    did = info.get("did")
    if did not in (None, "", "1990000423"):
        print("PARTIAL did %r after %d reads" % (did, reads))
        raise SystemExit(1)
    reads += 1
print("reads=%d" % reads)
""",
    # A reader that does not take the lock, because the repo has one and it is
    # on a security path. scripts/lib.sh xh_dinfo_field opens dinfo.json with
    # json.load and no flock -- deliberately, so that reading an identity
    # cannot block on a writer -- and feeds xh_refuse_production through
    # xh_dinfo_did. Its except clause prints nothing and exits 0, since "no
    # identity yet" is a normal state, so a torn read there is indistinguishable
    # from an absent one: an empty DID. That function's own comment records
    # where that leads -- "Losing the value to the locale turned a refusal into
    # an approval" -- and a half-written file reaches the same place by the
    # other road.
    #
    # So write atomicity, not the flock, is what protects this reader, and only
    # a reader that skips the lock can tell whether it is still there. Modelled
    # on xh_dinfo_field: same json.load, same absent-file tolerance, and a did
    # that is present but not the one being written is the failure.
    # Token rotation, which is the write the OT side actually races. mock_ot's
    # helper path calls accept_ntoken on every request_ot_config / update_dtoken,
    # and each call rewrites *two* files: secrets.json and the uci-miio_ot the
    # miio_ot service reads. The workers above only ever drive save_public, so
    # neither of those two had a reader in another process.
    "token_writer": """
from identity_store import IdentityStore
store = IdentityStore(root / "identity" / "current")
n = 0
while time.monotonic() < deadline:
    store.accept_ntoken("TOKEN%d" % n, overwrite=True)
    n += 1
print("writes=%d" % n)
""",
    # uci-miio_ot is not JSON, so "whole" is a different question here: the
    # file is a uci package and a reader of it is a config parser, which will
    # take half a document as a complete one with fewer options in it. The two
    # halves that matter are that it still opens with its package line and
    # still ends with a newline (a uci file cut mid-option loses that option
    # silently), and that it carries exactly one `option token` line -- the
    # token is what the OT handshake turns on, and zero of them is a router
    # that cannot answer while two would be a file no parser agrees about.
    #
    # The mode is asserted on every read, not once at the end. write_private
    # creates the temp file with mkstemp and fchmods it to 0600 *before* any
    # bytes go in, so the private-from-creation claim in its docstring is about
    # a window rather than a final state, and only a reader looking during the
    # window can tell. A regression to write_text() + chmod would leave this
    # file at the umask for as long as it took to write the token into it, and
    # the end-state check would still pass.
    "uci_raw_reader": """
import re
p = root / "identity" / "current" / "uci-miio_ot"
one_token = re.compile(r"^\\toption token 'TOKEN[0-9]+'$", re.M)
reads = 0
while time.monotonic() < deadline:
    try:
        mode = os.stat(p).st_mode & 0o777
        raw = p.read_bytes()
    except FileNotFoundError:
        continue
    if mode & 0o077:
        print("MODE after %d reads: %o -- the file holding the token was "
              "readable outside its owner" % (reads, mode))
        raise SystemExit(1)
    if not raw:
        print("EMPTY after %d reads: a zero-byte uci-miio_ot is a torn write, "
              "and a uci parser reads it as a package with no options" % reads)
        raise SystemExit(1)
    reads += 1
    text = raw.decode("utf-8", "replace")
    if not text.startswith("package miio_ot"):
        print("TORN after %d reads: %d bytes %r" % (reads, len(raw), raw[:120]))
        raise SystemExit(1)
    if not text.endswith("\\n"):
        print("TRUNCATED after %d reads: %d bytes ending %r"
              % (reads, len(raw), raw[-60:]))
        raise SystemExit(1)
    found = one_token.findall(text)
    if len(found) != 1:
        print("TOKEN after %d reads: %d token lines in %r"
              % (reads, len(found), raw[:240]))
        raise SystemExit(1)
print("reads=%d" % reads)
""",
    # secrets.json is the file the token is stored in rather than rendered
    # from, and it is the one file in the tree whose contents are a credential.
    # Same unlocked reader, same per-read mode check, and the token has to be a
    # whole one: a partially written value that still parses as JSON would be a
    # token neither the writer nor the OT side ever agreed on.
    "secrets_raw_reader": """
import re
p = root / "identity" / "current" / "secrets.json"
whole = re.compile(r"TOKEN[0-9]+")
reads = 0
while time.monotonic() < deadline:
    try:
        mode = os.stat(p).st_mode & 0o777
        raw = p.read_bytes()
    except FileNotFoundError:
        continue
    if mode & 0o077:
        print("MODE after %d reads: %o -- secrets.json was readable outside "
              "its owner" % (reads, mode))
        raise SystemExit(1)
    if not raw:
        print("EMPTY after %d reads: a zero-byte secrets.json is a torn write "
              "and the stored token is gone" % reads)
        raise SystemExit(1)
    reads += 1
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        print("TORN after %d reads: %s: %d bytes %r"
              % (reads, type(exc).__name__, len(raw), raw[:120]))
        raise SystemExit(1)
    tok = doc.get("token")
    if not isinstance(tok, str) or not whole.fullmatch(tok):
        print("TOKEN after %d reads was %r" % (reads, tok))
        raise SystemExit(1)
print("reads=%d" % reads)
""",
    "ident_raw_reader": """
p = root / "identity" / "current" / "dinfo.json"
reads = 0
while time.monotonic() < deadline:
    try:
        raw = p.read_bytes()
    except FileNotFoundError:
        continue
    if not raw:
        print("EMPTY after %d reads: a zero-byte dinfo.json is a torn write, "
              "and xh_dinfo_field reports it as no DID at all" % reads)
        raise SystemExit(1)
    reads += 1
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        print("TORN after %d reads: %s: %d bytes %r"
              % (reads, type(exc).__name__, len(raw), raw[:120]))
        raise SystemExit(1)
    if doc.get("did") != "1990000423":
        print("DID after %d reads was %r" % (reads, doc.get("did")))
        raise SystemExit(1)
print("reads=%d" % reads)
""",
}


class StoreConcurrencyTests(unittest.TestCase):
    """One temporary tree per case, driven by real child processes.

    The cases share nothing -- a tree each, children of their own -- and each
    one is OVERLAP seconds of children racing, so run one after another the
    suite was seven overlaps end to end for what is one. setUpClass starts
    every case's children together and each case then reads its own result;
    every case still gets its own tree, its own full OVERLAP of racing
    children, and the same assertions about what they printed.
    """

    # Case method name -> the children it races. A case asks for its own list
    # in _run() and is told if it differs from the one that was started.
    _CASES = {
        "test_mesh_role_is_never_read_half_written": [
            "role_writer", "role_writer", "role_writer",
            "role_reader", "role_reader"],
        "test_device_list_is_never_read_half_written": [
            "devices_writer", "devices_writer",
            "devices_reader", "devices_reader"],
        "test_reset_racing_save_loses_neither": [
            "role_writer", "role_writer", "role_resetter", "role_reader"],
        "test_the_identity_store_serialises_across_processes": [
            "ident_writer", "ident_writer", "ident_writer",
            "ident_reader", "ident_reader"],
        "test_a_reader_that_skips_the_lock_still_sees_whole_documents": [
            "ident_writer", "ident_writer",
            "ident_raw_reader", "ident_raw_reader"],
        "test_a_token_rotation_race_leaves_the_uci_file_whole_and_private": [
            "token_writer", "token_writer", "token_writer",
            "uci_raw_reader", "secrets_raw_reader"],
        "test_the_identity_dir_is_private_after_a_public_write_race": [
            "ident_writer", "ident_writer", "ident_reader"],
    }

    @staticmethod
    def _spawn(root: Path, kind: str) -> subprocess.Popen:
        script = _PRELUDE.format(
            lib=str(REPO / "lib"), root=str(root), overlap=OVERLAP
        ) + _WORKERS[kind]
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join([str(REPO / "lib"), str(REPO)])
        proc = subprocess.Popen(
            [sys.executable, "-c", script],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            cwd=str(REPO),
        )
        proc._kind = kind
        return proc

    @classmethod
    def setUpClass(cls):
        """Start every case's children, let them overlap, keep what they said.

        Started together and read together, case by case: reading one child's
        stdout to completion before starting the next would remove the overlap
        this whole file is about, and a pipe that fills would deadlock the
        child. A case's problems (a child that never finished, one that exited
        non-zero) are kept and raised in that case, not here.
        """
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls._roots, cls._runs = {}, {}
        started = {}
        try:
            for name, kinds in cls._CASES.items():
                root = Path(tmp.name) / name
                (root / "data" / "local").mkdir(parents=True)
                (root / "identity" / "current").mkdir(parents=True)
                cls._roots[name] = root
                started[name] = [cls._spawn(root, kind) for kind in kinds]
            deadline = time.monotonic() + OVERLAP + 60
            for name, procs in started.items():
                lines, problem = [], None
                for proc in procs:
                    try:
                        out, err = proc.communicate(
                            timeout=max(1.0, deadline - time.monotonic()))
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        out, err = proc.communicate()
                        problem = problem or (
                            f"{proc._kind} never finished: "
                            f"{err.decode(errors='replace')[-800:]}")
                        continue
                    text = out.decode("utf-8", "replace").strip()
                    if proc.returncode != 0 and problem is None:
                        problem = (
                            f"{proc._kind} failed: {text}\n"
                            f"{err.decode('utf-8', 'replace')[-800:]}")
                    lines.append((proc._kind, text))
                cls._runs[name] = (lines, problem)
        finally:
            for procs in started.values():
                cls._reap(procs)

    def setUp(self):
        self.root = self._roots[self._testMethodName]

    def _run(self, kinds):
        """The summary lines of this case's children, as started in setUpClass."""
        want = self._CASES[self._testMethodName]
        self.assertEqual(
            list(kinds), want,
            "this case asks for different children than setUpClass started")
        lines, problem = self._runs[self._testMethodName]
        if problem is not None:
            self.fail(problem)
        return lines

    @staticmethod
    def _reap(procs):
        for proc in procs:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    @staticmethod
    def _count(text: str, key: str) -> int:
        for word in text.split():
            name, _, value = word.partition("=")
            if name == key:
                return int(value)
        return 0

    def _assert_overlapped(self, lines):
        """The run has to have actually raced, or a pass means nothing."""
        reads = sum(self._count(t, "reads") for k, t in lines if k.endswith("reader"))
        writes = sum(self._count(t, "writes") for k, t in lines if k.endswith("writer"))
        self.assertGreaterEqual(
            reads, MIN_READS,
            f"only {reads} reads landed during the overlap; this run did not "
            f"exercise the race it is checking",
        )
        self.assertGreaterEqual(
            writes, MIN_WRITES,
            f"only {writes} replaces landed during the overlap; same",
        )

    def _assert_private(self, directory: Path):
        """Nothing the store left behind may be readable outside its owner.

        The end state as well as the window the raw readers watch: a writer
        that got the mode right while writing and wrong at the replace would
        pass there and fail here, and the two together are the whole claim
        write_private()'s docstring makes.
        """
        for entry in sorted(directory.iterdir()):
            if not entry.is_file():
                continue
            mode = entry.stat().st_mode & 0o777
            self.assertEqual(
                mode & 0o077, 0,
                f"{entry.name} is mode {mode:o}; the identity dir holds a "
                f"token and a bind_key and nothing in it is group- or "
                f"world-readable",
            )

    def _assert_no_temp_files(self, directory: Path, expected):
        stray = sorted(
            entry.name for entry in directory.iterdir()
            if entry.name not in expected
        )
        self.assertEqual(
            stray, [],
            f"concurrent writers left {stray} in {directory} -- a temp file "
            f"whose os.replace never happened, or a sweep that removed the "
            f"wrong name",
        )

    def test_mesh_role_is_never_read_half_written(self):
        lines = self._run(["role_writer", "role_writer", "role_writer",
                           "role_reader", "role_reader"])
        self._assert_overlapped(lines)
        self._assert_no_temp_files(self.root / "data" / "local",
                                   {"mesh_role.json"})

    def test_device_list_is_never_read_half_written(self):
        lines = self._run(["devices_writer", "devices_writer",
                           "devices_reader", "devices_reader"])
        self._assert_overlapped(lines)
        self._assert_no_temp_files(self.root / "data" / "local",
                                   {"device_list.json"})

    def test_reset_racing_save_loses_neither(self):
        """reset() unlinks mesh_*.json; a write in flight must not be its target.

        Both are ordinary CLI operations (`xh mesh sync`, `xh mesh reset`) and
        nothing stops an operator running them together, or a panel refresh
        landing between them. Neither may raise, and the reader alongside them
        must still see whole documents while the file is repeatedly created and
        removed underneath it.
        """
        lines = self._run(["role_writer", "role_writer", "role_resetter",
                           "role_reader"])
        writes = sum(self._count(t, "writes") for k, t in lines if k == "role_writer")
        resets = sum(self._count(t, "resets") for k, t in lines if k == "role_resetter")
        reads = sum(self._count(t, "reads") for k, t in lines if k == "role_reader")
        self.assertGreaterEqual(writes, MIN_WRITES)
        self.assertGreaterEqual(resets, MIN_WRITES, "the resetter never ran")
        # The reader had no floor. It is the only thing here that looks at the
        # bytes -- the two counts above just prove the writers and the resetter
        # ran -- and its loop `continue`s without counting on
        # FileNotFoundError, which is the common case while a resetter is
        # unlinking the file in a loop. So a run where it never once caught the
        # file present would have reported PASS for "the reader must still see
        # whole documents while the file is created and removed underneath it"
        # without having seen one.
        self.assertGreaterEqual(
            reads, MIN_READS,
            f"the reader only saw the file present {reads} times; this run did "
            f"not check what it claims to",
        )
        self._assert_no_temp_files(self.root / "data" / "local",
                                   {"mesh_role.json"})

    def test_the_identity_store_serialises_across_processes(self):
        """dinfo() must never answer with half a write, and must not deadlock.

        The flock is advisory and only has meaning between processes, so a
        single-process test cannot tell whether it works. A deadlock is a
        failure here too: the children are killed and the case reports which
        one stopped, because on a hub this lock is held by the shim, mock_ot
        and both LAN daemons at once.
        """
        lines = self._run(["ident_writer", "ident_writer", "ident_writer",
                           "ident_reader", "ident_reader"])
        self._assert_overlapped(lines)
        self._assert_no_temp_files(
            self.root / "identity" / "current",
            {"dinfo.json", "secrets.json", "identity.lock", "uci-miio_ot"},
        )

    def test_a_reader_that_skips_the_lock_still_sees_whole_documents(self):
        """The flock is advisory, so atomicity is the guarantee that travels.

        Established by measurement rather than assumed: with the store's write
        made non-atomic in a scratch copy, the locked reader above cannot tell
        -- it holds the same lock the writer does, so it never looks during the
        window. Which means that case, on its own, does not test atomicity at
        all, and the repo has a reader for which atomicity is the only thing
        there is.

        That reader is scripts/lib.sh xh_dinfo_field. It takes no lock by
        design, and xh_refuse_production consults it through xh_dinfo_did. Its
        error path prints nothing and exits 0 -- correct for "no identity yet"
        -- so a torn read arrives at the guard as an empty DID, which is the
        shape that comment describes as turning a refusal into an approval.
        """
        lines = self._run(["ident_writer", "ident_writer",
                           "ident_raw_reader", "ident_raw_reader"])
        self._assert_overlapped(lines)
        # `uci-miio_ot` is a file the store writes on purpose, not a temp file.
        self._assert_no_temp_files(
            self.root / "identity" / "current",
            {"dinfo.json", "secrets.json", "identity.lock", "uci-miio_ot"},
        )

    def test_a_token_rotation_race_leaves_the_uci_file_whole_and_private(self):
        """accept_ntoken rewrites two files at once; both need a reader.

        Every case above drives save_public, which writes dinfo.json. The write
        the OT side actually races is accept_ntoken: mock_ot's helper path calls
        it on request_ot_config and update_dtoken, and it rewrites secrets.json
        and then uci-miio_ot from it. So the two files that carry the credential
        were the two with no reader in another process, while the one holding
        only public fields had two.

        uci-miio_ot is the interesting half, because it is not JSON and its
        reader is a uci parser. A truncated JSON document is a syntax error and
        every reader in this file notices; a uci file cut mid-option is a valid
        package with fewer options in it, so `option token` simply goes missing
        and the OT handshake has no token rather than an error. That is checked
        directly: the package line, the trailing newline, and exactly one whole
        token line.

        Both readers also check the mode on every read rather than at the end.
        write_private() creates the temp file with mkstemp and fchmods it to
        0600 before any bytes go in, so "no world-readable window" is a claim
        about a window; a regression to write_text() + chmod would leave the
        token at the umask for as long as it took to write, and an end-state
        assertion alone would still pass.
        """
        lines = self._run(["token_writer", "token_writer", "token_writer",
                           "uci_raw_reader", "secrets_raw_reader"])
        self._assert_overlapped(lines)
        current = self.root / "identity" / "current"
        self._assert_no_temp_files(
            current,
            {"dinfo.json", "secrets.json", "identity.lock", "uci-miio_ot"},
        )
        self._assert_private(current)

    def test_the_identity_dir_is_private_after_a_public_write_race(self):
        # The same end-state claim for the other writer, so that the mode is
        # asserted for whichever of the two paths created the files.
        self._run(["ident_writer", "ident_writer", "ident_reader"])
        self._assert_private(self.root / "identity" / "current")


if __name__ == "__main__":
    unittest.main()
