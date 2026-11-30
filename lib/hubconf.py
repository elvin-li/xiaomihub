"""Read hub.yaml without PyYAML. Only two-level `key: value` scalars.

The parse is cached against a digest of the bytes it was built from, so hot
paths (lanplane gates, per-request shim handlers) do not re-parse YAML on every
call. A missing, oversized or undecodable hub.yaml yields empty sections; every
gate then reads as its safe default (off / loopback). "Unreadable" has to
include an encoding failure: the file is checked in with non-ASCII comments and
is read as utf-8 regardless of the process locale. It also has to include the
shapes that are not a regular file at all — a FIFO, a character device — which
_regular_size() and _read_hub() refuse rather than block on or read without end.
When the primary path is unreadable, a copy at data/local/hub.yaml (written by
xh up / xh lan start, not secrets) is read instead. Both missing still means
empty gates.

The cache is guarded by a lock so concurrent shim handler threads always
observe a consistent (_cache_key, _cache_val) pair.

get() reads straight out of the cached mapping; only load(), which hands the
whole thing to a caller, pays for a copy.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HUB = ROOT / "hub.yaml"
# The import-time value of HUB, kept so _hub_path() can tell "a test patched
# hubconf.HUB" (which must win) from "HUB is still the default" (where a
# sandbox's XIAOMIHUB_ROOT redirects the read). mesh_role.repo_root() honours
# the same variable; resolving it here at import time instead froze every
# gate check onto the live checkout's hub.yaml, so fixtures that built a
# throwaway root still inherited the live file's armed gates.
_DEFAULT_HUB = HUB
# When the primary path is unreadable (OrbStack virtiofs stale file-bind of
# ./hub.yaml:/work/hub.yaml shows as `?????????`), gates would all close and
# luci/run.py would SIGTERM the LAN child even with data/local/lan-armed.
# xh up / xh lan start copy the host hub.yaml (not secrets) into this
# directory bind, which stays a regular tree. Derived from HUB so tests that
# point HUB at a temp file do not pick up the live checkout's copy.
_FALLBACK_REL = Path("data") / "local" / "hub.yaml"

# hub.yaml is a short scalar config. Anything bigger is not it, and this file
# is read on gate checks, so it must not be pulled into memory whole.
MAX_HUB_BYTES = 1 << 20

# A digest of the bytes _cache_val was parsed from; both guarded by _cache_lock.
#
# The key is the content and not the file's stat(), which is a change of kind.
# `(path, st_mtime_ns, st_size)` — and `st_ino` alongside them — cannot tell
# that hub.yaml has been rewritten, and not as a corner case:
#
#   * A filesystem timestamp is only as granular as the kernel's coarse clock.
#     On the container filesystem here (overlayfs) 400 successive rename-
#     replaces of one file produced *ten* distinct st_mtime_ns values, and 2000
#     in-place rewrites shared a tick in the same proportion.
#   * So a hub.yaml rewritten in place with a document of the same length —
#     which is what `>`, an editor with backupcopy=yes, and `sed -i` on a value
#     of the same width all do, and what every `enabled: true `/`enabled:
#     false` edit is — changed no field of the old key. Measured: of 2000 such
#     rewrites, 991 were invisible to the reader.
#   * An inode is not an identity either. It is unique only within one
#     filesystem, and it is handed straight back out once the file holding it
#     is unlinked, so a rename-replace loop cycles between a handful of them
#     (measured: two, across 4000 replacements).
#
# What that cost is the gate. The stale answer is whatever the process last
# parsed, so an operator who closes lan_plane.enabled — or any per-feature gate
# — was still read as open for as long as the shim lived, and lanplane.state(),
# the audit `xh lan status` prints, reported it that way too. The file has to be
# read to know what it says; the digest is what keeps the *parse* from being
# repeated, which is the expensive half (measured on the checked-in 3767-byte
# hub.yaml: 9 us to read and digest, against 25 us to parse).
#
# Two hub.yaml paths whose bytes are identical share the entry, which is not a
# collision: the parse is a pure function of the bytes. lib/mesh_view.py keys
# its inventory.json index this way, for these reasons.
_cache_lock = threading.Lock()
_cache_key: bytes | None = None
_cache_val: dict[str, dict[str, str]] = {}


_BOM = "\ufeff"

# The line terminators this file actually has: LF, CRLF and a bare CR. What
# YAML 1.2 calls a line break, and what every other reader of hub.yaml splits
# on -- `sed`, `awk` and `read` in scripts/ split on \n alone.
#
# `str.splitlines()` splits on eight more: \v, \f, \x1c, \x1d, \x1e, \x85 NEL,
# \u2028 LINE SEPARATOR and \u2029 PARAGRAPH SEPARATOR. lib/device_list.py,
# lib/mesh_role.py, lib/mesh_view.py and lib/miio_discover.py all widened their
# control-character classes because of exactly this list; this parser was the
# one place that fed splitlines() a config file and then decided gates from it.
#
# One of those characters in any value did three things, none of them visible:
#
#   * the value was truncated at it;
#   * the remainder of the line arrived at column 0, so it *closed the open
#     section* -- and every indented key after it in that block was dropped and
#     read as its default;
#   * if that remainder ended in ":", it opened a section. So a value in any
#     other block could synthesize a top-level `lan_plane:` header, and the
#     indented keys following it became master-gate keys: `enabled: true`,
#     `miio_udp_54321: true`, `miio_bind: 0.0.0.0`, out of a file whose
#     lan_plane block says false. That is the one thing _parse()'s docstring
#     says twice must not be possible.
#
# U+2028/U+2029 are not exotic in a hand-edited file -- they are what text
# pasted out of a PDF or a rich-text editor carries -- and \x85 is what a
# latin-1/EBCDIC round trip leaves behind.
#
# Everything else stays part of the value it is in, which is the rule the BOM
# note in _parse() already states. Bounding a control character in a value is
# the consumer's job and is already done where one is printed or published:
# lanplane.risk(), scripts/peers.py _local_priority(), mdns_advertise
# _txt_value().
_LINE_RE = re.compile(r"\r\n|\r|\n")

# A value written `'like this'` or `"like this"`. One matched pair, unwrapped;
# `strip('"')` was neither matched nor a pair. See _unwrap().
_QUOTES = ("'", '"')


def _unwrap(val: str) -> str:
    """One matched pair of surrounding quotes removed, if there is one.

    `val.strip('"')` got two things wrong. It did not know about `'`, so
    `local:\\n  host: '192.168.1.206'` stored the value *with* its quotes —
    and every reader of that key is strict, by design, so the quoted form
    failed miio_info._ipv4(), failed mdns_advertise.advertisable() and failed
    xh_ipv4, and each fell through to its own default. For local.host that
    default is _probe_ip(), a socket per miio hello and per unauthenticated
    shim topo route, which is the syscall advertise_ip() is written to avoid.
    An operator who quotes a value the way YAML permits should not silently
    get the fallback instead of the address they wrote.

    It also stripped every quote rather than a pair, so an unbalanced `"192`
    became `192`. A value that is not properly quoted is left exactly as
    written now, so a reader still refuses it instead of acting on half of it.
    """
    if len(val) >= 2 and val[0] in _QUOTES and val[-1] == val[0]:
        return val[1:-1]
    return val


def _parse(text: str) -> dict[str, dict[str, str]]:
    """Two-level `section:` / `  key: value` scalars. Never raises.

    A leading BOM belongs to the file, not to the first key. Editors on macOS
    and Windows write one, `read_text(encoding="utf-8")` decodes it to U+FEFF
    rather than eating it (only "utf-8-sig" does that), and U+FEFF is not
    whitespace — so the first line of a BOM'd hub.yaml was the section
    `"\\ufefflan_plane"`, a name no get() ever asks for. The whole first
    section of the file was therefore unreachable and every key in it read as
    its default: with `lan_plane` first that is safe (all gates closed), but
    `local` first means local.host is gone, and none of it is what the
    operator wrote. It is dropped once, from the text, so a U+FEFF anywhere
    else stays part of the value it is in.

    A section header is an *unindented* line ending in ":". Two details that
    `line.startswith(" ")` and `sections[current] = {}` got wrong:

      * A tab is indentation too. `\tenabled:` — a tab-indented key written
        with no value, which is how this file spells "present but unset" —
        ended in ":" and did not start with a space, so it opened a section
        called "enabled" and every following key in the block was reparented
        into it. The keys the operator wrote were then simply absent, and
        each gate fell back to its default. That direction is safe, but the
        mirror image is not: `lan_plane:` written one level *in*, under some
        other section, became a real top-level `lan_plane` block, and the
        `enabled: true` under it became the master gate. A gate must not be
        openable by a line that is not a top-level lan_plane key.
      * A repeated header discarded the keys already read for that section,
        so a hub.yaml with two `lan_plane:` blocks silently kept only the
        second one's keys. Merging keeps every key the file names (a later
        line still wins for the same key, which is what re-stating a key
        means) instead of dropping the ones an operator wrote first.

    An unindented line that is *not* a header closes the open section instead
    of joining it, which is the same rule as the tab case above approached from
    the other side. `current` used to survive such a line, so a key that lost
    its indent was reparented into the block above it — and to YAML it is a
    top-level key that has nothing to do with that block:

        lan_plane:
          enabled: false
        miio_udp_54321: true

      hubconf: lan_plane = {enabled: false, miio_udp_54321: true}
      YAML:    lan_plane = {enabled: false}, miio_udp_54321 = true

    So a per-feature gate that lost its two spaces — one editing slip, in the
    one block of this file where every value is the OFF position — read as ON
    everywhere in the tree, and `enabled: true` de-dented the same way was the
    *master* gate. That is precisely what the tab note above says must not
    happen ("A gate must not be openable by a line that is not a top-level
    lan_plane key"), and it is worse than the tab: the tab case moved the keys
    into a section nothing asks for, which fails closed.

    It is not only the gates. `production:` is followed by the host and DID
    every prober in this repo dials and every guard refuses, so

        production:
          host: 192.168.1.202
        host: 9.9.9.9

    handed scripts/peers.py, lib/device_list.py, mesh/meshctl.py and
    lib/mesh_role.py a target YAML says is not production.host at all.

    Dropped rather than kept under a synthetic top-level name: this parser
    holds two-level scalars and nothing else, so there is no section for a
    top-level key to be in, and every get() in the tree asks for `section.key`.
    A line outside the grammar reads as absent, which is the state this module
    already gives every gate its safe default for. A bare unindented word with
    no ":" closes the section too — YAML would refuse the whole document there,
    and either way the block above it has ended.

    Lines are split on real line terminators and nothing else — see _LINE_RE.
    Both notes above end at "a gate must not be openable by a line that is not
    a top-level lan_plane key", and `str.splitlines()` was handing this loop
    lines the file does not contain.
    """
    sections: dict[str, dict[str, str]] = {}
    current = ""
    if text.startswith(_BOM):
        text = text[len(_BOM):]
    for raw in _LINE_RE.split(text):
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if not line[0].isspace():
            # A header opens a section; anything else at column 0 ends one.
            if line.endswith(":"):
                current = line[:-1].strip()
                sections.setdefault(current, {})
            else:
                current = ""
            continue
        if current and ":" in line:
            key, _, val = line.strip().partition(":")
            sections[current][key.strip()] = _unwrap(val.strip())
    return sections


def _read_hub(hub: Path) -> bytes | None:
    """At most MAX_HUB_BYTES of a regular file, or None. Never raises.

    Always utf-8, never the process locale: hub.yaml is checked in with
    Chinese comments, and `read_text()` picks its codec from the locale, so
    under LC_ALL=C (a bare container, cron, BusyBox init) the decode raised
    UnicodeDecodeError. That is a ValueError, so it went straight past the
    OSError guard and out of _sections() — and _sections() is what every
    lan_plane gate check and every shim request calls. An unreadable
    hub.yaml has to read as empty sections (all gates closed) here too,
    not as a traceback.

    Opened first and checked afterwards, on the descriptor that came back
    rather than on the path. _regular_size() asks the same question one
    instant earlier and that is the check that saves the open, but a path is
    not a file: docker-compose mounts hub.yaml into all three services off
    the host (`./hub.yaml:/work/hub.yaml:ro`), so between that stat and this
    open the name can come to hold something else — and hub.yaml is replaced
    by rename, which is exactly a path coming to hold a different file.
    O_NONBLOCK is what makes the order safe: a no-op on a regular file, and
    it stops a FIFO from parking the opener until someone writes.
    lib/mesh_view.py _read_inventory() and lib/identity_store.py
    _load_store_json() read their files this way, for this reason.

    `read_text()` was three separate holes, all of them on the path every
    gate check and every shim request takes:

      * A FIFO. open() on one with no writer blocks, with no timeout and
        nothing to interrupt it. There is no bound to fall back on: the read
        never starts, so the caller never returns. lanplane.enabled() hung,
        and so did `python3 lib/hubconf.py` — the CLI every script in
        scripts/ opens by reading several keys from under `set -eu`. Worse
        than one wedged caller, the parked open held _cache_lock, so every
        other reader in the process queued behind it for good, including the
        ones the cache would otherwise have answered without touching disk.
      * A character device. /dev/zero stats as size 0, so the cap passed it,
        and read_text() then read from it until the process ran out of
        memory. That is a 1 MiB bound answering with a MemoryError.
      * The cap itself. It bounded what stat() said and then read the whole
        file anyway. st_size is not the length of every regular file: a
        procfs entry is S_ISREG, reports 0 and yields content, and a file
        being rewritten in place can be statted short and read long. The
        bound has to be on the bytes that enter memory, so the read goes in
        chunks to a hard ceiling. Over it is None, not a truncated parse:
        half of hub.yaml is a section list nobody wrote, and for a gate that
        is a value read from the wrong half of a line.

    Bytes, not text: the caller digests them to decide whether this is the
    hub.yaml the cached parse came from, and a digest of the decoded string
    would fold two different files onto one key wherever errors="replace"
    had something to replace.

    S_ISREG and not O_NOFOLLOW: os.stat() follows symlinks and so does this
    open, because a symlink to a regular file is a legitimate way to spell a
    deployed config path and has always been readable here. What is refused
    is the *type* at the end of the link, which is the same reading
    lib/mesh_view.py _stat_key() documents for inventory.json.
    """
    try:
        fd = os.open(hub, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except (OSError, TypeError, ValueError, UnicodeError):
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        raw = b""
        while len(raw) <= MAX_HUB_BYTES:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            raw += chunk
    except OSError:
        return None
    finally:
        os.close(fd)
    return None if len(raw) > MAX_HUB_BYTES else raw


def _regular_size(hub: Path) -> int | None:
    """st_size of a regular file at `hub`, or None for anything else.

    The cheap refusal, one instant before _read_hub() re-asks it on the
    descriptor it actually got. This is the one that saves the open: a FIFO,
    a character device or a directory at this path never gets as far as being
    opened on the common path, and neither does a file stat already says is
    over the cap. lib/mesh_view.py _load_inventory() pairs its _stat_key()
    with _read_inventory() the same way.

    None puts hub.yaml in the state this module already had a meaning for —
    the same state as absent, i.e. empty sections and every gate at its safe
    default. That is what a directory already read as (docker creates one
    when a mount source does not exist), so the unusable shapes now agree.
    """
    try:
        st = hub.stat()
    except (OSError, ValueError):
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    return st.st_size


def _hub_path() -> Path:
    """The hub.yaml this process should read, resolved per call.

    A monkeypatched module attribute wins over the environment: test_luci_run
    patches HUB at a temp file *while* XIAOMIHUB_ROOT names the real repo, and
    the patch is the more specific intent. XIAOMIHUB_CONFIG (used by Docker /
    HAOS Add-on to point at `/data/hub.yaml`, or local checkout overrides via
    `hub.local.yaml`) wins over XIAOMIHUB_ROOT. Both are read per call, not at
    import, so fixtures that set them after import get their own file.
    """
    if HUB != _DEFAULT_HUB:
        return HUB
    cfg = (os.environ.get("XIAOMIHUB_CONFIG") or "").strip()
    if cfg:
        return Path(cfg)
    env = (os.environ.get("XIAOMIHUB_ROOT") or "").strip()
    if env:
        return Path(env) / "hub.yaml"
    return HUB


def fallback_hub(hub: Path | None = None) -> Path:
    """`data/local/hub.yaml` beside the primary hub.yaml's parent.

    luci_shim bind-mounts ./hub.yaml as a single file. The `./data/local`
    directory bind is a different mount and can still be a regular tree when
    that file-bind has gone stale. Tests that point HUB at a throwaway path
    get a throwaway fallback too (not the live checkout).
    """
    primary = hub if hub is not None else _hub_path()
    return primary.parent / _FALLBACK_REL


def _hub_bytes(hub: Path) -> bytes | None:
    """Usable contents of `hub`, or None. Never raises.

    Same refusals as _sections() used on the primary path: missing, not a
    regular file, oversized, or an open/read failure. Empty (zero-byte) is
    usable — it parses as empty sections, which is not "unreadable".
    """
    size = _regular_size(hub)
    if size is None or size > MAX_HUB_BYTES:
        return None
    return _read_hub(hub)


def _sections() -> dict[str, dict[str, str]]:
    """The cached sections themselves — no copy. Read-only, module-private.

    load() copies because it hands the mapping to a caller. get() does not
    need to: it reads one scalar out and returns it. Copying for that was the
    bulk of a gate check, and gate checks are not rare — lanplane.state()
    alone is nineteen get() calls, each of which was rebuilding every section
    of hub.yaml, and it runs on a per-request path in the shim.

    _parse() always builds a fresh dict, so a reload never mutates a mapping a
    caller is still holding.

    What the cache saves is the parse, not the read: the file is read every
    time, because reading it is the only way to know whether it still says
    what the cached parse was built from — see the _cache_key comment for the
    stat fields that could not tell. An unusable primary *and* unusable
    fallback answers {} without touching the cache, so a FIFO or a truncated
    write cannot evict a parse that is still good. An unusable primary with a
    readable fallback is the stay-up path (data/local/hub.yaml).

    Neither lock is held across the read or the parse. Two threads arriving
    on a miss together both parse, which is not a race worth a lock: _parse()
    is a pure function of the bytes, so they store the same mapping under the
    same digest. Holding the lock across the read is what turned a FIFO at
    this path from one wedged caller into a wedged process.
    """
    global _cache_key, _cache_val
    hub = _hub_path()
    raw = _hub_bytes(hub)
    if raw is None:
        fb = fallback_hub(hub)
        if fb != hub:
            raw = _hub_bytes(fb)
    if raw is None:
        return {}
    digest = hashlib.blake2b(raw, digest_size=16).digest()
    with _cache_lock:
        if digest == _cache_key:
            return _cache_val
    # errors="replace", as read_text() had it: undecodable bytes cost the keys
    # they are in and nothing else. See the module docstring.
    sections = _parse(raw.decode("utf-8", "replace"))
    with _cache_lock:
        _cache_key, _cache_val = digest, sections
    return sections


def load() -> dict[str, dict[str, str]]:
    # Shallow copies so callers cannot poison the cache.
    return {sec: dict(vals) for sec, vals in _sections().items()}


def invalidate_cache() -> None:
    """Drop the cached parse (tests / manual edits).

    Every read already re-reads hub.yaml and re-checks its digest, so no
    caller needs this to see an edit any more. It stays because it is the
    documented way to reset the module and because tests across the tree call
    it, and it is still the only way to force the *parse* to happen again.
    """
    global _cache_key
    with _cache_lock:
        _cache_key = None


def get(dotted: str, default: str = "") -> str:
    sec, _, key = dotted.partition(".")
    return _sections().get(sec, {}).get(key, default)


def production_host() -> str:
    return get("production.host", "192.168.1.202")


def _usable(stream, method: str = "write") -> bool:
    """True when `stream` can take the call the caller is about to make.

    sys.stdout and sys.stderr are *None*, not a closed file, when their fd was
    closed before the interpreter started -- `python3 lib/hubconf.py key >&-`,
    an init script or a supervisor that discards a stream. The three guards
    below were written for the other failure, a reader that went away, so they
    catch BrokenPipeError/OSError/ValueError. None raises AttributeError, which
    is in none of those clauses, so both sinks this file bothers to guard were
    unguarded against the one state where the guard is the only thing standing
    between a documented status and a traceback. Measured:

        python3 lib/hubconf.py production.host >&-   ->  exit 1 with a
            traceback, out of _settle() in the finally, instead of the exit 1
            this file's own table documents for "stdout could not be written";
        python3 lib/hubconf.py 2>&-                  ->  exit 1, against the
            documented 2, because _note() raised while printing the usage that
            explains the 2.

    Asked about the method rather than about the type, so _settle() — whose
    whole call is `flush()` — keeps working for a stand-in that has one and no
    `write`. Same test and the same reasoning as lib/jsonout.py _usable() and
    lib/loglimit.py emit(). Duplicated rather than imported for the reason
    _emit() gives: every caller in scripts/ reads this through `$(xh_py ...)`,
    and it has to keep working in a tree where only hubconf.py is present.
    """
    return hasattr(stream, method)


def _emit(text: str) -> int:
    """One value on stdout as utf-8, whatever the locale says. Never raises.

    This is the other half of _read_hub(). Reading hub.yaml was pinned to
    utf-8, but the CLI still handed the value to print(), which encodes
    through sys.stdout using the locale's codec and strict error handling —
    so under LC_ALL=C any non-ascii value (an mdns_instance or a host
    comment-adjacent string written in Chinese, which this config invites)
    raised UnicodeEncodeError.

    That was not just a crash in one command. `xh_py` in scripts/lib.sh is
    read as `$(xh_py ...)`, and every caller of scripts/status.sh, role.sh,
    lan-ip.sh and ingest-identity.sh reads several of them at the top of the
    script under `set -eu`. One non-ascii value in hub.yaml therefore
    produced no status output at all — just a traceback from line 1 — and in
    the places where the substitution is not under `set -e` it produced a
    silent empty string instead of the configured value.

    Written straight to the byte layer, and lib/jsonout.py is not imported so
    a CLI this much of scripts/ depends on keeps working in a tree where only
    hubconf.py is present. The devnull swap on a closed pipe is the same trick
    jsonout uses and is here for the same reason: catching BrokenPipeError is
    not enough on its own, because the interpreter flushes sys.stdout once
    more on the way out and prints "Exception ignored in: ..." when that
    flush is the one that fails.
    """
    try:
        # surrogateescape, not backslashreplace: a `default` handed in on argv
        # was decoded from the environment's bytes with surrogateescape under
        # an ascii locale, and this reverses exactly that, so the value comes
        # back out as the bytes the caller passed in. A value read from
        # hub.yaml holds no surrogates and encodes identically either way.
        data = (text + "\n").encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        data = (text + "\n").encode("utf-8", "backslashreplace")
    stream = sys.stdout
    if not _usable(stream):
        # The documented exit 1: "stdout could not be written". There is no fd
        # to point at /dev/null, because there was never a stream holding one.
        return 1
    buffer = getattr(stream, "buffer", None)
    try:
        if buffer is None:
            stream.write(text + "\n")
            stream.flush()
        else:
            stream.flush()
            buffer.write(data)
            buffer.flush()
    except BrokenPipeError:
        try:
            fd = os.open(os.devnull, os.O_WRONLY)
        except OSError:
            return 1
        try:
            os.dup2(fd, sys.stdout.fileno())
        except (OSError, ValueError, AttributeError):
            pass
        finally:
            os.close(fd)
        return 1
    except (OSError, ValueError):
        return 1
    return 0


def _note(text: str) -> None:
    """One line on stderr, guarded the way _emit() guards stdout.

    The usage block was a bare print() to stderr followed by `raise
    SystemExit(2)`, so on a closed stderr the write raised BrokenPipeError, the
    interpreter answered 120, and the exit 2 this file's own table documents was
    lost by the code printing the reason for it. `hubconf.py 2>&1 | head -1` and
    a supervisor that merges both streams are that shape.

    Written straight to the stream and duplicated rather than imported from
    lib/jsonout.py note(), for the reason _emit() gives: every caller in
    scripts/ reads this through `$(xh_py ...)`, and it has to keep working in a
    tree where only hubconf.py is present.

    Dropping the rest after a failure rather than retrying, and the devnull swap,
    are _emit()'s contract for the other sink: catching the error is not enough
    on its own, because the interpreter flushes once more on the way out.
    """
    global _stderr_lost
    if _stderr_lost or not text:
        return
    if not _usable(sys.stderr):
        # Latched rather than merely skipped: a stderr of None stays None, so
        # every later note would ask the same question again. See _usable().
        _stderr_lost = True
        return
    try:
        sys.stderr.write(text)
        sys.stderr.flush()
    except (BrokenPipeError, OSError, ValueError):
        _stderr_lost = True
        try:
            fd = os.open(os.devnull, os.O_WRONLY)
        except OSError:
            return
        try:
            os.dup2(fd, sys.stderr.fileno())
        except (OSError, ValueError, AttributeError):
            pass
        finally:
            os.close(fd)


_stderr_lost = False


def _settle() -> None:
    """Flush both sinks here, where a failed flush can still be absorbed.

    _emit() flushes what it writes, so it learns a closed stdout for itself. The
    help page did not: `print(USAGE)` left the first failing write to the
    interpreter's flush at exit, which is exit 120 rather than the 0 this file
    documents for a printed page or the 1 it documents for a stdout that could
    not be written. `hubconf.py --help | head -1` is that shape.

    Same reasoning as lib/jsonout.py settle(), local for the reason _note() is.

    A sink of None has no buffer to flush and no fd to silence, and being in a
    `finally` is what made asking about it matter: the AttributeError raised
    *through* this function replaced the status _cli() had already decided on,
    and did it on every path at once. See _usable().
    """
    for stream in (sys.stdout, sys.stderr):
        if not _usable(stream, "flush"):
            continue
        try:
            stream.flush()
        except (BrokenPipeError, OSError, ValueError):
            try:
                fd = os.open(os.devnull, os.O_WRONLY)
            except OSError:
                continue
            try:
                os.dup2(fd, stream.fileno())
            except (OSError, ValueError, AttributeError):
                pass
            finally:
                os.close(fd)


USAGE = """usage: hubconf.py section.key [default]
  Prints one scalar from hub.yaml on stdout, as utf-8 whatever the locale is.
  Exits 0 whether the key was found or not: an absent key prints the default,
  which is the empty string when none is given. This is what scripts/lib.sh
  xh_py wraps, so a caller that needs to tell "absent" from "blank" has to
  pass a default it can recognize -- see xh_hub_named there.
  Never writes hub.yaml.

exit codes:
  0  the value (or the default) was printed
  1  stdout could not be written
  2  usage error"""


def _cli() -> int:
    """The status of one `hubconf.py` run, settled before the interpreter sees it.

    In a finally, so the usage path gets the same flush the value path does. See
    _settle().
    """
    try:
        if len(sys.argv) < 2:
            _note(USAGE + "\n")
            return 2
        # Answered before the lookup, because the lookup has no way to fail:
        # get() returns the default for any key hub.yaml does not name, so
        # `hubconf.py --help` printed an empty line and exited 0 -- byte for byte
        # what `hubconf.py no.such.key` prints. Every caller here reads that as
        # "the key is absent or blank", which is exactly the distinction
        # xh_prod_mdns_instance and xh_local_mdns_instance were fixed for on the
        # other side of this interface: a help request, or a mistyped flag in a
        # wrapper, came back as a config value rather than as an error.
        #
        # A hub.yaml key is `section.key`, so none of these three words can be
        # one and nothing legitimate is shadowed.
        if sys.argv[1] in ("-h", "--help", "help"):
            # Through _emit(), not print(): the page is stdout, and _emit() is
            # where a closed stdout becomes the documented exit 1 instead of a
            # failed flush at shutdown. USAGE carries no trailing newline, which
            # is the one _emit() adds.
            return _emit(USAGE)
        default = sys.argv[2] if len(sys.argv) > 2 else ""
        return _emit(get(sys.argv[1], default))
    finally:
        _settle()


if __name__ == "__main__":
    raise SystemExit(_cli())
