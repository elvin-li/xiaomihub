"""Persist miio_ot token the way Xiaoqiang helper does.

On 202, miio_client_helper_nomqtt.sh:
  request_ot_config: if uci token empty, write params.ntoken; else keep
  update_dtoken: overwrite uci token
  request_dinfo: did + factory miot_key + mac + model + sc_type[1]

This store is the local sidecar equivalent. Tokens are never logged, and no
exception raised here carries a stored value: errors name the field, the lock
file or the production identity only.

Production DID/host/MAC are refused unless allow_production=True. The refusal
normalizes a DID exactly the way response_dinfo() emits it (int(), so "+",
PEP 515 underscores and non-ASCII decimal digits all fold in alongside
leading zeros), a host through inet_aton's full grammar (port suffix,
brackets, trailing root dot, hex/octal/short-form octets, IPv6, and the
IPv4-mapped / IPv4-compatible IPv6 literals that *are* a v4 address), and a
MAC through NFKC + hex-compact (colons, dashes, dots, no separators, case,
fullwidth hex), so no alternate spelling of 100000001, 192.168.1.202, or
02:00:00:00:02:02 can be smuggled past it.

All writes are atomic 0600 files under the store root, fsynced before and
after the rename so a crash cannot leave the new name pointing at unwritten
bytes. Stale temp files from interrupted writes are swept; corrupt JSON is
quarantined (*.corrupt, forced to 0600) instead of being silently
overwritten. The store's own files are opened O_NOFOLLOW and size-capped, so
a symlink or a huge file dropped in place of dinfo.json/secrets.json is
treated as corrupt rather than read (or renamed) outside the root. The root
itself is pinned at construction: $IDENTITY_DIR is made absolute and refused
if it contains "..". Constructing a store with a refused root raises, so the
four entrypoints that build one at import time ask usable_root() first and
fall back to their documented default. Values read back off disk are re-typed
to bounded strings before they reach a miio reply or a uci line.

Every read-modify-write cycle (dinfo + secrets + uci together) is guarded by
an fcntl.flock file lock, so independent processes holding their own
IdentityStore on the same root (shim, mock_ot, lan daemons) cannot interleave
writes or lose updates. Public read paths (dinfo/secrets/response_dinfo) take
the same lock in shared mode (fcntl LOCK_SH) for the brief duration of the
file reads, so a reader always sees one coherent write cycle across
dinfo.json and secrets.json instead of a transient split while a writer is
mid-cycle; concurrent readers do not block each other. Lock acquisition has a
timeout (shared with the write lock); on timeout a TimeoutError is raised
whose message names only the lock file, never any stored value. The kernel
drops flock locks automatically when the holder dies, so a crashed writer can
never wedge the store. The lock file itself is opened O_NOFOLLOW and must be a
regular file: a symlink or fifo planted at that name would otherwise redirect
both the chmod and the flock to another inode, which reads as a working lock
while excluding nothing. Shared readers open an existing lock O_RDONLY
without O_CREAT, so a read-only root still locks; exclusive writers use
O_RDWR|O_CREAT. A missing lock on a shared read is not created.
"""
from __future__ import annotations

import errno
import fcntl
import ipaddress
import json
import math
import os
import re
import stat
import tempfile
import threading
import time
import unicodedata
from contextlib import contextmanager
from pathlib import Path

PUBLIC = ("did", "model", "vendor", "mac", "source_host", "displayName", "routername")
SECRET_KEYS = ("miot_key", "token", "bind_key", "partner_id", "country")

# Longest public value we keep (also the cap _check_public_value enforces).
# _norm_did/_norm_host refuse to do numeric work above it so a megabyte of
# digits cannot burn CPU in int() before the length check rejects it.
MAX_PUBLIC = 256
MAX_SECRET = 1024

# A store file larger than this is not identity data; treat it as corrupt
# rather than reading it into memory.
MAX_STORE_BYTES = 1 << 20
# More nested dict/list containers than this is not identity data either.
#
# The size cap does not bound nesting, and RecursionError in the decode clauses
# below only covers the depth json.loads itself refuses -- which is *deeper*
# than the depth _dump_json() can write back. json.dumps() uses the C encoder
# only when indent is None; _dump_json passes indent=2, so it takes the pure
# Python one and recurses in interpreter frames. Measured on this tree: 2000
# levels of `{"a":` load fine and then raise RecursionError out of set_bound()
# and save_public(), through _dump_json, past every `except OSError` on the way
# -- so a hand-edited or restored dinfo.json in that band was readable, made
# the store unwritable, and skipped _CORRUPT, which is the one thing that would
# have quarantined it and let the store recover by itself.
#
# Bounded here, at the two readers, rather than at the writer: a file this deep
# is not store data at any depth the writer could be taught to survive, and
# refusing it on the way in is what makes it _CORRUPT and therefore
# quarantinable. Well above any real store (the deepest value this store keeps
# is a flat string) and well below where either json half gives out.
MAX_JSON_DEPTH = 64

# token / bind_key end up single-quoted in the uci file; keep them to a set
# that cannot break out of the quoting (no quotes, whitespace or controls).
#
# Matched with fullmatch(), never match(): `$` in Python also matches just
# before a newline at the end of the string, so `re.match` accepted
# "TOKEN123\n" against this pattern — see _uci_safe().
_UCI_SAFE_RE = re.compile(r"^[A-Za-z0-9+/=:_.\-]{1,256}$")
# Every character that ends a line for python, not only the C0 block. A
# submitted value lands in dinfo.json, in a miio reply and in the log lines
# the readers of this store print, and \x85, \u2028 and \u2029 forge a line
# there just as well as \n does — a model of "rd08\x85refused production DID"
# is one submit away from a log that reads like a second event. The rest of C1
# goes with them; nothing legitimate in an identity value is in \x80-\x9f.
# Same set as luci/luci_shim.py _LOG_CTRL_RE and lan/miio_lan.py _CTRL_RE.
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

# Interrupted writes can leave .<name>.<rand> temp files behind; anything
# older than this is garbage from a dead writer and is removed.
_STALE_TMP_AGE = 3600.0

# Cross-process lock file (kept alongside the store files, never deleted:
# unlinking a lock file races with concurrent lockers). flock is advisory,
# per open-file-description, and released by the kernel on process death.
LOCK_FILE = "identity.lock"
DEFAULT_LOCK_TIMEOUT = 5.0
# Ceiling on a lock wait. Same number and the same purpose as
# mesh/backends/xiaomi_cab.py MAX_TIMEOUT: a wait longer than this is not a
# timeout, and every holder of this lock is inside a request — the LuCI shim's
# handler thread, mock_ot's helper path, either LAN daemon. See
# _safe_lock_timeout().
MAX_LOCK_TIMEOUT = 300.0
_LOCK_POLL = 0.01


def _safe_lock_timeout(value: object) -> float:
    """`value` as a lock wait in [0, MAX_LOCK_TIMEOUT], else the default.

    One number feeds two different waits: `self._lock.acquire(timeout=...)` for
    the threads sharing this instance, and the deadline
    _flock_with_deadline() polls against for the other processes. They disagree
    about what an odd value means, and the only failure _locked()'s docstring
    promises is TimeoutError. Measured, not assumed:

      * `float("nan")` is `ValueError: Invalid value NaN` and `float("inf")` is
        `OverflowError: timestamp out of range` — both out of the in-process
        acquire, neither a TimeoutError, and neither caught by anything holding
        this store. What the acquire raises is also the *only* thing that ends
        the call, because the deadline those two produce never expires: every
        comparison against NaN is false, so `remaining <= 0` never holds, and
        `min(_LOCK_POLL, nan)` returns _LOCK_POLL. With the flock held
        elsewhere, _flock_with_deadline() on such a deadline was still polling
        after four seconds and would have gone on doing it, in a thread holding
        a LuCI request or an OT handshake. So the ceiling was removed and an
        unrelated exception type was standing in for it.
      * `-1` is how threading spells "block forever", so the in-process wait
        became unbounded, while the deadline it produced was already in the
        past — an immediate `TimeoutError ... after -1.0s` if it ever got that
        far. The two halves of one wait pointed opposite ways. Below -1 it is
        `ValueError: timeout value must be positive`, and a non-number is a
        TypeError.
      * a large finite value needs no error to be the same problem: `1e9`
        raises nothing at either wait and is not a timeout by any reading. It
        is capped rather than refused, because a caller did choose it.

    NaN and infinity fall back to the default instead of the cap, for the
    reason mesh/backends/xiaomi_cab.py safe_timeout() gives about the same two
    values: they are not numbers a caller chose, so the documented default is a
    better answer than the ceiling. lib/mesh_view.py _clamp_timeout() is the
    third instance of this clamp; this is the one on the lock rather than on a
    socket.

    0 is kept rather than refused, unlike safe_timeout(): here it is coherent
    and useful — acquire(timeout=0) plus one LOCK_NB attempt is "tell me now
    whether the store is busy" — and it cannot mean "block forever" the way it
    does to settimeout(). A non-number falls back to the default rather than
    raising, because a store that cannot be constructed is an import-time
    failure in the four entrypoints that build one.
    """
    try:
        seconds = float(value)
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_LOCK_TIMEOUT
    if not math.isfinite(seconds) or seconds < 0.0:
        return DEFAULT_LOCK_TIMEOUT
    return min(seconds, MAX_LOCK_TIMEOUT)


def _encodable(val: str) -> bool:
    """True when `val` can be written to a store file as utf-8.

    A lone surrogate cannot: `json.loads('"\\ud800"')` is a one-character str
    holding U+D800, so a submitted body carrying that escape produced a value
    that passed every check here — it is not a control character, it is one
    character long, it is a str — and then raised UnicodeEncodeError inside
    write_private().

    That was not just a failed request. save_public() validates everything
    before taking the lock precisely so "a body that is going to be refused
    must not leave a half-updated store behind", and this refusal happened
    *during* the write cycle instead: dinfo.json had already been written with
    the new did and `has_key: true` when the secrets.json write raised, so the
    store was left claiming a key that was never stored and the uci file was
    never rewritten. A value the store cannot persist has to be refused in the
    same place as a control character, before any of that.

    _dump_json() covers the other direction — a surrogate that is already on
    disk in a hand-edited file, which no submit-path check can catch.
    """
    try:
        val.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _uci_safe(val: str) -> bool:
    """True when `val` can be the whole of a single-quoted uci option value.

    `_UCI_SAFE_RE.match(val)` was not that test. Python's `$` matches at the
    end of the string *or just before a newline that ends it*, so a token of
    "TOKEN123\\n" matched a pattern whose whole purpose is to keep a value on
    one line, and _write_uci() emitted

        \toption token 'TOKEN123
        '

    — an unterminated quote. uci does not parse that file at all, so the
    failure is not "the token is wrong": the whole miio_ot package is gone,
    including `option bound`, and the router reads as unbound. That is the
    exact break-out of the quoting this charset exists to prevent.

    _write_uci() calls this on values it reads back off disk, and that is the
    case where it matters. The submit path strips its input and refuses control
    characters before anything is stored, so a value shaped like this reaches
    the writer from a hand-edited secrets.json, a file restored from a backup,
    or an `echo >>` — the "even if a bad value reached secrets.json" the
    writer's comment already claimed to cover. fullmatch() is what covers it.
    """
    return bool(isinstance(val, str) and _UCI_SAFE_RE.fullmatch(val))


def _hub_get(dotted: str, default: str = "") -> str:
    try:
        from hubconf import get
    except ImportError:
        return default
    try:
        value = get(dotted, default)
    except Exception:
        return default
    # A hub.yaml that is missing, empty or non-scalar at this key must fall
    # back to the built-in production identity, never to "no identity to
    # refuse": an unset value here would disable refuse_if_production.
    return str(value) if isinstance(value, (str, int)) and str(value).strip() else default


def production_did() -> str:
    return _hub_get("production.did", "100000001")


def production_host() -> str:
    return _hub_get("production.host", "192.168.1.202")


def production_mac() -> str:
    return _hub_get("production.lan_mac", "02:00:00:00:02:02")


def production_hostname() -> str:
    return _hub_get("production.mdns_host", "XiaoQiang")


def _gate_allows_production() -> bool:
    """hub.yaml lan_plane.allow_production_identity replaces the old invariant.

    Anything that goes wrong reading the gate closes it: the caller must never
    be able to turn a broken hub.yaml into permission to write 202's identity.
    """
    try:
        import lanplane

        return bool(lanplane.open_gate("allow_production_identity"))
    except Exception:
        return False


def _norm_did(did: str) -> str:
    """Canonical form for DID comparison: exactly what response_dinfo emits.

    response_dinfo() sends numeric DIDs as int(str(did)), so the refusal check
    has to accept every spelling int() does, not the narrower str.isdigit()
    set. int() also takes a leading "+", PEP 515 underscores and non-ASCII
    decimal digits, so "+100000001" and "100_000_001" both reach miio as
    exactly the production DID 100000001 and must normalize to it here.
    Deliberately identical to the emitter: anything int() rejects (and would
    therefore leave as an opaque string) is compared as a string.
    """
    did = str(did or "").strip()
    if not did or len(did) > MAX_PUBLIC:
        return did
    try:
        return str(int(did))
    except ValueError:
        # str.isdigit() is true for superscripts and other digits int()
        # refuses; those are not numeric DIDs, so compare them literally.
        return did


def _octet(part: str, base_hint: bool = True) -> int | None:
    """One inet_aton-style numeric field, or None if it is not one.

    Parsed by hand rather than with int(part, 0): int() would also accept "+",
    "_" and non-ASCII digits, which no resolver does.
    """
    if not part or not part.isascii():
        return None
    digits, base = part, 10
    if base_hint and len(part) > 2 and part[:2] == "0x":
        digits, base = part[2:], 16
    elif base_hint and len(part) > 1 and part[0] == "0":
        digits, base = part[1:], 8
    allowed = "0123456789abcdef"[:base]
    if not digits or any(c not in allowed for c in digits):
        return None
    return int(digits, base)


def _dotted_quad(host: str) -> str:
    """Canonical a.b.c.d for any inet_aton spelling of an IPv4 address, else "".

    inet_aton (what a C resolver and most of the stack actually use) accepts
    hex and octal fields and lets a short form pack the remaining bytes into
    the last one, so "0xc0.0xa8.0x1.0xca", "0300.0250.01.0312", "192.168.458"
    and "3232235978" all name 192.168.1.202.

    The three-field spelling is 458 and not 462: 458 is 0x01ca, and 462 is
    0x01ce, which is 192.168.1.206 — this repo's *other* host. The examples
    here are what a reader checks the fold against, so an off-by-four in one
    of them reads as a hole in a guard that has none;
    lib/test_identity_store.py keeps them honest and has 462 in its
    near-misses.
    """
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return ""
    values = []
    for part in parts:
        value = _octet(part)
        if value is None:
            return ""
        values.append(value)
    *head, tail = values
    if any(v > 0xFF for v in head):
        return ""
    if tail >= 1 << (8 * (4 - len(head))):
        return ""
    packed = tail
    for i, value in enumerate(head):
        packed |= value << (8 * (3 - i))
    return ".".join(str((packed >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def _embedded_ipv4(addr: ipaddress.IPv6Address) -> str:
    """The IPv4 address an IPv6 literal *is*, or "".

    Two of the IPv6 forms do not name a second host — they name the same v4
    host through a v6-shaped literal, and the stack dials the v4 address:

      * IPv4-mapped, `::ffff:192.168.1.202` (RFC 4291 §2.5.5.2). This is not
        an exotic spelling: it is how a dual-stack AF_INET6 listener reports
        a v4 peer, so it is what an operator copies out of `ss`, a log line
        or the shim's own access log — and lib/test_luci_shim.py already
        keeps `::ffff:127.0.0.1` in its list of loopback spellings for
        exactly that reason. `source_host` on the identity panel and
        `XH_HOST` for ingest are both hand-typed fields, and this one was
        the spelling of 192.168.1.202 that walked past refuse_if_production:
        `str()` on the parsed address gives `::ffff:c0a8:1ca`, which equals
        no spelling of the production host, so the production identity was
        accepted and written.
      * IPv4-compatible, `::192.168.1.202` (RFC 4291 §2.5.5.1). Deprecated
        as a transition mechanism, still parsed, and still the v4 host to
        anything that resolves it.

    Only these two. 6to4 (`2002:c0a8:1ca::`) and Teredo embed a v4 address
    without being it — they route to a relay — so folding them would refuse
    a host that is not the production gateway.

    A zero first octet is what separates the compatible form from `::` and
    `::1`, neither of which is 0.0.0.0/8 in any useful sense: `::1` is
    loopback, and reading it as 0.0.0.1 would be a second wrong answer
    rather than a fold.
    """
    mapped = addr.ipv4_mapped
    if mapped is not None:
        return str(mapped)
    packed = addr.packed
    if packed[:12] == b"\x00" * 12 and packed[12] != 0:
        return str(ipaddress.IPv4Address(packed[12:]))
    return ""


# The characters IDNA reads as a label separator besides "." itself
# (RFC 3490 §3.1, UTS #46 §4.1). See _resolver_fold().
_IDNA_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})


def _resolver_fold(host: str) -> str:
    """`host` as the resolver will read it, before it is parsed as an address.

    Two things happen to this string on its way to getaddrinfo that the
    comparison below did not account for, and each of them was a spelling of
    the production host that `refuse_production` accepted and wrote down.

    NUL truncation. The value reaches the resolver as a C string, so
    everything from the first NUL on is not there: getaddrinfo resolves
    "192.168.1.202\\x00anything" to 192.168.1.202. Cutting at the first NUL is
    the same rule, and it keeps the prefix rather than refusing outright
    because that prefix is what would actually be dialled —
    "10.0.0.1\\x00192.168.1.202" resolves to 10.0.0.1 and is not the production
    host.

    Unicode folding. getaddrinfo runs the name through IDNA first, and IDNA's
    mapping step (UTS #46) is NFKC-based, so the fullwidth digits U+FF10..U+FF19
    become 0-9 and U+3002/U+FF0E become "." — `getaddrinfo` really does resolve
    "\uff11\uff19\uff12.\uff11\uff16\uff18.\uff11.\uff12\uff10\uff12" to
    192.168.1.202. Neither ipaddress.ip_address nor inet_aton accepts those
    characters, so the address parsers below never saw an address at all, the
    value compared equal to no spelling of the production host, and
    save_public() stored a production identity this store is configured to
    refuse. The control-character check in _check_public_value() happens to
    stop the NUL form on that one path; nothing stopped this one, and
    is_production_host() is public — lib.sh xh_refuse_production is a separate
    caller with no such check in front of it.

    NFKC does not cover the label separators on its own, and they are the other
    half of the same spelling: IDNA treats U+3002 IDEOGRAPHIC FULL STOP,
    U+FF0E FULLWIDTH FULL STOP and U+FF61 HALFWIDTH IDEOGRAPHIC FULL STOP as
    dots (RFC 3490 §3.1, UTS #46 §4.1), so "192\u3002168\u30021\u3002202" resolves to the
    production host as surely as the dotted form. NFKC maps U+FF0E to "." and
    U+FF61 to U+3002 but leaves U+3002 alone, so the ideographic spelling was
    still getting through after the folding above — mapping the whole set here
    is what closes it.

    This is the class of bug lib/device_list.py _tcp_port() already documents
    from the other direction: "`\\d` in a python str pattern is the whole Nd
    category, not 0-9 ... which is why every other port reader in this repo
    pairs isdigit() with isascii()". The host comparison is the same question
    about the same characters.

    NFKC and this mapping are both identity on ASCII, so no host that is
    already refused or already allowed changes. They can only fold more
    spellings onto the production host — and only the ones the resolver folds
    the same way, which is the point.
    """
    text = str(host or "")
    nul = text.find("\x00")
    if nul >= 0:
        text = text[:nul]
    try:
        text = unicodedata.normalize("NFKC", text)
    except (TypeError, ValueError):
        # A lone surrogate is not a host any resolver will accept; leave it as
        # it came rather than losing the comparison entirely.
        pass
    return text.translate(_IDNA_DOTS)


def _norm_host(host: str) -> str:
    """Canonical form for host comparison.

    Folded the way the resolver folds it (see _resolver_fold); then lowercase;
    brackets and any :port suffix removed; then trailing root dots
    (order matters — "192.168.1.202.:80" keeps its dot if the port goes last);
    then IPv4 in any inet_aton spelling and IPv6 are reduced to one canonical
    text form so no numeric alias of the production host slips through. An
    IPv6 literal that is really an IPv4 address folds onto the dotted quad —
    see _embedded_ipv4 — so the two spellings of one host compare equal.
    """
    host = _resolver_fold(host).strip().lower()
    if host.startswith("[") and "]" in host:  # [::1]:port
        host = host[1:host.index("]")]
    elif host.count(":") == 1:  # host:port (not bare IPv6)
        host = host.split(":", 1)[0]
    host = host.rstrip(".")
    if not host or len(host) > MAX_PUBLIC:
        return host
    quad = _dotted_quad(host)
    if quad:
        return quad
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return host
    if isinstance(addr, ipaddress.IPv6Address):
        return _embedded_ipv4(addr) or str(addr)
    return str(addr)


def is_production_did(did) -> bool:
    """True when `did` is the production DID in any spelling int() accepts.

    Public because the guard is not only reachable through this class:
    scripts/activate-identity.sh promotes identity/incoming with `cp`, so
    its shell-side check (lib.sh xh_refuse_production) is the only thing
    standing between a hand-edited incoming dinfo.json and a
    identity/current that answers as 202. A plain string compare there let
    "+100000001", "0100000001" and "100_000_001" through, all of which
    response_dinfo() puts on the wire as exactly 100000001.
    """
    did = _norm_did(_text(did) if not isinstance(did, str) else did)
    return bool(did) and did == _norm_did(production_did())


def is_production_host(host) -> bool:
    """True when `host` is the production host in any inet_aton spelling.

    Same reason as is_production_did: "192.168.001.202",
    "0xc0.0xa8.0x1.0xca", "3232235978", "192.168.1.202." and
    "::ffff:192.168.1.202" all resolve to the production gateway.
    """
    host = _norm_host(_text(host) if not isinstance(host, str) else host)
    return bool(host) and host == _norm_host(production_host())


def _norm_mac(mac: str) -> str:
    """Canonical `xx:xx:xx:xx:xx:xx` for production MAC comparison.

    `mac` is a PUBLIC identity field: luci /api/save writes it, activate
    promotes it with `cp`, and response_dinfo() emits it. 202's LAN MAC
    (hub.yaml production.lan_mac, 02:00:00:00:02:02) with a spare DID is
    still 202's identity on the wire — WHC topo_info uplink, App CAP match.
    Colons, dashes, dots, no separators, case, and NFKC-folded fullwidth hex
    all name the same six octets. A value that is not 12 hex digits after
    that fold is not a MAC and is not production.
    """
    text = str(mac or "").strip()
    if not text or len(text) > MAX_PUBLIC:
        return ""
    try:
        text = unicodedata.normalize("NFKC", text)
    except (TypeError, ValueError):
        return ""
    compact = "".join(ch for ch in text.lower() if ch in "0123456789abcdef")
    if len(compact) != 12:
        return ""
    return ":".join(compact[i : i + 2] for i in range(0, 12, 2))


def is_production_mac(mac) -> bool:
    """True when `mac` is production.lan_mac in any 6-octet spelling."""
    mac = _norm_mac(_text(mac) if not isinstance(mac, str) else mac)
    return bool(mac) and mac == _norm_mac(production_mac())


def _norm_hostname(name: str) -> str:
    """Casefold NFKC form of a display/router name for production compare.

    init_info displayName for a mesh RE is identity displayName, else
    routername. XiaoQiang is production.mdns_host — 202's mDNS hostname.
    Writing it here makes the App show the live CAP's name on this box.
    """
    text = str(name or "").strip()
    if not text or len(text) > MAX_PUBLIC:
        return ""
    try:
        text = unicodedata.normalize("NFKC", text)
    except (TypeError, ValueError):
        return ""
    return text.casefold()


def is_production_hostname(name) -> bool:
    """True when `name` is production.mdns_host (XiaoQiang) in any case."""
    name = _norm_hostname(_text(name) if not isinstance(name, str) else name)
    return bool(name) and name == _norm_hostname(production_hostname())


def empty_dinfo() -> dict:
    return {
        "did": "",
        "model": "xiaomi.router.rd08",
        "vendor": "xiaomi",
        "mac": "",
        "has_key": False,
        "bound": False,
        "source_host": "",
    }


def read_json(path: Path) -> dict:
    """Parse a JSON object, or {} for anything unusable.

    Always utf-8 (write_private writes utf-8; read_text() would otherwise use
    the process locale) and size-capped, so an oversized file cannot be pulled
    into memory just because it sits where a config file is expected.

    RecursionError for the same reason _load_store_json() catches it: it is what
    json.loads raises for a document nested past the interpreter's limit, and
    the size cap does not bound nesting. "Anything unusable" has to include it,
    or the one thing this function promises never to do is what it does.

    The is_file() is inside the try, and that is the whole of the second fix
    here. Path.is_file() only swallows ENOENT, ENOTDIR, EBADF and ELOOP; every
    other stat error comes back out of it, and the two that matter are ordinary:

      * EACCES, when a directory on the way to the file cannot be searched.
        identity/current is not this repo's directory at runtime —
        docker-compose mounts it off the host — so its mode belongs to whoever
        provisioned it, and a store directory this uid cannot search is what a
        `--user` that does not match the host owner looks like;
      * ENAMETOOLONG, for a path out of $IDENTITY_DIR, which is hand-edited.

    Neither is a file this reader can use, so both are {} — but the check sat
    ahead of the try, so both were a PermissionError/OSError raised *through* a
    function whose docstring is "or {} for anything unusable". luci/luci_shim.py
    profile() is the reachable caller, on `api/xqsystem/init_info`: that route
    needs no stok and the App polls it, so an identity/current with the wrong
    mode answered every poll by dropping the connection with no reply, and the
    traceback went to handle_error() rather than through the bounded access log.
    That is exactly the failure profile() already documents for the *write* half
    of the same directory ("A read-only or full identity/current used to raise
    from here, out of init_info, topo_graph and misystem/status"); the read half
    had the same hole one line earlier. With this, an unreadable profile reads
    as absent, profile() mints one, and the refused write takes the path that
    was built for it.

    ValueError and UnicodeError alongside OSError, because a NUL byte and a
    lone surrogate in the path are the two non-OSError spellings of the same
    "there is no such file" — the set lib/mesh_role.py load(),
    lib/device_list.py _read_json_file() and lib/mesh_view.py _stat_key() all
    catch around this same call. This was the one reader of the family that
    could raise on a path.
    """
    path = Path(path)
    try:
        if not path.is_file():
            return {}
        with open(path, "rb") as fh:
            raw = fh.read(MAX_STORE_BYTES + 1)
    except (OSError, ValueError, UnicodeError):
        return {}
    if len(raw) > MAX_STORE_BYTES:
        return {}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeError, RecursionError):
        return {}
    if not isinstance(data, dict) or _json_too_deep(data):
        return {}
    return data


# _load_store_json result for "the file is there but is not store data", as
# distinct from None ("not there"). Only the first is worth quarantining.
_CORRUPT = object()


def _load_store_json(path: Path):
    """Read one of the store's own files: dict, None (absent), or _CORRUPT.

    O_NOFOLLOW is the point: dinfo.json/secrets.json are fixed leaf names, so
    a symlink dropped in place of one is an attempt to make the store read —
    and then rename, when it quarantines — a file outside its root. Such a
    file is reported corrupt and never followed.     O_NONBLOCK goes with it: it
    is a no-op for a regular file, but without it opening a fifo left in the
    store would block the reader until someone wrote to it (O_NOFOLLOW does
    not help — the fifo is not a symlink). Non-regular files and oversized
    files are corrupt for the same reason.

    RecursionError is in the decode clause because json.loads raises it, not a
    JSONDecodeError, for a document nested past the interpreter's limit — and
    `[` a hundred thousand times is 200 KB, so MAX_STORE_BYTES above is nowhere
    near it. Without it that error was not "this file is corrupt": it came out
    of dinfo(), secrets(), response_dinfo(), res_ot_config(), save_public() and
    set_bound() alike, so every read *and* every write of the store failed. The
    part that made it permanent is that it skipped _CORRUPT, and _CORRUPT is
    what _read_for_update() quarantines on — the mechanism that exists so a
    hand-edited or restored dinfo.json is moved aside and the store recovers
    by itself. A file that could not be parsed and could not be quarantined
    stayed exactly where it was, failing the next cycle the same way.

    lib/device_list.py load(), lib/mesh_role.py load() and lib/mesh_view.py
    _index_inventory() all already read this error as an unusable file; this
    store was the one reader in the repo that did not.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        # ELOOP: the leaf is a symlink. ENXIO: a fifo with no writer. Anything
        # else (absent, no permission) is not something we should rename aside.
        return _CORRUPT if exc.errno in (errno.ELOOP, errno.ENXIO) else None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return _CORRUPT
        raw = b""
        while len(raw) <= MAX_STORE_BYTES:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            raw += chunk
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(raw) > MAX_STORE_BYTES:
        return _CORRUPT
    try:
        data = json.loads(raw.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeError, RecursionError):
        return _CORRUPT
    if not isinstance(data, dict) or _json_too_deep(data):
        return _CORRUPT
    return data


def _json_too_deep(data: object, max_depth: int = MAX_JSON_DEPTH) -> bool:
    """True when `data` nests more than `max_depth` containers deep.

    Containers, not leaves: a container is what json.dumps has to recurse
    into, and counting leaves instead made `[[[...]]]` and `{"a":{...}}` of
    the same nesting answer differently, because only one of the two has a
    scalar at the bottom.

    Iterative, with its own explicit stack, so the check cannot be the thing
    that raises RecursionError on the document it was called to refuse. Never
    raises: only dict/list/tuple are walked, and every other value is a leaf
    whatever its type.
    """
    stack: list[tuple[object, int]] = [(data, 0)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, dict):
            nxt = cur.values()
        elif isinstance(cur, (list, tuple)):
            nxt = cur
        else:
            continue
        if depth >= max_depth:
            return True
        deeper = depth + 1
        for value in nxt:
            stack.append((value, deeper))
    return False


def _read_store(path: Path) -> dict:
    """Plain read of a store file: never rewrites or renames anything."""
    data = _load_store_json(path)
    return data if isinstance(data, dict) else {}


def _sweep_stale_tmp(parent: Path, name: str, max_age: float = _STALE_TMP_AGE) -> None:
    """Remove leftover mkstemp files from writers that died mid-write."""
    prefix = f".{name}."
    now = time.time()
    try:
        entries = list(parent.iterdir())
    except OSError:
        return
    for entry in entries:
        if not entry.name.startswith(prefix):
            continue
        try:
            if entry.is_file() and now - entry.stat().st_mtime > max_age:
                entry.unlink()
        except OSError:
            pass


def _fsync_dir(path: Path) -> None:
    """Persist a rename so the new name cannot survive without its data."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def write_private(path: Path, text: str) -> None:
    """Atomic, durable write with 0600 from creation (no world-readable window).

    os.replace makes the swap atomic, but without the fsync the rename can
    reach disk before the bytes do: a crash then leaves a zero-length
    dinfo.json/secrets.json, which the next read cycle quarantines as corrupt
    and the stored token is gone. fsync the data first, then the directory
    entry.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    _sweep_stale_tmp(path.parent, path.name)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    _fsync_dir(path.parent)


def _dump_json(data: dict) -> str:
    """`data` as a JSON document that is always encodable as utf-8.

    utf-8 has no encoding for a lone surrogate, and JSON has: the escape
    `"\\ud800"` in a hand-edited dinfo.json is read back by json.loads as a
    one-character str holding U+D800, and re-dumping it with
    ensure_ascii=False put that character straight into the text handed to
    write_private() — where `open(..., encoding="utf-8")` raised
    UnicodeEncodeError. set_bound() then could not mark a router bound at all,
    because it rewrites the dinfo it just read.

    ensure_ascii=True is the fallback rather than a replace-errors handler
    because this file has to survive a round trip: it escapes the surrogate as
    `\\ud800`, which is pure ASCII, and json.loads reads it back as exactly the
    character it came from. A `surrogatepass` write would have put invalid
    utf-8 in the file and _load_store_json's strict decode would then have
    quarantined the store as corrupt, losing the stored token. Only the
    fallback path escapes non-ASCII, so an ordinary store keeps its readable
    Chinese values.
    """
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(data, indent=2, ensure_ascii=True) + "\n"
    return text


def write_json(path: Path, data: dict) -> None:
    write_private(path, _dump_json(data))


def _quarantine_corrupt(path: Path) -> None:
    """Move an unparseable file aside instead of silently overwriting it.

    The quarantined copy may hold whatever secrets.json held, so it is forced
    back to 0600 (a hand-dropped file can arrive world-readable).
    """
    corrupt = path.with_name(path.name + ".corrupt")
    try:
        os.replace(path, corrupt)
    except OSError:
        return
    try:
        if not corrupt.is_symlink():
            os.chmod(corrupt, 0o600)
    except OSError:
        pass


def _read_for_update(path: Path) -> dict:
    """_read_store, but quarantine corrupt files before we rewrite them."""
    data = _load_store_json(path)
    if data is _CORRUPT:
        _quarantine_corrupt(path)
        return {}
    return data if isinstance(data, dict) else {}


def _text(value) -> str:
    """A stored value as text, or "" for anything that is not a scalar.

    dinfo.json/secrets.json can be hand-edited or restored from a backup, so
    every value read back is arbitrary JSON. Without this a list or dict on
    disk would flow straight into a miio reply or a uci line.
    """
    if isinstance(value, str):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return ""


# Same alphabet luci/luci_shim.py _TRUE uses for the identity panel checkbox.
_BOUND_TRUE = frozenset({"1", "true", "yes", "on"})


def _as_bound(value) -> bool:
    """JSON/form `bound` as a real bool.

    `bool("false")` is True in Python, and that is what save_public used to
    write: a body of `{"bound": "false"}` (or a form `bound=false`) stored
    bound=true and emitted `option bound '1'`. The luci panel's /api/save
    and /identity writers coerce through _flag first; POST miio_ot did not,
    and any in-process caller of save_public skipped that too. dinfo() and
    _write_uci used to bool() the value already on disk, so a leftover
    `"bound": "false"` still emitted `option bound '1'` on the next token
    rewrite. Only the spellings the panel checkbox already means as true
    count, on the way in and on the way out.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return value == 1
    return _text(value).strip().lower() in _BOUND_TRUE


def _uid_from_partner_id(raw) -> int | None:
    """Account uid as a JSON int, or None.

    miio_client 4.5.8 logs `uid not int` unless res_ot_config carries a
    number. partner_id is the same uid already sent as a string on
    `_internal.info`. Non-digit values stay off the wire.
    """
    text = _text(raw).strip()
    if not text or not text.isascii() or not text.isdigit():
        return None
    if len(text) > 32:
        return None
    return int(text)


def normalize_root(root) -> Path:
    """Pin a store root, or raise for one this store will not open.

    The root comes from $IDENTITY_DIR, so it is the one attacker-reachable
    path in the store. A ".." component is a traversal attempt, not a
    legitimate config value, and is refused outright rather than collapsed
    (collapsing would silently accept the escape). A NUL byte is refused
    because os.open would raise deep inside a write cycle instead. The
    result is absolute so a later os.chdir cannot move the store, and
    os.path.normpath keeps "a//b/./c" from producing three spellings of
    one root.
    """
    try:
        text = os.fspath(root)
    except TypeError:
        raise ValueError("identity store root must be a path") from None
    if isinstance(text, bytes):
        text = text.decode("utf-8", "surrogateescape")
    if not text or not text.strip():
        raise ValueError("identity store root must not be empty")
    if "\x00" in text:
        raise ValueError("identity store root must not contain NUL")
    resolved = Path(os.path.normpath(os.path.abspath(text)))
    # normpath already collapsed "a/../b"; a ".." left over escaped the
    # root it was written against, and ".." in the original is a traversal
    # attempt either way.
    if os.pardir in Path(text).parts or os.pardir in resolved.parts:
        raise ValueError("identity store root must not contain '..'")
    return resolved


def usable_root(root) -> Path | None:
    """normalize_root(root), or None for a root this store refuses to open.

    The refusal above is right and stays. What was wrong is where it landed:
    luci/luci_shim.py, lan/miio_lan.py, lan/mdns_advertise.py and
    ot/mock_ot.py all build an IdentityStore in their *module body* out of
    $IDENTITY_DIR, so a refused value was never a message anybody could read.
    It was a ValueError traceback out of an import, before any of the module's
    own code ran — under compose, a container crash-looping on it, which is
    the one outcome none of the other guards can do anything about. And the
    reachable spelling is ordinary: `IDENTITY_DIR=/work/identity/../current`,
    or a relative `../identity/current` from a wrapper that cd'd first.

    So the entrypoints ask here and fall back to their own in-repo default —
    the same directory a blank value already falls back to, and the same
    direction luci_shim's _port() and _bind_host() refuse towards for the two
    other halves of the same configuration. In-process callers that want the
    refusal as an error keep constructing the store directly.
    """
    try:
        return normalize_root(root)
    except (TypeError, ValueError):
        return None


class IdentityStore:
    # Fixed leaf names: nothing derived from request data ever becomes a path,
    # so every write stays inside self.root.
    FILES = ("dinfo.json", "secrets.json", "uci-miio_ot")

    def __init__(self, root: Path, lock_timeout: float = DEFAULT_LOCK_TIMEOUT):
        self.root = normalize_root(root)
        self.dinfo_path = self._child("dinfo.json")
        self.secrets_path = self._child("secrets.json")
        self.uci_path = self._child("uci-miio_ot")
        self.lock_path = self.root / LOCK_FILE
        self.lock_timeout = _safe_lock_timeout(lock_timeout)
        # Two-level serialization of read-modify-write cycles across
        # dinfo/secrets/uci:
        #  - threading.RLock for threads sharing this instance (also makes
        #    the flock bookkeeping below thread-safe and re-entrant);
        #  - fcntl.flock on lock_path for other processes holding their own
        #    IdentityStore on the same root (shim vs mock_ot vs lan).
        # Individual file writes are already atomic; the locks keep the
        # three files mutually consistent within one write cycle.
        self._lock = threading.RLock()
        self._flock_fd = -1
        self._flock_depth = 0
        self._flock_shared = False

    def _child(self, name: str) -> Path:
        if name not in self.FILES or os.sep in name or "/" in name:
            raise ValueError(f"identity store file {name!r} not allowed")
        child = self.root / name
        # Belt and braces: FILES is a fixed allowlist, so this can only fail
        # if someone adds a name with a separator to it.
        if child.parent != self.root:
            raise ValueError(f"identity store file {name!r} not allowed")
        return child

    def _open_lock_file(self, *, shared: bool = False) -> int:
        """Open the flock file. Raises rather than return a bad fd.

        O_NOFOLLOW for the same reason _load_store_json() carries it, and with
        more at stake. identity.lock is a fixed leaf name under a root an
        attacker may be able to write to, and this open was the one place in
        the store that followed a symlink there. Two things came of that:

          * os.fchmod() below then applied 0600 to the *target*. Any file this
            uid owns could be made owner-only by dropping a symlink to it in
            the store — a quiet denial of service against whatever else reads
            it, and not obviously the store's doing afterwards.
          * flock() then ran on the target's inode. A process whose store root
            holds the symlink and one whose root holds the real file lock two
            different inodes, so they do not exclude each other at all: the
            shim, mock_ot and the lan daemons would interleave read-modify-write
            cycles over dinfo/secrets/uci while both believed they held the
            lock. That is the failure the flock exists to prevent, arrived at
            by making the lock look like it was working.

        O_NONBLOCK pairs with it exactly as it does for the data files: it is a
        no-op on a regular file, and it stops a fifo left at this path from
        parking the opener. S_ISREG then refuses the fifo (and a device, and a
        socket) outright, because flock on one of those is not the mutual
        exclusion the caller was promised.

        shared=True opens an existing lock O_RDONLY and never O_CREAT, so a
        read-only root (EROFS) can still take LOCK_SH. Exclusive writers
        create with O_RDWR|O_CREAT. A missing lock on a shared read raises
        FileNotFoundError (ENOENT); the caller must not turn that into a
        create.

        Failure propagates. Every exclusive caller is a read-modify-write
        cycle that is only safe under the lock, so "the lock file is not
        what it should be" has to stop the cycle, not be swallowed the way
        the fchmod below is.
        """
        flags = os.O_NOFOLLOW | os.O_NONBLOCK
        if shared:
            fd = os.open(self.lock_path, flags | os.O_RDONLY)
        else:
            self.root.mkdir(parents=True, exist_ok=True)
            # O_CREAT without O_EXCL: the file is meant to persist between cycles.
            # A symlink sitting at the path fails here with ELOOP rather than
            # being followed, which is the whole point.
            fd = os.open(
                self.lock_path,
                flags | os.O_RDWR | os.O_CREAT,
                0o600,
            )
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError(
                    "identity store lock file is not a regular file:"
                    f" {LOCK_FILE}"
                )
            if not shared:
                try:
                    os.fchmod(fd, 0o600)  # pre-existing file / permissive umask
                except OSError:
                    # Not fatal: a lock file we cannot re-chmod still locks. The
                    # mode only matters because the path is inside a store that
                    # is otherwise 0600 throughout.
                    pass
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _flock_with_deadline(self, fd: int, deadline: float, op: int = fcntl.LOCK_EX) -> None:
        while True:
            try:
                fcntl.flock(fd, op | fcntl.LOCK_NB)
                return
            except (BlockingIOError, InterruptedError, PermissionError):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    # Message names only the lock file: never a stored value.
                    raise TimeoutError(
                        f"identity store lock timeout after {self.lock_timeout:.1f}s"
                        f" waiting on {self.lock_path.name} (held by another process)"
                    ) from None
                time.sleep(min(_LOCK_POLL, remaining))

    @contextmanager
    def _locked(self, timeout: float | None = None, shared: bool = False):
        """Hold the in-process lock plus the cross-process flock.

        shared=False takes the exclusive write lock; shared=True takes
        fcntl LOCK_SH so concurrent readers in other processes do not block
        each other while still excluding a mid-cycle writer. Re-entrant
        within a thread: a shared request nested inside a held exclusive
        lock reuses it (the write lock already covers the read), but a
        shared holder can never upgrade to exclusive. Both modes share the
        same timeout; on expiry a TimeoutError is raised whose message
        never contains a stored value.
        """
        # Clamped here too, not only in __init__: this argument is a second way
        # into the same deadline, and `float(timeout)` let a NaN straight into
        # it. See _safe_lock_timeout().
        timeout = (self.lock_timeout if timeout is None
                   else _safe_lock_timeout(timeout))
        deadline = time.monotonic() + timeout
        if not self._lock.acquire(timeout=timeout):
            raise TimeoutError(
                f"identity store lock timeout after {timeout:.1f}s"
                " waiting on in-process writers"
            )
        try:
            if self._flock_depth == 0:
                fd = None
                try:
                    fd = self._open_lock_file(shared=shared)
                except OSError as exc:
                    # Shared readers must not O_CREAT. A missing lock (including
                    # on a read-only root) is ENOENT, not EROFS-from-create.
                    if not (shared and exc.errno == errno.ENOENT):
                        raise
                if fd is not None:
                    try:
                        self._flock_with_deadline(
                            fd, deadline, fcntl.LOCK_SH if shared else fcntl.LOCK_EX
                        )
                    except BaseException:
                        os.close(fd)
                        raise
                    self._flock_fd = fd
                else:
                    self._flock_fd = -1
                self._flock_shared = shared
            elif self._flock_shared and not shared:
                # A reader must never silently proceed as a writer.
                raise RuntimeError(
                    "identity store lock: cannot upgrade shared read lock"
                    " to exclusive"
                )
            self._flock_depth += 1
            try:
                yield
            finally:
                self._flock_depth -= 1
                if self._flock_depth == 0:
                    fd, self._flock_fd = self._flock_fd, -1
                    self._flock_shared = False
                    if fd >= 0:
                        try:
                            fcntl.flock(fd, fcntl.LOCK_UN)
                        finally:
                            os.close(fd)
        finally:
            self._lock.release()

    def dinfo(self) -> dict:
        # Shared lock only around the file reads: dinfo.json and secrets.json
        # come from the same write cycle (no transient cross-file split).
        with self._locked(shared=True):
            stored = _read_store(self.dinfo_path)
            sec = _read_store(self.secrets_path)
        info = empty_dinfo()
        # Public fields are re-typed on the way out, not trusted as stored:
        # a hand-edited {"did": ["100000001"]} must not reach a caller as a
        # list it will str() into junk later.
        for key in PUBLIC:
            if key in stored:
                info[key] = _text(stored[key])[:MAX_PUBLIC]
        info["has_key"] = bool(stored.get("has_key") or _text(sec.get("miot_key")))
        info["has_token"] = bool(_text(sec.get("token")))
        info["bound"] = _as_bound(stored.get("bound"))
        return info

    def secrets(self) -> dict:
        with self._locked(shared=True):
            sec = _read_store(self.secrets_path)
        # Same re-typing as dinfo(): callers put these straight into replies,
        # so every value that survives is a bounded string.
        out = {}
        for key, value in sec.items():
            text = _text(value)[:MAX_SECRET]
            if isinstance(key, str) and text:
                out[key] = text
        return out

    def refuse_if_production(
        self,
        did: str = "",
        source_host: str = "",
        allow: bool = False,
        mac: str = "",
        display_name: str = "",
        routername: str = "",
        partner_id: str = "",
    ) -> None:
        if allow or _gate_allows_production():
            return
        if is_production_did(did) or is_production_did(partner_id):
            raise ValueError(f"refusing production DID {production_did()}")
        if is_production_host(source_host):
            raise ValueError(f"refusing production host {production_host()}")
        if is_production_mac(mac):
            raise ValueError(f"refusing production MAC {production_mac()}")
        if is_production_hostname(display_name) or is_production_hostname(routername):
            raise ValueError(
                f"refusing production hostname {production_hostname()}"
            )

    @staticmethod
    def _incoming(key: str, value) -> str:
        """A submitted value as text, or a refusal naming only the field.

        str() on a list would store "['100000001']" — a value that survives
        the production check as a string and then means something else again
        downstream. Non-scalars are refused instead of stringified.
        """
        if value is None:
            return ""
        if isinstance(value, str):
            return value.strip()
        if isinstance(value, int) and not isinstance(value, bool):
            return str(value)
        raise ValueError(f"invalid {key}: expected a string")

    @staticmethod
    def _check_public_value(key: str, val: str) -> str:
        if _CTRL_RE.search(val):
            raise ValueError(f"invalid {key}: control characters not allowed")
        if not _encodable(val):
            raise ValueError(f"invalid {key}: not encodable as utf-8")
        if len(val) > MAX_PUBLIC:
            raise ValueError(f"invalid {key}: too long")
        return val

    @staticmethod
    def _check_secret_value(key: str, val: str) -> str:
        # Never echo the value itself: it may be a key or token.
        if _CTRL_RE.search(val):
            raise ValueError(f"invalid {key}: control characters not allowed")
        if not _encodable(val):
            raise ValueError(f"invalid {key}: not encodable as utf-8")
        if len(val) > MAX_SECRET:
            raise ValueError(f"invalid {key}: too long")
        if key in ("token", "bind_key") and not _uci_safe(val):
            raise ValueError(f"invalid {key}: unsupported characters")
        return val

    def save_public(self, body: dict, allow_production: bool = False) -> dict:
        if not isinstance(body, dict):
            raise ValueError("identity body must be an object")
        # Validate everything before taking the lock and before touching a
        # file: a body that is going to be refused must not leave a
        # half-updated store (or a quarantined dinfo.json) behind.
        public = {
            key: self._check_public_value(key, self._incoming(key, body.get(key)))
            for key in PUBLIC
            if key in body
        }
        partner_id = (
            self._incoming("partner_id", body.get("partner_id"))
            if "partner_id" in body
            else ""
        )
        self.refuse_if_production(
            public.get("did", ""),
            public.get("source_host", ""),
            allow_production,
            mac=public.get("mac", ""),
            display_name=public.get("displayName", ""),
            routername=public.get("routername", ""),
            partner_id=partner_id,
        )
        secret = {}
        for key in SECRET_KEYS:
            val = self._incoming(key, body.get(key))
            if val:
                secret[key] = self._check_secret_value(key, val)
        with self._locked():
            info = _read_for_update(self.dinfo_path)
            info.update(public)
            info["vendor"] = _text(info.get("vendor")) or "xiaomi"
            info["model"] = _text(info.get("model")) or "xiaomi.router.rd08"
            if "bound" in body:
                info["bound"] = _as_bound(body.get("bound"))
            sec = _read_for_update(self.secrets_path)
            sec.update(secret)
            info["has_key"] = bool(_text(sec.get("miot_key")))
            write_json(self.dinfo_path, info)
            if sec:
                write_json(self.secrets_path, sec)
            self._write_uci(info, sec)
            return self.dinfo()

    def accept_ntoken(self, ntoken: str, overwrite: bool = False) -> str:
        """Match helper request_ot_config (overwrite=False) / update_dtoken (True).

        Malformed tokens (quotes, whitespace, controls — anything that could
        break the single-quoted uci value) are ignored, keeping the current
        token, so a hostile peer cannot corrupt uci-miio_ot.
        """
        token = _text(ntoken).strip()
        if token and not _uci_safe(token):
            token = ""
        with self._locked():
            sec = _read_for_update(self.secrets_path)
            current = _text(sec.get("token")).strip()
            if overwrite or not current:
                if token:
                    sec["token"] = token
                    write_json(self.secrets_path, sec)
                    # _read_for_update, not a plain read: the uci file is
                    # rewritten from this dinfo, so a corrupt dinfo.json has
                    # to be quarantined here too. Reading it silently as {}
                    # would clear "option bound" while dinfo.json on disk
                    # still claimed bound, leaving the two disagreeing.
                    self._write_uci(_read_for_update(self.dinfo_path), sec)
                    current = token
            return current

    def set_bound(self, bound: bool = True) -> None:
        with self._locked():
            info = _read_for_update(self.dinfo_path) or empty_dinfo()
            info["bound"] = bool(bound)
            write_json(self.dinfo_path, info)
            # Same reason as accept_ntoken: a corrupt secrets.json must not
            # quietly drop the token line from a uci file we are rewriting.
            self._write_uci(info, _read_for_update(self.secrets_path))

    def response_dinfo(self) -> dict:
        # One shared-lock snapshot across both reads: did and key always
        # belong to the same write cycle.
        with self._locked(shared=True):
            info = self.dinfo()
            sec = self.secrets()
        # dinfo()/secrets() already re-typed everything to bounded strings, so
        # nothing here can put a list or a dict on the wire.
        params: dict = {
            "vendor": info.get("vendor") or "xiaomi",
            "model": info.get("model") or "xiaomi.router.rd08",
            "sc_type": [1],
        }
        did = _text(info.get("did"))
        if did:
            try:
                params["did"] = int(did)
            except ValueError:
                params["did"] = did
        mac = _text(info.get("mac"))
        if mac:
            params["mac"] = mac
        key = _text(sec.get("miot_key"))
        if key:
            params["key"] = key
        return {"method": "_internal.response_dinfo", "params": params}

    def res_ot_config(self, ntoken: str = "") -> dict:
        # accept_ntoken may write; hold one exclusive cycle so the returned
        # token, uid and country come from the same snapshot.
        with self._locked():
            token = self.accept_ntoken(ntoken, overwrite=False)
            sec = self.secrets()
        params: dict = {}
        if token:
            params["token"] = token
        uid = _uid_from_partner_id(sec.get("partner_id"))
        if uid is not None:
            params["uid"] = uid
        country = _text(sec.get("country")).strip()
        if country:
            params["country"] = country
        elif uid is not None:
            # This account is CN; do not invent a country when there is no uid.
            params["country"] = "cn"
        return {"method": "_internal.res_ot_config", "params": params}

    def token_updated(self, ntoken: str) -> dict:
        token = self.accept_ntoken(ntoken, overwrite=True)
        return {"method": "_internal.token_updated", "params": token}

    def _write_uci(self, info: dict, sec: dict) -> None:
        bound = "1" if _as_bound(info.get("bound")) else "0"
        lines = [
            "package miio_ot",
            "",
            "config ot 'ot'",
            "\toption ver '2'",
            f"\toption bound '{bound}'",
            "\toption unbind '0'",
        ]
        # Defense in depth: even if a bad value reached secrets.json, never
        # emit a line that escapes the single-quoted uci value. _uci_safe(),
        # not _UCI_SAFE_RE.match() — see _uci_safe() for the trailing newline
        # that walked through this check and broke the file it protects.
        for key in ("token", "bind_key"):
            val = _text(sec.get(key))
            if val and _uci_safe(val):
                lines.append(f"\toption {key} '{val}'")
        write_private(self.uci_path, "\n".join(lines) + "\n")
