#!/usr/bin/env python3
"""miio LAN responder (UDP 54321) — discovery + App local handshake.

This is the piece the Mijia App broadcasts to when it looks for a device.
Gated by hub.yaml lan_plane.{enabled,miio_udp_54321}: while either is false the
socket stays on 127.0.0.1 and the LAN sees nothing. The gate decision is made
once, in bind_target(), which returns loopback unless the master gate *and* the
feature gate are open and the configured address is a bindable IPv4 — so no
path here reaches the LAN while lan_plane.enabled is false.

XH_OFFLINE=1 / XH_MIIO_LAN_OFFLINE=1 pin the socket to loopback the same way a
closed gate does. Like the other offline switches in this repo it is a floor: it
can silence the responder, never arm it.

Every input this unit reads — MIIO_LAN_PORT, lan_plane.miio_bind,
identity/current — is hand-editable and lands in a socket call, so each is
validated where it is read instead of trusted: a port that is not 1..65535 falls
back to 54321 (bind() answers junk with OverflowError, which is not an OSError
and not catchable at the call site), a bind address that is not canonical
degrades to loopback, and an unreadable identity store degrades to no did/token
instead of killing the responder thread. The identity directory is mounted
read-only in this unit, and the store takes an flock inside it, so a read can
fail long after startup.

The identity read is cached against the store files' stat() — see `identity()`.
Caching both dinfo and secrets together avoids redundant cross-process flocks per
UDP hello and keeps the replied did and token coherent across concurrent writes.

Every line the receive loop writes is triggered by an unauthenticated
datagram, so those lines go through `packet_log` (rate limited, with a count
of what it suppressed) and any value taken from the packet goes through
`_safe()` first. Startup, shutdown and configuration messages keep plain
log(): they are ours, and losing one to a LAN flood would be worse.

Frame (python-miio wire format):
  magic 0x2131 | len u16 | unknown u32 | did u32 | stamp u32 | checksum 16B
  hello  = 21 31 00 20 + ff * 28
  reply  = 21 31 00 20 + 00000000 + did + stamp + token(16B)
Encrypted payloads use AES-128-CBC with key=md5(token), iv=md5(key+token).
"""
from __future__ import annotations

import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import socket
import struct
import sys
import threading
import time
from pathlib import Path

def _env_dir(name: str) -> str:
    """One path-valued environment variable, or "" when it names nothing.

    `.get(name, default)` does not fall back for a set-but-blank value, and
    Path("") is Path("."), so `XIAOMIHUB_ROOT=` made ROOT/lib a relative
    "lib" and left the fallback behind XIAOMIHUB_LIB pointing at nothing —
    the one thing that chain exists to prevent. Where the import did survive,
    CURRENT moved to the cwd and this responder answered hellos out of
    whatever identity store happened to be there. See luci/luci_shim.py
    _env_dir() for the rest.
    """
    return (os.environ.get(name) or "").strip()


def emit(write, stream=None):
    """Stand-in for loglimit.emit(), replaced by the real one below.

    Same reason as lan/mdns_advertise.py: log() is what the sys.path block
    underneath reports a bad XIAOMIHUB_LIB with, and loglimit is on the path
    that block is still assembling. Same signature and same absorption, so
    the startup failure this version exists to carry is not lost to a second
    one; see the note there for what it does not need to do yet.
    """
    if stream is not None and not hasattr(stream, "write"):
        return False
    try:
        write()
    except (OSError, ValueError):
        return False
    return True


def log(msg: str) -> None:
    # Route through emit() so closed stderr pipes or interpreter-finalisation
    # daemon-thread flushes do not abort the worker or fail _supervise().
    # See loglimit.emit().
    def _write() -> None:
        sys.stderr.write(f"[miio-lan] {msg}\n")
        sys.stderr.flush()

    emit(_write, sys.stderr)


ROOT = Path(_env_dir("XIAOMIHUB_ROOT") or Path(__file__).resolve().parents[1])
# XIAOMIHUB_LIB wins when set, keeping ROOT/lib behind it as a fallback against
# stale or misspelled env values.
for _lib in (ROOT / "lib", _env_dir("XIAOMIHUB_LIB")):
    if _lib and str(_lib) not in sys.path:
        sys.path.insert(0, str(_lib))
import lanplane  # noqa: E402
from identity_store import (  # noqa: E402
    IdentityStore,
    is_production_did,
    is_production_host,
    usable_root,
)
# F811 as well as E402: this rebinds the emit() passthrough defined above, and
# the docstring there is why the module carries one at all.
from loglimit import RateLimitedLog, emit, flush_all, write_line  # noqa: E402,F811
from miio_frame import FF16, HEADER, MAGIC, is_hello  # noqa: E402
from miio_info import (  # noqa: E402
    advertise_ip,
    firmware_ver,
    info_config,
    info_result,
    message_id,
    production_gateway,
)
_ORIG_INFO_FNS = (firmware_ver, advertise_ip, production_gateway)

GATE = "miio_udp_54321"
LOOPBACK = "127.0.0.1"
# The one address in 0.0.0.0/8 that names something: bind() reads it as every
# interface. hub.yaml documents it as the opt-in for lan_plane.miio_bind.
WILDCARD = "0.0.0.0"
DEFAULT_PORT = 54321
BIND_STATE_UNBOUND = "54321 not bound"
BIND_STATE_BOUND = "bound"
BIND_STATE_LOOPBACK = "loopback"
BIND_RETRY_S = 2.0
BIND_STATE_ENV = "XH_MIIO_LAN_BIND_STATE"


def _identity_root(default: Path) -> Path:
    """$IDENTITY_DIR, or `default` when the store refuses to open it.

    Same guard, same reason and same fallback as luci/luci_shim.py
    _identity_root(): IdentityStore raises for a root it will not take, this
    module builds one in its body, and lan/run.py imports both LAN workers in
    one try — so `IDENTITY_DIR=/work/identity/../current` took the whole LAN
    plane down on a ValueError rather than degrading one unit. A responder that
    cannot start answers no hello at all, which is not the safe direction it
    looks like: `xh lan status` reports the unit as down, not as misconfigured.
    """
    raw = _env_dir("IDENTITY_DIR")
    if not raw:
        return default
    root = usable_root(raw)
    if root is not None:
        return root
    shown = ascii(raw[:64]) + ("..." if len(raw) > 64 else "")
    log(f"IDENTITY_DIR is not a usable identity store root: {shown}; using {default}")
    return default


CURRENT = _identity_root(ROOT / "identity" / "current")
STORE = IdentityStore(CURRENT)

# Env switches that pin this responder to loopback. Shared spelling with
# lib/device_list.py, lib/miio_discover.py and lan/mdns_advertise.py
# (XH_OFFLINE) plus a module-scoped one for callers that only want the miio
# responder off the LAN.
OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MIIO_LAN_OFFLINE")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})

START = time.monotonic()

# Probe top-level package lazily so unencrypted/offline runs skip loading cryptography (~10 MB RSS).
HAVE_AES = importlib.util.find_spec("cryptography") is not None
_AES_BACKEND = None


def _load_aes_backend():
    global _AES_BACKEND, HAVE_AES
    if _AES_BACKEND is None:
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

            _AES_BACKEND = (Cipher, algorithms, modes)
            HAVE_AES = True
        except ImportError:  # pragma: no cover - depends on the image
            HAVE_AES = False
            raise
    return _AES_BACKEND


# Bound on a value from a packet before it reaches a log line. A method name
# is a few dozen characters; anything longer is not one.
_MAX_LOG_FIELD = 64
# Every character that ends a line for python — and for most of what reads
# these logs — not only the C0 block. \x85, \u2028 and \u2029 forge a line
# just as well as \n does, and a method name out of a decrypted frame is the
# peer's to spell. The rest of C1 goes with them; nothing legitimate here is
# in \x80-\x9f. Same set as luci/luci_shim.py _LOG_CTRL_RE.
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _safe(value, limit: int = _MAX_LOG_FIELD) -> str:
    """Bounded, single-line rendering of untrusted request data.

    Same shape as ot/mock_ot.py's _safe. The method name in an encrypted
    frame is attacker-chosen once the token is known, and it went to stderr
    verbatim: a newline in it forged a whole log line, and a megabyte of it
    was a megabyte of log.
    """
    if isinstance(value, str):
        text = value
    elif isinstance(value, int) and not isinstance(value, bool):
        text = str(value)
    else:
        return type(value).__name__
    text = _CTRL_RE.sub(".", text)
    if len(text) > limit:
        text = text[:limit] + "..."
    return text or "?"


# Used only for lines a remote packet can trigger — a hello needs no token,
# so one line per datagram let a peer spraying 54321 decide how big this
# container's log got. Startup, shutdown and configuration messages keep the
# plain log(): they are ours, and losing one to a flood would be worse.
packet_log = RateLimitedLog(log)

# The production-identity refusal is ours, not a peer's, but it is decided per
# packet and stays true until dinfo.json is fixed, so a flood would still print
# it once per datagram. Its own budget: a LAN flood cannot starve it the way it
# would if it shared packet_log's, and it cannot fill the disk either.
_production_log = RateLimitedLog(log, burst=3)


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_FLAGS


def offline_mode() -> bool:
    """True when this responder must not leave loopback, whatever hub.yaml says."""
    return any(_env_flag(name) for name in OFFLINE_ENV_VARS)


def env_port(value=None, default: int = DEFAULT_PORT) -> int:
    """UDP port from MIIO_LAN_PORT, or `default` when it is not a u16.

    Neither failure mode is catchable where the socket is opened: int() raises
    ValueError at import for "abc", and bind() raises OverflowError — not an
    OSError — for 0 or 99999. A junk value must leave the responder on its
    documented port, not take the whole LAN unit down.
    """
    raw = os.environ.get("MIIO_LAN_PORT") if value is None else value
    text = raw.strip() if isinstance(raw, str) else ""
    if not text:
        return default
    # str.isdigit() is also true for non-ASCII digits that int() parses.
    numeric = text.isascii() and text.isdigit() and 1 <= len(text) <= 5
    if not numeric or not 1 <= int(text) <= 65535:
        log(f"MIIO_LAN_PORT {text!r} is not a port in 1..65535; using {default}")
        return default
    return int(text)


PORT = env_port()

# Shutdown plumbing for run.py: close() flips _CLOSED and releases the live
# socket registered by main(). _CLOSED also covers the window before the bind,
# so a stop signal that arrives while this worker is still starting is not lost.
_CLOSED = threading.Event()
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_SOCK: socket.socket | None = None
_BIND_STATE = ""
_BIND_STATE_LOCK = threading.Lock()
_bind_fail_log = RateLimitedLog(log, burst=1, window=30.0)


def _register(sock: socket.socket | None) -> None:
    global _ACTIVE_SOCK
    with _ACTIVE_LOCK:
        _ACTIVE_SOCK = sock


def _take() -> socket.socket | None:
    """Hand out the registered socket exactly once (close() is idempotent)."""
    global _ACTIVE_SOCK
    with _ACTIVE_LOCK:
        sock, _ACTIVE_SOCK = _ACTIVE_SOCK, None
    return sock


def _poke(host: str, port: int) -> None:
    """Send one empty datagram so a recvfrom() blocked on the (just closed but
    still kernel-referenced) socket returns instead of waiting for LAN traffic."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(b"", (host, port))
    except OSError:
        pass


def bind_state() -> str:
    """What `xh lan status` / the supervisor can read about UDP 54321.

    Updates immediately on bind failures rather than sleeping silently in
    `_CLOSED.wait(1.0)`. Empty means this process has not attempted a bind yet.
    """
    with _BIND_STATE_LOCK:
        return _BIND_STATE


def _bind_state_path() -> Path:
    raw = _env_dir(BIND_STATE_ENV)
    if raw:
        return Path(raw)
    return ROOT / "data" / "local" / "miio-lan.bind"


_BIND_STATE_WRITTEN: tuple[Path, str] | None = None


def _set_bind_state(value: str) -> None:
    global _BIND_STATE, _BIND_STATE_WRITTEN
    path = _bind_state_path()
    with _BIND_STATE_LOCK:
        _BIND_STATE = value
        if _BIND_STATE_WRITTEN == (path, value) and path.exists():
            return
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(value + "\n", encoding="ascii")
        os.replace(tmp, path)
        with _BIND_STATE_LOCK:
            _BIND_STATE_WRITTEN = (path, value)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass


def close() -> None:
    """Shut down the responder from another thread (run.py stop path)."""
    _CLOSED.set()
    sock = _take()
    if sock is None:
        return
    try:
        host, port = sock.getsockname()[:2]
    except OSError:
        host, port = "", 0
    try:
        sock.close()
    except OSError:
        pass
    if port:
        _poke(LOOPBACK if host in ("", WILDCARD) else host, port)


def _bindable(value) -> str:
    """Canonical IPv4 `value` denotes and this process may bind, or "".

    0.0.0.0 stays allowed — hub.yaml documents it as the wildcard for
    lan_plane.miio_bind — but the octal-ambiguous shape ipaddress rejects
    ("192.168.001.206", which inet_aton() reads as a different host) and
    everything from 224.0.0.0 up (multicast, reserved, broadcast) does not name
    an interface on this box.

    The rest of 0.0.0.0/8 is refused with them, and 0.0.0.0 itself is the only
    exception rather than the whole block being one. `0.0.0.0` is the wildcard;
    `0.0.0.1` is "this network", which no interface holds, so bind() answers it
    with EADDRNOTAVAIL exactly the way it answers 224.0.0.1 — and it is a
    plausible typo for the wildcard rather than an exotic value.

    Refusing it here is what makes it loopback. Accepted, it reached
    bind_target() as a LAN address with no reason attached, so main() logged
    "LAN mode on 0.0.0.1:54321" plus the gate's risk note, then raised
    SystemExit(1) out of the failed bind — and SystemExit in a worker thread
    just ends the thread, so lan/run.py lost the responder silently while
    `xh lan status` still showed the gate armed. A value this reader refuses
    degrades to loopback and says which value was refused, which is the
    outcome garbage already got and the one this band was missing.

    lan/mdns_advertise.py advertisable(), lib/miio_info.py _advertisable() and
    lib/miio_discover.py already spell this as `first == 0 or first >= 224`;
    they have no wildcard to make room for, and this reader is the one that
    read the exception wider than the value it was written for.
    """
    if not isinstance(value, str):
        return ""
    try:
        addr = ipaddress.IPv4Address(value.strip())
    except ValueError:  # AddressValueError is a subclass
        return ""
    if addr.packed[0] >= 224:
        return ""
    if addr.packed[0] == 0 and str(addr) != WILDCARD:
        return ""
    text = str(addr)
    # 192.168.1.202 is the live CAP. Binding 54321 there contests 主.
    if is_production_host(text):
        return ""
    return text


def bind_target() -> tuple[str, str]:
    """(address to bind, why it is loopback-only). The reason is "" on the LAN.

    The gates are re-checked here rather than inferred from lanplane.bind_addr()
    alone, so the "never off loopback while a gate is closed" invariant is one
    readable branch in the unit that owns the socket.
    """
    if not lanplane.open_gate(GATE):
        return LOOPBACK, lanplane.why_closed(GATE) or "lan_plane gate closed"
    if offline_mode():
        pinned = "/".join(name for name in OFFLINE_ENV_VARS if _env_flag(name))
        return LOOPBACK, f"{pinned} is set"
    want = lanplane.bind_addr(GATE)
    addr = _bindable(want)
    if not addr:
        return LOOPBACK, f"lan_plane.miio_bind {want!r} is not a bindable IPv4 address"
    return addr, ""


def _read_dinfo() -> dict:
    """identity/current dinfo, or {} — an unreadable store is not fatal here.

    identity/current is mounted read-only in this unit and the store takes an
    flock inside it, so a read can fail with EROFS or time out at any point.
    Answering a hello without a did beats killing the responder thread (and,
    with restart: unless-stopped, looping the container).
    """
    try:
        info = STORE.dinfo()
    except Exception as exc:  # noqa: BLE001 - any store error must not stop the responder
        packet_log(f"identity read failed ({exc}); answering without did/model")
        return {}
    return info if isinstance(info, dict) else {}


def _read_secrets() -> dict:
    """identity/current secrets, or {}. Same degradation as _read_dinfo().

    The store's own errors name only the lock file, never a stored value, so
    logging one cannot leak the token.
    """
    try:
        sec = STORE.secrets()
    except Exception as exc:  # noqa: BLE001 - see _read_dinfo
        packet_log(f"identity secrets read failed ({exc}); no token available")
        return {}
    return sec if isinstance(sec, dict) else {}


# Cached (dinfo, secrets) keyed on both store files' (mtime_ns, size), the
# same shape lib/hubconf.py and ot/mock_ot.py already use. Guarded by a lock
# because run.py serves from a worker thread while main() may still be
# logging startup state.
_ID_LOCK = threading.Lock()
_ID_KEY: tuple | None = None
_ID_VALUE: tuple[dict, dict] = ({}, {})


def _store_key() -> tuple | None:
    """stat() fingerprint of both store files, or None when unknowable.

    None means "do not cache": the store is a stand-in without file paths
    (tests), or stat() itself failed in a way we should not paper over. The
    caller then reads through, exactly as this module did before.
    """
    try:
        paths = (STORE.dinfo_path, STORE.secrets_path)
    except AttributeError:
        return None
    key = []
    for path in paths:
        try:
            st = os.stat(path)
        except OSError:
            key.append(None)  # absent is a state too, and a stable one
        else:
            key.append((st.st_mtime_ns, st.st_size, st.st_ino))
    return tuple(key)


def invalidate_identity() -> None:
    """Drop the cached identity. For writers inside this process, and tests."""
    global _ID_KEY
    with _ID_LOCK:
        _ID_KEY = None


# How many times identity() re-reads the store to get a dinfo and a secrets
# that describe one instant. Small and bounded because this runs on an
# unauthenticated packet path: a store being rewritten in a loop must cost the
# reply its token, not the responder its receive loop.
_ID_READ_ATTEMPTS = 3


def identity() -> tuple[dict, dict]:
    """(dinfo, secrets) for one reply, read at most once per store change.

    Both halves come from the same read, so a did and a token in one frame
    cannot straddle a concurrent write. The cache is keyed on the files rather
    than on a clock: a writer's os.replace() gives a new inode, so the next
    packet sees the new identity with no staleness window to reason about, and
    a flood of packets against an unchanged store costs two stat() calls
    instead of three flock cycles and six file reads.

    That coherence needs the *read* to be retried and not only the cache to be
    withheld. STORE.dinfo() and STORE.secrets() are two flock cycles over two
    files, so a write that lands between them is read half from each side of
    it — and the re-stat below could tell, but it only decided whether to keep
    the pair, never whether to hand it back. Measured: a rewrite between the
    two calls returned the did from before it with the token from after.

    A reply built from that pair is incoherent in the field the App checks:
    build() hashes the header (which carries the did) together with the token,
    so the checksum belongs to neither identity and the frame is rejected. It
    is also the one shape _withhold_production() cannot catch — it is handed a
    did that is not production and a token that is, so a hand-written
    production dinfo.json arriving over a live secrets.json could put 202's
    token in a hello answered under the previous did, which is precisely the
    leak that function exists to refuse ("a token without its did is not a
    smaller leak, it is the same one in a different field").

    So: read, re-stat, and read again while the fingerprint keeps moving. A
    store that will not settle in _ID_READ_ATTEMPTS tries costs the reply its
    token rather than the responder its loop — the secrets half is dropped,
    which lands on the path this module already has for a store with no token
    (hello_checksum returns FF16 and serve() drops an encrypted frame with "no
    token"). The did is still answered, because that half is a whole read.

    Copies are returned so callers get isolated dicts and cannot mutate the cache.

    What is cached is the identity as stored; _withhold_production() runs on
    the way out. The gate it consults lives in hub.yaml, not in the store, so
    caching its verdict would mean a gate flip took effect only after the next
    identity write.
    """
    global _ID_KEY, _ID_VALUE
    key = _store_key()
    if key is not None:
        with _ID_LOCK:
            if key == _ID_KEY:
                info, sec = _ID_VALUE
                return _withhold_production(dict(info), dict(sec))
    # None means the store has no file paths to fingerprint (a stand-in), so
    # there is nothing to compare and nothing to retry: one read, as before.
    if key is None:
        return _withhold_production(_read_dinfo(), _read_secrets())
    for attempt in range(_ID_READ_ATTEMPTS):
        info = _read_dinfo()
        sec = _read_secrets()
        after = _store_key()
        if after == key:
            with _ID_LOCK:
                _ID_KEY, _ID_VALUE = key, (dict(info), dict(sec))
            return _withhold_production(info, sec)
        # The fingerprint moved under the read, so this pair describes no one
        # instant. Retry against what the store says now.
        key = after
        if attempt == _ID_READ_ATTEMPTS - 1:
            packet_log(
                "identity changed under every read; answering with the did and "
                "no token rather than a did and a token from two instants"
            )
    return _withhold_production(info, {})


def _withhold_production(info: dict, sec: dict) -> tuple[dict, dict]:
    """Answer as unbound rather than as 202 while its gate is closed.

    identity_store refuses to *write* the production DID, and mdns_advertise
    already refuses to *publish* one that was planted by hand. This is the
    same guard on the louder surface: a dinfo.json dropped into
    identity/current by an editor or a stray script never went through the
    store, and every hello on the LAN was being answered with 202's did — and,
    for an unbound record, 202's token in the checksum. On the segment where
    the real CAP lives, that is two devices claiming one identity to the App.

    Blanking the did lands on the path this module already has for an
    unreadable store: _did_bytes() emits the 0xffffffff sentinel and the reply
    carries no token. The token goes with it because a token without its did
    is not a smaller leak, it is the same one in a different field.
    """
    did = info.get("did")
    if not did or not is_production_did(did):
        return info, sec
    if lanplane.open_gate("allow_production_identity"):
        return info, sec
    # Not packet_log: this is our configuration, not the peer's, and it must
    # not be lost in a flood. Rate-limited on its own clock instead, because
    # the condition holds for every packet until someone fixes dinfo.json.
    _production_log("identity/current holds the production did; answering as unbound "
                    "(lan_plane.allow_production_identity is closed)")
    info = dict(info)
    info["did"] = ""
    sec = {k: v for k, v in sec.items() if k not in ("token", "bind_key")}
    return info, sec


def _dinfo() -> dict:
    return identity()[0]


def _secrets() -> dict:
    return identity()[1]


def _did_bytes(info: dict) -> bytes:
    raw = str(info.get("did") or "").strip()
    try:
        return struct.pack(">I", int(raw) & 0xFFFFFFFF)
    except (TypeError, ValueError):
        return b"\xff\xff\xff\xff"


def _token_bytes(sec: dict) -> bytes:
    """32 hex digits, else 16 ASCII bytes (uci `miio_ot.ot.token`)."""
    tok = str(sec.get("token") or "").strip()
    if len(tok) == 32:
        try:
            return bytes.fromhex(tok)
        except ValueError:
            return b""
    if len(tok) == 16:
        try:
            return tok.encode("ascii")
        except UnicodeEncodeError:
            return b""
    return b""


def did_bytes() -> bytes:
    return _did_bytes(_dinfo())


def token_bytes() -> bytes:
    return _token_bytes(_secrets())


def hello_checksum(snapshot: tuple[dict, dict] | None = None) -> bytes:
    """Factory devices leak the token here; bound devices return ff*16."""
    info, sec = identity() if snapshot is None else snapshot
    tok = _token_bytes(sec)
    if tok and not info.get("bound"):
        return tok
    return FF16


def stamp() -> int:
    return int(time.monotonic() - START) & 0xFFFFFFFF


def build(
    unknown: int,
    payload: bytes = b"",
    checksum: bytes | None = None,
    snapshot: tuple[dict, dict] | None = None,
) -> bytes:
    """One miio frame. `snapshot` keeps the did and the token in step.

    Without it this re-reads the store for the did and again for the token,
    so a reply built while another process is writing identity could carry a
    did from before the write and a checksum from after it.
    """
    info, sec = identity() if snapshot is None else snapshot
    length = HEADER + len(payload)
    head = MAGIC + struct.pack(">HI", length, unknown)
    head += _did_bytes(info) + struct.pack(">I", stamp())
    if checksum is None:
        tok = _token_bytes(sec)
        if not tok:
            checksum = FF16
        else:
            checksum = hashlib.md5(head + tok + payload).digest()
    return head + checksum + payload


_CIPHER_LOCK = threading.Lock()
_CIPHER_CACHE: dict[bytes, object] = {}


def crypto(tok: bytes):
    tok_b = bytes(tok)
    with _CIPHER_LOCK:
        cached = _CIPHER_CACHE.get(tok_b)
        if cached is not None:
            return cached
    key = hashlib.md5(tok_b).digest()
    iv = hashlib.md5(key + tok_b).digest()
    Cipher, algorithms, modes = _load_aes_backend()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    with _CIPHER_LOCK:
        if len(_CIPHER_CACHE) >= 8:
            _CIPHER_CACHE.clear()
        _CIPHER_CACHE[tok_b] = cipher
    return cipher


def decrypt(tok: bytes, blob: bytes) -> bytes:
    if not blob or len(blob) % 16:
        raise ValueError("ciphertext is not a whole number of AES blocks")
    dec = crypto(tok).decryptor()
    raw = dec.update(blob) + dec.finalize()
    pad = raw[-1]
    # python-miio pads with PKCS#7; validate the whole trailer, not just its
    # last byte, so a corrupt/forged frame is rejected instead of silently
    # truncating the plaintext by an attacker-chosen amount.
    if not 1 <= pad <= 16 or raw[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad PKCS#7 padding")
    return raw[:-pad]


def encrypt(tok: bytes, raw: bytes) -> bytes:
    pad = 16 - (len(raw) % 16)
    enc = crypto(tok).encryptor()
    return enc.update(raw + bytes([pad]) * pad) + enc.finalize()


def _persist_config_router(req: dict) -> None:
    """Write bind_key and uid (as partner_id) into the identity store.

    No-op without a non-empty string bind_key. Never stores passwd/ssid
    or sets bound. Never logs the values. A store error is not fatal: the
    App still gets ["ok"] and cloud OT is what confirms the bind.
    """
    params = req.get("params") if isinstance(req, dict) else None
    if not isinstance(params, dict):
        return
    bind_key = params.get("bind_key")
    if not isinstance(bind_key, str) or not bind_key.strip():
        return
    body: dict = {"bind_key": bind_key}
    uid = params.get("uid")
    if isinstance(uid, str) or (isinstance(uid, int) and not isinstance(uid, bool)):
        body["partner_id"] = uid
    try:
        STORE.save_public(body)
    except Exception:  # noqa: BLE001 - must not drop the ok reply
        log("config_router persist failed")
        return
    invalidate_identity()


def handle_command(req: dict, snapshot: tuple[dict, dict] | None = None) -> dict:
    """Answer the few methods the App sends before/around binding.

    The id is normalized here rather than in the miIO.info branch alone.
    json.loads accepts `Infinity`, `-Infinity` and `NaN` as extensions, the
    reply below is encrypted straight from json.dumps, and the four branches
    that build their own `{"id": mid, ...}` echoed the token back out — so a
    request carrying one got a body that is not JSON at all and the App could
    read none of it, where a reply with the documented id would have been
    answered. info_result() has folded those values since it was given
    message_id(); this is the same read for the same field, one line earlier,
    so every reply this function returns has it.
    """
    method = str(req.get("method") or "")
    mid = message_id(req.get("id", 1))
    info = _dinfo() if snapshot is None else snapshot[0]
    if method == "miIO.info":
        # production_gateway(), not `get("production.host") or "192.168.1.202"`:
        # a key present with no value named no gateway, and this reply is where
        # that address reaches the App.
        if (firmware_ver, advertise_ip, production_gateway) == _ORIG_INFO_FNS:
            fw, adv_ip, gw = info_config()
        else:
            fw, adv_ip, gw = firmware_ver(), advertise_ip(), production_gateway()
        reply = info_result(info, fw, adv_ip, gw, mid)
        reply["result"]["life"] = stamp()
        return reply
    if method == "miIO.config_router":
        _persist_config_router(req)
        return {"id": mid, "result": ["ok"]}
    if method in ("miIO.ota", "set_properties"):
        return {"id": mid, "result": ["ok"]}
    if method == "get_properties":
        return {"id": mid, "result": []}
    packet_log(f"unhandled method {_safe(method)}")
    return {"id": mid, "result": ["ok"]}


def _send(sock: socket.socket, data: bytes, peer) -> None:
    """Best-effort reply. A single failed send (unreachable peer, EMSGSIZE, …)
    must not tear down the responder loop for every other client."""
    try:
        sock.sendto(data, peer)
    except OSError as exc:
        packet_log(f"send to {_safe(peer[0]) if peer else '?'} failed: {exc}")


_REAL_SOCKET_TYPE = socket.socket


def serve(sock: socket.socket) -> None:
    errors = 0
    rx_buf = bytearray(4096)
    rx_view = memoryview(rx_buf)
    use_recv_into = isinstance(sock, _REAL_SOCKET_TYPE)
    while not _CLOSED.is_set():
        try:
            if use_recv_into:
                nbytes, peer = sock.recvfrom_into(rx_buf)
                data = bytes(rx_view[:nbytes])
            else:
                data, peer = sock.recvfrom(4096)
            errors = 0
        except OSError as exc:
            if sock.fileno() < 0 or _CLOSED.is_set():
                log("socket closed; exiting")
                return
            errors += 1
            log(f"recv failed: {exc}")
            if errors >= 5:
                log("too many consecutive recv errors; exiting")
                raise SystemExit(1) from exc
            # Waited on the stop event rather than slept: a stop that lands
            # inside the backoff is otherwise dead time on the way out, with
            # the container's grace period already running.
            if _CLOSED.wait(0.2):
                return
            continue
        if len(data) < HEADER or not data.startswith(MAGIC):
            # Cheapest rejection first: junk from the LAN must not reach the
            # identity read at all, cached or not.
            continue
        if len(data) == HEADER:
            if not is_hello(data):
                continue
            snapshot = identity()
            _send(sock, build(0, checksum=hello_checksum(snapshot), snapshot=snapshot), peer)
            packet_log(f"hello from {_safe(peer[0])}")
            continue
        # One identity snapshot per packet: every field of the reply below
        # comes from the same read of the store.
        snapshot = identity()
        payload = data[HEADER:]
        if not payload:
            continue
        tok = _token_bytes(snapshot[1])
        if not (tok and HAVE_AES):
            packet_log(
                "encrypted frame dropped (%s)" % ("no token" if not tok else "no AES lib")
            )
            continue
        try:
            req = json.loads(decrypt(tok, payload).rstrip(b"\x00") or b"{}")
        except (ValueError, RecursionError) as exc:
            # The exception text can quote the offending bytes, so bound it.
            packet_log(f"decrypt/parse failed: {_safe(str(exc), 120)}")
            continue
        if not isinstance(req, dict):
            continue
        reply = json.dumps(handle_command(req, snapshot), separators=(",", ":")).encode()
        _send(sock, build(0, encrypt(tok, reply), snapshot=snapshot), peer)


_HELP_WORDS = ("-h", "--help", "help")

USAGE = """usage: miio_lan.py   (takes no arguments)
  miio LAN responder on udp/54321: hello/discovery plus the App's local
  handshake, answered from identity/current only.
  Gated by lan_plane.enabled + lan_plane.miio_udp_54321 in hub.yaml, and
  never edits that file. With a gate closed it binds 127.0.0.1 instead of
  the LAN address; see lan_plane.miio_bind.
  Normally started by lan/run.py under compose profile `lan`."""


def argless(argv, prog: str, usage: str):
    """None to go on running, or the exit status for an argv we will not run.

    This worker took no arguments and read none either, so every word on the
    command line was dropped and main() ran anyway — and what "ran anyway"
    means here is a socket: `python3 lan/miio_lan.py --help` bound udp/54321
    and served the miio responder until it was killed. That is the case
    scripts/xh's help comment refuses outright ("Help must never dispatch or
    leave the host"), and a typo behaved identically.

    lan/run.py and scripts/lan.sh are not the only ways in — this file is an
    operator-facing entry point too, which is the same reason
    lan/miio_probe.py re-checks a gate scripts/lan.sh has already checked.

    argv is None for the two callers that legitimately pass nothing: the
    thread target in lan/run.py and the tests. Only the `__main__` block hands
    over sys.argv, so a test runner's own flags are never read as ours.

    Repeated in lan/mdns_advertise.py rather than shared: these two are
    sibling workers that run.py imports independently, and coupling one's
    argument check to the other's importability would make a broken env var
    read by one module's body into a usage error from the other.
    """
    if argv is None:
        return None
    try:
        args = [str(word) for word in argv]
    except TypeError:
        args = []
    if not args:
        return None
    # write_line(), not a bare write: these are the last thing this process
    # does before returning a status it documents, and a sink that has gone
    # replaced that status with a traceback and a 1. See loglimit.write_line().
    if len(args) == 1 and args[0] in _HELP_WORDS:
        write_line(sys.stdout, usage + "\n")
        return 0
    write_line(
        sys.stderr,
        f"{prog}: unexpected argument {args[0]!r} (this takes none)\n{usage}\n"
    )
    return 2


def main(argv: list[str] | None = None) -> int:
    status = argless(argv, "miio_lan.py", USAGE)
    if status is not None:
        return status
    bind, why = bind_target()
    if why:
        log(f"loopback only: {why}")
    else:
        log(f"LAN mode on {bind}:{PORT} — {lanplane.risk(GATE)}")
    if _CLOSED.is_set():
        # close() landed while this worker was still starting; opening the
        # socket now would leave the port bound with nobody left to serve it.
        log("stop requested before bind; no socket opened")
        return 0
    try:
        retry_s = BIND_RETRY_S
        while not _CLOSED.is_set():
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            _register(sock)
            bound = False
            try:
                if _CLOSED.is_set():
                    log("stop requested during bind; releasing the socket")
                    return 0
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if bind != LOOPBACK:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                try:
                    sock.bind((bind, PORT))
                except (OSError, OverflowError) as exc:
                    _set_bind_state(BIND_STATE_UNBOUND)
                    _bind_fail_log(f"bind {bind}:{PORT} failed: {exc}; retrying")
                else:
                    bound = True
                    _set_bind_state(
                        BIND_STATE_LOOPBACK if bind == LOOPBACK else BIND_STATE_BOUND
                    )
                    log(f"udp {bind}:{PORT} ready (aes={'yes' if HAVE_AES else 'no'})")
                    serve(sock)
                    return 0
            finally:
                _register(None)
                sock.close()
            if not bound:
                if _CLOSED.wait(retry_s):
                    return 0
                retry_s = min(30.0, retry_s * 2.0) if retry_s >= 0.5 else BIND_RETRY_S
    except KeyboardInterrupt:
        log("interrupted; shutting down")
    finally:
        # Before the process leaves, and after the socket is down so the count
        # is final: this worker logs a line per received datagram through
        # packet_log, and the last window's suppressed count is the size of the
        # flood the log showed only the first BURST lines of.
        flush_all()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
