#!/usr/bin/env python3
"""Local stand-in for router-host miio_client on 127.0.0.1:54322/54323.

Mirrors 202's miio_client_helper_nomqtt.sh token path:
  request_ot_config → persist ntoken if empty → res_ot_config
  update_dtoken     → overwrite token → token_updated
  request_dinfo     → did / key / mac / model / sc_type

The ports come from MOCK_OT_PORTS, then hub.yaml local.ot_ports, then the
built-in 54322,54323 — the chain luci/luci_shim.py reads local.luci_port
through, so the key an operator edits is the port this process binds. A blank
MOCK_OT_PORTS is "unset", not "no ports"; see _ports_spec().

Loopback only. MOCK_OT_HOST may spell it 127.0.0.0/8, `localhost`, `::1` or
`[::1]` — anything else needs lan_plane.enabled in hub.yaml — and the
listener's address family follows the address it was handed; see
_bind_family().

Bounded on loopback too: each listener caps its live connections
(_MAX_CONNECTIONS) and drops a peer that connects without sending a whole
request line (_HANDSHAKE_TIMEOUT). One thread per accept with neither of those
is a peer opening sockets in a loop until the process runs out of threads.

Does not talk to Xiaomi cloud. Tokens are never logged: every
line goes through _redact(), which replaces any live store secret with a
placeholder, and request data is rendered with _safe() so a hostile method
name cannot inject newlines into the log.

Depends only on the standard library plus lib/identity_store and lib/loglimit;
in particular it never needs `cryptography`, so it still starts in a bare
sidecar image.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import signal
import socket
import socketserver
import stat
import sys
import threading
from pathlib import Path

LOOPBACK = "127.0.0.1"
# The spellings of "this box only" that MOCK_OT_HOST may use without the LAN
# gate. Two of them are IPv6, which is why _bind_family() exists.
_LOOPBACK_NAMES = ("localhost", "::1", "[::1]")
# Secret keys whose values must never survive into a log line. `country` is
# left out on purpose: it is not a secret and is too short to redact without
# mangling unrelated text.
_SECRET_KEYS = ("token", "miot_key", "bind_key", "partner_id")
_REDACTED = "<redacted>"
# Short values would match everywhere; a real token/key is far longer.
_MIN_SECRET_LEN = 6
# Every character that ends a line for python — and for most of what reads a
# container log — not only the C0 block. \x85, \u2028 and \u2029 forge a line
# just as well as \n does, and a method name out of a request is the peer's to
# spell: `rx <method>` is logged without repr() around it. The rest of C1 goes
# with them; nothing legitimate on this path is in \x80-\x9f. Same set as
# luci/luci_shim.py _LOG_CTRL_RE and lan/miio_lan.py _CTRL_RE.
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
# A request is a few hundred bytes. Without a cap a peer that never sends a
# newline (and never a complete JSON object) grows the read buffer until the
# process is killed. Complete objects are popped before this cap is applied,
# because live ot_service wraps JSON in a binary MQTT prefix with no newline.
_MAX_LINE = 64 * 1024
# device.crt / ca.crt are a few KB of PEM. Bigger than this is not a cert we
# should pull onto the wire, and it is not a reason to grow unbounded.
_MAX_CERT_BYTES = 64 * 1024
# The helper opens one long-lived connection per port and can sit idle on it
# for hours, so there is no idle timeout once it has sent a whole request
# line. Until then there is: a peer that connects and sends nothing this
# handler can read is not the helper, and without this it held a thread until
# the process died. "Sent a request" is a newline and not a byte — see
# LineHandler.handle() for the byte that used to be enough.
_HANDSHAKE_TIMEOUT = 30.0
# Ceiling on live connections per listener. ThreadingTCPServer starts one
# thread per accept and never counts them, so the same silent peer opening
# sockets in a loop used to be an unbounded thread (and 8 MiB stack) each.
# Two listeners times this is still far more than the one helper connection
# each that the real deployment makes.
_MAX_CONNECTIONS = 32
# 65535 is five characters. See _parse_ports() for why the count of digits is
# checked and not only the alphabet.
MAX_PORT_DIGITS = 5
# The ports this sidecar is documented on, and the last resort when nothing
# else names any. Kept as the spec string rather than a list so every source
# goes through _parse_ports() and is read by one grammar. Same two ports as
# hub.yaml local.ot_ports, which is where compose leaves the decision:
# MOCK_OT_PORTS is blank in docker-compose.yml so that key is what this binds.
DEFAULT_PORTS = "54322,54323"
# Named once so _ports_spec() and _resolve_ports() cannot drift apart on the
# spelling they compare.
HUB_PORTS_SOURCE = "hub.yaml local.ot_ports"

_secret_lock = threading.Lock()
_secret_key: bytes | None = None
_secret_values: tuple[str, ...] = ()


def _secret_file_bytes(path: Path) -> bytes | None:
    """secrets.json as bytes, or None for anything unreadable. Never raises.

    Same flags and the same chunked cap as identity_store._load_store_json(),
    because this reads the same file for the same reason it does: O_NOFOLLOW so
    a symlink dropped over the fixed leaf name cannot redirect the read,
    O_NONBLOCK so a FIFO left at that path cannot park a log line, and a hard
    byte cap rather than what stat said, because st_size is not the length of
    every file that can be opened.

    The catch has to be wider than OSError, and what makes it matter is that
    _redact() fails *closed*: a raise here is not a lost secrets.json, it is
    every subsequent log line replaced by [REDACTED] for the life of the
    process, because the path does not change between calls. So the failure
    mode of an unopenable path was a permanently blank log rather than an
    unredacted one — and scripts/status.sh reads these lines back with
    `docker logs`. A NUL byte in the path is a ValueError out of os.open() and
    a lone surrogate is a UnicodeEncodeError, neither of them an OSError;
    returning None for both is what lets _store_secrets() answer "no secrets
    to redact" and keep logging. lib/identity_store.py, lib/mesh_view.py
    _stat_key() and lib/device_list.py _load_inventory() carry the same three
    for the same call.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except (OSError, ValueError, UnicodeError, TypeError):
        return None
    raw = b""
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        while len(raw) <= MAX_STORE_BYTES:
            chunk = os.read(fd, min(65536, MAX_STORE_BYTES + 1 - len(raw)))
            if not chunk:
                break
            raw += chunk
    except OSError:
        return None
    finally:
        os.close(fd)
    return None if len(raw) > MAX_STORE_BYTES else raw


def _store_secrets() -> tuple[str, ...]:
    """Live secret values, longest first, cached against the file's content.

    Longest first so a secret that contains another one is replaced before its
    substring. Returns () before STORE exists (module import order) and on any
    failure: redaction is best effort, but see _redact for the fail-safe.

    The cache key is a digest of the bytes the values were read from and not
    `(path, st_mtime_ns, st_size)`, which could not tell that secrets.json had
    been rewritten — and this is the file whose rewrites are exactly the case
    that matters. A filesystem timestamp is only as granular as the kernel's
    coarse clock (lib/mesh_view.py measured four distinct st_mtime_ns values
    across 200 successive rewrites of one file on this container filesystem),
    and a token rotation is a same-length rewrite: `_internal.update_dtoken`
    replaces a 32-character token with another one, so the document that lands
    via os.replace has the size the old one had. Neither field of the key moved,
    so this function went on reporting the *previous* token for the life of the
    process: the old value was replaced in log lines and the live one was
    printed in the clear — out of `bad json ...`, which quotes the first 80
    bytes of a request line, and an `_internal.update_dtoken` line carries the
    ntoken. "Tokens are never logged" is this module's first claim, and
    scripts/status.sh reads these lines back with `docker logs`.

    So the file is read on every call, which is the only way to know whether it
    still says what the cached values came from. It is a few hundred bytes and
    the lines that reach here are rate limited (peer_log), so it is two
    syscalls and a digest against the json.loads it protects.

    Deliberately an unlocked read rather than STORE.secrets(): writes land via
    os.replace, so a reader sees one whole file either way, and logging must
    never wait on (or time out against) another thread's write cycle.
    """
    global _secret_key, _secret_values
    store = globals().get("STORE")
    if store is None:
        return ()
    raw = _secret_file_bytes(store.secrets_path)
    if raw is None:
        with _secret_lock:
            _secret_key, _secret_values = None, ()
        return ()
    key = hashlib.blake2b(raw, digest_size=16).digest()
    with _secret_lock:
        if key == _secret_key:
            return _secret_values
    try:
        sec = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError, RecursionError):
        sec = {}
    if not isinstance(sec, dict):
        sec = {}
    found = set()
    for name in _SECRET_KEYS:
        val = sec.get(name)
        if isinstance(val, str) and len(val.strip()) >= _MIN_SECRET_LEN:
            found.add(val.strip())
    values = tuple(sorted(found, key=len, reverse=True))
    with _secret_lock:
        _secret_key, _secret_values = key, values
    return values


def _redact(text: str) -> str:
    """Blank out live store secrets. Never raises, and fails closed."""
    try:
        for val in _store_secrets():
            if val in text:
                text = text.replace(val, _REDACTED)
        return text
    except Exception:
        # Losing one log line beats printing an unscrubbed one.
        return _REDACTED


def _safe(value, limit: int = 64) -> str:
    """Bounded single-line rendering of untrusted request data."""
    if isinstance(value, str):
        text = value
    elif isinstance(value, int) and not isinstance(value, bool):
        text = str(value)
    else:
        text = type(value).__name__
    text = _CTRL_RE.sub(".", text)
    if len(text) > limit:
        text = text[:limit] + "..."
    return text or "?"


def log(msg: str) -> None:
    """One log line on stdout, encodable whatever the locale is.

    stdout and not stderr because scripts/status.sh reads these with
    `docker logs ... 2>/dev/null`, which drops the container's stderr
    stream — this is the one module in the repo that logs to stdout, and
    that is why.

    Not print(): sys.stdout takes its codec from the locale and encodes
    strictly, so under LC_ALL=C anything non-ascii in a line raised
    UnicodeEncodeError. That is peer-reachable — _safe() bounds and
    de-controls a request's method name but does not fold it to ascii, so
    a peer choosing a non-ascii method took the handler down with a
    traceback (socketserver logs the whole thing, which is more log than
    the line we refused to print). backslashreplace rather than replace:
    a log line is for reading back, and \\uXXXX says what arrived.

    Through loglimit.emit(), for both of the things this write can do to a
    process whose stdout it does not own. It serialises the write and lets
    main() latch it shut before the interpreter finalises: every caller below
    is a daemon thread, and a daemon thread inside this write when finalisation
    runs is a SIGABRT rather than an exit status. And it absorbs a write that
    cannot happen -- a closed or detached stdout must not be what ends a
    connection -- while silencing the stream, which is the part this module
    used to be missing: the guard was inline here, so emit() never learned the
    sink was gone, nothing took it out of the interpreter's final flush, and a
    clean run behind a closed stdout still came out as exit 120.
    See loglimit.emit().
    """
    line = f"[ot_host] {_redact(str(msg))}\n"

    stream = sys.stdout

    def _write() -> None:
        buffer = getattr(stream, "buffer", None)
        if buffer is None:  # a StringIO stand-in; not locale-bound either
            stream.write(line)
            stream.flush()
        else:
            stream.flush()
            buffer.write(line.encode("utf-8", "backslashreplace"))
            buffer.flush()

    # `stream` is captured above rather than read inside _write, so the sink
    # emit() silences on a failure is the one the write was aimed at.
    emit(_write, stream)


def _parse_ports(spec: str, source: str = "MOCK_OT_PORTS") -> list[int]:
    """A port spec → unique valid TCP ports, order kept, garbage logged.

    `source` names where the spec came from, because since _ports_spec() the
    spec is as likely to be hub.yaml local.ot_ports as the environment, and a
    line blaming MOCK_OT_PORTS for a typo in hub.yaml sends the operator to
    the wrong file.
    """
    ports: list[int] = []
    for token in str(spec or "").split(","):
        token = token.strip()
        if not token:
            continue
        # The digit count, not only the alphabet: python refuses to convert a
        # digit string longer than sys.int_info.str_digits_check_threshold, so
        # MOCK_OT_PORTS=<5000 nines> raised ValueError out of the int() below —
        # at import time, which under compose is a container crash-looping on a
        # traceback. 65535 is five characters.
        if not (token.isascii() and token.isdigit()) or len(token) > MAX_PORT_DIGITS:
            log(f"{source}: ignoring non-numeric entry {_safe(token)!r}")
            continue
        port = int(token)
        if not 1 <= port <= 65535:
            log(f"{source}: ignoring out-of-range port {port}")
            continue
        if port in ports:
            continue
        ports.append(port)
    return ports


def _dotted_quad(value) -> str:
    """Canonical IPv4 for `value`, or "".

    Deliberately a local copy rather than an import from lib/miio_info: this
    sidecar stays importable with nothing but identity_store beside it. Only
    ASCII digits count, and leading zeros are normalized, so "127.000.000.001"
    cannot read as a different address than the one an operator typed.
    """
    if not isinstance(value, str):
        return ""
    parts = value.strip().split(".")
    if len(parts) != 4:
        return ""
    octets: list[int] = []
    for part in parts:
        if not (1 <= len(part) <= 3) or not part.isascii() or not part.isdigit():
            return ""
        num = int(part)
        if num > 255:
            return ""
        octets.append(num)
    return ".".join(str(num) for num in octets)


def _is_loopback(host: str) -> bool:
    if (host or "").strip().lower() in _LOOPBACK_NAMES:
        return True
    ip = _dotted_quad(host)
    return bool(ip) and ip.startswith("127.")


def _unbracket(host: str) -> str:
    """`[::1]` as `::1`. Brackets are a URL spelling, not part of an address.

    Same reason scripts/peers.py probe_tcp() strips them before dialling: bind()
    and connect() take the address, and `[::1]` with its brackets is not one.
    """
    if len(host) >= 2 and host.startswith("[") and host.endswith("]"):
        return host[1:-1].strip()
    return host


def _bind_family(host: str) -> int:
    """The address family `host` can actually be bound in.

    socketserver.TCPServer is AF_INET, and this module accepts two IPv6
    spellings of loopback (`::1`, `[::1]` — see _LOOPBACK_NAMES) plus whatever
    the LAN gate lets through. Binding one of those in an AF_INET socket is
    "Address family for hostname not supported", an OSError out of serve_tcp(),
    which is SystemExit(1): under compose with `restart: unless-stopped` this
    container then crash-loops with nothing on 54322/54323 at all, so the
    helper path `miot_central` talks to is simply absent. MOCK_OT_HOST=::1 is
    the documented, gate-free way to ask for loopback, and it was the one value
    that stopped the sidecar from starting.

    A colon is the whole test: no hostname and no dotted quad carries one, and
    an IPv6 literal cannot be written without one.
    """
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def _listen_host(raw: str | None = None) -> str:
    """Bind address: loopback unless hub.yaml opens the LAN plane.

    MOCK_OT_HOST lets a compose override move the OT ports, but this process
    handles bind tokens. A closed lan_plane.enabled keeps 127.0.0.1 whatever
    the environment asks for, so a stray MOCK_OT_HOST=0.0.0.0 cannot put it
    on the LAN. The live CAP 192.168.1.202 is refused even with the gate
    open: binding it would contest 主.

    The value is returned as an address, brackets and all removed, because
    that is what serve_tcp() has to hand to bind(). See _unbracket().
    """
    host = (os.environ.get("MOCK_OT_HOST", LOOPBACK) if raw is None else str(raw)).strip()
    host = _unbracket(host)
    if not host:
        return LOOPBACK
    if _is_loopback(host):
        return _dotted_quad(host) or host
    try:
        import lanplane

        gate_open = lanplane.enabled()
    except Exception:
        gate_open = False
    if gate_open:
        try:
            from identity_store import is_production_host
        except Exception:
            is_production_host = None
        if is_production_host is not None:
            try:
                cap = bool(is_production_host(host))
            except Exception:
                cap = False
            if cap:
                log(
                    f"MOCK_OT_HOST {_safe(host)} is the production CAP; "
                    f"binding {LOOPBACK}"
                )
                return LOOPBACK
        return host
    log(
        f"MOCK_OT_HOST {_safe(host)} needs lan_plane.enabled in hub.yaml;"
        f" binding {LOOPBACK}"
    )
    return LOOPBACK


def _env_dir(name: str) -> str:
    """One path-valued environment variable, or "" when it names nothing.

    `.get(name, default)` does not fall back for a set-but-blank value and
    Path("") is Path("."), which here was quieter than the crash the same
    reading caused next door in XIAOMIHUB_LIB: `IDENTITY_DIR=` moved this
    sidecar's whole store into the cwd, so the helper's ntoken persisted to a
    dinfo.json/secrets.json nothing else reads while miot_central kept
    reading ./identity/current, and `EXTERNAL_DIR=` put the two stub unix
    sockets there too. Both are compose environment values, so an env file
    written without a value or a `${VAR-}` produces exactly this.

    Whitespace goes for the reason xh_offline in scripts/lib.sh strips it,
    and so a padded but usable path still names the directory it meant to.
    """
    return (os.environ.get(name) or "").strip()


EXTERNAL = Path(_env_dir("EXTERNAL_DIR") or "/work/external")
STUB_SOCKS = ("central_proxy.sock", "bridge_service.sock")

# How long a stub's accept() parks before it re-checks _SHUTDOWN. The same
# cadence socketserver.serve_forever() polls its own stop flag at, which is
# the loop the TCP listeners here already run on.
_STUB_ACCEPT_POLL = 0.5

# How long the liveness probe waits for a connect to complete. See
# _unix_socket_alive: a probe that spends this budget is not an answer.
_STUB_PROBE_TIMEOUT = 0.5

# The only two errnos that make unlinking somebody else's path safe.
# ECONNREFUSED: the kernel found the socket and had nobody to hand the connect
# to, which is exactly a listener that died. ENOENT: the path went away between
# the lstat in serve_unix and this connect, so there is nothing left to protect
# and the unlink below is already a no-op.
_UNIX_STALE_ERRNOS = frozenset({errno.ECONNREFUSED, errno.ENOENT})

# XIAOMIHUB_LIB first, then the compose mount, then a source checkout — the
# same "a stale value in the environment is not a bare ImportError" chain
# lan/miio_lan.py keeps, which this entrypoint needs more than the CLIs do: an
# ImportError here is a container crash-looping on a traceback.
#
# `is_dir()` on the environment value alone was not that check, twice over.
# `.get(name, default)` returns the empty string for a set-but-blank value and
# Path("") is Path("."), whose is_dir() is true for whatever the cwd happens to
# be, so XIAOMIHUB_LIB= put the cwd on sys.path and skipped the fallback the
# check exists to reach — the "empty is not unset" reading that also let a
# blank LUCI_BIND bind every interface. And a value that *is* a directory but
# not this one (XIAOMIHUB_LIB=/work, a slip for /work/lib) passed it and then
# imported nothing. So the candidates are tested for the module they have to
# supply, not for being directories.
_LIB_CANDIDATES = (
    _env_dir("XIAOMIHUB_LIB"),
    "/work/lib",
    str(Path(__file__).resolve().parents[1] / "lib"),
)
for _cand in _LIB_CANDIDATES:
    if _cand and (Path(_cand) / "identity_store.py").is_file():
        sys.path.insert(0, _cand)
        break
else:  # nothing usable; keep the historical last resort and let it say so
    sys.path.insert(0, _LIB_CANDIDATES[-1])

from identity_store import (  # noqa: E402
    IdentityStore,
    MAX_STORE_BYTES,
    usable_root,
)
from loglimit import (  # noqa: E402
    RateLimitedLog,
    close_logging,
    emit,
    flush_all,
    write_line,
)
from miio_info import _advertisable, advertise_ip  # noqa: E402


def _identity_root(default: Path) -> Path:
    """$IDENTITY_DIR, or `default` when the store refuses to open it.

    Same guard, same reason and same fallback as luci/luci_shim.py
    _identity_root(): IdentityStore raises for a root it will not take, and
    this module builds one in its body, so `IDENTITY_DIR=/work/identity/../current`
    was a ValueError traceback out of the import — this container crash-looping
    with `ot_host` never binding 54322/54323 at all, so the helper path
    `miot_central` talks to was simply absent.

    Resolved after sys.path above, because that is where identity_store comes
    from; EXTERNAL_DIR needs no equivalent since nothing pins it as a store
    root.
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


IDENTITY = _identity_root(Path("/work/identity/current"))
STORE = IdentityStore(IDENTITY)

# Only for lines a peer's traffic can trigger: one accept, one close and one
# "rx <method>" per request meant the peer chose how big this container's
# log got. Listener startup, shutdown and configuration keep the plain log().
peer_log = RateLimitedLog(log)


def _hub_ports() -> str:
    """hub.yaml local.ot_ports, or "" when the key is absent or unreadable.

    Imported lazily and defensively, the way _listen_host() imports lanplane
    and for the same reason: this sidecar has to start with nothing beside it
    but identity_store and loglimit, and a tree without hubconf must not turn
    the port lookup into an ImportError at import time — which under compose
    is a container crash-looping on a traceback.
    """
    try:
        from hubconf import get

        return str(get("local.ot_ports", "") or "").strip()
    except Exception:
        return ""


def _ports_spec() -> tuple[str, str]:
    """(the port spec to use, the name of where it came from).

    `os.environ.get("MOCK_OT_PORTS", "54322,54323")` was not this chain, and
    it was wrong twice over:

      * a set-but-blank value is not the default, it is *no ports at all*.
        _parse_ports("") is [], and main() then logs "no valid ports; refusing
        to start" and exits 1 — under compose, with restart: unless-stopped,
        that is this container crash-looping while nothing binds 54322/54323,
        so the helper path `miot_central` talks to is simply absent. It is the
        same "empty is not unset" reading _env_dir() below spells out for
        IDENTITY_DIR and XIAOMIHUB_LIB, and the one _listen_host() already
        gets right for MOCK_OT_HOST one screen up. This is a compose
        environment value, so an env file written without a value, or a
        `${VAR-}` where `${VAR:-}` was meant, produces exactly it;
      * the fallback was a compiled-in literal and never hub.yaml, which
        carries these two ports as local.ot_ports and which
        luci/luci_shim.py miio_ot_state() already reports to the App as this
        box's OT ports. So editing that key moved what the shim advertises —
        and what scripts/up.sh and the README tell an operator to expect —
        without moving what this process binds. luci/luci_shim.py closed the
        same split for local.luci_port (env first, then hub.yaml, then the
        documented default); this is the sidecar that never got it.
    """
    raw = (os.environ.get("MOCK_OT_PORTS") or "").strip()
    if raw:
        return raw, "MOCK_OT_PORTS"
    hub = _hub_ports()
    if hub:
        return hub, HUB_PORTS_SOURCE
    return DEFAULT_PORTS, "the built-in default"


def _resolve_ports() -> list[int]:
    """The ports to listen on. A hand-edited hub.yaml never stops the start.

    MOCK_OT_PORTS is an operator naming ports for this run, so a value that
    yields none is left empty and refused by main(): binding 54322/54323
    because the value was junk would put this process on ports nobody asked
    for. hub.yaml is configuration with a documented default behind it, so
    junk there falls back and says so — _port() in luci/luci_shim.py treats
    local.luci_port exactly that way, and for the reason that applies here
    too: scripts/up.sh and scripts/status.sh tell the operator ot_host is on
    127.0.0.1:54322, and a crash-looping container is the one outcome that
    guarantees it is not.
    """
    spec, source = _ports_spec()
    ports = _parse_ports(spec, source)
    if not ports and source == HUB_PORTS_SOURCE:
        log(f"{source} names no usable port: {_safe(spec)!r}; using {DEFAULT_PORTS}")
        ports = _parse_ports(DEFAULT_PORTS, "the built-in default")
    return ports


# After sys.path/STORE: _listen_host imports lanplane from lib, _hub_ports
# imports hubconf from it, and both helpers log through the redactor.
LISTEN_HOST = _listen_host()
PORTS = _resolve_ports()

# Set by SIGTERM/SIGINT (docker stop) so main() can close listeners and
# unlink the stub sockets on the persistent external volume.
_SHUTDOWN = threading.Event()


def _request_shutdown(signum: int, _frame=None) -> None:
    log(f"signal {signum}; shutting down")
    _SHUTDOWN.set()


def close() -> None:
    """Stop the listeners from another thread (ot/run.py stop path)."""
    _SHUTDOWN.set()


def _params(req: dict) -> dict:
    raw = req.get("params")
    return raw if isinstance(raw, dict) else {}


def _method(req: dict) -> str:
    """The request method, or "" when the peer sent something that is not one.

    A non-string method used to reach str.startswith() and raise AttributeError
    out of reply_for.
    """
    raw = req.get("method")
    return raw if isinstance(raw, str) else ""


def _str_param(req: dict, name: str) -> str:
    """A string request parameter, or "".

    str() on a list would hand identity_store "['x']" — a value it then
    rejects for the right reason but the wrong input; keep non-strings out.
    """
    raw = _params(req).get(name)
    return raw if isinstance(raw, str) else ""


def _central_service_dir() -> Path:
    """Host path of data/local/central_service next to identity/current.

    IDENTITY is the store root (`.../identity/current`). Two parents up is
    the tree that also holds `data/local/central_service` — compose mounts
    identity at /work/identity/current, and the same hop from there is
    /work/data/local/central_service. Tests point IDENTITY_DIR at a temp
    `identity/current` and plant certs under that temp tree's data/local.
    """
    return IDENTITY.parent.parent / "data" / "local" / "central_service"


def _read_cert_file(path: Path) -> str | None:
    """PEM text, or None when the file is missing, empty, or unreadable.

    Never raises. The bytes are a certificate, not a token, but they still
    must not be logged — callers put the string on the wire only.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except (OSError, ValueError, UnicodeError, TypeError):
        return None
    raw = b""
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        while len(raw) <= _MAX_CERT_BYTES:
            chunk = os.read(fd, min(65536, _MAX_CERT_BYTES + 1 - len(raw)))
            if not chunk:
                break
            raw += chunk
    except OSError:
        return None
    finally:
        os.close(fd)
    if not raw or len(raw) > _MAX_CERT_BYTES:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        return None
    text = text.replace("\r\n", "\n").strip()
    return text or None


def _device_certs() -> tuple[str, str] | None:
    """(device.crt, ca.crt) PEMs, or None when either file is unusable.

    Never invents a CA. Both files have to be there and readable; one
    present without the other is the same as neither.
    """
    cert_dir = _central_service_dir()
    cert = _read_cert_file(cert_dir / "device.crt")
    ca = _read_cert_file(cert_dir / "ca.crt")
    if cert is None or ca is None:
        return None
    return cert, ca


def _take_request(buf: bytes) -> tuple[object | None, bytes, bytes | None]:
    """Pull one JSON value out of a mixed helper / binary-MQTT buffer.

    Returns:
      (obj, rest, None)            a complete JSON value was consumed
      (None, rest, skipped_bytes)  a newline-terminated junk line was dropped
                                   (skipped_bytes is b'' for an empty line)
      (None, buf, None)            need more data; `buf` is unchanged

    Live ot_service wraps JSON in a binary MQTT prefix (hex `0400000000` …
    then the object) and does not send a newline. Helper clients send one
    JSON object per line. Both are found by decoding from the first `{`
    with JSONDecoder.raw_decode, ignoring leading binary. A trailing `\n`
    after a complete object is left in `rest` so the handler can match
    that dialect on the reply.

    A `{` that does not decode, followed by a newline, is the helper's
    bad-line path: skip through the newline so a later good line is not
    stuck behind it. Without a newline the bytes stay until they complete
    or the handler's cap closes the peer. Leading 0x0A in the binary
    prefix is not a line break: it sits before `{`, so it is discarded
    only when the object itself is consumed.
    """
    idx = buf.find(b"{")
    if idx >= 0:
        text = buf[idx:].decode("utf-8", "surrogateescape")
        try:
            obj, end = json.JSONDecoder().raw_decode(text)
        except (ValueError, RecursionError):
            nl = buf.find(b"\n", idx)
            if nl >= 0:
                return None, buf[nl + 1 :], buf[idx:nl].strip()
            return None, buf, None
        consumed = idx + len(text[:end].encode("utf-8", "surrogateescape"))
        return obj, buf[consumed:], None
    if b"\n" not in buf:
        return None, buf, None
    raw, rest = buf.split(b"\n", 1)
    raw = raw.strip()
    if not raw:
        return None, rest, b""
    try:
        obj = json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        return None, rest, raw
    return obj, rest, None


def _discard_unread(sock: socket.socket) -> None:
    """Drop queued input so close() is a FIN rather than a RST.

    Closing a TCP socket that still has unread bytes in the receive buffer
    resets the peer on this platform. The oversize-cap path used to hit that
    after a newline-less flood: the helper's next readline raised
    ConnectionResetError instead of seeing the empty line that means "gone".
    """
    try:
        sock.settimeout(0.05)
    except OSError:
        return
    dropped = 0
    try:
        while dropped <= _MAX_LINE * 2:
            chunk = sock.recv(65536)
            if not chunk:
                break
            dropped += len(chunk)
    except OSError:
        pass


def reply_for(req: dict) -> dict | None:
    if not isinstance(req, dict):
        return None
    method = _method(req)
    req_id = req.get("id")
    body: dict

    # Lazy: STORE.dinfo() takes the cross-process flock and reads both store
    # files, and it used to run for every request including the three that
    # never look at it — hello, local.info and the catch-all. A peer on this
    # port needs no credential, so it decided how often this process took a
    # lock that `xh mesh sync` and the shim also wait on.
    cached_info: dict | None = None

    def info_now() -> dict:
        nonlocal cached_info
        if cached_info is None:
            cached_info = STORE.dinfo()
        return cached_info

    if method in ("_internal.hello", "local.info"):
        body = {"method": method, "result": "ok"}
    elif method in ("local.status", "local.query_status"):
        # 202 miio_client answers query_status as local.status plus a params
        # string, not the local.* catch-all result:ok. id first matches the
        # live 54322 object.
        status = "cloud_connected" if info_now().get("bound") else "cloud_retry"
        body = {"method": "local.status", "params": status}
        if req_id is not None:
            body = {"id": req_id, "method": "local.status", "params": status}
    elif method == "local.query_did":
        # Official client / 202: query_did answers as local.did plus an
        # unsigned-int params DID, not result:{did:str}. id first matches
        # the PDF local.query_* family and live query_status.
        raw = info_now().get("did")
        did = 0
        if isinstance(raw, str):
            try:
                n = int(raw)
            except ValueError:
                n = -1
            if n >= 0:
                did = n
        body = {"method": "local.did", "params": did}
        if req_id is not None:
            body = {"id": req_id, "method": "local.did", "params": did}
    elif method == "local.query_country":
        # Official PDF §十六: query_country answers as local.country plus a
        # params country code, not the local.* catch-all result:ok. id first
        # matches the query_status / query_did family. "cn" is the same
        # fallback identity_store uses for this CN account.
        raw = STORE.secrets().get("country")
        cc = "cn"
        if (
            isinstance(raw, str)
            and 1 <= len(raw) <= 8
            and raw.isascii()
            and raw.isalpha()
        ):
            cc = raw
        body = {"method": "local.country", "params": cc}
        if req_id is not None:
            body = {"id": req_id, "method": "local.country", "params": cc}
    elif method == "_sync.device_get_cert":
        # JSON-RPC success, not the local.query_* rename. ot_service maps
        # 54322 replies onto MQTT rpcResponse only when the shape is that
        # envelope. Ignore CSR; serve PEMs already on disk.
        certs = _device_certs()
        if certs is None:
            result = {"code": -1}
        else:
            cert, ca = certs
            result = {"code": 0, "cert": cert, "ca": ca}
        body = {"result": result}
        if req_id is not None:
            body = {"id": req_id, "result": result}
    elif method == "_sync.get_homeroom_info":
        # JSON-RPC success, not the local.query_* rename. Empty object: no
        # live 202 capture of this method, so do not invent a home list.
        # Without this it fell through to unhandled + result:"ok".
        body = {"result": {}}
        if req_id is not None:
            body = {"id": req_id, "result": {}}
    elif method == "_sync.get_access_token":
        # JSON-RPC success, not the local.query_* rename. http_service reads
        # result.accessToken (that camelCase). Empty object when the store
        # has no token string: do not invent one, and do not send an error
        # string that would log. Without this it fell through to unhandled.
        raw = STORE.secrets().get("token")
        result = {"accessToken": raw} if isinstance(raw, str) and raw else {}
        body = {"result": result}
        if req_id is not None:
            body = {"id": req_id, "result": result}
    elif method in ("_internal.request_dinfo", "_internal.response_dinfo"):
        body = STORE.response_dinfo()
    elif method == "_internal.request_ot_config":
        ntoken = _str_param(req, "ntoken")
        # Read before the write: res_ot_config() persists the ntoken when the
        # store has none, so asking afterwards would always say "kept".
        had_token = info_now().get("has_token")
        body = STORE.res_ot_config(ntoken)
        log("ot_config token " + ("written" if ntoken and not had_token else "kept"))
    elif method == "_internal.update_dtoken":
        ntoken = _str_param(req, "ntoken")
        body = STORE.token_updated(ntoken)
        log("token updated")
    elif method == "_internal.req_wifi_conf_status":
        body = {"method": "_internal.res_wifi_conf_status", "params": 1}
    elif method == "_internal.info":
        sec = STORE.secrets()
        partner = sec.get("partner_id")
        bind_key = sec.get("bind_key")
        params = {
            "hw_ver": "Linux",
            "fw_ver": "local-sidecar",
            "auto_ota": False,
            "partner_id": partner if isinstance(partner, str) else "",
            "ap": {"ssid": "", "bssid": "", "rssi": "0", "freq": 0},
            "netif": {
                # SIDECAR_LAN_IP when it is App-dialable; otherwise advertise_ip()
                # (hub.yaml local.host). OrbStack 192.168.139.2 is skipped.
                "localIp": _advertisable(os.environ.get("SIDECAR_LAN_IP"))
                or advertise_ip(),
                "mask": "255.255.255.0",
                "gw": "",
            },
        }
        if isinstance(bind_key, str) and bind_key:
            params["bind_key"] = bind_key
        body = {"method": "_internal.info", "params": params}
    elif method == "_internal.config_tz":
        log("config_tz")
        body = {"method": "_internal.config_tz", "result": "ok"}
    elif method == "_internal.wifi_start":
        log("wifi start")
        body = {"method": "_internal.wifi_start", "result": "ok"}
    elif method in ("_internal.wifi_reconnect", "_internal.wifi_reload"):
        log(method.split(".")[-1].replace("_", " "))
        body = {"method": method, "result": "ok"}
    elif method == "local.bind":
        params = _params(req)
        token = params.get("token")
        if isinstance(token, str) and token.strip():
            STORE.accept_ntoken(token, overwrite=False)
        if info_now().get("did") and (
                info_now().get("has_key") or STORE.secrets().get("miot_key")):
            STORE.set_bound(True)
            body = {"method": "local.bind", "result": "ok"}
        else:
            body = {"method": "local.bind", "result": "failed"}
    elif method == "_internal.helper_ready":
        body = {"method": "_internal.hello"}
    elif method.startswith("_internal.") or method.startswith("local."):
        body = {"method": method, "result": "ok"}
    else:
        log(f"unhandled method {_safe(method)}")
        body = {"method": method or "unknown", "result": "ok"}
    if req_id is not None:
        body["id"] = req_id
    return body


class LineHandler(socketserver.StreamRequestHandler):
    # StreamRequestHandler.setup() applies this to the connection, and it is
    # an *idle* timeout: settimeout() bounds one recv(), not the session. It
    # is cleared below as soon as the peer sends a request, so the helper's
    # long quiet stretches are unaffected.
    timeout = _HANDSHAKE_TIMEOUT

    def handle(self) -> None:
        peer = self.client_address
        peer_log(f"accept {self.server.server_address[1]} from {peer}")
        buf = b""
        spoke = False
        while True:
            try:
                chunk = self.request.recv(4096)
            except socket.timeout:
                peer_log(f"no request within {_HANDSHAKE_TIMEOUT:.0f}s from {peer}; closing")
                break
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            while True:
                req, buf, skipped = _take_request(buf)
                if skipped is not None:
                    if skipped:
                        peer_log(
                            f"bad json {_safe(skipped[:80].decode('utf-8', 'replace'))!r}"
                        )
                    continue
                if req is None:
                    break
                # Helper JSON-line clients terminate the object with \n;
                # ot_service / binary-MQTT prefix do not. Match that on the
                # reply so a raw-JSON peer is not answered with a line it
                # would treat as a second object.
                line_terminated = buf.startswith(b"\n")
                if line_terminated:
                    buf = buf[1:]
                if not isinstance(req, dict):
                    # Logged, not dropped in silence: valid JSON that is not an
                    # object is the one malformed shape that used to leave no
                    # trace at all, so `[]` was indistinguishable in the log
                    # from a peer that had sent nothing — and it is now also the
                    # difference between keeping the deadline and clearing it,
                    # which is worth being able to read.
                    peer_log(f"not an object {_safe(type(req).__name__)}")
                    continue
                if not spoke:
                    # A *request*, and this is the earliest point at which one
                    # is known to have arrived. Clearing the deadline any
                    # sooner hands it to a peer that has said nothing this
                    # handler can act on, and the connection then sits in
                    # recv() with no deadline anywhere on the path, holding one
                    # of _MAX_CONNECTIONS for as long as the process lives.
                    #
                    # Twice now. It first fired on the first chunk of anything,
                    # so one byte with no newline was enough; the fix required a
                    # newline, and a single "\n" is a newline — so the cost went
                    # from one byte to one byte, and `printf '\n'` on 32 sockets
                    # still filled the listener and still got the real helper's
                    # connect refused. Measured: a bare newline, `[]` and
                    # `junk` each held a slot open indefinitely, while sending
                    # nothing and sending one byte were both closed on time.
                    #
                    # That is exactly what _HANDSHAKE_TIMEOUT and
                    # _MAX_CONNECTIONS were both added to stop, so the test for
                    # it is the thing they are about: not bytes, not lines, but
                    # a request this handler is about to answer. The real helper
                    # is unaffected — every line it sends is JSON terminated by
                    # "\n", written in one go, so it reaches here on its first
                    # request and keeps the connection for as long as it likes.
                    #
                    # _MAX_LINE is still checked before any of this, so a peer
                    # that floods without a newline is closed by the byte cap
                    # rather than kept alive by it.
                    spoke = True
                    try:
                        self.request.settimeout(None)
                    except OSError:
                        pass
                peer_log(f"rx {_safe(req.get('method'))}")
                try:
                    resp = reply_for(req)
                except Exception as exc:  # keep the connection; one bad request must not kill it
                    peer_log(
                        f"reply error for {_safe(req.get('method'))!r}:"
                        f" {type(exc).__name__}: {_safe(str(exc), 200)}"
                    )
                    resp = {"method": _method(req) or "unknown", "result": "error"}
                    if req.get("id") is not None:
                        resp["id"] = req["id"]
                if resp is None:
                    continue
                # allow_nan=False, because this line is a protocol reply and
                # `Infinity` is not JSON. json.loads accepts `Infinity`,
                # `-Infinity` and `NaN` as extensions (RFC 8259 §6 defines no
                # such literals) and json.dumps writes the same tokens back
                # out, and `id` is echoed straight from the request: a peer
                # sending {"method":"local.info","id":Infinity} got
                # {"method":"local.info","result":"ok","id":Infinity} — a line
                # the helper's reader has to refuse, chosen by whoever is on
                # the port rather than by us. Same setting lib/jsonout.py emits
                # its documents with, for the same reason. A reply that cannot
                # be encoded already has an answer three lines down.
                try:
                    payload = json.dumps(resp, separators=(",", ":"),
                                         allow_nan=False)
                except (TypeError, ValueError, RecursionError) as exc:
                    # The echoed id comes from the request, so a shape that
                    # parsed can still fail to re-encode.
                    peer_log(f"cannot encode reply for {_safe(req.get('method'))!r}:"
                             f" {type(exc).__name__}")
                    payload = json.dumps(
                        {"method": _method(req) or "unknown", "result": "error"},
                        allow_nan=False,
                    )
                if line_terminated:
                    payload += "\n"
                try:
                    self.wfile.write(payload.encode())
                    self.wfile.flush()
                except OSError:
                    return
            if len(buf) > _MAX_LINE:
                peer_log(f"line over {_MAX_LINE} bytes from {peer}; closing")
                _discard_unread(self.request)
                break
        peer_log(f"close {self.server.server_address[1]} {peer}")


class ThreadedTCP(socketserver.ThreadingTCPServer):
    """ThreadingTCPServer that counts what it has accepted.

    The mixin spawns a thread per connection and tracks none of them, so
    nothing upstream of the handler says no. The cap is per listener and is
    enforced before the thread is created, so a refused connection costs an
    accept and a close rather than a stack.

    The family follows the address it is asked to bind, because TCPServer's is
    a class attribute fixed at AF_INET. See _bind_family().
    """

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = max(128, _MAX_CONNECTIONS)
    max_connections = _MAX_CONNECTIONS

    def __init__(self, server_address, *args, **kwargs):
        # Before TCPServer.__init__, which is where the socket is created from
        # whatever self.address_family says at that moment.
        self.address_family = _bind_family(str(server_address[0]))
        self._live_lock = threading.Lock()
        self._live = 0
        self.refused = 0
        super().__init__(server_address, *args, **kwargs)

    @property
    def live_connections(self) -> int:
        with self._live_lock:
            return self._live

    def _release(self) -> None:
        with self._live_lock:
            self._live = max(0, self._live - 1)

    def process_request(self, request, client_address):
        with self._live_lock:
            over = self._live >= self.max_connections
            if over:
                self.refused += 1
            else:
                self._live += 1
        if over:
            peer_log(
                f"{self.server_address[1]}: {self.max_connections} connections"
                f" already open; refusing {client_address}"
            )
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            # The thread was never started (RuntimeError: can't start new
            # thread), so nothing else will give the slot back.
            self._release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release()


def serve_tcp(port: int) -> ThreadedTCP:
    try:
        srv = ThreadedTCP((LISTEN_HOST, port), LineHandler)
    except OSError as exc:
        log(f"bind {LISTEN_HOST}:{port} failed: {exc}")
        raise SystemExit(1) from exc
    bound = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, name=f"ot-{bound}", daemon=True).start()
    log(f"listen {LISTEN_HOST}:{bound}")
    return srv


def _unix_socket_alive(path: Path) -> bool:
    """Is something holding `path`? False only when provably nobody is.

    The answer decides whether serve_unix() *unlinks* this path, so the two
    outcomes are not symmetric and this cannot read every OSError as "dead".
    Every error did, and connect() has answers that are not about a listener
    being absent:

      * a full backlog is EAGAIN on AF_UNIX, and it arrives immediately rather
        than after the timeout — settimeout() puts the socket in non-blocking
        mode, and EAGAIN is not the EINPROGRESS that python waits on. Measured:
        a listener with `listen(1)` and three connects queued against it
        answers the fourth with `BlockingIOError: [Errno 11]`, so a *live*
        service that was merely busy was logged "removing stale" and had its
        socket path unlinked. It keeps its own fd and goes on serving a name
        nothing can reach any more, while we bind a new socket over the same
        path -- so the App's next request lands on a stub instead of on the
        service that was already answering it;
      * socket.timeout for a connect that does not settle inside the budget,
        which is a slow peer and not an absent one (it is also an OSError with
        errno None, so the errno test below lets it through as live);
      * EACCES / EPERM on a path whose mode we cannot connect through, which
        means somebody with different credentials bound it;
      * EMFILE / ENFILE / ENOMEM out of socket() itself -- our own resource
        limit, said about somebody else's socket, and formerly not even
        caught here: it escaped serve_unix() and main()'s only `except
        KeyboardInterrupt` as a traceback from a sidecar whose entry point
        goes to lengths to avoid one.

    These paths live on the `external` volume, which docker-compose.yml shares
    with miot_central (`./external:/tmp/external`) and which persists across
    restarts, and `central_proxy` / `bridge_service` are the vendor pack's own
    names. So the socket this probe may be wrong about can be the real thing.

    Fail closed: keep the path unless the kernel says outright that nothing is
    listening on it. The cost of keeping a genuinely stale socket is one log
    line and no stub (serve_unix() returns None, which every caller already
    handles); the cost of removing a live one is the service it belongs to.
    """
    try:
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError as exc:
        log(f"cannot probe {path} ({exc}); treating it as live")
        return True
    probe.settimeout(_STUB_PROBE_TIMEOUT)
    try:
        probe.connect(str(path))
    except OSError as exc:
        if exc.errno in _UNIX_STALE_ERRNOS:
            return False
        log(f"{path} did not answer the probe ({exc}); treating it as live")
        return True
    finally:
        probe.close()
    return True


def serve_unix(path: Path) -> tuple[socket.socket, Path] | None:
    # lstat once instead of exists()+lstat(): exists() follows symlinks, so a
    # dangling one at this path used to skip the cleanup below and then fail
    # the bind, and the entry could vanish between the two calls.
    try:
        mode = path.lstat().st_mode
    except OSError:
        mode = 0
    if mode:
        # The external volume persists across restarts; a socket left by a
        # killed previous run would otherwise shadow us forever.
        if not stat.S_ISSOCK(mode):
            log(f"keep existing non-socket {path}")
            return None
        if _unix_socket_alive(path):
            log(f"keep existing live {path}")
            return None
        log(f"removing stale {path}")
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            log(f"cannot remove stale {path}: {exc}")
            return None
    path.parent.mkdir(parents=True, exist_ok=True)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(str(path))
        sock.listen(8)
        os.chmod(path, 0o777)
    except OSError as exc:
        log(f"stub socket {path} failed: {exc}")
        sock.close()
        return None

    # A bounded accept rather than a blocking one, so the loop below reaches
    # its stop check. See close_unix: a thread parked in a blocking accept()
    # cannot be woken by closing the descriptor, and on a platform that also
    # refuses shutdown() on a listener this timeout is the only way out.
    # `accept()` hands back a blocking connection either way, and the timeout
    # is not inherited, so nothing downstream sees it.
    sock.settimeout(_STUB_ACCEPT_POLL)

    def _accept() -> None:
        while not _SHUTDOWN.is_set():
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            # Ordered after socket.timeout, which is TimeoutError, which is an
            # OSError: the general case last or the poll would end the thread.
            except OSError:
                break
            conn.close()

    threading.Thread(target=_accept, name=path.name, daemon=True).start()
    log(f"stub socket {path}")
    return sock, path


def close_unix(sock: socket.socket, path: Path | None = None) -> None:
    """Stop a `serve_unix` stub: wake its accept thread, then release it.

    `sock.close()` on its own does not stop that thread, which is what the
    shutdown path here used to assume. A thread already parked in `accept()`
    entered the syscall holding a kernel reference to the socket, so dropping
    the descriptor does not disturb it; it stays blocked on a backlog that can
    now never be filled, because the listener it is waiting on is unreachable
    and its path has just been unlinked. The thread is daemonised, so the
    container exiting hides it -- but `main()` returns rather than exits, and
    every in-process caller that runs it more than once (the tests here, and
    anything that supervises it in-process) accumulates one unkillable thread
    per stub per run, each holding a socket object and a closed-over path.

    `shutdown(SHUT_RDWR)` is what a blocked accept() notices: on Linux it
    fails the parked call with EINVAL, which `_accept` reads as its exit. It is
    documented for connected sockets, so a platform is within its rights to
    answer ENOTCONN for a listener instead -- hence the suppression, with the
    poll in `_accept` as the portable backstop rather than this being load
    bearing.

    Ordered shutdown-then-close-then-unlink: unlinking first would leave a
    window where the socket is still accepting on a path that no longer names
    it, and closing first would put the descriptor beyond the reach of
    shutdown().
    """
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()
    if path is not None:
        try:
            path.unlink()
        except OSError:
            pass


_HELP_WORDS = ("-h", "--help", "help")

USAGE = """usage: mock_ot.py   (takes no arguments; configured by environment)
  Local ot_host stand-in: answers the miio OT handshake on the TCP ports
  hub.yaml local.ot_ports names, out of identity/current only.
  MOCK_OT_PORTS  listen ports (default hub.yaml local.ot_ports)
  IDENTITY_DIR   identity store root
  EXTERNAL_DIR   directory the unix stub sockets are created in
  Normally started by compose (`xh up`)."""


def argless(argv, prog: str, usage: str):
    """None to go on running, or the exit status for an argv we will not run.

    This module read no argv, so every word was dropped and main() ran anyway:
    `mock_ot.py --help` created identity/current and EXTERNAL_DIR, bound the
    OT ports and the unix stubs, and waited for a shutdown signal, having
    answered nothing. A typo did the same, and since everything here is
    configured by environment variable, `--ports 1,2` is the obvious wrong
    guess -- accepted in silence, with hub.yaml's ports bound instead.

    argv is None for a caller that passes nothing, which is how the tests call
    main() (including as a thread target); only the `__main__` block hands
    over sys.argv. Same guard, for the same reason, in luci/luci_shim.py,
    lan/run.py and both LAN workers.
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
    # Not log(): that goes to stdout on purpose, because scripts/status.sh
    # reads this container's logs with `2>/dev/null`. A usage error is not a
    # container log line, and stderr is where every other entrypoint in the
    # repo puts one. repr() keeps a surrogate out of argv from reaching the
    # encoder as itself.
    write_line(
        sys.stderr,
        f"{prog}: unexpected argument {args[0]!r} (this takes none)\n{usage}\n"
    )
    return 2


def _identity_line() -> str:
    """The startup line about the identity store, whatever state it is in.

    STORE.dinfo() was called bare here and the only thing its result was used
    for is this one line, so every way that read can fail was this process
    refusing to come up at all, with a traceback -- on the ports the App
    reaches through the shim's miio_ot report. Measured:

      * the exclusive flock held by somebody else. Not a corner case: it is
        the shim's own /identity POST, which holds the write lock for a whole
        dinfo/secrets/uci cycle, and `xh mesh sync`. dinfo() waits
        DEFAULT_LOCK_TIMEOUT and then raises, and a lock held past that while
        this started was `TimeoutError: identity store lock timeout after 5.0s
        waiting on identity.lock (held by another process)`, exit 1. compose
        restarts this service `unless-stopped`, so a writer that takes its
        time was a restart loop rather than a wait;
      * anything at identity.lock that is not a regular file. Opened
        O_NOFOLLOW, and a fifo, device or socket there is refused outright,
        because flock on one of those is not the exclusion the caller was
        promised -- a ValueError, and exit 1 with a traceback here.

    luci/luci_shim.py store_dinfo() absorbs exactly this and says so, naming
    lan/miio_lan.py _read_dinfo() and lan/mdns_advertise.py _dinfo() as having
    got there first. This was the fourth reader of the store and the only one
    where the failure was fatal -- and not even the request path here agrees
    with it: reply_for() is called inside `except Exception`, so a store that
    cannot be read costs one request a `result: error` and nothing more.

    The line says which it is, because "unreadable" and "readable and empty"
    are the two states an operator is looking at this line to tell apart.
    """
    try:
        info = STORE.dinfo()
    except Exception as exc:  # noqa: BLE001 - see the docstring
        return (f"identity unreadable ({type(exc).__name__}:"
                f" {_safe(str(exc), 200)}); serving the ports anyway")
    if not isinstance(info, dict):
        return f"identity unreadable (dinfo is a {type(info).__name__});" \
               " serving the ports anyway"
    return (f"identity bound={bool(info.get('bound'))} "
            f"has_did={bool(info.get('did'))} "
            f"has_token={bool(info.get('has_token'))} "
            f"model={_safe(info.get('model'))}")


def main(argv: list[str] | None = None) -> int:
    status = argless(argv, "mock_ot.py", USAGE)
    if status is not None:
        return status
    if not PORTS:
        log("MOCK_OT_PORTS has no valid ports; refusing to start")
        raise SystemExit(1)
    for directory in (IDENTITY, EXTERNAL):
        try:
            directory.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            log(f"cannot create {directory}: {exc}")
            raise SystemExit(1) from exc
    log(_identity_line())
    _SHUTDOWN.clear()
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _request_shutdown)
        signal.signal(signal.SIGINT, _request_shutdown)
    if _SHUTDOWN.is_set():
        log("stop signal arrived before startup; not binding")
        return
    servers: list[ThreadedTCP] = []
    stubs: list[tuple[socket.socket, Path] | None] = []
    try:
        for port in PORTS:
            servers.append(serve_tcp(port))
        # Appended one at a time, not built as a list comprehension: the
        # comprehension's result does not exist until every element does, so a
        # serve_unix() that raised on the second socket threw away the first
        # one — its fd, its accept thread and the bound path on the persistent
        # external volume, none of which the finally below could then reach.
        # serve_unix() returns None for the failures it expects, but not all of
        # them are its own: `path.parent.mkdir()` is an OSError when the parent
        # is a file or on a read-only mount, and a name that cannot be encoded
        # raises before the socket exists. A stale socket left bound on that
        # volume is what serve_unix() then "keeps existing live" on the next
        # run, so the leak outlives the process that made it.
        for name in STUB_SOCKS:
            stubs.append(serve_unix(EXTERNAL / name))
        _SHUTDOWN.wait()
        log("shutdown requested")
    except KeyboardInterrupt:
        log("interrupted; shutting down")
    finally:
        for srv in servers:
            srv.shutdown()
            srv.server_close()
        for stub in stubs:
            if stub is None:
                continue
            sock, path = stub
            # close_unix, not sock.close(): the accept thread behind this
            # socket does not notice a closed descriptor. See close_unix.
            close_unix(sock, path)
        # After the listeners are down, so no handler thread can add to the
        # count being reported: peer_log holds whatever a peer that filled the
        # window suppressed, and nothing else was going to say how much.
        flush_all()
    return 0


if __name__ == "__main__":
    # Here and not at the end of main(), which the suites call in-process:
    # the latch is process-wide and one-way, so a main() that took it would
    # silence every later case in the same interpreter. Running as a program
    # is the only time this process is really ending.
    #
    # Last, because it makes log() a no-op: the handler threads are daemons
    # and some are still in flight (close_unix wakes the accept loops, but a
    # handler mid-reply is not waited for anywhere), and one of them inside
    # the stdout write when the interpreter finalises is a SIGABRT instead of
    # an exit status. loglimit's atexit backstop covers the paths that never
    # reach this line. See loglimit.emit().
    try:
        _status = main(sys.argv[1:])
    finally:
        close_logging()
    raise SystemExit(_status)
