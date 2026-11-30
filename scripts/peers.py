#!/usr/bin/env python3
"""Read-only: is the live primary hub reachable? Does not join or advertise.

Only opens outbound TCP/HTTP to the addresses in hub.yaml to report
reachability: geek UI and cab_meshd still probe production.host (the WHC
CAP); mqtt:18883 probes the resolved 中枢 (lib/central_host). It never
writes any file, never mutates the hub, and never advertises. Pass
--offline, or set XH_OFFLINE=1 / XH_PEERS_OFFLINE=1, to print the
target/policy without touching the network — see `offline_mode`, the one
place that decides whether a socket may open.

The one HTTP check goes through an opener that refuses redirects and ignores
proxies, the way lib/device_list.py does: a 3xx from the geek UI (or an
inherited http_proxy) would otherwise move a probe documented as read-only
and LAN-local onto a host nobody asked about, and report *that* host's status
as production.host's. A refused redirect is reported as the 3xx it is.

Each check costs the wall clock it advertises, counted from before the name
lookup: the numbers here used to be socket timeouts, which bound one connect
attempt and one recv rather than the check, so a host named rather than
addressed (a spelling both production.host and --host accept) or a peer that
trickles its status line could hold a "1.5s" probe open for as long as it
liked. See `_connect_bounded` for the dial and `_DeadlineReader` for the read.

When no --host is given and nothing interactive is on stdin — not a TTY, closed,
or absent altogether (scripts, CI, cron) — a warning is printed to stderr
before probing the default production.host, so headless callers notice the
implicit network target. It names where that address came from, because
hub.yaml naming it and hub.yaml naming nothing (in which case the target is
this module's own DEFAULT_HOST) are different things to be told — see
`_host_is_configured`. See `_headless` for what counts as headless. The probe
itself is unchanged: same stdout JSON, same exit code. Set
XH_ALLOW_DEFAULT_PEER=1 to acknowledge the default target and silence the
warning.

Because a bare `xh peers` targets production.host, an argument this CLI does
not understand has to stop before the probe: -h/--help and a leading bare
"help" print usage and exit 0 without reading hub.yaml or touching the
network, so help still answers in a tree where lib/hubconf.py is missing.
Anything else unrecognised — an unknown flag, a stray word, a truncated flag,
a flag missing its value, a --host that is not a bare hostname/IP — is a usage
error (exit 2) that names --help and opens no socket. A production.host or
port in hub.yaml that this command will not dial is the same answer for the
same reason: exit 2, because nothing was probed. Exit 1 is reserved for a
check that ran and failed, which is a claim about the live hub.
"""
from __future__ import annotations

import argparse
import functools
import http.client
import io
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request
from http.client import HTTPException
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
try:
    from hubconf import get as _hub_get  # noqa: E402
except ImportError as exc:  # incomplete checkout / broken PYTHONPATH
    _HUBCONF_ERROR = exc
    _hub_get = None
else:
    _HUBCONF_ERROR = None

try:
    from central_host import (  # noqa: E402
        CentralRefused as _CentralRefused,
        resolve as _resolve_central,
    )
except ImportError:
    _CentralRefused = None
    _resolve_central = None

try:
    import jsonout  # noqa: E402
except ImportError:  # same incomplete checkout; --help must still answer
    jsonout = None

_stderr_lost = False


def _usable(stream, method: str = "write") -> bool:
    """True when `stream` can take the call the caller is about to make.

    sys.stdout and sys.stderr are *None*, not a closed file, when their fd was
    closed before the interpreter started -- `xh peers >&-`, an init script or a
    supervisor that discards a stream. The guards here were written for a reader
    that went away, so they catch BrokenPipeError/OSError/ValueError; None
    raises AttributeError, which is in none of those clauses. Measured:

        python3 scripts/peers.py --offline >&-  ->  exit 1 with a traceback out
            of _settle() in the finally, and 1 is this CLI's "a check failed" --
            a verdict about the live CAP, from a run that never probed it.

    Asked about the method rather than about the type, so _settle() -- whose
    whole call is `flush()` -- keeps working for a stand-in that has one and no
    `write`. Local rather than lib/jsonout.py _usable(), for the reason _note()
    gives: that import is optional here, and --help has to answer in an
    incomplete checkout.
    """
    return hasattr(stream, method)


def _silence(stream) -> None:
    """Point `stream`'s fd at /dev/null. Only after it is known broken."""
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        os.dup2(fd, stream.fileno())
    except (OSError, ValueError, AttributeError):
        pass
    finally:
        os.close(fd)


def _note(text: str) -> None:
    """One line on stderr, guarded the way jsonout.emit() guards stdout.

    `xh peers | head -1` and `xh peers | grep -q geek` are the readers the emit
    is already guarded for. The notes on stderr were bare print()s, and `2>&1`
    puts both on the same pipe -- so the same failure was one redirection away,
    and here it costs the document, because the no-host warning is written
    *before* the probe runs:

        print("warning: no --host given; ...", file=sys.stderr)   # raised
        out = peers(host=host, offline=offline)                   # never ran

    So `xh peers 2>&1 | head -1` lost the whole report and returned 120 -- and
    120 is neither of the two statuses this CLI documents, nor the exit 2 a
    Refused carries. The warning exists for a headless caller, which is exactly
    the caller whose streams are merged into a log.

    Local rather than lib/jsonout.py note(), because that import is optional
    here for the reason the try above records: --help has to answer in an
    incomplete checkout. Same self-contained copy lib/hubconf.py _note() keeps,
    for the same reason.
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
        _silence(sys.stderr)


def _settle() -> None:
    """Flush both sinks here, where a failed flush can still be absorbed.

    jsonout.emit() flushes what it writes, so it learns a closed stdout itself --
    but only when it is importable. Without it this module falls back to
    `print(json.dumps(...))`, which leaves the first failing write to the
    interpreter's flush at exit: exit 120, for a report that was produced. The
    usage and --help paths go through argparse and have the same gap either way.

    Same reasoning as lib/jsonout.py settle(), local for the reason _note() is.

    A sink of None has no buffer to flush and no fd to silence, and being in a
    `finally` is what made asking about it matter: the AttributeError raised
    *through* here replaced the status cli() had already decided on, and did it
    on every path at once. See _usable().
    """
    for stream in (sys.stdout, sys.stderr):
        if not _usable(stream, "flush"):
            continue
        try:
            stream.flush()
        except (BrokenPipeError, OSError, ValueError):
            _silence(stream)


DEFAULT_HOST = "192.168.1.202"
# The live CAP's _miot-central instance, in the spelling hub.yaml documents and
# lan/mdns_advertise.py DEFAULT_PRODUCTION_INSTANCE repeats. See _mdns_instance().
DEFAULT_MDNS_INSTANCE = "xiaomi-gateway-hub1-0001"
# The mesh election priorities this payload compares. The local one is
# hub.yaml local.priority — see _local_priority() — and the default is the one
# that file carries and lan/mdns_advertise.py DEFAULT_VERSION repeats. The
# primary's has no hub.yaml key: 192.0.0 is a fact about a box this repo does
# not configure, recorded in mesh/202-stack.yaml.
DEFAULT_LOCAL_PRIORITY = "160.0.0"
PRIMARY_PRIORITY = "192.0.0"

# The two bounds lan/mdns_advertise.py _txt_value() puts on this same string
# before it goes on the wire. hub.yaml is hand-edited, and a report is not a
# place to paste a newline or five thousand characters of it back at a caller.
#
# The same charset as well, not only the same bounds: _txt_value() strips
# `[\x00-\x1f\x7f-\x9f\u2028\u2029]` because python — and most of what reads a
# report or a container log — ends a line at \x85, \u2028 and \u2029 too, and
# _local_priority() promises "the two readers answer with the same string".
# With the narrow `[\x00-\x1f\x7f]` they did not: a local.priority holding one
# of those three characters was one value in the advertiser's TXT record and
# another in this report. The rest of C1 goes with them; nothing legitimate in
# a dotted priority is in \x80-\x9f.
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
MAX_PRIORITY_CHARS = 128

# Env switches that pin this module offline. Shared spelling with
# lib/device_list.py and lib/mesh_view.py (the repo-wide XH_OFFLINE) plus a
# module-scoped one for callers that only want the peer probe off the wire.
OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_PEERS_OFFLINE")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})

# A bare hostname/IPv4, or a bracketed IPv6 literal. No port, no userinfo, no
# path: the value is interpolated into http://{host}:{port}/, so "1@evil.com"
# would otherwise move a "read-only LAN probe" onto someone else's server.
#
# The first character may not be "-". xh_host in scripts/lib.sh, safe_host in
# mesh/backends/xiaomi_cab.py and safe_target in lib/miio_discover.py all refuse
# a leading hyphen and all three name this reader as keeping the same grammar —
# but it did not, and this key is read by every one of them. So
# `production.host: -evil.example` was refused by name in `xh status`,
# `xh detect` and `xh lan discover`, while `xh peers` reported it as `primary`
# and then resolved it: a DNS query for somebody else's domain, and an HTTP
# request to it, out of the one command in this repo whose whole job is to say
# whether the *configured* CAP is up. Narrower than before and in exactly one
# position, so no host that used to be accepted here is refused now.
_HOST_RE = re.compile(r"^(?:[A-Za-z0-9._][A-Za-z0-9._\-]{0,252}|\[[0-9A-Fa-f:.]{2,45}\])$")

# 65535 is five characters. See _port() for why the count of digits has to be
# checked and not only the alphabet.
MAX_PORT_DIGITS = 5


def get(dotted: str, default: str | None = None):
    """hub.yaml lookup, deferred so --help never depends on it.

    A missing lib/hubconf.py must be one readable line, not a traceback, and
    must not stop `xh peers --help` from answering.
    """
    if _hub_get is None:
        raise SystemExit(
            f"peers: cannot import hubconf from {ROOT / 'lib'} "
            f"({_HUBCONF_ERROR}); hub.yaml lookups need lib/hubconf.py from a "
            f"complete checkout. `xh peers --help` works without it."
        )
    return _hub_get(dotted, default)


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_FLAGS


def _headless() -> bool:
    """True when nothing interactive is reading this run's stdin.

    `sys.stdin.isatty()` was the whole test, and it is not a question stdin can
    always answer. Both failures are ordinary ways to start a headless command,
    which is precisely the caller this branch exists for:

      * no stdin at all. `xh peers 0<&-` — and any service manager, cron entry
        or `subprocess` call that closes the descriptor rather than pointing it
        at /dev/null — leaves sys.stdin as None, so this was an AttributeError
        traceback out of `xh peers` before it probed anything;
      * a stdin that is closed or detached under the process, which answers
        ValueError ("I/O operation on closed file").

    Either way the answer has to be "headless": warn, and go on to probe, which
    is what the branch does for the /dev/null case it already handled. Guessing
    "interactive" instead would silence the one warning a caller that cannot
    see the command line gets about the implicit egress to production.host.
    """
    stream = sys.stdin
    if stream is None:
        return True
    try:
        return not stream.isatty()
    except (OSError, ValueError, AttributeError):
        return True


def offline_mode(explicit: bool | None = None) -> bool:
    """True when this process must not open a socket.

    `XH_OFFLINE=1` (the repo-wide switch `xh devices` and the mesh view also
    honour) or `XH_PEERS_OFFLINE=1` set it. They are a floor, not a default:
    `explicit=False` cannot re-enable the probe while one of them is set, and
    neither can any command-line flag, so a CI job, a test runner or a laptop
    off the LAN can pin the whole process and know nothing will reach
    production.host. With neither set, the caller decides and the historical
    behaviour (probe unless --offline) is unchanged.
    """
    if any(_env_flag(name) for name in OFFLINE_ENV_VARS):
        return True
    return bool(explicit)


def safe_host(value: object) -> str:
    """The value as a bare hostname/IP, or '' when it is anything else."""
    text = "" if value is None else str(value).strip()
    return text if _HOST_RE.fullmatch(text) else ""


def _connect_bounded(address, timeout, source_address=None, *,
                     deadline: float, now=time.monotonic):
    """Connect to `address` inside what is left of one probe's deadline.

    `socket.create_connection()` is two waits, and `timeout` bounded neither
    of them the way this module's checks are documented ("1.5s", "2s"):

      * it resolves the name itself, and getaddrinfo takes no timeout at all.
        glibc's default is 5s per nameserver, tried twice, per entry in
        /etc/resolv.conf, so a `production.host` written as a name — _HOST_RE
        accepts one, and so does --host — pointed at a resolver that drops
        queries sat for half a minute before the probe's own budget started;
      * it then tries every address getaddrinfo returned with the full
        `timeout` apiece, so a name with four addresses cost 4x the number
        this function advertises.

    Both waits fell on the three checks in `peers()` separately, which is the
    same half minute up to three times over for one report — out of `xh peers`,
    `xh status` and scripts/role.sh's `gw` report, none of which have a flag
    that could have said otherwise.

    lib/device_list.py `_connect_bounded` is this fix on the shim's devicelist
    GET and lib/miio_discover.py `resolve` is it on the UDP side, with the same
    reading: a lookup cannot be interrupted, so it is *charged*. The budget is
    checked before it and again before each connect, and what is left is what
    the connect gets.

    A TimeoutError, which is an OSError, so both callers already read a spent
    budget as what it is: nothing answered in the time the check was given.
    """
    host, port = address[0], address[1]
    left = deadline - now()
    if left <= 0:
        raise TimeoutError("probe budget spent before the connect")
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    failure = None
    for family, socktype, proto, _canon, sockaddr in infos:
        left = deadline - now()
        if left <= 0:
            raise TimeoutError("the name lookup spent the probe budget")
        sock = socket.socket(family, socktype, proto)
        try:
            sock.settimeout(min(left, timeout)
                            if isinstance(timeout, (int, float)) else left)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            sock.close()
            failure = exc
    if failure is not None:
        raise failure
    raise OSError(f"no address for {host!r}")


def probe_tcp(host: str, port: int, timeout: float = 1.5) -> bool:
    """True when host:port accepts a connection. False (no socket) offline.

    `socket.socket()` is AF_INET, so this could only ever reach an IPv4
    address — and _HOST_RE accepts a bracketed IPv6 literal, which is a
    spelling this CLI therefore advertises and could not probe. Both halves
    failed:

      * `[fd00::1]` was handed to connect() with its brackets, which is not an
        address at all;
      * a bare `fd00::1` or a hostname with only an AAAA record got a
        gaierror out of the AF_INET socket.

    Either way the answer was OSError, which this function reads as "the port
    is closed". probe_http() beside it goes through urllib and has no such
    limit, so for one live IPv6 hub the report came back with `geek:8086: 200`
    next to `mqtt:18883: false` — and checks_ok() wants both, so `xh peers`
    exited 1, which this module documents as "a check failed": a verdict about
    the live hub, given for a probe that never reached it.

    The dial resolves through getaddrinfo and tries every family, so the answer
    is about the host rather than about which family this line happened to
    open. Brackets are stripped because they belong to the URL spelling, not to
    the address.

    `timeout` is the whole check's budget and not a per-address socket timeout
    — see `_connect_bounded`, which is what makes the two differ.
    """
    if offline_mode():
        return False
    target = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        with _connect_bounded((target, port), timeout,
                              deadline=time.monotonic() + timeout):
            return True
    # ValueError as well as OSError: create_connection() resolves the address,
    # and getaddrinfo raises ValueError (not gaierror) for a port outside
    # 0..65535. _port() bounds the two ports read from hub.yaml, but this
    # function is also called with the hardcoded mqtt port and by in-process
    # callers, and "nothing answered" is the honest answer for a target that
    # cannot be dialled either way.
    except (OSError, ValueError):
        return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every 3xx so a probe cannot be pointed somewhere else.

    Returning None makes urllib surface the 3xx as an HTTPError, which
    probe_http reports as that status code — the honest answer, and one that
    never equals 200, so checks_ok() cannot be satisfied by a redirect.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


class _DeadlineReader(io.RawIOBase):
    """A raw reader that arms the socket from one deadline before each recv.

    `timeout=2` on the open is a per-recv socket timeout, not a bound on the
    exchange, and this probe reads a status line and a header block before it
    has an answer. A peer that sends one byte just inside every timeout holds
    the check for as long as it keeps sending — so the port whose whole purpose
    here is to say whether the geek UI is *healthy* was the port that could
    stop `xh peers` from finishing at all.

    Arming the socket with what is left of one monotonic deadline is a bound
    rather than a poll, because a recv armed with `left` cannot return after
    the deadline. Past it this raises TimeoutError, which probe_http already
    answers with 0.

    lib/device_list.py `_DeadlineReader` is the same reader on the shim's
    devicelist GET, and luci/luci_shim.py `_RequestReader` is it on the server
    side of the same problem. What is read from is the socket's own file
    object, because that is what holds the socket's io reference: urllib closes
    the socket as soon as the response exists.
    """

    def __init__(self, sock, raw, deadline: float, now=time.monotonic):
        super().__init__()
        self._sock = sock
        self._raw = raw
        self._deadline = deadline
        self._now = now

    def readable(self) -> bool:
        return True

    def readinto(self, buf):
        left = self._deadline - self._now()
        if left <= 0:
            raise TimeoutError("probe budget spent")
        self._sock.settimeout(left)
        return self._raw.readinto(buf)

    def close(self) -> None:
        try:
            self._raw.close()
        finally:
            super().close()


class _DeadlineResponse(http.client.HTTPResponse):
    """An HTTPResponse whose reads all come out of one probe's budget.

    http.client reads through `sock.makefile("rb")`, which hands every recv the
    socket's timeout over again. This swaps in a _DeadlineReader before a byte
    has been read, so the status line and the headers — all this probe ever
    reads — are inside the budget too.

    A stdlib whose response does not have this shape keeps the stock reader
    rather than costing us the check: a per-recv bound is what this has always
    had.
    """

    def __init__(self, sock, debuglevel=0, method=None, url=None, *,
                 deadline: float, now=time.monotonic):
        super().__init__(sock, debuglevel, method=method, url=url)
        try:
            raw = sock.makefile("rb", buffering=0)
            bounded = io.BufferedReader(_DeadlineReader(sock, raw, deadline, now))
        except Exception:  # pragma: no cover - stdlib shape changed
            return
        stock, self.fp = self.fp, bounded
        stock.close()


class _DeadlineHTTPHandler(urllib.request.HTTPHandler):
    """The opener's http handler, dialling and reading under `req`'s deadline.

    The deadline rides on the Request rather than on the handler because the
    opener below is a module-level singleton. A Request without one is opened
    exactly as urllib opens it, which is what keeps an in-process caller that
    builds its own Request working unchanged.
    """

    def http_open(self, req):
        deadline = getattr(req, "xh_deadline", None)
        if deadline is None:
            return self.do_open(http.client.HTTPConnection, req)
        now = getattr(req, "xh_now", time.monotonic)

        def connection(host, **kwargs):
            conn = http.client.HTTPConnection(host, **kwargs)
            conn.response_class = functools.partial(
                _DeadlineResponse, deadline=deadline, now=now
            )
            conn._create_connection = functools.partial(
                _connect_bounded, deadline=deadline, now=now
            )
            return conn

        return self.do_open(connection, req)


# Proxy handling is disabled on purpose: every target here is a LAN address,
# so an inherited http_proxy must not turn a reachability check into egress.
_LAN_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), _NoRedirect, _DeadlineHTTPHandler
)

# The wall-clock budget for the one HTTP check, counted from before the name
# lookup. It was the socket timeout, which bounded neither the lookup nor the
# number of recvs; see _connect_bounded and _DeadlineReader.
HTTP_BUDGET = 2.0


def probe_http(url: str) -> int:
    """HTTP status for url, 0 when unreachable. 0 (and no socket) offline.

    Bounded by HTTP_BUDGET end to end — lookup, connect and the status/header
    read — rather than per recv and per address.
    """
    if offline_mode():
        return 0
    try:
        req = urllib.request.Request(url)
        req.xh_deadline = time.monotonic() + HTTP_BUDGET
        with _LAN_OPENER.open(req, timeout=HTTP_BUDGET) as r:
            return int(getattr(r, "status", 0) or 0)
    except urllib.error.HTTPError as e:
        return int(e.code)
    # HTTPException (BadStatusLine, LineTooLong, IncompleteRead, …) is neither
    # an OSError nor a ValueError. `xh peers` is the command you run when the
    # hub is behaving strangely, so the case where the geek UI port answers
    # with something that is not HTTP is precisely the case it has to survive:
    # it used to end the whole report in a traceback, taking the other checks
    # with it. 0 is what this function already means by "nothing usable
    # answered", and checks_ok() reads it as a failure, which is correct.
    #
    # Same guard as lib/miio_discover.py and lib/device_list.py; these three
    # are the repo's HTTP GETs onto the LAN and they fail the same way.
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, HTTPException):
        return 0


class _Parser(argparse.ArgumentParser):
    """Usage errors exit 2 and point at --help instead of probing anything."""

    def error(self, message):
        # _print_message(..., sys.stderr) and not print_usage(sys.stderr):
        # print_usage substitutes stdout for a `file` of None, and sys.stderr
        # *is* None when fd 2 was closed before exec, so `xh peers --nope 2>&-`
        # printed the usage block onto the stream carrying this CLI's report.
        # The substitution only exists to give `print_usage()` its stdout
        # default. See _usable().
        self._print_message(self.format_usage(), sys.stderr)
        _note(f"{self.prog}: error: {message}\n")
        _note(f"try: {self.prog} --help\n")
        raise SystemExit(2)

    def _print_message(self, message, file=None):
        """argparse's own writes, guarded the way _note() guards this CLI's.

        Every usage block, error line and --help page argparse produces goes
        through this one method, and its default is a bare `file.write(message)`.
        On a closed sink that raises out of argparse, so the exit 2 this class
        exists to produce was lost by the code printing the reason for it. Both
        streams, because argparse uses both: usage and errors on stderr, --help
        on stdout -- and --help has to answer even when jsonout did not import,
        which is why the stdout half is a plain guarded write here.
        """
        if not message:
            return
        if file is sys.stdout:
            # `file is sys.stdout` is also true when both are None, which is
            # what a --help behind a closed fd 1 arrives as; _usable() is what
            # keeps that from being an AttributeError out of argparse. See
            # _usable().
            if not _usable(sys.stdout):
                return
            try:
                sys.stdout.write(message)
                sys.stdout.flush()
            except (BrokenPipeError, OSError, ValueError):
                _silence(sys.stdout)
            return
        _note(message)


class Refused(SystemExit):
    """A configured value this CLI will not dial. Nothing was probed.

    A SystemExit so an in-process caller stops exactly where it always did,
    and str() is still the message — but carrying exit 2 instead of the 1 a
    bare `SystemExit("...")` gives.

    The difference is the whole point. This CLI documents 1 as "a check
    failed", which is a verdict about the live hub, and a run that refused a
    hub.yaml value and opened no socket has no verdict to give. It reported
    one anyway: with `production.host: "192.168.1.202 evil"` in hub.yaml,
    `xh peers --offline` — documented three lines below as exiting 0 and as
    touching nothing — came back as "a check failed", and so did every
    caller that reads this status, including scripts/role.sh's `gw` report.

    2 is the code this module's own epilog already gives that case ("usage
    error — nothing is probed") and the one mesh/meshctl.py has always given
    for the same production.host, read for the same probe, through
    p.error(). Two commands refusing one key in one file for one reason
    should not answer with two different numbers.
    """

    EXIT_CODE = 2

    def __init__(self, message: str) -> None:
        super().__init__(self.EXIT_CODE)
        self.message = message

    def __str__(self) -> str:
        return self.message


def _port(dotted: str, default: str) -> int:
    raw = str(get(dotted, default) or default).strip()
    # isascii() as well as isdigit(): str.isdigit() is true for characters
    # int() refuses outright ("\u00b2", "\u2460"), and the ValueError from
    # int() below came straight out of `xh peers` as a traceback instead of
    # the readable refusal three lines up. It is also true for non-ascii
    # digits int() folds silently ("\uff18\uff10" -> 80), which would probe a
    # port nobody wrote in hub.yaml and report the result as production's.
    # lan/miio_lan.py, lib/miio_info.py and ot/mock_ot.py pair the two checks
    # for the same reason.
    #
    # And a length bound with them, because isdigit() bounds the alphabet and
    # not the count: python refuses to convert a digit string longer than
    # sys.int_info.str_digits_check_threshold, so a hub.yaml port of five
    # thousand nines put the ValueError from int() back on this line — as a
    # traceback out of `xh peers`, which is the failure the check above is
    # here to replace. 65535 is five characters.
    if not (raw.isascii() and raw.isdigit()) or len(raw) > MAX_PORT_DIGITS:
        # Bounded: the values this refuses include the very long ones.
        shown = ascii(raw[:64]) + ("..." if len(raw) > 64 else "")
        raise Refused(f"invalid port for {dotted}: {shown}")
    value = int(raw)
    if not (1 <= value <= 65535):
        raise Refused(f"port out of range for {dotted}: {value}")
    return value


def _config_host() -> str:
    """production.host from hub.yaml, refused unless it is a bare host/IP."""
    raw = get("production.host", DEFAULT_HOST)
    host = safe_host(raw)
    if not host:
        raise Refused(
            f"peers: production.host in hub.yaml is not a bare hostname or IP: "
            f"{str(raw).strip()!r}"
        )
    return host


def _central_resolved(*, offline: bool) -> tuple[str, str]:
    """Return the resolved central host and its source without traceback."""
    if _resolve_central is None:
        return "", "unavailable"
    try:
        # resolve() is env -> production.host now: no mDNS step, offline or not.
        got = _resolve_central()
    except Exception as exc:  # a read-only probe must remain reportable
        if _CentralRefused is not None and isinstance(exc, _CentralRefused):
            return "", "refused"
        return "", "unavailable"
    host = safe_host(got.host)
    return (host, got.source) if host else ("", got.source)


def _host_is_configured() -> bool:
    """True when hub.yaml actually names production.host.

    _config_host() answers an absent key with DEFAULT_HOST, which is what every
    reader of that key in this repo does. The one place the difference is worth
    stating is the headless warning below: its whole job is to tell a caller
    which address is about to be dialled and where that came from, and it said
    "production.host ... from hub.yaml" for a file that names no such key. An
    operator who went and grepped hub.yaml found nothing, and the built-in
    192.168.1.202 -- the one address this project is careful never to reach by
    accident -- was the part the message did not mention.

    A key that is present but blank is not this case: hubconf.get() honours a
    caller default only for an absent key, so a blank one reaches safe_host()
    as "" and _config_host() has already refused it.
    """
    return bool(str(get("production.host", "")).strip())


def _mdns_instance() -> str:
    """production.mdns_instance as the advertiser's guard reads it.

    `get("production.mdns_instance")` with no default reported "" for a key
    that is present but blank — hubconf.get() honours a caller default only for
    an absent key, and this call passed none at all. So this payload said the
    live CAP advertises no instance name while lan/mdns_advertise.py
    production_instance() went on refusing to publish the documented one, which
    is the same disagreement between a report and a gate that xh_prod_did /
    xh_prod_host and luci_shim's identity route were fixed for.

    Report-only, like those two: nothing here dials or publishes the value.
    """
    value = get("production.mdns_instance", DEFAULT_MDNS_INSTANCE)
    return (value.strip() if isinstance(value, str) else "") or DEFAULT_MDNS_INSTANCE


def _local_priority() -> str:
    """local.priority as the advertiser would publish it, not a constant.

    "160.0.0" was written straight into this payload, and into the `election`
    sentence beside it, as though it were a fact about this box. It is a
    hub.yaml key: lan/mdns_advertise.py txt_rdata() publishes local.priority
    as the `version=` value in the _miot-central TXT record — the number the
    App and the live CAP compare — and platform.conf carries the same value as
    ro.sys.priority for the container init that scripts/gw_runlevel.local
    reads ("higher ro.sys.priority wins").

    So `local.priority: 200.0.0` had `xh peers` report priority_local 160.0.0
    and "local stays backup if it ever joins (160 < 192)" while the record
    this box would publish outranks the CAP. That is the disagreement
    _mdns_instance() one field above was written for, and the one
    xh_local_mdns_instance closed for `xh status`: a report must not name the
    number the thing it describes is not using.

    Report-only, like _mdns_instance(): nothing here advertises or dials the
    value. Absent or blank is the documented default, which is how the
    advertiser reads the same key (`_txt_value(get(...)) or DEFAULT_VERSION`),
    and the value is stripped and clamped the way _txt_value() clamps it, so
    the two readers answer with the same string.
    """
    value = get("local.priority", DEFAULT_LOCAL_PRIORITY)
    if not isinstance(value, str):
        return DEFAULT_LOCAL_PRIORITY
    text = _CTRL_RE.sub("", value).strip()[:MAX_PRIORITY_CHARS]
    return text or DEFAULT_LOCAL_PRIORITY


def _rank(priority: str) -> tuple[int, ...] | None:
    """`priority` as the numbers an election compares, or None.

    Dotted ascii decimal fields, at most four of them and at most five digits
    each — the shape hub.yaml, platform.conf and mesh/202-stack.yaml all write
    this value in. isascii() as well as isdigit() for the reason _port() gives:
    int() folds "\uff11\uff16\uff10" onto 160, so a fullwidth field would have this
    report compare a number nobody wrote. None means "not a priority", which
    is an answer the caller has to give rather than guess at.
    """
    parts = priority.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    fields: list[int] = []
    for part in parts:
        if not (part.isascii() and part.isdigit()) or len(part) > 5:
            return None
        fields.append(int(part))
    return tuple(fields)


def _election(local: str, primary: str) -> str:
    """One sentence about which side the native election prefers.

    Derived from the two values reported beside it rather than written out,
    because the whole point of reading local.priority is that this claim
    stops being true when the key changes.
    """
    mine, theirs = _rank(local), _rank(primary)
    if mine is None or theirs is None:
        # ascii() and already clamped: this line reaches a terminal whose
        # codec may be ascii, and the value being unreadable is the reason.
        return (
            f"unknown: local.priority in hub.yaml is not a numeric priority "
            f"({ascii(local)}), so this report will not say which side wins"
        )
    if mine < theirs:
        return f"local stays backup if it ever joins ({local} < {primary})"
    if mine == theirs:
        return (
            f"local ties the primary if it ever joins ({local} = {primary}); "
            f"the election has no lower priority to prefer"
        )
    return (
        f"local would outrank the primary if it ever joins ({local} > "
        f"{primary}); lan_plane.allow_primary is what keeps it out"
    )


def peers(host: str | None = None, offline: bool | None = None) -> dict:
    """Reachability payload for the primary hub. Never writes, never joins.

    `host=None` means production.host from hub.yaml. Sockets open only while
    `offline_mode(offline)` is false, so `peers(offline=False)` under
    `XH_OFFLINE=1` still reports "skipped (offline)" without a probe.
    """
    explicit = host is not None
    if host is None:
        host = _config_host()
    else:
        clean = safe_host(host)
        if not clean:
            raise Refused(f"peers: not a bare hostname or IP: {str(host).strip()!r}")
        host = clean
    skipped = offline_mode(offline)
    if explicit:
        central, central_source = host, "flag"
    else:
        central, central_source = _central_resolved(offline=skipped)
        if not central:
            central, central_source = host, "production.host"
    geek = _port("production.geek_ui_port", "8086")
    mqtt = 18883
    cab = _port("production.cab_meshd_port", "19553")
    priority_local = _local_priority()
    out = {
        "primary": host,
        "central": central,
        "central_source": central_source,
        "mdns_instance": _mdns_instance(),
        "priority_primary": PRIMARY_PRIORITY,
        "priority_local": priority_local,
        "election": _election(priority_local, PRIMARY_PRIORITY),
        "read_only": True,
    }
    if skipped:
        out["checks"] = "skipped (offline)"
        return out
    out["checks"] = {
        f"geek:{geek}": probe_http(f"http://{host}:{geek}/"),
        f"mqtt:{mqtt}": probe_tcp(central, mqtt),
        f"cab_meshd:{cab}": probe_tcp(host, cab),
    }
    return out


def checks_ok(payload: dict) -> bool:
    """True when the geek UI answered 200 and mqtt accepted a connection.

    An offline payload has no checks, so there is nothing to have failed.
    """
    checks = payload.get("checks")
    if not isinstance(checks, dict):
        return True
    geek = any(v == 200 for k, v in checks.items() if k.startswith("geek:"))
    mqtt = any(bool(v) for k, v in checks.items() if k.startswith("mqtt:"))
    return geek and mqtt


_EPILOG = """\
Without --host the target is production.host from hub.yaml, or 192.168.1.202
when hub.yaml names no such key — the headless warning says which. XH_OFFLINE=1
or XH_PEERS_OFFLINE=1 skip the network and cannot be overridden from the command
line; XH_ALLOW_DEFAULT_PEER=1 acknowledges the default target and silences the
headless warning.

exit codes:
  0  geek UI answered 200 and mqtt accepted a connection (or --offline)
  1  a check failed
  2  usage error, or a hub.yaml host/port this command will not dial —
     nothing is probed either way

This never joins, advertises, or writes a file.
"""


def main(argv: list[str] | None = None) -> int:
    ap = _Parser(
        prog="xh peers",
        description="Read-only reachability check for the live primary hub.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        # Only the documented spellings: an abbreviation is as likely a typo as
        # an intent, and a typo must not reach production.host.
        allow_abbrev=False,
    )
    ap.add_argument("--host", default=None,
                    help="override production.host from hub.yaml")
    ap.add_argument("--offline", action="store_true",
                    help="print target/policy only; never touch the network "
                         "(XH_OFFLINE=1 / XH_PEERS_OFFLINE=1 do the same)")
    # A leading bare "help" is how the rest of the CLI spells it (xh mesh help,
    # xh lan help). Only position 0 counts, so it can never swallow the value
    # of a preceding flag such as `--host help`. Print help and stop: an
    # unknown word must not fall through to a network probe.
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "help":
        ap.print_help()
        return 0
    try:
        args = ap.parse_args(argv)
        if args.host is not None and not safe_host(args.host):
            # Refused here rather than in peers() so garbage argv is a usage
            # error (exit 2) like every other one, and still reaches no host.
            ap.error(
                f"--host must be a bare hostname or IP, got {args.host.strip()!r}"
            )
    except SystemExit as exc:  # -h/--help exit 0, usage errors exit 2
        # A Refused raised from _run() is caught below, not here. This arm sees
        # argparse's own statuses, which are ints -- but `int(exc.code or 0)` is
        # a ValueError traceback for a SystemExit carrying a message, and
        # ap.error() above is one edit away from being one.
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code
        _note(f"{code}\n")
        return 1

    offline = offline_mode(args.offline)
    try:
        return _run(args, offline)
    except Refused as exc:
        # The message is what a bare SystemExit would have had the
        # interpreter print; only the status changes. See Refused.
        _note(f"{exc}\n")
        return exc.EXIT_CODE


def _run(args: argparse.Namespace, offline: bool) -> int:
    """The run itself, split out so main() has one place to catch Refused."""
    # host=None means the default split: production.host for geek/cab_meshd,
    # resolved 中枢 for mqtt. Passing _config_host() here would mark every
    # bare `xh peers` as --host and probe MQTT on the CAP, whose :18883 is
    # closed.
    host = args.host.strip() if args.host is not None else None
    # Known risk: with no --host we probe production.host from hub.yaml. An
    # interactive user typed the command and can see what it targets; a
    # headless caller (script, CI, cron) may not expect the network egress, so
    # warn on stderr — but still probe, so `xh peers` / status.sh / role.sh
    # keep their documented stdout and exit codes.
    if (args.host is None and not offline and _headless()
            and not _env_flag("XH_ALLOW_DEFAULT_PEER")):
        # Where the address came from, not just what it is: see
        # _host_is_configured() for why the two cases read differently.
        # `host` is still None here: no --host was passed, and peers()
        # resolves production.host itself. Naming None told the operator
        # nothing about the address about to be dialled.
        named = _config_host()
        origin = (f"probing production.host {named}, as hub.yaml sets it"
                  if _host_is_configured() else
                  f"hub.yaml names no production.host, so this probes the "
                  f"built-in default {named}")
        _note(
            f"warning: no --host given; {origin}. Pass --host explicitly, set "
            f"XH_OFFLINE=1 to skip the network, or set XH_ALLOW_DEFAULT_PEER=1 "
            f"to silence this warning.\n"
        )
    out = peers(host=host, offline=offline)
    if jsonout is None:
        print(json.dumps(out, indent=2))
    else:
        # `xh peers | head -1` and `xh peers | grep -q geek` are ordinary ways
        # to read this, and both close stdout under the writer. print() left
        # the interpreter to fail its last flush and print "Exception ignored
        # in: <_io.TextIOWrapper ...>", which is not something the caller can
        # act on. Same helper lib/device_list.py and lan/miio_scan.py use.
        jsonout.emit(out, indent=2)
    return 0 if checks_ok(out) else 1


def cli(argv: list[str] | None = None) -> int:
    """main()'s status, settled before the interpreter can substitute its own.

    _note() keeps a write from ending the run; this keeps a *deferred* write from
    ending it. See _settle().
    """
    try:
        try:
            return main(argv)
        except SystemExit as exc:
            code = exc.code
            if code is None:
                return 0
            if isinstance(code, int):
                return code
            _note(f"{code}\n")
            return 1
    finally:
        _settle()


if __name__ == "__main__":
    raise SystemExit(cli())
