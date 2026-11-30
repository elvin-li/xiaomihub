#!/usr/bin/env python3
"""Send one miio hello (UDP 54321) and decode the reply. Read-only probe.

usage: miio_probe.py [host [port]]   (defaults: 127.0.0.1 54321)

A loopback probe is always allowed — it is how `xh lan probe` checks this box's
own responder. Any other target puts a datagram on the LAN, so it is refused
while hub.yaml lan_plane.enabled is false, and while XH_OFFLINE=1 /
XH_MIIO_DISCOVER_OFFLINE=1 pins this process offline. scripts/lan.sh refuses the
same targets one layer earlier; this check is what makes running the script
directly behave the same way.

The host is validated before it reaches getaddrinfo(), through
`miio_discover.safe_target` — the grammar that lives beside the sendto() it
protects. A non-ASCII label raises UnicodeError there rather than an OSError,
which used to end the probe in a traceback instead of a message.

TIMEOUT is the whole probe, lookup included: `resolve()` runs it before the
socket is armed and `read_reply()` gets what is left. sendto() would have done
the lookup itself, inside no budget at all — see resolve().

exit codes:
  0  a miio frame came back
  1  no reply, the reply is not a miio frame, or the target did not resolve
  2  usage error — nothing is sent
  3  refused: the target is off loopback while the gate is closed / offline
"""
from __future__ import annotations

import ipaddress
import os
import socket
import sys
import time
from pathlib import Path

def _env_dir(name: str) -> str:
    """One path-valued environment variable, or "" when it names nothing.

    `.get(name, default)` does not fall back for a set-but-blank value and
    Path("") is Path("."), so `XIAOMIHUB_ROOT=` made ROOT/lib a relative
    "lib" and this CLI answered a probe with a traceback. See
    luci/luci_shim.py _env_dir().
    """
    return (os.environ.get(name) or "").strip()


ROOT = Path(_env_dir("XIAOMIHUB_ROOT") or Path(__file__).resolve().parents[1])
# XIAOMIHUB_LIB wins when set, with ROOT/lib behind it, so a stale value in the
# environment is not a bare ImportError.
for _lib in (ROOT / "lib", _env_dir("XIAOMIHUB_LIB")):
    if _lib and str(_lib) not in sys.path:
        sys.path.insert(0, str(_lib))

import jsonout  # noqa: E402
import lanplane  # noqa: E402
from miio_discover import OFFLINE_ENV_VARS, offline_mode, safe_target  # noqa: E402
from miio_frame import HELLO, parse_hello_reply  # noqa: E402

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 54321
# The whole probe: the lookup and the wait for a reply together. See resolve().
TIMEOUT = 2.0
USAGE = "usage: miio_probe.py [host [port]]   (defaults: 127.0.0.1 54321)"


def _say(text: str) -> None:
    """One line of the probe's result on stdout. The verdict is not the write's.

    Every line here was a bare print(), and this was the last CLI in lan/ with
    no guard on either sink. Behind a closed pipe that cost the whole exit
    table: stdout to a pipe is block-buffered, so one short line never reaches
    the fd and CPython's flush at shutdown is the first thing to fail --
    "Exception ignored in: <_io.TextIOWrapper name='<stdout>'>" and exit 120.
    Measured on the tree before this, with `2>&1 | head -0`:

        miio_probe.py --help        ->  120, documented 0
        miio_probe.py 127.0.0.1     ->  120, documented 1 (no responder here)
        miio_probe.py a b c         ->  120, documented 2

    120 is in none of the four codes at the top of this file, and it replaces
    the status rather than adding to it. scripts/lan.sh calls this module
    directly, so its own status was the one being replaced.

    The return value is deliberately dropped. jsonout.write() answers 1 for a
    document it could not write, and 1 here is *"no reply"* -- a claim about the
    host, out of a probe that got one. Same separation lib/mesh_role.py main()
    keeps at the end of a join ("the join verdict, not the write's"): a reply
    that arrived is a fact about the LAN whatever happened to our stdout. That
    is also why this differs from lan/miio_scan.py, whose 1 is not a verdict
    about anything.
    """
    jsonout.write(text + "\n")


def _note(text: str) -> None:
    """One refusal or usage line on stderr. A stderr of None is not stdout.

    These were `print(..., file=sys.stderr)`, and print() resolves its
    destination as `if file is None: file = sys.stdout` -- so with fd 2 closed
    before exec, where sys.stderr *is* None, every one of them was printed on
    stdout instead. stdout is where this probe reports its result, so a reader
    taking the last line got

        refusing miio probe of 10.99.99.99:54321: lan_plane.enabled is false

    on the sink that otherwise carries `<ip>:<port> miio len=... did=...`. The
    exit code was still 3, but the two layers disagree in text: scripts/lan.sh
    refuses the same targets one layer earlier and says so on stderr.

    lib/jsonout.py note_text() latches after the first failure and points the fd
    at /dev/null, so the interpreter's last flush stays quiet too.
    """
    jsonout.note_text(text + "\n")


def _parse_port(raw: str) -> int:
    """The port argument in ascii decimal digits. ValueError -> exit 2.

    int() alone accepts a leading "+", PEP 515 underscores and non-ascii
    decimal digits, so `miio_probe.py 127.0.0.1 ８０` probed port 80 — not the
    port that was typed, and not one this tool has any business on. Same
    grammar as lan/miio_lan.py _port() on the other side of the socket, length
    bound included: isdigit() bounds the alphabet and python refuses to
    convert a digit run past sys.int_info.str_digits_check_threshold.
    """
    text = raw.strip() if isinstance(raw, str) else ""
    if not (text.isascii() and text.isdigit()) or len(text) > 5:
        raise ValueError("expected decimal digits, at most five")
    port = int(text)
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")
    return port


def _host(raw) -> str:
    """The target as a plain host — an IP literal or one DNS name — or "".

    miio_discover.safe_target() is the grammar, not a copy of it here.
    This module carried the name pattern character for character but not the
    numeric-tail check beside it, and that half is what tells an address from
    a name: ipaddress refuses "192.168.010.202", "0xc0.0xa8.0x1.0xca" and
    "3232235978", a name pattern alone accepted all three as hostnames, and
    inet_aton then read them as 192.168.8.202, 192.168.1.202 and
    192.168.1.202. So `xh lan probe 192.168.010.202` put a hello on a host
    nobody typed and reported the reply under the spelling that was typed.

    It cut the other way too. "2130706433" and "127.1" are 127.0.0.1 to the
    resolver but not to ipaddress, so is_loopback() called them LAN targets
    and the loopback probe this tool documents as always allowed came back as
    exit 3, "lan_plane.enabled is false". One spelling per address is what
    makes both answers about the host rather than about the text; it is the
    rule xh_ipv4, miio_info._ipv4 and mdns_advertise.advertisable already
    enforce, and lan/miio_scan.py already borrows safe_target for --target.
    """
    return safe_target(raw)


def is_loopback(host: str) -> bool:
    """True for this box's own address in any spelling this probe accepts.

    `host` has been through _host(), so every address reaching here is
    already canonical and ipaddress can speak for it.
    """
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def loopback_target(raw) -> str:
    """`raw` as a canonical host when it is this box's own address, else "".

    The one question scripts/lan.sh has to answer before it decides whether the
    lan_plane gate applies to a `xh lan probe` target, published here so that
    layer can ask rather than keep a second opinion. Its own opinion was the
    literal set `127.0.0.1|::1|localhost`, and this module accepts every
    loopback address in any spelling it will canonicalize — so `xh lan probe
    127.0.0.2` (a loopback alias, and the ordinary way to reach a second local
    responder) was refused with "lan_plane.enabled is false in hub.yaml", a
    reason about a gate that has nothing to say about loopback, while
    `python3 lan/miio_probe.py 127.0.0.2` sent the hello and reported the
    reply. `LOCALHOST` was the same disagreement one fold further on. The
    docstring at the top of this file promises the two layers refuse the same
    targets; this is what makes that true.
    """
    host = _host(raw)
    return host if host and is_loopback(host) else ""


def refusal(host: str) -> str:
    """Why this hello must not be sent, or "". Loopback is always allowed."""
    if is_loopback(host):
        return ""
    if offline_mode():
        return f"offline mode is pinned ({' / '.join(OFFLINE_ENV_VARS)})"
    if not lanplane.enabled():
        return "lan_plane.enabled is false in hub.yaml"
    return ""


def resolve(host: str, port: int) -> tuple:
    """The sockaddr this hello goes to. Raises OSError / UnicodeError.

    sendto((host, port)) resolves the destination itself, as part of the
    send — and inside no budget at all. getaddrinfo() blocks on the
    resolver's schedule instead of ours: glibc's default is a 5s timeout per
    nameserver, tried twice, per entry in /etc/resolv.conf, so
    `xh lan probe gw.local` against a DNS server that drops queries sat for
    half a minute before the 2s this tool documents even started. A probe
    whose whole point is a bounded question about one host had no bound.

    There is no timeout to hand getaddrinfo, so the lookup is not
    interrupted — it is *charged*: doing it here rather than inside sendto()
    is what lets main() start the clock before it and give read_reply() what
    is left. A name that costs more than TIMEOUT ends the probe with a
    message naming the lookup, not with a hello sent past the deadline.

    AF_INET, because that is the socket the datagram leaves from. An IPv6
    literal — safe_target() accepts one, bare or bracketed — is a gaierror
    here rather than the "address family not supported" OSError it used to
    be at the sendto, and either way it is one message and exit 1.
    """
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
    if not infos:  # pragma: no cover - getaddrinfo raises instead
        raise OSError(f"no address for {host}")
    return infos[0][4]


def read_reply(sock, timeout: float, now=time.monotonic):
    """(parsed frame, peer, raw) for the first miio reply within `timeout`.

    Returns (None, None, None) when nothing arrived at all, and
    (None, peer, raw) when something did but no miio frame was among it —
    which is what keeps the "not a miio frame" diagnostic below.

    One recvfrom() used to be the whole answer, so the first datagram to
    land on this ephemeral port decided the exit code whether or not it had
    anything to do with the hello. That is not hypothetical on the target
    this tool documents: SO_BROADCAST is set and safe_target() accepts a
    broadcast address, so a probe of the segment is answered by everything
    on it, and one non-miio speaker replying first reported the device as
    absent.

    `timeout` is one monotonic deadline for the whole read rather than a
    per-recvfrom budget, so the wait is bounded at the documented 2s no
    matter how many datagrams arrive: every pass either returns or spends
    real time, and a peer sending junk in a loop only spends it faster.
    """
    deadline = now() + float(timeout)
    other_peer = None
    other_raw = None
    while True:
        left = deadline - now()
        if left <= 0:
            return None, other_peer, other_raw
        sock.settimeout(left)
        try:
            data, peer = sock.recvfrom(1024)
        except (TimeoutError, socket.timeout):
            return None, other_peer, other_raw
        parsed = parse_hello_reply(data)
        if parsed:
            return parsed, peer, data
        if other_raw is None:
            # The first one is kept, not the last: it is the likeliest to be
            # the target's, and it only ever feeds a diagnostic line.
            other_peer, other_raw = peer, data


def main(argv: list[str] | None = None, now=time.monotonic) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in ("-h", "--help", "help"):
        _say(USAGE)
        return 0
    if len(args) > 2:
        _note(f"unexpected argument {args[2]!r}\n{USAGE}")
        return 2
    host = _host(args[0]) if args else DEFAULT_HOST
    if not host:
        _note(f"bad host {args[0]!r}\n{USAGE}")
        return 2
    try:
        port = _parse_port(args[1]) if len(args) > 1 else DEFAULT_PORT
    except ValueError as exc:
        _note(f"bad port {args[1]!r}: {exc}")
        return 2
    why = refusal(host)
    if why:
        _note(f"refusing miio probe of {host}:{port}: {why}")
        _note(f"  loopback probe is allowed: miio_probe.py {DEFAULT_HOST}")
        return 3
    # One deadline for the whole probe, started before the lookup: it is the
    # part with no bound of its own. See resolve().
    deadline = now() + TIMEOUT
    try:
        dest = resolve(host, port)
    # UnicodeError as well as OSError: safe_target() has already refused every
    # non-ASCII spelling, so this is the belt to that brace — a lookup must not
    # end the probe in a traceback.
    except (OSError, UnicodeError) as exc:
        _say(f"{host}:{port} lookup failed: {exc}")
        return 1
    left = deadline - now()
    if left <= 0:
        # No socket either: there is nothing left to wait for a reply with.
        _say(f"{host}:{port} no reply: the {TIMEOUT:g}s budget "
             f"went on the lookup")
        return 1
    # `with` so the fd is released on every path, including a setsockopt or
    # settimeout that fails before the first send.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.settimeout(left)
            sock.sendto(HELLO, dest)
            parsed, peer, data = read_reply(sock, left, now=now)
        except OSError as exc:
            _say(f"{host}:{port} send/recv failed: {exc}")
            return 1
    if not parsed:
        if data is None:
            _say(f"{host}:{port} no reply")
        else:
            _say(f"{peer[0]} not a miio frame: {data[:8].hex()}")
        return 1
    _say(
        f"{peer[0]}:{port} miio len={parsed['length']} unknown={parsed['unknown']} "
        f"did={parsed['did']} stamp={parsed['stamp']}s "
        f"token={'present' if parsed['token_present'] else 'withheld'}"
    )
    return 0


def cli(argv: list[str] | None = None) -> int:
    """main()'s status, settled before the interpreter can substitute its own.

    _say() and _note() keep a write from ending the run; this keeps a *deferred*
    write from ending it, which is the half that produced the 120 in _say()'s
    docstring: nothing this module writes reaches the fd until something flushes
    it, and behind a pipe the first flush is CPython's own at shutdown, where a
    failure cannot be absorbed.

    lib/device_list.py cli(), lib/mesh_role.py cli() and lan/miio_scan.py cli()
    are this wrapper. See lib/jsonout.py settle().
    """
    try:
        try:
            return main(argv)
        except SystemExit as exc:
            return jsonout.exit_status(exc)
    finally:
        jsonout.settle()


if __name__ == "__main__":
    raise SystemExit(cli())
