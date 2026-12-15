#!/usr/bin/env python3
"""Send one miio hello (UDP 54321) and decode the reply. Read-only probe.

usage: miio_probe.py [host [port]]   (defaults: 127.0.0.1 54321)

Loopback targets are always allowed; LAN targets are refused when
hub.yaml lan_plane.enabled is false or XH_OFFLINE / XH_MIIO_DISCOVER_OFFLINE
is set. TIMEOUT covers both DNS resolution and waiting for a reply.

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
    return (os.environ.get(name) or "").strip()


ROOT = Path(_env_dir("XIAOMIHUB_ROOT") or Path(__file__).resolve().parents[1])
# Keep ROOT/lib behind XIAOMIHUB_LIB as a fallback for stale env overrides.
for _lib in (ROOT / "lib", _env_dir("XIAOMIHUB_LIB")):
    if _lib and str(_lib) not in sys.path:
        sys.path.insert(0, str(_lib))

import jsonout
import lanplane
from miio_discover import OFFLINE_ENV_VARS, offline_mode, safe_target
from miio_frame import HELLO, parse_hello_reply

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 54321
TIMEOUT = 2.0
USAGE = "usage: miio_probe.py [host [port]]   (defaults: 127.0.0.1 54321)"


def _say(text: str) -> None:
    """Write probe output to stdout without letting a broken pipe alter exit status."""
    jsonout.write(text + "\n")


def _note(text: str) -> None:
    """Write a refusal or usage line to stderr (never falls back to stdout)."""
    jsonout.note_text(text + "\n")


def _parse_port(raw: str) -> int:
    """Parse an ASCII decimal port in 1..65535 (at most 5 digits)."""
    text = raw.strip() if isinstance(raw, str) else ""
    if not (text.isascii() and text.isdigit()) or len(text) > 5:
        raise ValueError("expected decimal digits, at most five")
    port = int(text)
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")
    return port


def _host(raw) -> str:
    """Validate and canonicalize host via miio_discover.safe_target, or return ""."""
    return safe_target(raw)


def is_loopback(host: str) -> bool:
    """Return True if canonical `host` is localhost or a loopback IP."""
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def loopback_target(raw) -> str:
    """Return canonical host when `raw` is a loopback target, else ""."""
    host = _host(raw)
    return host if host and is_loopback(host) else ""


def refusal(host: str) -> str:
    """Return refusal reason for non-loopback targets, or "" if allowed."""
    if is_loopback(host):
        return ""
    if offline_mode():
        return f"offline mode is pinned ({' / '.join(OFFLINE_ENV_VARS)})"
    if not lanplane.enabled():
        return "lan_plane.enabled is false in hub.yaml"
    return ""


def resolve(host: str, port: int) -> tuple:
    """Resolve `host:port` for IPv4 UDP before arming the socket. Raises OSError."""
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
    if not infos:
        raise OSError(f"no address for {host}")
    return infos[0][4]


def read_reply(sock, timeout: float, now=time.monotonic):
    """Drain datagrams until a valid miio hello reply arrives or `timeout` expires.

    Returns (parsed, peer, raw), (None, first_non_miio_peer, raw), or (None, None, None).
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
    deadline = now() + TIMEOUT
    try:
        dest = resolve(host, port)
    except (OSError, UnicodeError) as exc:
        _say(f"{host}:{port} lookup failed: {exc}")
        return 1
    left = deadline - now()
    if left <= 0:
        _say(f"{host}:{port} no reply: the {TIMEOUT:g}s budget went on the lookup")
        return 1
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
    """Run main() and settle stdout/stderr before interpreter shutdown."""
    try:
        try:
            return main(argv)
        except SystemExit as exc:
            return jsonout.exit_status(exc)
    finally:
        jsonout.settle()


if __name__ == "__main__":
    raise SystemExit(cli())
