#!/usr/bin/env python3
"""Read-only reachability check for the live primary hub (never joins or advertises).

Probes `production.host` (geek UI, cab_meshd) and resolved central host (mqtt:18883)
with bounded wall-clock deadlines, refusing HTTP redirects and proxies. Pass `--offline`
or set `XH_OFFLINE=1` / `XH_PEERS_OFFLINE=1` to skip all sockets. Exit codes: 0 on pass
or offline, 1 on failed check, 2 on usage error or refused config.
"""
from __future__ import annotations

import argparse
import contextlib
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
    from hubconf import get as _hub_get
except ImportError as exc:  # incomplete checkout / broken PYTHONPATH
    _HUBCONF_ERROR = exc
    _hub_get = None
else:
    _HUBCONF_ERROR = None

try:
    from central_host import (
        CentralRefused as _CentralRefused,
        resolve as _resolve_central,
    )
except ImportError:
    _CentralRefused = None
    _resolve_central = None

try:
    import jsonout
except ImportError:  # --help must work without lib/jsonout.py
    jsonout = None

_stderr_lost = False


def _usable(stream, method: str = "write") -> bool:
    """True when `stream` supports `method` (guards closed-fd `None` streams)."""
    return hasattr(stream, method)


def _silence(stream) -> None:
    """Redirect `stream`'s fd to /dev/null after a broken write or flush."""
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    with contextlib.suppress(OSError, ValueError, AttributeError):
        os.dup2(fd, stream.fileno())
    os.close(fd)


def _note(text: str) -> None:
    """Write `text` to stderr, latching and silencing on broken pipe."""
    global _stderr_lost
    if _stderr_lost or not text:
        return
    if not _usable(sys.stderr):
        _stderr_lost = True
        return
    try:
        sys.stderr.write(text)
        sys.stderr.flush()
    except (BrokenPipeError, OSError, ValueError):
        _stderr_lost = True
        _silence(sys.stderr)


def _settle() -> None:
    """Flush stdout/stderr before shutdown so closed pipes are absorbed quietly."""
    for stream in (sys.stdout, sys.stderr):
        if not _usable(stream, "flush"):
            continue
        try:
            stream.flush()
        except (BrokenPipeError, OSError, ValueError):
            _silence(stream)


DEFAULT_HOST = "192.168.1.202"
DEFAULT_MDNS_INSTANCE = "xiaomi-gateway-hub1-0001"
DEFAULT_LOCAL_PRIORITY = "160.0.0"
PRIMARY_PRIORITY = "192.0.0"

# Matches lan/mdns_advertise.py _txt_value() bounds and control charset.
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
MAX_PRIORITY_CHARS = 128

OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_PEERS_OFFLINE")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})

# Bare hostname/IPv4 or bracketed IPv6 literal; excludes leading '-' and URLs/userinfo.
_HOST_RE = re.compile(r"^(?:[A-Za-z0-9._][A-Za-z0-9._\-]{0,252}|\[[0-9A-Fa-f:.]{2,45}\])$")

MAX_PORT_DIGITS = 5


def get(dotted: str, default: str | None = None):
    """Look up a `hub.yaml` key, deferring errors until a lookup actually runs."""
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
    """True when stdin is absent, closed, or not a TTY."""
    stream = sys.stdin
    if stream is None:
        return True
    try:
        return not stream.isatty()
    except (OSError, ValueError, AttributeError):
        return True


def offline_mode(explicit: bool | None = None) -> bool:
    """True when `XH_OFFLINE`/`XH_PEERS_OFFLINE` is set or `explicit` is truthy."""
    if any(_env_flag(name) for name in OFFLINE_ENV_VARS):
        return True
    return bool(explicit)


def safe_host(value: object) -> str:
    """Return bare hostname/IP, or '' if invalid."""
    text = "" if value is None else str(value).strip()
    return text if _HOST_RE.fullmatch(text) else ""


def _connect_bounded(address, timeout, source_address=None, *,
                     deadline: float, now=time.monotonic):
    """Resolve and connect to `address` within `deadline` (charged across lookup + addresses)."""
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
    """True when `host:port` accepts a connection within `timeout`; False offline."""
    if offline_mode():
        return False
    target = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        with _connect_bounded((target, port), timeout,
                              deadline=time.monotonic() + timeout):
            return True
    except (OSError, ValueError):
        return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse 3xx redirects so HTTP probes surface the actual status code."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _DeadlineReader(io.RawIOBase):
    """Raw reader that updates socket timeout from a single monotonic deadline."""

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
    """HTTPResponse whose reads draw from one probe deadline."""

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
    """HTTPHandler enforcing optional per-request `xh_deadline` across connect and read."""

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


# Proxy handling is disabled so LAN probes never egress via http_proxy.
_LAN_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), _NoRedirect, _DeadlineHTTPHandler
)

HTTP_BUDGET = 2.0


def probe_http(url: str) -> int:
    """Return HTTP status for `url`, or 0 when unreachable or offline."""
    if offline_mode():
        return 0
    try:
        req = urllib.request.Request(url)
        req.xh_deadline = time.monotonic() + HTTP_BUDGET
        with _LAN_OPENER.open(req, timeout=HTTP_BUDGET) as r:
            return int(getattr(r, "status", 0) or 0)
    except urllib.error.HTTPError as e:
        return int(e.code)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, HTTPException):
        return 0


class _Parser(argparse.ArgumentParser):
    """Usage errors exit 2 and point at --help instead of probing anything."""

    def error(self, message):
        # Pass sys.stderr explicitly so None does not fall back to stdout.
        self._print_message(self.format_usage(), sys.stderr)
        _note(f"{self.prog}: error: {message}\n")
        _note(f"try: {self.prog} --help\n")
        raise SystemExit(2)

    def _print_message(self, message, file=None):
        """Guard argparse stdout/stderr writes against closed or None streams."""
        if not message:
            return
        if file is sys.stdout:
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
    """Invalid configured target; exits 2 without probing."""

    EXIT_CODE = 2

    def __init__(self, message: str) -> None:
        super().__init__(self.EXIT_CODE)
        self.message = message

    def __str__(self) -> str:
        return self.message


def _port(dotted: str, default: str) -> int:
    raw = str(get(dotted, default) or default).strip()
    if not (raw.isascii() and raw.isdigit()) or len(raw) > MAX_PORT_DIGITS:
        shown = ascii(raw[:64]) + ("..." if len(raw) > 64 else "")
        raise Refused(f"invalid port for {dotted}: {shown}")
    value = int(raw)
    if not (1 <= value <= 65535):
        raise Refused(f"port out of range for {dotted}: {value}")
    return value


def _config_host() -> str:
    """Return `production.host` from `hub.yaml`, refusing non-bare hosts/IPs."""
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
        got = _resolve_central()
    except Exception as exc:
        if _CentralRefused is not None and isinstance(exc, _CentralRefused):
            return "", "refused"
        return "", "unavailable"
    host = safe_host(got.host)
    return (host, got.source) if host else ("", got.source)


def _host_is_configured() -> bool:
    """True when `hub.yaml` explicitly sets `production.host`."""
    return bool(str(get("production.host", "")).strip())


def _mdns_instance() -> str:
    """Return `production.mdns_instance` or `DEFAULT_MDNS_INSTANCE` if absent/blank."""
    value = get("production.mdns_instance", DEFAULT_MDNS_INSTANCE)
    return (value.strip() if isinstance(value, str) else "") or DEFAULT_MDNS_INSTANCE


def _local_priority() -> str:
    """Return sanitized `local.priority` matching `mdns_advertise._txt_value` bounds."""
    value = get("local.priority", DEFAULT_LOCAL_PRIORITY)
    if not isinstance(value, str):
        return DEFAULT_LOCAL_PRIORITY
    text = _CTRL_RE.sub("", value).strip()[:MAX_PRIORITY_CHARS]
    return text or DEFAULT_LOCAL_PRIORITY


def _rank(priority: str) -> tuple[int, ...] | None:
    """Parse dotted ASCII decimal priority into comparable integer tuple, or None."""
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
    """Summarize mesh election preference between `local` and `primary` priorities."""
    mine, theirs = _rank(local), _rank(primary)
    if mine is None or theirs is None:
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
    """Build reachability payload for the primary hub (never writes or joins)."""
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
    """True when geek UI returned 200 and mqtt accepted TCP (or checks are skipped)."""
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
        allow_abbrev=False,
    )
    ap.add_argument("--host", default=None,
                    help="override production.host from hub.yaml")
    ap.add_argument("--offline", action="store_true",
                    help="print target/policy only; never touch the network "
                         "(XH_OFFLINE=1 / XH_PEERS_OFFLINE=1 do the same)")
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "help":
        ap.print_help()
        return 0
    try:
        args = ap.parse_args(argv)
        if args.host is not None and not safe_host(args.host):
            ap.error(
                f"--host must be a bare hostname or IP, got {args.host.strip()!r}"
            )
    except SystemExit as exc:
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
        _note(f"{exc}\n")
        return exc.EXIT_CODE


def _run(args: argparse.Namespace, offline: bool) -> int:
    """Execute the peer probe and emit JSON output."""
    host = args.host.strip() if args.host is not None else None
    if (args.host is None and not offline and _headless()
            and not _env_flag("XH_ALLOW_DEFAULT_PEER")):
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
        jsonout.emit(out, indent=2)
    return 0 if checks_ok(out) else 1


def cli(argv: list[str] | None = None) -> int:
    """Run `main(argv)` and settle stdio streams before exit."""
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
