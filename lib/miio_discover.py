"""Read-only UDP miio hello discover. No encrypted methods, no tokens in output.

A `discover()` puts a miio hello on the wire: a UDP broadcast to
255.255.255.255 and to the local /24, plus unicast probes at
`production.host`. `XH_OFFLINE=1` / `XH_MIIO_DISCOVER_OFFLINE=1` turn that
off — see `offline_mode`. Offline means no packet and no socket at all, so a
CI job or a laptop off the LAN can pin the whole process.

Every destination a hello goes to is checked here, next to the sendto()
that consumes it — see `safe_target`. That includes `production.host` from
hub.yaml (`production_target`), which this module reads for itself.

`timeout` is the whole scan, the name lookups included: `resolve()` turns
every destination into a sockaddr before the socket is armed, and what is
left of the budget is what the replies are collected for. sendto() would
have done those lookups itself, inside no budget at all — see `resolve`.

`luci_init_info` is the one HTTP call here, and it reads a device that just
answered a broadcast — i.e. whoever got there first. It is therefore built
the same way lib/device_list.py builds its GETs: no redirects (a 3xx would
move a "read-only LAN probe" onto a host we never chose, which is exactly
the cloud call this repo does not make), no proxy (an inherited http_proxy
must not turn a LAN read into egress), a capped body, a target that has to
be a canonical unicast IPv4 before it is interpolated into a URL, and one
monotonic deadline for the whole request rather than a socket timeout per
recv — see `_read_bounded`, whose twin is `_read_capped` there.
"""

from __future__ import annotations

import functools
import http.client
import io
import ipaddress
import json
import math
import os
import re
import socket
import time
import urllib.request
from http.client import HTTPException
from pathlib import Path
from urllib.error import URLError

from miio_frame import HELLO, is_hello, parse_hello_reply

_DEFAULT_PROD = "192.168.1.202"

# Env switches that pin this module offline. Shared spelling with
# lib/device_list.py and scripts/peers.py (XH_OFFLINE) plus a module-scoped
# one for callers that only want the miio hellos to stop.
OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MIIO_DISCOVER_OFFLINE")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})

# Upper bound on distinct (ip, did) rows kept from a single scan. A hostile or
# broken peer can spray unique dids faster than the timeout expires; without a
# cap `found` would grow unbounded. A LAN never holds this many miio devices.
_MAX_DEVICES = 512

# init_info is a few hundred bytes of JSON. The peer answering is whatever
# replied to a broadcast, so an unbounded read() is an invitation to stream
# until the process is killed.
_MAX_BODY_BYTES = 256 * 1024

# Same ceiling lib/mesh_view.py and lib/device_list.py put on inventory.json.
_MAX_INVENTORY_BYTES = 1 << 20

# Longest name/model enrich() will fold onto a row. inventory.json is capped at
# a megabyte in total, so one name may be most of that, and this is a field a
# scan prints as a column and emits in a JSON document. Same bound and same
# reason as lib/miio_info.py _MAX_FIELD.
_MAX_LABEL = 128
# Every character that ends a line for python, not only the C0 block: \x85 NEL,
# \u2028 LINE SEPARATOR and \u2029 PARAGRAPH SEPARATOR are what
# str.splitlines() splits on beyond `[\x00-\x1f\x7f]`, and a scan row is
# printed as a line and read out of a container log. The rest of C1 goes with
# them; nothing legitimate in a name or a model is in \x80-\x9f. Same set as
# lib/miio_info.py _CTRL_RE (the did/model/mac of the same identity),
# lib/identity_store.py and lib/device_list.py _LABEL_CTRL_RE.
_LABEL_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

# Longest a single scan may hold its socket, whatever the caller asked for.
# Same number lan/miio_scan.py refuses at the CLI and lib/device_list.py
# clamps to on the HTTP side.
MAX_TIMEOUT_S = 30.0


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_FLAGS


def offline_mode(explicit: bool | None = None) -> bool:
    """True when this process must not send a miio hello.

    `XH_OFFLINE=1` (the repo-wide switch `xh peers` and `xh devices` already
    honour) or the narrower `XH_MIIO_DISCOVER_OFFLINE=1` set it. They are a
    floor, not a default: `explicit=False` cannot re-enable the broadcast
    while one of them is set, so a caller deep in the shim cannot undo the
    operator's decision. With neither set, the caller decides and the
    historical behaviour (always probe) is unchanged.
    """
    if any(_env_flag(name) for name in OFFLINE_ENV_VARS):
        return True
    return bool(explicit)


# One dotted DNS name: labels of letters, digits and inner dashes. IP
# literals are recognised separately by ipaddress.
#
# Matched with fullmatch(), never match(): Python's `$` also matches just
# before a newline that ends the string, so `.match()` read "evil.example\n"
# as a legal name. safe_target() strips first, which is why nothing shipped
# broken here, but the one thing this pattern exists to do is hold a
# destination to a charset, and a charset checked with `match()` admits a
# character it does not list. lib/identity_store.py _uci_safe() is where that
# did ship broken.
_NAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\.?$"
)

# A name whose last label is numeric — decimal, or the "0x" form — which RFC
# 1123 §2.1 says a hostname's top label is not. ipaddress has already had its
# say by the time this is consulted, so what is left is a value spelled like an
# address that is not a canonical one, and getaddrinfo does not read it as a
# name either: inet_aton's grammar takes hex and octal fields and packs a short
# form into the last octet, so "192.168.010.202" is 192.168.8.202 to the
# resolver and ten-dot-two-oh-two to whoever typed it, while "3232235978" and
# "0xc0.0xa8.0x1.0xca" are 192.168.1.202 with nothing about them saying so.
# lib/identity_store._dotted_quad spells that whole grammar out because
# is_production_host has to see through it; here there is nothing to see
# through — one spelling per address is the requirement, the same one xh_ipv4,
# miio_info._ipv4 and mdns_advertise.advertisable enforce.
_NUMERIC_TAIL_RE = re.compile(r"(?:^|\.)(?:[0-9]+|0[xX][0-9A-Fa-f]*)\.?$")

# Bound on a refused value in a message: hub.yaml is hand-edited and can make
# it arbitrarily long. Same treatment scripts/status.sh and
# mesh/backends/xiaomi_cab.py give a target they have decided not to dial.
_MAX_SHOWN = 64


def safe_target(value) -> str:
    """`value` as a host sendto() may have, or "".

    The grammar lives here, beside the socket, rather than in one caller.
    lan/miio_scan.py has always applied it to `--target` for exactly the
    reasons below, but the *default* target — `production.host` out of
    hub.yaml, present on every single scan — reached sendto() untouched, and
    so did any list an in-process caller passed in:

      * a non-ASCII label is not an OSError. getaddrinfo runs the value
        through IDNA first, and a character it cannot encode raises
        TypeError ("encoding of hostname failed") — neither an OSError nor a
        UnicodeError, so it walked past the `except OSError: continue` in
        discover()'s send loop and out of discover(), whose contract is a
        list of rows. `production.host: "。192.168.1.202"` was a traceback
        out of `xh lan discover`;
      * the non-ASCII spellings that *do* encode are worse than a crash,
        because IDNA folds them: "１９２.168.1.202" is 192.168.1.202 to
        getaddrinfo and "ｅｖｉｌ.example" is evil.example, so the hello went to
        a host nobody wrote in hub.yaml. This is the same fold this module
        already refuses one field to the right, for local.luci_port;
      * "http://192.168.1.202/", "1@evil.example" and a value with a space or
        a glued port are a DNS query for somebody else's name, out of a probe
        documented as LAN-local. scripts/peers.py safe_host(),
        mesh/backends/xiaomi_cab.py safe_host() and xh_host in
        scripts/lib.sh all refuse the same key;
      * "192.168.010.202" and "3232235978" are alternate inet_aton spellings
        of an address rather than names, and not of the address they read as
        — see _NUMERIC_TAIL_RE. ipaddress refuses them; a name pattern alone
        let them straight back through as hostnames.

    IPv6 literals are accepted bare and bracketed and returned bare, the way
    mesh/backends/xiaomi_cab.py safe_host() does it: the discover socket is
    AF_INET, so one is a plain OSError at the sendto rather than a lookup.
    Scope ids (`fd00::1%en0`) are refused there and refused here.
    """
    text = value.strip() if isinstance(value, str) else ""
    if not text or len(text) > 253 or not text.isascii() or "%" in text:
        return ""
    if len(text) > 2 and text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if not _NAME_RE.fullmatch(text) or _NUMERIC_TAIL_RE.search(text):
        return ""
    return text


def shown_target(value) -> str:
    """A refused destination, bounded, for one message."""
    text = value.strip() if isinstance(value, str) else str(value)
    return repr(text[:_MAX_SHOWN] + "..." if len(text) > _MAX_SHOWN else text)


def production_target() -> tuple[str, str]:
    """(production.host as a hello destination, why it was refused).

    Exactly one is set. There is no safer default: probing 192.168.1.202
    because hub.yaml named something else is not one, so an unusable value
    drops out of the target list and the reason names the key — the same
    answer scripts/status.sh and scripts/lan-ip.sh give for it.

    "Named something else" includes naming nothing. `get("production.host")`
    was called with no default and then defaulted here with `or`, so
    `production.host:` written with no value was indistinguishable from a
    hub.yaml that never mentions the key — and this reader answered both with
    192.168.1.202. That is a hello on the wire to the live CAP out of a config
    that stopped naming a gateway, and `xh devices --scan` reaches it with
    every lan_plane gate still false.

    The default belongs to get(), which hands it back only for an *absent*
    key. That is how scripts/peers.py _config_host(), mesh/meshctl.py
    _config_host(), lib/mesh_role.py _cab_host() and lib/device_list.py
    _production_host() all read this key, and a blank one is a refusal in each
    of them. The xh_prod_host / xh_hub_named fallbacks in scripts/lib.sh do
    substitute the documented address for a blank key, but they are
    report-only — "probe targets read the key themselves and keep refusing a
    blank one, because a host nobody wrote must not be dialled on the strength
    of a fallback".

    An unreadable hubconf stays the documented default: a tree with no
    hub.yaml on it is a broken install, not a config that declined to name a
    gateway.
    """
    try:
        from hubconf import get

        raw = str(get("production.host", _DEFAULT_PROD) or "").strip()
    except Exception:
        raw = _DEFAULT_PROD
    host = safe_target(raw)
    if host:
        return host, ""
    return "", (
        f"production.host in hub.yaml is not a bare hostname or IP: "
        f"{shown_target(raw)}"
    )


def _default_targets() -> list[str]:
    host, _why = production_target()
    out: list[str] = []
    for ip in (host, "127.0.0.1"):
        if ip and ip not in out:
            out.append(ip)
    return out


def resolve(host: str, port: int) -> tuple:
    """The sockaddr a hello for `host` goes to. Raises OSError / UnicodeError.

    sendto((host, port)) resolves the destination itself, as part of the
    send — and inside no budget at all. `timeout` bounded the phase that
    collects replies; getaddrinfo() blocks on the resolver's schedule
    instead of ours, and glibc's default is a 5s timeout per nameserver,
    tried twice, per entry in /etc/resolv.conf. So a `production.host`
    written as a name (or an `xh lan scan --target` that is one) pointed at a
    DNS server that drops queries sat for half a minute before the 2s the
    scan was asked for even started, and neither `--timeout` nor the
    lan_plane gate had anything to say about that half minute.

    There is no timeout to hand getaddrinfo, so the lookup is not
    interrupted — it is *charged*: doing it here rather than inside sendto()
    is what lets discover() start the clock before it and give _collect()
    what is left. lan/miio_probe.py resolve() is the same fix on the
    one-host path.

    A canonical IPv4 literal is not a question, so it does not become one.
    safe_target() has already established that such a value is one spelling
    of one address, and `(addr, port)` is the sockaddr getaddrinfo would
    build for it — which keeps a default scan (both broadcasts, and a
    `production.host` that is an address) costing no lookups at all, and
    keeps this module's own tests off the resolver.

    AF_INET, because that is the socket the datagram leaves from. An IPv6
    literal — safe_target() accepts one, bare or bracketed — is a gaierror
    here rather than the "address family not supported" OSError it used to
    be at the sendto, and either way that destination is dropped.
    """
    try:
        ipaddress.IPv4Address(host)
    except ValueError:  # a name, so it does have to be looked up
        pass
    else:
        return (host, port)
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
    if not infos:  # pragma: no cover - getaddrinfo raises instead
        raise OSError(f"no address for {host}")
    return infos[0][4]


def _hosts(value) -> list:
    """`value` as a list of destinations, from a caller that passed one host.

    `list("gw.local")` is eight one-character hostnames, six of which
    safe_target() accepts as names — so `discover(targets="gw.local")` was
    six DNS queries for `g`, `w`, `l`, `o`, `c` and `a` and no hello to the
    host that was named. discover() is public and lib/mesh_view.py and
    lib/device_list.py both call it, so this is the same defensive shape
    check enrich() makes on its own `devices` argument.
    """
    if isinstance(value, (str, bytes)):
        return [value]
    try:
        return list(value)
    except TypeError:
        return [value]


def _note(on_drop, host: str, why: str) -> None:
    """Tell the caller about a destination that got no hello. Never raises.

    A callback rather than a write: this module is imported by the shim's
    request path (lib/mesh_view.py) as well as by a CLI, and a library that
    prints has no way to tell the two apart. lan/miio_scan.py passes one and
    turns it into the stderr line it already prints for the destinations it
    refuses; every other caller passes nothing and this is a no-op.
    """
    if on_drop is None:
        return
    try:
        on_drop(host, why)
    except Exception:
        # A diagnostic must not be the thing that ends the scan.
        pass


def _destinations(
    hosts: list, port: int, deadline: float, now, on_drop=None
) -> list[tuple]:
    """The sockaddrs a hello goes to, resolved inside the scan's budget.

    Through safe_target(), not `if addr`: this is the sendto() the grammar
    exists for, and lib/mesh_view.py and lib/device_list.py call discover()
    without passing a target list of their own, so the check cannot live in
    one caller. A destination that is not a host is dropped rather than
    handed to getaddrinfo — see safe_target for what it costs to hand it
    over.

    The dedupe is the one _default_targets() does, moved next to the socket
    and one layer more accurate: it used to be by spelling, and the resolver
    is what tells two spellings of one host apart, so `localhost` alongside
    `127.0.0.1` is one hello rather than two.

    A destination that does not resolve is dropped, not fatal — a scan is a
    question put to several hosts and one bad name must not silence the
    broadcasts. The budget is re-checked before each lookup, so a name that
    spends what is left of it costs the *remaining* names rather than the
    whole command; that is the only bound available, since getaddrinfo takes
    no timeout.

    Both of those drops go to `on_drop`, because a scan that quietly probed
    one host fewer looks exactly like a scan that found nothing there — the
    reason lan/miio_scan.py already says "not probing production.host" out
    loud. A destination safe_target() refuses does not: both entry points
    report that one themselves, argparse for `--target` and
    production_target() for hub.yaml's.
    """
    dests: list[tuple] = []
    seen: set[str] = set()
    for addr in hosts:
        host = safe_target(addr)
        if not host or host in seen:
            continue
        seen.add(host)
        if now() >= deadline:
            # The fact, not the mechanism: with the budget gone this
            # destination gets no hello whether or not it needed a lookup,
            # and a `timeout` of 0 arrives here having spent nothing.
            _note(on_drop, host, "the scan's budget was gone before its turn")
            continue
        try:
            dest = resolve(host, port)
        # TypeError as well: safe_target() has already refused every
        # non-ASCII spelling, but getaddrinfo answers one with "encoding of
        # hostname failed" — a TypeError, not a UnicodeError — and this
        # function's whole job is that discover() returns rows.
        except (OSError, UnicodeError, TypeError) as exc:
            _note(on_drop, host, f"lookup failed: {exc}")
            continue
        if dest not in dests:
            dests.append(dest)
    return dests


def _iface_broadcast() -> str | None:
    """RFC1918 /24 directed broadcast from the route to 192.0.2.1, or None."""
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("192.0.2.1", 9))
            host = probe.getsockname()[0]
        finally:
            probe.close()
        parts = host.split(".")
        if len(parts) != 4:
            return None
        a, b, c, _d = (int(p) for p in parts)
        # Only 192.168/16 is safely treated as /24 here; skip if unsure.
        if a == 192 and b == 168:
            return f"{a}.{b}.{c}.255"
        return None
    except (OSError, ValueError, IndexError):
        return None


def _default_broadcasts() -> list[str]:
    if offline_mode():
        # No destination, and no route-probe socket to find the /24 either.
        return []
    out = ["255.255.255.255"]
    extra = _iface_broadcast()
    if extra and extra not in out:
        out.append(extra)
    return out


def discover(
    *,
    timeout: float = 2.0,
    port: int = 54321,
    broadcasts: list[str] | None = None,
    targets: list[str] | None = None,
    sock: socket.socket | None = None,
    offline: bool | None = None,
    now=time.monotonic,
    on_drop=None,
) -> list[dict]:
    """Broadcast a miio hello and collect the replies for `timeout` seconds.

    `timeout` is the whole scan and the name lookups are part of it: every
    destination is resolved first, out of the same budget, and _collect()
    waits with what is left. See resolve().

    Returns [] immediately — no packet sent, no socket opened, not even the
    caller's `sock` touched — while `offline_mode(offline)` holds, and the
    same for a scan with nowhere to send: every destination refused or
    unresolvable, or a budget the lookups spent. A scan where every sendto()
    failed returns without collecting, for the same reason one step later.

    `on_drop(host, why)` is called for each destination that got no hello,
    whether the lookup or the sendto() is what stopped it. See
    _destinations().
    """
    if offline_mode(offline):
        return []
    # One deadline for the whole scan, started before the first lookup
    # because that is the part with no bound of its own. See resolve().
    deadline = now() + _seconds(timeout)
    if broadcasts is None:
        broadcasts = _default_broadcasts()
    if targets is None:
        targets = _default_targets()
    dests = _destinations(
        _hosts(broadcasts) + _hosts(targets), port, deadline, now, on_drop
    )
    if not dests or deadline - now() <= 0:
        # No socket either: there is nothing to send a hello to, or nothing
        # left to wait for a reply with.
        return []

    owned = sock is None
    if owned:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.bind(("0.0.0.0", 0))
        except OSError:
            # The finally below only closes a socket we got as far as using;
            # without this a failed setsockopt/bind leaks the fd, and a
            # retrying caller runs the process out of descriptors.
            sock.close()
            raise

    prev_timeout = None
    try:
        try:
            prev_timeout = sock.gettimeout()
        except (OSError, AttributeError):
            prev_timeout = None
        # Two probes: UDP hello is lossy; one pass regularly misses a hop.
        # Each one is a sockaddr, so sendto() has nothing left to look up.
        sent = 0
        for attempt in range(2):
            for dest in dests:
                try:
                    sock.sendto(HELLO, dest)
                except OSError as exc:
                    # First pass only: the second one fails the same way, and
                    # this is a line per destination on a CLI's stderr.
                    if attempt == 0:
                        _note(on_drop, dest[0], f"send failed: {exc}")
                    continue
                sent += 1
        if not sent:
            # Nothing left the box, so nothing can answer: waiting out the
            # rest of the budget here is waiting for a reply to a hello that
            # was never sent. A container with no LAN (ENETUNREACH) and a
            # caller-supplied socket without SO_BROADCAST (EACCES) both reach
            # this, and both used to hold the socket for the whole timeout —
            # including on the shim's request path through lib/mesh_view.py.
            return []
        return _collect(sock, deadline - now(), now=now)
    finally:
        if owned:
            sock.close()
        else:
            try:
                sock.settimeout(prev_timeout)
            except (OSError, AttributeError):
                pass


def _seconds(timeout) -> float:
    """`timeout` as a collectable number of seconds in [0, MAX_TIMEOUT_S].

    `max(timeout, 0.0)` was neither a floor nor a bound. NaN compares false
    against everything, so max() hands it straight back, and inf is already
    the larger of the two — and socket.settimeout() refuses both, with a
    ValueError for NaN and an OverflowError for inf. Neither is an OSError or
    a TimeoutError, so both walked out of _collect() and out of discover(),
    whose contract is a list of rows. The one caller-facing path to them
    (lan/miio_scan.py --timeout) now refuses those spellings itself, so this
    is the bound next to the settimeout() that cannot survive them: a value
    that is not a number waits for nothing rather than raising, and no caller
    can hold the socket indefinitely.

    OverflowError is the third thing float() does, and it is not a ValueError:
    an int too large for a double (`10 ** 400`, which is what an integer
    seconds value read out of a config and multiplied a few times becomes)
    raised straight out of here rather than clamping to the ceiling below.
    """
    try:
        value = float(timeout)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    if math.isnan(value):
        return 0.0
    return min(max(value, 0.0), MAX_TIMEOUT_S)


def _collect(sock: socket.socket, timeout: float, now=time.monotonic) -> list[dict]:
    found: dict[tuple[str, str], dict] = {}
    deadline = now() + _seconds(timeout)
    while True:
        remain = deadline - now()
        if remain <= 0:
            break
        try:
            sock.settimeout(remain)
            data, peer = sock.recvfrom(4096)
        except (TimeoutError, socket.timeout):
            break
        except OSError:
            break
        if is_hello(data):
            continue
        parsed = parse_hello_reply(data)
        if not parsed:
            continue
        ip = peer[0]
        did = str(parsed["did"])
        key = (ip, did)
        if key in found:
            continue
        if len(found) >= _MAX_DEVICES:
            break
        found[key] = {
            "ip": ip,
            "port": int(peer[1]),
            "did": did,
            "stamp": int(parsed["stamp"]),
            "token_present": bool(parsed["token_present"]),
        }
    return sorted(found.values(), key=_ip_sort_key)


def _ip_sort_key(dev: dict) -> tuple:
    """Numeric octet order, so .9 sorts before .10 instead of after it."""
    ip = str(dev.get("ip") or "")
    parts = ip.split(".")
    if len(parts) == 4 and all(p.isascii() and p.isdigit() for p in parts):
        return (0, tuple(int(p) for p in parts), ip)
    return (1, (), ip)


def _inventory_file(inventory_path) -> Path | None:
    """`inventory_path` as an existing file, or None. Never raises.

    A NUL byte in the path is a ValueError out of stat() and a lone surrogate
    is a UnicodeEncodeError — neither an OSError, which is the only thing
    Path.is_file() swallows. lib/mesh_view.py _stat_key() carries the same
    three for the same call on the same file.
    """
    if inventory_path is None:
        return None
    try:
        path = inventory_path if isinstance(inventory_path, Path) \
            else Path(inventory_path)
        return path if path.is_file() else None
    except (OSError, ValueError, UnicodeError, TypeError):
        return None


# The key names an inventory.json row may use for each field enrich() reads.
#
# inventory.json is not this repo's file — docker-compose mounts it read-only
# off the host, so its key names are whatever the tool that exported it used.
# That is why every reader of it accepts aliases. They accepted *different*
# ones:
#
#                        lib/device_list.py             lib/mesh_view.py   here
#     did      did, device_id, id                       id, did            id
#     model    model, spec_type, type                   model              model
#     name     name, localName, local_name              name, hostname     name
#
# So one file described one router to three readers that disagreed about it.
# With a `did`-keyed inventory.json `xh devices` listed the router as
# `AtticRouter` and `xh lan scan` printed the same row unnamed, because this
# index found nothing to fold; a `spec_type`-keyed model was folded there and
# not here. enrich() below already states the rule this breaks — "Three readers
# of one file should not disagree about which shapes of it are fatal" — for the
# `{"devices": 5}` case. Which key names a field is the same question.
#
# Each list is the union, ordered with the name this repo's own device rows use
# first, which is lib/device_list.py from_inventory()'s order: the reader that
# feeds both `xh devices` and the stored device_list.json snapshot. Duplicated
# rather than imported because lib/ modules here are importable one at a time,
# the way _label() and _ip_sort_key() already are across these modules.
_INV_DID = ("did", "device_id", "id")
_INV_MODEL = ("model", "spec_type", "type")
_INV_NAME = ("name", "hostname", "localName", "local_name")
# The row field each of those fills, in the order enrich() folds them.
_INV_FIELDS = (("name", _INV_NAME), ("model", _INV_MODEL))


# "This inventory.json row does not mention the field at all", as distinct from
# mentioning it and leaving it blank. enrich() folds the second and not the
# first; see _inventory_value().
_ABSENT = object()


def _inventory_value(item: dict, keys):
    """What an inventory.json row says about one field. Never raises.

    Returns the value of the first alias that has one, `""` when the row names
    the field but leaves it empty, and `_ABSENT` when it does not name it.

    Empty aliases fall through, which is lib/device_list.py from_inventory()'s
    `a or b or c` reading of the same keys: aliases are alternative spellings of
    one field, so `{"name": "", "localName": "Attic"}` is a row that plainly
    does name the device, and stopping at the blank spelling would disagree with
    the reader that feeds `xh devices`.

    A blank with no other spelling to fall through to still folds as `""`, which
    is what this function's caller did before it existed: a row that names the
    field and leaves it empty is saying the device has no name, and
    test_an_empty_name_still_overwrites_as_it_did pins that. JSON `null` is not
    that — it is the row saying nothing, so it reads as _ABSENT and the
    discovered value stands.

    "Empty" is every falsy value and not only `""`, because the `a or b or c`
    this is supposed to agree with skips all of them. `value == ""` is true of
    exactly one of the five, so `0`, `false`, `[]` and `{}` were returned as the
    field's value and stopped the walk — while from_inventory() and
    lib/mesh_view.py _inv_field() read past them to the next alias. One
    inventory.json, three readers, three answers about one router:

      * `{"did": 0, "id": "rp03-0004"}` keyed this index on "0" — and `false`
        on "False", `[]` on "[]" — so the lookup in enrich() below, which is by
        the *discovered* did, missed the row entirely. `xh lan scan` printed the
        router with no name and no model while `xh devices` and the LuCI mesh
        panel both named it off the same file. That is the failure the alias
        table above is entirely about, reached through a value rather than
        through a key name.
      * `{"name": 0, "localName": "Attic"}` folded the name "0" onto the row,
        because _label() renders an int. A name of "0" is worse than the blank
        the other two readers turn it into: it is a name nobody wrote, in the
        column `xh lan scan` prints. `{"model": 0, "spec_type": ...}` did the
        same to the model.

    Falsy and blank land on the same answer rather than on _ABSENT, so the
    overwrite this function already documented is unchanged: a row whose only
    spelling of a field is falsy is still a row saying the device has no name.
    A *non-empty* dict or list is not falsy and is still returned, for _label()
    to refuse — that is this module's own documented reading of an unusable
    name ("the row keeps the name it was discovered with"), not the one this
    fixes.
    """
    if not isinstance(item, dict):
        return _ABSENT
    blank = False
    for key in keys:
        value = item.get(key)
        if value is None:
            continue
        if not value:
            blank = True
            continue
        return value
    return "" if blank else _ABSENT


def _inventory_did(item: dict) -> str:
    """The DID an inventory.json row is named by, or "". Never raises."""
    value = _inventory_value(item, _INV_DID)
    return "" if value is _ABSENT or value == "" else str(value)


def _label(value) -> str | None:
    """`value` as a one-line name/model, or None when it is not one of those.

    discover() builds every field of a row with str/int/bool, and enrich() used
    to drop `extra["name"]` and `extra["model"]` in raw off json.loads — so the
    one thing in a scan row that a caller had not typed was whatever
    inventory.json happened to hold there.

    json.loads accepts `Infinity`, `-Infinity` and `NaN` as extensions (RFC 8259
    §6 has no such literals), and a name of `Infinity` came straight back out of
    `xh lan scan` as `"name": Infinity` — a document no strict JSON reader will
    parse, on the stdout that lib/jsonout.py exists to keep parseable. Coercing
    it with str() is also what lib/device_list.py from_inventory() does to the
    same field of the same file, and two readers of one file should agree about
    what its name field means.

    A dict or a list is refused rather than coerced: `str({"nested": 1})` is
    `"{'nested': 1}"`, which is not a name anybody wrote, and this field is
    printed as a column. The row keeps the name it was discovered with, which
    for a name nobody can read is the better answer than inventing one.

    Control characters go for the reason lib/miio_info.py _field() drops them:
    `xh lan scan` prints one row per device, and a name holding a newline is a
    row that does not line up with the ones around it. The charset is that
    function's, C1 and the unicode line separators included — see
    _LABEL_CTRL_RE.
    """
    if isinstance(value, str):
        text = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        text = str(value)
    else:
        return None
    return _LABEL_CTRL_RE.sub("", text).strip()[:_MAX_LABEL]


def enrich(devices: list[dict], inventory_path: Path | None) -> list[dict]:
    """Fold inventory.json names/models onto discovered rows. Never raises.

    Read the way lib/mesh_view.py and lib/device_list.py read the same file:
    capped at _MAX_INVENTORY_BYTES, and utf-8 rather than the process
    locale. read_text() with no encoding picks its codec from LC_ALL, so a
    non-ASCII device name under a C locale raised UnicodeDecodeError — a
    ValueError, which is not in the list below and so ended `xh lan scan`
    in a traceback instead of an unenriched (but correct) scan.

    "Never raises" needed the two shape checks below to be true of it.
    `devices` is a `for` and `payload["devices"]` was another, over values
    neither of which this function chooses:

      * `{"devices": 5}` in inventory.json was `TypeError: 'int' object is not
        iterable`, straight out of `xh lan scan`. That is not a hypothetical
        shape — it is what a truncated or half-written generator leaves, and
        lib/device_list.py from_inventory() and lib/mesh_view.py
        _index_inventory() both already answer it with "no names to fold" (an
        `isinstance(items, list)` check apiece). Three readers of one file
        should not disagree about which shapes of it are fatal.
      * a `devices` list holding a non-dict was an AttributeError at
        `dev.get`. discover() only ever returns dicts, so this is the
        defensive half — but enrich() is public, lan/miio_scan.py hands it
        whatever it has, and an unenrichable row should pass through rather
        than take the scan down.

    A `str` path is accepted as well as a Path, so the annotation is the only
    thing that ever required one; `.is_file()` on a str was an AttributeError.

    The two fields folded on are coerced by `_label` rather than copied raw:
    they were the only values in a scan row that came off json.loads untyped.

    The cap goes on the read as well as on the stat, the way lib/device_list.py
    _read_json_file(), lib/mesh_role.py load() and lib/mesh_view.py
    _index_inventory() do. `stat().st_size > cap` followed by read_text() bounds
    the number stat reported rather than what enters memory, and st_size is not
    the length of every regular file — a procfs entry is S_ISREG, reports 0 and
    yields content, and this file is rewritten by a tool that is not this repo,
    since docker-compose mounts it read-only off the host. The stat check stays
    because it saves opening a file already known to be too big.
    """
    if not isinstance(devices, (list, tuple)):
        return devices
    path = _inventory_file(inventory_path)
    if path is None:
        return devices
    try:
        if path.stat().st_size > _MAX_INVENTORY_BYTES:
            return devices
        with open(path, "rb") as handle:
            raw = handle.read(_MAX_INVENTORY_BYTES + 1)
        if len(raw) > _MAX_INVENTORY_BYTES:
            return devices
        payload = json.loads(raw.decode("utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError, TypeError):
        return devices
    if not isinstance(payload, dict):
        return devices
    items = payload.get("devices")
    if not isinstance(items, list):
        return devices
    by_id: dict[str, dict] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        ident = _inventory_did(item)
        if ident == "":
            continue
        by_id[ident] = item
    out: list[dict] = []
    for dev in devices:
        if not isinstance(dev, dict):
            out.append(dev)
            continue
        extra = by_id.get(str(dev.get("did") or ""))
        if not extra:
            out.append(dev)
            continue
        merged = dict(dev)
        for field, keys in _INV_FIELDS:
            value = _inventory_value(extra, keys)
            if value is _ABSENT:
                continue
            label = _label(value)
            if label is not None:
                merged[field] = label
        out.append(merged)
    return out


def _local_ips() -> set[str]:
    found = {"127.0.0.1", "localhost"}
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("192.0.2.1", 9))
            found.add(probe.getsockname()[0])
        finally:
            probe.close()
    except OSError:
        pass
    return found


def _luci_ports(ip: str) -> list[int]:
    """80, plus this box's own shim port when the address is one of ours.

    The extra port is a GET target, so `local.luci_port` goes through the same
    grammar luci/luci_shim.py _hub_yaml_port() applies before it binds it:
    ascii decimal digits, at most five, in 1-65535 — 0 included, because an
    ephemeral port is not one this GET could name. int() alone accepted a leading
    "+", PEP 515 underscores and non-ascii decimal digits, so a hub.yaml
    holding "８０" added port 80 twice and "+18088" read as a port nobody
    wrote — and the shim, which refuses all three, was not listening on it.
    """
    ports = [80]
    if ip not in _local_ips():
        return ports
    extra = 18088
    try:
        from hubconf import get

        raw = str(get("local.luci_port", "18088") or "18088").strip()
        if raw.isascii() and raw.isdigit() and len(raw) <= 5 and 1 <= int(raw) <= 65535:
            extra = int(raw)
    except (ImportError, TypeError, ValueError):
        extra = 18088
    if extra not in ports:
        ports.append(extra)
    return ports


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every 3xx, the way lib/device_list.py does.

    The peer here is whatever answered a broadcast hello. A redirect would
    take a read that is documented as a LAN probe somewhere we never chose
    to talk to, and the answer would then be reported as that device's
    init_info. Returning None makes urllib raise the 3xx as an HTTPError
    instead of following it, and the caller skips the port.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


class _DeadlineReader(io.RawIOBase):
    """The read side of one HTTP request, armed against a single deadline.

    settimeout() bounds one recv, and one request is many of them: the status
    line, then up to 100 header lines of up to 64 KiB each, then the body. Every
    one of those got the whole timeout again, so a device that answers a byte at
    a time held the request for as many timeouts as it cared to keep sending —
    hours, out of the one second lan/miio_scan.py budgets a `--luci` lookup at,
    against a host it has only just learned about from a broadcast reply.

    So the timeout is armed here, before each recv, with what is left of one
    monotonic deadline for the whole request. That is a bound and not a poll: a
    recv armed with `left` cannot return later than the deadline, and past it
    this raises TimeoutError — which _get_json() already answers with None, so
    the caller skips the port. luci/luci_shim.py _RequestReader is the same
    reader on the server side of the same problem, and lan/miio_probe.py
    read_reply() is its shape on the UDP side.

    The socket's own file object is what is read from rather than the socket,
    because http.client's is what holds the socket's io reference: urllib closes
    the socket as soon as the response exists, and the descriptor survives that
    only while a makefile() object is outstanding.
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
            raise TimeoutError("request budget spent")
        self._sock.settimeout(left)
        return self._raw.readinto(buf)

    def close(self) -> None:
        try:
            self._raw.close()
        finally:
            super().close()


class _DeadlineResponse(http.client.HTTPResponse):
    """An HTTPResponse whose reads all come out of one request's budget.

    http.client reads through `sock.makefile("rb")`, which hands every recv the
    socket's timeout over again. This swaps in the same reader behind a
    _DeadlineReader before a single byte has been read, so the status line and
    the headers are inside the budget too — _read_bounded() bounds the body of
    any response object, including a caller's fake, but it cannot bound bytes
    that arrive before it is reached.

    A stdlib whose response does not have this shape keeps the stock reader
    rather than costing us the LAN read: a per-recv bound is what this has
    always had, and the body is bounded either way.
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
    """The opener's http handler, reading under the deadline `req` carries.

    The deadline rides on the Request rather than on the handler because this
    opener is a module-level singleton and the shim answers on a thread per
    connection, so handler state would be shared between requests. A Request
    without one is opened exactly as urllib opens it.

    The connect needs no charge of its own here, where lib/device_list.py
    _connect_bounded() gives its twin one: _probe_target() has already reduced
    this module's target to a single canonical IPv4 literal, so there is no
    name to look up and one address to try, and the socket that dials it is
    armed with the whole budget by the deadline it started.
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
            return conn

        return self.do_open(connection, req)


# Proxy handling is disabled on purpose: the target is always a LAN address,
# so an inherited http_proxy must not turn a local read into egress.
_LAN_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), _NoRedirect, _DeadlineHTTPHandler
)


def _probe_target(ip) -> str:
    """Canonical unicast IPv4 for `ip`, or "".

    The value is interpolated into an http:// URL, so anything carrying a
    port, userinfo, a path or a scheme has to be refused before then. In
    practice callers pass the source address of a UDP reply, but this is a
    public function and a hostile inventory row must not be able to point
    the probe at someone else's server. Multicast/broadcast and 0.0.0.0/8
    are refused too: they are not addresses a GET can be sent to.
    """
    if not isinstance(ip, str):
        return ""
    try:
        addr = ipaddress.IPv4Address(ip.strip())
    except ValueError:  # AddressValueError is a subclass
        return ""
    packed = addr.packed[0]
    if packed == 0 or packed >= 224:
        return ""
    return str(addr)


def _read_bounded(resp, cap: int, deadline: float, now) -> bytes | None:
    """At most `cap` + 1 bytes of `resp`, or None once `deadline` has passed.

    settimeout() bounds one recv, not one request, and `resp.read(cap + 1)`
    is many recvs: it returns when the body ends or when that many bytes have
    arrived, and every recv on the way got the whole timeout again. So a peer
    that answers with one byte per timeout held this GET for as many timeouts
    as it cared to send bytes — up to `cap` + 1 of them — while
    lan/miio_scan.py budgets the whole `--luci` lookup at LUCI_TIMEOUT_S (1s)
    and only re-checks its own budget *between* devices. The cap bounded
    memory; nothing bounded the clock, on a request path the shim also walks
    against a host it has just learned about from a broadcast reply.

    The read is therefore a loop with the deadline checked inside it, and
    `read1()` is what makes that a bound rather than a poll: it returns as
    soon as any bytes are in hand — at most one recv — where `read()` blocks
    until it has everything it asked for. Every http.client response has one,
    so a trickling peer costs one recv past the deadline and no more.

    A file-like object without `read1()` keeps the single capped `read()` this
    always did, which is what a test double and lib/device_list.py's
    HTTPError-with-a-BytesIO path hand over: for those a short answer is the
    end of the body, because that is what `read(n)` means by one.

    The bytes go into one bytearray rather than a list of chunks, because `cap`
    is meant to be the memory this read costs and a list made it the *count of
    recvs* instead. `read1()` returns what one recv brought, so a peer sending a
    byte per segment — trickling, but fast enough to stay inside the deadline —
    got one 34-byte bytes object plus a list slot per body byte: ninety times
    the cap, or 22 MB out of a 256 KiB ceiling. A bytearray is the body's own
    size however many pieces it arrives in, and the final copy is the only other
    one.

    None rather than what arrived, because a body cut off mid-flight is not a
    JSON document and the caller's contract is to skip an answer it cannot
    use. b"" still means "the peer sent nothing", which is not one either.
    """
    read = getattr(resp, "read1", None)
    incremental = callable(read)
    if not incremental:
        read = resp.read
    buf = bytearray()
    while len(buf) <= cap:
        if now() >= deadline:
            return None
        want = cap + 1 - len(buf)
        chunk = read(want)
        if not chunk:
            break
        buf += chunk
        if not incremental and len(chunk) < want:
            break
    return bytes(buf)


def _get_json(url: str, timeout: float, *, now=time.monotonic) -> dict | None:
    """One capped, redirect-free, proxy-free GET. Never raises.

    `timeout` goes through _seconds() for the reasons that function already
    spells out for the UDP side, plus one that is specific to a connect:
    settimeout(None) means *blocking*, so `luci_init_info(ip, None)` turned a
    bounded LAN read into a connect on the kernel's own retry schedule — over
    two minutes per port against an address that does not answer, on a path
    lan/miio_scan.py walks once per discovered device. _seconds() maps that
    (and anything else float() refuses) to 0.0, which the caller already
    handles: a non-blocking connect raises BlockingIOError, an OSError, and
    the port is skipped.

    The two spellings the except clause below could never have caught are why
    this is a bound and not a comment: a non-numeric timeout raised TypeError
    out of settimeout() and math.inf raised OverflowError, and neither is an
    OSError, a URLError, a TimeoutError, a ValueError or an HTTPException — so
    both walked out of a function whose contract is None.

    `timeout` is also the whole request and not each recv in it: one deadline
    is taken before the connect, every recv the request costs is armed against
    what is left of it (_DeadlineReader, via the deadline the Request carries)
    and the body is read against it as well (_read_bounded, which bounds a
    response object that is not the stdlib's). A peer that trickles therefore
    fails closed — None, and the caller skips the port — rather than holding
    the request path for as long as it keeps sending.
    """
    timeout = _seconds(timeout)
    deadline = now() + timeout
    req = urllib.request.Request(url, method="GET")
    # Read by _DeadlineHTTPHandler; see it for why they are not handler state.
    req.xh_deadline = deadline
    req.xh_now = now
    try:
        with _LAN_OPENER.open(req, timeout=timeout) as resp:
            raw = _read_bounded(resp, _MAX_BODY_BYTES, deadline, now)
    # HTTPException (BadStatusLine, IncompleteRead, …) is neither an OSError
    # nor a ValueError: a peer that answers with a malformed HTTP response
    # used to abort the whole scan instead of being skipped. HTTPError (a 3xx
    # turned into one by _NoRedirect, or a real 4xx/5xx) is a URLError.
    except (OSError, URLError, TimeoutError, ValueError, HTTPException):
        return None
    if raw is None or len(raw) > _MAX_BODY_BYTES:
        return None
    try:
        body = json.loads(raw.decode("utf-8", errors="replace"))
    except (ValueError, UnicodeError, RecursionError):
        return None
    return body if isinstance(body, dict) else None


def _probe_flag(value) -> int:
    """One init_info 0/1 flag, in the spelling the endpoint's own writer uses.

    luci/luci_shim.py init_info() emits `inited` and `bound` as 1 or 0, so a
    reader of that wire format answering with whatever json.loads produced is
    the two halves of one format disagreeing. json.loads accepts `Infinity`,
    `-Infinity` and `NaN`, and a flag of NaN reached lib/jsonout.py emit(),
    which cannot encode it as standard JSON and falls back to re-serialising the
    *whole* payload — so one unreadable flag from one peer degraded the encoding
    of every row in the scan.
    """
    if isinstance(value, str):
        return 1 if value.strip().lower() in ("1", "true", "yes", "on") else 0
    if isinstance(value, float):
        return 1 if math.isfinite(value) and value else 0
    if isinstance(value, (bool, int)):
        return 1 if value else 0
    return 0


def luci_init_info(
    ip: str,
    timeout: float = 1.0,
    *,
    offline: bool | None = None,
    now=time.monotonic,
) -> dict | None:
    """Read-only init_info GET against a discovered LAN device.

    None (and no socket) while `offline_mode(offline)` holds, and None
    without a socket for anything that is not a unicast IPv4 literal. The
    timeout is bounded by _get_json(), so no value of it can hang or raise.

    `timeout` is the whole lookup, and each request in it is bounded by wall
    clock rather than by a per-recv socket timeout, so a device that trickles
    its answer is skipped instead of holding the lookup past the budget — see
    _read_bounded.

    Not one request per port either. _luci_ports()
    returns two ports for an address that is one of this box's own — 80 and
    the shim's — and every reply to a hello on 127.0.0.1 is one of those, so
    the ordinary loopback row cost two full timeouts. lan/miio_scan.py hands
    this the smaller of LUCI_TIMEOUT_S and what is left of its own budget
    precisely so the last device before that deadline "cannot overrun the
    budget by a whole request"; with a request per port it overran by two.
    The first port gets the whole budget, each port after it gets what is
    left, and a budget already spent stops the walk instead of starting
    another request with it.

    The five fields are coerced, not copied. This was the one output of this
    module that took a value off json.loads untyped — enrich() puts the same
    `model` field of the same kind of source through `_label()` two functions up
    — and the source here is stronger: not a file on this box but an HTTP body
    from whatever answered a broadcast hello, so `routername` and `model` are
    bounded only by _MAX_BODY_BYTES. What that let through:

      * A 250 KB routername, in a field _label() documents as a column ("a name
        is a column, and a column is not a place for a kilobyte"), once per
        discovered device.
      * Control characters — a newline, a carriage return, ESC — in the two
        fields an operator reads to tell one device from another. `xh lan scan`
        renders them through lib/jsonout.py, which escapes them, so this is the
        guard being in place before the day something prints one, not a forged
        row today. lib/device_list.py _label() and lib/miio_info.py _field()
        already hold this line for the same fields from the other sources.
      * A dict or a list where an identifier belongs. `miioDid` of
        `{"did": "100000001"}` was reported as a device's did.
      * `Infinity` and `NaN`, which are json.loads extensions RFC 8259 has no
        literals for; see _probe_flag().

    `None` for a field the peer spelled as something unreadable, which is
    _label()'s answer and says what happened: the device replied, and this field
    of the reply is not one we can repeat.
    """
    if offline_mode(offline):
        return None
    target = _probe_target(ip)
    if not target:
        return None
    budget = _seconds(timeout)
    deadline = now() + budget
    left = budget
    for port in _luci_ports(target):
        host = target if port == 80 else f"{target}:{port}"
        body = _get_json(
            f"http://{host}/cgi-bin/luci/api/xqsystem/init_info", left, now=now
        )
        if body is None or body.get("code") != 0:
            left = deadline - now()
            if left <= 0:
                break
            continue
        return {
            "inited": _probe_flag(body.get("inited")),
            "bound": _probe_flag(body.get("bound")),
            "miioDid": _label(body.get("miioDid")),
            "model": _label(body.get("model")),
            "routername": _label(body.get("routername")),
        }
    return None
