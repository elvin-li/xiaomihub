"""Local LAN device list (设备清单). Built from topo + inventory + optional CAP/miio.

No Xiaomi cloud calls, ever. The only outbound traffic this module can make
is a read-only HTTP GET against the LAN gateway the caller names (default
`production.host` from hub.yaml), and `XH_OFFLINE=1` /
`XH_DEVICE_LIST_OFFLINE=1` turn even that off — see `offline_mode`.

The CLI (`xh devices`, `python3 lib/device_list.py`) queries production.host
when no --host is given, so an argument it does not understand must stop
before that: -h/--help/a leading bare "help" print usage and exit 0, anything
else unrecognised is a usage error (exit 2) that reaches no host. A
production.host in hub.yaml that this command will not query is the same
answer for the same reason — exit 2, nothing queried — because 0 here claims
a list was built from a gateway that was asked.
"""

from __future__ import annotations

import argparse
import functools
import http.client
import io
import json
import math
import os
import re
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from http.client import HTTPException
from pathlib import Path
from typing import Any

import jsonout


def _note(*parts) -> None:
    """One line on stderr, guarded the way jsonout.emit() guards stdout.

    `xh devices` writes the human-readable rows to stderr — one per device — and
    the JSON document to stdout, in that order. Both were bare print()s, and
    that is this repo's most reachable form of the closed-pipe bug jsonout was
    written for: `xh devices 2>&1 | head -2` puts both sinks on the same pipe,
    head stops reading after the second row, and the *third* row's write raised
    BrokenPipeError out of _cli(). The document was never emitted. Measured on a
    600-row inventory: exit 120 with no output, where the same run with an open
    stdout produced the whole list and exit 0.

    The row count is the LAN's, not this module's, so there is no size at which
    this is a corner case. Everything else here — the offline note, the hub.yaml
    refusal, `cap_devicelist=401`, the host-mismatch line — is written before the
    document too.

    lib/jsonout.py note() is this helper; it lives there because that module
    already owns the closed-pipe reading for the other sink.
    """
    jsonout.note(*parts)


_FILE_ROOT = Path(__file__).resolve().parent.parent
# XIAOMIHUB_ROOT first, with the location of this file behind it, because the
# three paths below are this module's half of a tree that four other readers
# find through that variable: luci/luci_shim.py ROOT, lan/miio_scan.py ROOT,
# lan/miio_probe.py ROOT and lib/mesh_role.py repo_root(). This module was the
# one that did not ask, so the root was whatever `lib/` happened to sit in.
#
# In every shipped configuration the two answers are the same string and this
# changes nothing: docker-compose.yml sets XIAOMIHUB_ROOT=/work for the two
# services that import this, and the checkout is /work in both;
# scripts/miio_bind_local.sh exports the directory it computed from $0.
#
# Where they differ, the disagreement was a split tree rather than a fallback.
# luci_shim reads hub.yaml from its ROOT and then calls refresh() from the
# devicelist route, so the shim answered from one root's configuration and
# cached the answer under another's data/. STOK_FILE is the sharper half: the
# gateway token is read from `identity/incoming/xq_stok`, and looking for it
# beside `lib/` rather than beside the identity directory the rest of the
# process was using is how a stok goes missing on a tree that is mounted
# anywhere but its own root.
#
# `or` on a stripped string and not `os.environ.get(name, default)`, for the
# reason luci_shim `_env_dir` documents at length: a set-but-blank
# XIAOMIHUB_ROOT is Path(""), which is Path("."), which would put all three of
# these under the cwd.
REPO = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or _FILE_ROOT)
STORE_PATH = REPO / "data" / "local" / "device_list.json"
DEFAULT_HOST = "192.168.1.202"
# hub.yaml production.model: the live CAP's own model, in the spelling that
# file carries and lan/mdns_advertise.py DEFAULT_MODEL / lib/miio_info.py
# repeat for this box's. Read through _cap_pair_token(), which is the reader
# that key never had.
DEFAULT_CAP_MODEL = "xiaomi.router.rd08"
DEFAULT_INVENTORY = REPO / "inventory.json"
STOK_FILE = REPO / "identity" / "incoming" / "xq_stok"
DEFAULT_TIMEOUT = 2.0
MAX_TIMEOUT = 30.0
# The whole budget for refresh(scan=True)'s miio scan, and deliberately shorter
# than DEFAULT_TIMEOUT: that one bounds two HTTP fetches from one gateway, this
# one bounds a UDP broadcast on the local segment, where a reply either arrives
# in a few tens of milliseconds or is not coming. Named rather than written into
# the call, because refresh()'s docstring quotes the number and _discover_miio()
# is the only thing that may set it -- see the retry that used to be there.
MIIO_SCAN_TIMEOUT = 0.6

# Env switches that pin this module offline. Shared spelling with
# scripts/peers.py (XH_OFFLINE) plus a module-scoped one for callers that
# only want the device list to stay off the wire.
OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_DEVICE_LIST_OFFLINE")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})

# Bounds on untrusted input (gateway HTTP bodies, on-disk JSON, topo graphs)
# so a hostile or corrupt source cannot exhaust memory or blow the stack.
MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_STORE_BYTES = 8 * 1024 * 1024
# inventory.json's own bound, which is not this module's snapshot bound.
# _load_inventory() read that file under MAX_STORE_BYTES — the cap for
# device_list.json, eight times larger — while every other reader of
# inventory.json in the tree caps it at 1 MiB: lib/mesh_view.py
# _INVENTORY_MAX_BYTES, lib/miio_discover.py _MAX_INVENTORY_BYTES and
# luci/luci_shim.py MAX_INVENTORY_BYTES. So a file between the two bounds was
# read here and skipped there, and `xh devices` listed a LAN the LuCI mesh
# panel, the shim's devicelist route and `xh lan scan` all showed as having
# nothing in it. Same divergence as the field aliases: one file, one bound.
MAX_INVENTORY_BYTES = 1 << 20
MAX_STOK_FILE_BYTES = 4096
MAX_TOPO_NODES = 4096
MAX_TOPO_DEPTH = 64
MAX_IP_SCAN_NODES = 4096
# Most rows one source may contribute. MAX_BODY_BYTES bounds the bytes a
# gateway body costs and MAX_STORE_BYTES the bytes a file on disk does; neither
# bounds what those bytes expand into, and a row is two orders of magnitude
# larger than the JSON object it came from. flatten_topo() has stopped at
# MAX_TOPO_NODES all along — this is the same ceiling for the sources that had
# none. See from_cap_devicelist().
MAX_SOURCE_ROWS = 4096

# stok is an alnum session token; host is a bare hostname/IPv4 or [IPv6].
# Anything else could smuggle path segments or userinfo into the LAN URLs we
# build, so reject it outright. The optional ":port" this module also accepts
# is not part of the pattern: see _safe_host for why it needs its own grammar.
#
# The first character may not be "-", for the reason scripts/peers.py _HOST_RE
# now spells out: xh_host in scripts/lib.sh, safe_host in
# mesh/backends/xiaomi_cab.py and safe_target in lib/miio_discover.py all refuse
# a leading hyphen on the same key, and this reader was one of the two that
# claimed the same grammar without having it. `production.host: -evil.example`
# was refused by name in `xh status`, `xh detect` and `xh lan discover` while
# this command queried it — and `xh devices --host=-evil.example` slipped past
# the `-*` check in scripts/lan.sh (that check only sees the separate-word
# form), so argv could name it too. Both are now a refusal by name / exit 2.
# Narrower in exactly one position: no host that used to be accepted is refused.
_STOK_MAX = 128
_STOK_RE = re.compile(r"^[A-Za-z0-9]{1,%d}$" % _STOK_MAX)
_HOST_RE = re.compile(r"^(?:[A-Za-z0-9._][A-Za-z0-9._\-]{0,252}|\[[0-9A-Fa-f:.]{2,45}\])$")

# 65535 is five characters. See _tcp_port() for why the count of digits is
# checked and not only the alphabet.
MAX_PORT_DIGITS = 5

_SECRET_KEYS = {"luci_password", "password", "token", "key", "bind_key", "ntoken"}
# Substrings/suffixes that mark a key as credential material. Exact names are
# not enough: rows reach us from inventory.json and from callers, so
# miot_key / token_present / wifi_psk must never land in the saved snapshot.
_SECRET_PARTS = ("password", "passwd", "secret", "token", "psk", "credential")
_FILL_FIELDS = (
    "name",
    "model",
    "ip",
    "mac",
    "did",
    "hostname",
    "locale",
    "hardware",
    "parent",
    "onip",
    "link_type",
)


def _str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    return str(value).strip()


# Longest name/model a row keeps. lib/miio_discover.py _MAX_LABEL and
# lib/miio_info.py _MAX_FIELD are the same bound on the same kind of value.
_MAX_LABEL = 128
# Every character that ends a line for python, not only the C0 block.
# `[\x00-\x1f\x7f]` was the narrow half of that: str.splitlines() also splits
# on \x85 NEL, \u2028 LINE SEPARATOR and \u2029 PARAGRAPH SEPARATOR, and so
# does most of what reads a table or a container log — so `name` and `ip`,
# the two columns of the `xh devices` row, could still forge or hide one
# through a character this pattern let past. The rest of C1 goes with them;
# nothing legitimate in a device name or an address is in \x80-\x9f.
#
# This is the set lib/miio_info.py _field() applies to the did, model and mac
# it publishes, lib/identity_store.py refuses on submit, and
# luci/luci_shim.py _LOG_CTRL_RE strips from the shim's own log lines — and
# _label() below already claimed "the same rule, the same charset" as those
# two while having a different one. model comes off the same inventory.json
# that identity_store guards, so it was one file read two ways.
_LABEL_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _label(value: Any) -> str:
    """`value` as a one-line name or model, bounded. Never raises.

    Every label in a row came through _str(), which strips outer whitespace and
    nothing else, and `xh devices` prints one row per device as
    `f"{ip}  {name}  {source}"`. So a name could rewrite the table it appears
    in:

      * A newline forged a row. `"lamp\\nFAKEROW 10.0.0.1  evil  topo"` printed
        as two lines whose second one is indistinguishable from a real entry,
        so the list an operator reads to decide what is on the LAN showed a
        device at an address nothing had answered from.
      * A carriage return hid one. `"plug\\rHIDDEN"` returns the cursor to
        column 0, overwriting `192.168.1.10  plug` — a device that really is on
        the LAN, with its address erased from the audit.
      * ESC reached the terminal. `"\\x1b[2J"` clears the screen.

    None of that needs a hand-edited inventory.json: flatten_topo() and
    from_cap_devicelist() build these fields out of the gateway's HTTP bodies,
    so the value arrives over the LAN.

    lib/miio_discover.py _label() already answers exactly this for `xh lan
    scan`'s table and lib/miio_info.py _field() for the mDNS TXT record — the
    same rule, the same charset, the same 128-byte bound, and for name and
    model it is the same field of the same inventory.json. The bound is part of
    it: a name is a column, and a column is not a place for a kilobyte.

    A dict or a list yields "" rather than being coerced, because `str({})` is
    `"{}"`, which is not a name anybody wrote. Scalars keep the _str() reading,
    so a numeric name in inventory.json still comes out as its digits.
    """
    if isinstance(value, (dict, list, tuple, set, frozenset)):
        return ""
    return _LABEL_CTRL_RE.sub("", _str(value)).strip()[:_MAX_LABEL]


# Longest ip/parent value a row keeps. A dotted quad is 15 characters, an IPv6
# literal 45 and a DNS name 253, so this is generous for every spelling a
# source may legitimately use.
_MAX_ADDR = 255


def _addr(value: Any) -> str:
    """`value` as a one-line address field, bounded. Never raises.

    The same rule as _label(), for the same reason, through the other column of
    the same table: `xh devices` prints `f"{ip}  {name}  {source}"`, so an ip
    could forge a row as easily as a name could. A topo leaf whose ip is
    `"192.168.1.9\\nFORGED 10.0.0.1  ghost  topo"` printed as two lines, and the
    second one reads as a device at an address nothing had answered from — in
    the list an operator consults to decide what is on the LAN. A carriage
    return hid the row instead, and this field arrives in the same gateway HTTP
    bodies _label() guards.

    Sanitising, not validating. _ip_sort_key() documents that this field may
    hold a hostname or an IPv6 literal as well as a dotted quad, and merge()
    keys row identity on it, so refusing a spelling would change which rows
    survive and which merge. This removes only the characters that let one row
    pretend to be two.
    """
    if isinstance(value, (dict, list, tuple, set, frozenset)):
        return ""
    return _LABEL_CTRL_RE.sub("", _str(value)).strip()[:_MAX_ADDR]


def _int(value: Any, default: int = 0) -> int:
    """`value` as an int, or `default`. Never raises.

    OverflowError is the case (TypeError, ValueError) missed, and it is not
    hypothetical: json.loads accepts `Infinity`, `-Infinity` and `NaN` as
    extensions (RFC 8259 §6 has no such literals), so a gateway body or a
    hand-edited inventory.json can put a float infinity in any numeric field.
    int(inf) is an OverflowError, so `{"code": Infinity}` came out of
    fetch_topo(), `{"isap": Infinity}` out of from_cap_devicelist() and
    `{"onlines": Infinity}` out of flatten_topo() — three functions whose
    callers up to `xh devices` treat a bad body as an empty list, not as a
    traceback. int(nan) is a ValueError and was already covered.
    """
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _online_flag(value: Any) -> int:
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, (int, float)):
        return 1 if value else 0
    text = _str(value).lower()
    if text in {"1", "true", "online", "yes"}:
        return 1
    return 0


def _first_ip(value: Any) -> str:
    """First address in a str, an {ip|onip|ipv4} dict, or nested lists of those.

    Iterative and node-capped. json.loads bounds the nesting of anything we
    read off the wire, but callers hand us their own structures, and walking
    a deep one recursively used to raise RecursionError out of
    from_cap_devicelist().
    """
    stack: list[Any] = [value]
    seen = 0
    while stack and seen < MAX_IP_SCAN_NODES:
        seen += 1
        item = stack.pop()
        if isinstance(item, str):
            text = item.strip()
            if text:
                return text
        elif isinstance(item, dict):
            text = _str(item.get("ip") or item.get("onip") or item.get("ipv4"))
            if text:
                return text
        elif isinstance(item, list):
            stack.extend(reversed(item))
    return ""


def _is_secret_key(key: Any) -> bool:
    low = str(key).strip().lower()
    if low in _SECRET_KEYS:
        return True
    if any(part in low for part in _SECRET_PARTS):
        return True
    return low.endswith("_key") or low.startswith("key_")


# How deep _drop_secrets() looks, and so how deep a saved snapshot can be. A
# device row is a flat set of scalar columns — the four from_*() builders below
# each write a fixed field list — so nothing this module produces comes near
# it. lib/jsonout.py _MAX_DEPTH is the same bound for the same two jobs.
_MAX_SECRET_DEPTH = 200


def _scrub(value: Any, depth: int) -> Any:
    """`value` with every secret-named key removed at every level. Never raises.

    The depth bound is doing two jobs at once, and the second is why it is a
    bound rather than a recursion guard:

      * It terminates on a structure that refers to itself. save() takes a
        caller's dict, and a cyclic one would otherwise recurse until Python
        gave up.
      * It makes the result safe for _dump_snapshot(). json.dumps answers a
        self-referential structure with ValueError("Circular reference
        detected") and a deeply nested one with RecursionError, and neither was
        caught: both came straight out of save(), which refresh() calls on
        every scan including the one behind the shim's devicelist route.
        Because this rebuilds the container rather than filtering it in place,
        what comes back is a fresh, finite, acyclic structure no deeper than
        the bound — so the encoder cannot reach either error. lib/jsonout.py
        emit() catches the same two for the same reason on the other
        serialiser in this repo.

    Pruning to None at the limit, as lib/jsonout.py _plain() does: past 200
    levels there is no device row left to preserve, and a null is a value the
    reader can parse where a raised ValueError costs it the whole snapshot.
    """
    if depth >= _MAX_SECRET_DEPTH:
        return None
    if isinstance(value, dict):
        return {k: _scrub(v, depth + 1)
                for k, v in value.items() if not _is_secret_key(k)}
    if isinstance(value, (list, tuple)):
        return [_scrub(item, depth + 1) for item in value]
    return value


# The stok as it appears in a URL this module builds, and the replacement.
# Same pattern and same replacement as luci/luci_shim.py _LOG_STOK_RE, which
# scrubs it out of the shim's log lines; this is the other direction through
# the same credential.
_URL_STOK_RE = re.compile(r"(?i)(?:;|%3b)stok=([^\s/&\"]+)")
_STOK_REDACTED = ";stok=<redacted>"
# Below this, a literal replace would mangle unrelated text rather than
# protect anything — a two-character token matches inside every other word.
# ot/mock_ot.py _MIN_SECRET_LEN draws the same line for the same reason.
_MIN_STOK_ECHO = 6


def _stok_of(url: str) -> str:
    """The stok `url` carries, so a peer's body can be checked for it."""
    match = _URL_STOK_RE.search(url)
    return match.group(1) if match else ""


def _unstok(value: Any, token: str, depth: int) -> Any:
    """`value` with any echo of our own session token taken back out.

    fetch_cap_devicelist() puts the stok in the request line, and a peer that
    quotes the request back hands it to everything downstream of the reply. It
    does not take a hostile gateway: an error page that names the URI it
    refused, a proxy that adds an X-Echo header, or a `name` field copied from
    the query is enough. What made it matter is where the value lands —

      * `data/local/device_list.json`, which luci/luci_shim.py serves on its
        misystem/devicelist route, so the token reaches LAN clients that
        cannot reach production.host at all; and
      * the row summary `xh devices` prints on stderr, which is what an
        operator pastes into a bug report.

    Measured against a loopback peer that echoes the request URI into a device
    name: the stok appeared in all three of stdout, stderr and the saved
    store.

    Two passes, because they catch different echoes. The pattern finds a
    quoted URI whatever token it holds — including the topo request's, which
    carries none, and a stale one from an earlier session. The literal finds
    the token on its own, without the `;stok=` that named it.

    Values only, not keys: every builder above reads a fixed list of keys, so
    an echo in a key name is dropped before it can reach a row. Depth-bounded
    and rebuilt rather than edited, for the reasons _scrub() gives.
    """
    if depth >= _MAX_SECRET_DEPTH:
        return None
    if isinstance(value, str):
        text = _URL_STOK_RE.sub(_STOK_REDACTED, value)
        if len(token) >= _MIN_STOK_ECHO and token in text:
            text = text.replace(token, _STOK_REDACTED)
        return text
    if isinstance(value, dict):
        return {k: _unstok(v, token, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_unstok(item, token, depth + 1) for item in value]
    return value


def _drop_secrets(row: Any) -> dict:
    """`row` without its credential material, at any depth.

    The filter used to be one level deep, so `{"blob": {"token": ...}}` and
    `{"list": [{"ntoken": ...}]}` kept theirs. That mattered because of what
    this function is: _SECRET_PARTS above says "rows reach us from
    inventory.json and from callers", and this is the guard that has to hold
    for both — save() applies it to the whole payload as the last thing before
    device_list.json is written, and that file is what the shim renders on its
    devicelist route. A guard against a value nobody in this module chose
    cannot assume the shape that value has.

    Nothing this module builds is affected: flatten_topo(), from_cap_devicelist(),
    from_inventory() and from_miio() each write a fixed list of scalar columns,
    so there is no nesting for this to walk. `sources: ["topo"]` and the other
    scalar lists in a snapshot come through unchanged.
    """
    if not isinstance(row, dict):
        return {}
    return _scrub(row, 0)


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_FLAGS


def offline_mode(explicit: bool | None = None) -> bool:
    """True when this process must not open a socket.

    `XH_OFFLINE=1` (the repo-wide switch `xh peers` already honours) or
    `XH_DEVICE_LIST_OFFLINE=1` set it. They are a floor, not a default:
    `explicit=False` cannot re-enable HTTP while one of them is set, so a CI
    job, a test runner or a laptop off the LAN can pin the whole process and
    know nothing will reach the gateway. With neither set, the caller decides
    and the historical behaviour (always try the CAP) is unchanged.
    """
    if any(_env_flag(name) for name in OFFLINE_ENV_VARS):
        return True
    return bool(explicit)


def flatten_topo(graph: dict) -> list[dict]:
    """Walk graph + graph.leafs recursively.

    Each node with ip -> {ip, name, locale, hardware, link_type, onlines,
    isap:1, source:'topo', parent: parent_ip or ''}.
    """
    if not isinstance(graph, dict):
        return []
    root = graph.get("graph") if isinstance(graph.get("graph"), dict) else graph
    out: list[dict] = []
    # Iterative pre-order DFS: the graph comes off the wire, so recursion
    # depth and node count must be bounded (no RecursionError, no OOM).
    stack: list[tuple[Any, str, int]] = [(root, "", 0)]
    seen = 0
    while stack:
        node, parent_ip, depth = stack.pop()
        if not isinstance(node, dict) or depth > MAX_TOPO_DEPTH:
            continue
        seen += 1
        if seen > MAX_TOPO_NODES:
            break
        # _addr, not _str: the ip is the other column of the `xh devices` row,
        # and this graph is a gateway HTTP body. See _addr().
        ip = _addr(node.get("ip") or node.get("onip"))
        if ip:
            out.append(
                _drop_secrets(
                    {
                        "ip": ip,
                        # _label, not _str: this graph is an HTTP body from the
                        # gateway, and these fields become columns of the
                        # `xh devices` table. See _label().
                        "name": _label(
                            node.get("name") or node.get("hostname") or node.get("locale")
                        ),
                        "locale": _label(node.get("locale")),
                        "hardware": _label(node.get("hardware") or node.get("model")),
                        "link_type": _label(node.get("link_type")),
                        "onlines": _int(node.get("onlines")),
                        "isap": 1,
                        "source": "topo",
                        "parent": parent_ip,
                        "mac": _str(node.get("mac")).lower(),
                        "online": 1,
                        "model": _label(node.get("hardware") or node.get("model")),
                        "did": _str(node.get("did") or node.get("device_id")),
                        "hostname": _label(node.get("hostname") or node.get("name")),
                    }
                )
            )
        leafs = node.get("leafs") or node.get("leaf") or []
        if isinstance(leafs, dict):
            leafs = [leafs]
        if isinstance(leafs, list):
            for child in reversed(leafs):
                stack.append((child, ip or parent_ip, depth + 1))
    return out


def from_cap_devicelist(body: dict) -> list[dict]:
    """Parse 202 misystem/devicelist JSON, at most MAX_SOURCE_ROWS rows.

    Each list item: mac, onip or ip (string or [{ip:..}]), name, hostname,
    online, isap, parent, source:'cap'.

    The body is a gateway's — whoever holds that address today — and
    _read_capped() bounds it at MAX_BODY_BYTES, which is a bound on bytes and
    not on rows. `{"mac":"...","ip":"10.0.0.1"}` is 38 bytes on the wire and an
    eleven-key dict here, so one body at exactly the cap made 53774 rows out of
    2 MiB: a hundred megabytes of dicts and two seconds in build(), on the
    request path luci/luci_shim.py devicelist takes.

    And it did not end with the response. refresh() saves what it built, so
    save() wrote a 13 MB data/local/device_list.json — past MAX_STORE_BYTES,
    which load() reads as no snapshot at all. The shim then has no CAP row on
    every later request, re-runs the refresh it was gated to avoid, and serves
    the empty list the file was written to prevent. One answer from one host
    left the device list broken until someone deleted the file.

    flatten_topo() reads the *other* body from that same host and has stopped
    at MAX_TOPO_NODES all along; merge()'s _MAX_ALIAS_CLAIMS is sized against
    that number too. This reader is the one that let a source name more rows
    than the module is built for. Truncation is silent, the way the topo walk's
    is: a list this long is not a LAN, and the rows that are kept are still the
    ones the gateway sent first.
    """
    if not isinstance(body, dict):
        return []
    items = body.get("list") or body.get("devices") or []
    if not isinstance(items, list):
        return []
    out: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if len(out) >= MAX_SOURCE_ROWS:
            break
        ip = _addr(
            _first_ip(item.get("onip") if item.get("onip") not in (None, "")
                      else item.get("ip"))
        )
        mac = _str(item.get("mac")).lower()
        # _label, not _str: this body comes off the wire. See _label().
        name = _label(item.get("name") or item.get("hostname"))
        hostname = _label(item.get("hostname") or item.get("name"))
        out.append(
            _drop_secrets(
                {
                    "mac": mac,
                    "ip": ip,
                    "onip": ip,
                    "name": name,
                    "hostname": hostname,
                    "online": _online_flag(item.get("online")),
                    "isap": _int(item.get("isap"), 0),
                    "parent": _addr(item.get("parent")),
                    "source": "cap",
                    "did": _str(item.get("did") or item.get("device_id")),
                    "model": _label(item.get("model") or item.get("hardware")),
                }
            )
        )
    return out


def from_inventory(payload: dict) -> list[dict]:
    """inventory.json devices[] -> {did, name, model, online, source:'inventory'}.

    At most MAX_SOURCE_ROWS of them, for the reason from_cap_devicelist() gives:
    _load_inventory() bounds this file at MAX_STORE_BYTES and that is a bound on
    bytes, so a corrupt or generated inventory.json is the same amplification
    from disk — on the same request path, since luci/luci_shim.py reads this
    file for its devicelist fallback as well.
    """
    if not isinstance(payload, dict):
        return []
    items = payload.get("devices") or []
    if not isinstance(items, list):
        return []
    out: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if len(out) >= MAX_SOURCE_ROWS:
            break
        did = _str(item.get("did") or item.get("device_id") or item.get("id"))
        # _label for the two label fields: inventory.json is hand-edited and
        # cloud-derived, and lib/miio_discover.py enrich() already reads the
        # same two fields of the same file this way. See _label().
        model = _label(item.get("model") or item.get("spec_type") or item.get("type"))
        out.append(
            _drop_secrets(
                {
                    "did": did,
                    # `hostname` is the one alias of this field that only
                    # lib/mesh_view.py read, so a hostname-keyed inventory.json
                    # named the router in the shim's mesh list and left the
                    # `xh devices` name column blank for the same device. The
                    # three readers of this file now take the same aliases for
                    # every field they share; see lib/mesh_view.py _INV_NAME.
                    "name": _label(item.get("name") or item.get("hostname")
                                   or item.get("localName")
                                   or item.get("local_name")),
                    "model": model,
                    "online": _online_flag(
                        item.get("online") if "online" in item else item.get("isOnline")
                    ),
                    "source": "inventory",
                    "ip": _addr(item.get("ip") or item.get("localIp") or item.get("local_ip")),
                    "mac": _str(item.get("mac") or item.get("macAddress")).lower(),
                    "isap": 1 if model.startswith("xiaomi.router.") else 0,
                }
            )
        )
    return out


def from_miio(devices: list[dict]) -> list[dict]:
    """miio_discover rows -> {ip, did, token_present ignored, source:'miio'}.

    At most MAX_SOURCE_ROWS of them. A scan is bounded at _MAX_DEVICES (512) by
    miio_discover itself, but this list also arrives from a caller — refresh()
    takes `miio_devices` and the shim hands it its mesh snapshot — and the
    ceiling belongs next to the rows, not in one of the sources.
    """
    if not isinstance(devices, list):
        return []
    out: list[dict] = []
    for item in devices:
        if not isinstance(item, dict):
            continue
        if len(out) >= MAX_SOURCE_ROWS:
            break
        row = {
            "ip": _addr(item.get("ip") or item.get("addr")),
            "did": _str(item.get("did") or item.get("device_id") or item.get("id")),
            # These rows are miio_discover's, whose enrich() folds the same two
            # fields through its own _label(). See _label().
            "name": _label(item.get("name")),
            "model": _label(item.get("model")),
            "mac": _str(item.get("mac")).lower(),
            "source": "miio",
            "online": 1,
        }
        out.append(_drop_secrets(row))
    return out


def _ip_sort_key(value: Any) -> tuple:
    """Sort key for an address column: numeric octet order, not text order.

    lib/miio_discover.py _ip_sort_key already says why — ".9 sorts before .10
    instead of after it" — and `xh lan scan` has ordered its rows that way for
    a while. `xh devices` and the shim's devicelist did not, so the same LAN
    came out as .1, .10, .100, .11, .2 in one command and .1, .2, .10, .11,
    .100 in the other. These are lists an operator reads down looking for a
    device, and the address column is the one they read.

    Three groups rather than two, because this key replaces a bare `_str(ip)`
    and an empty address used to sort first: blank stays first, then dotted
    quads in numeric order, then anything else (a hostname, an IPv6 literal)
    in text order. So no row moves except the ones that were misordered.
    """
    ip = _str(value)
    if not ip:
        return (0, (), "")
    parts = ip.split(".")
    if len(parts) == 4 and all(
        1 <= len(p) <= 3 and p.isascii() and p.isdigit() for p in parts
    ):
        octets = tuple(int(p) for p in parts)
        if all(o <= 255 for o in octets):
            return (1, octets, ip)
    return (2, (), ip)


def _row_sort_key(row: dict) -> tuple:
    """Address, then name, then did — the order this module has always used."""
    return (_ip_sort_key(row.get("ip")), _str(row.get("name")), _str(row.get("did")))


# Most rows one alias may be followed to. See merge()'s `claimants`: they can
# only be rows that pairwise conflict, a MAX_TOPO_NODES topo can put 4096 of
# them on one address, and this is walked per row on a request path.
_MAX_ALIAS_CLAIMS = 8

_MAC_SEPARATORS = str.maketrans({":": "", "-": "", ".": "", " ": ""})
# 00:00:00:00:00:00 and ff:ff:ff:ff:ff:ff address no device: the first is
# "unspecified" and the second is the broadcast address. See _mac_key().
_MAC_PLACEHOLDERS = {"0" * 12, "f" * 12}


def _mac_key(value: Any) -> str:
    """`value`'s twelve hex digits when it is one NIC's address, else "".

    Every source in this module ends its mac field with
    `_str(item.get("mac")).lower()` and nothing checked that the result was an
    address, so _alias_keys() turned whatever was in that field into an
    identity. Topo fills it with 00:00:00:00:00:00 for a node it has no mac
    for, which is not one device's address — it is "no mac" spelled in the
    shape of one — and so every such node claimed the same `mac:` alias and
    they all merged into whichever came first:

        topo leafs .5 lamp, .6 plug, .7 vacuum, each mac 00:00:00:00:00:00

    came out of merge() as one row, `.5 lamp`. Two devices did not lose a
    field, they left the list — out of `xh devices` and out of the shim's
    devicelist route, which renders this same snapshot. A mac that is not an
    address must be treated as the absent field it stands for, so the row is
    identified by its ip or did like any other mac-less row.

    Separators are dropped rather than required, so the same NIC written
    `aa:bb:cc:dd:ee:01` by one source and `aabbccddeeff`-style or
    `aa-bb-cc-dd-ee-01` by another is one alias instead of two rows. Only the
    alias is canonicalised; the row keeps the mac its source wrote, because
    this module reports what it was told.
    """
    raw = _str(value).lower().translate(_MAC_SEPARATORS)
    if len(raw) != 12 or not all(c in "0123456789abcdef" for c in raw):
        return ""
    if raw in _MAC_PLACEHOLDERS:
        return ""
    return raw


def _claim_rank(row: dict) -> tuple:
    """How well-evidenced a row's identity is, then the identity itself.

    A row that names more of its identity ranks first, so a row carrying a mac
    *and* a did is the better-evidenced claim on an address they share with a
    row carrying neither. The alias list breaks the rest, which makes this a
    function of the row's identity fields and of nothing else — see `_row_rank`
    and `claimants` in merge() for why that has to be true.
    """
    keys = sorted(_alias_keys(row))
    return (-len(keys), tuple(keys))


def _row_rank(row: dict) -> tuple:
    """A total order on the rows of one source group, from their contents only.

    merge() reads the groups in the order build() appends them — topo, cap,
    inventory, miio — and that order is the field precedence: a later group only
    fills what an earlier one left blank, so topo's live address beats
    inventory's stale one. Within a group the order was the source's own, which
    for a topo graph or a devicelist body is whatever the gateway happened to
    send, and merge() documents that it must not matter: "which row survives a
    merge may depend on arrival order, whether one happens must not".

    It did matter. `claimants` below has the four rows; the short version is
    that a row with no did, arriving while an address is claimed by one device,
    joins it and hands it a mac — and the row that contests that address arrives
    afterwards, too late to be weighed against it. The same four rows in a
    different order came out as two devices or as three, one of them listed
    twice. No hostile source is needed: two rows on one address is a DHCP lease
    that changed hands, and the order a gateway lists its devices in is not this
    module's to fix.

    So the group is read in an order its contents fix instead. Between groups
    nothing changes, which is where the precedence that matters lives; within
    one, the better-evidenced identity is read first, then the same address /
    name / did order the output is sorted by, then the fields merge propagates.
    The last tier is the whole row, and it is there because the ones above it
    are not quite a total order: `_str(row.get("mac"))` reads a row that has no
    mac field and one whose mac field is `""` identically, and those two rows
    merge — so which of them survived, and therefore whether the merged row
    carries a `"mac": ""` key at all, was still arrival order. It is the last
    tier because the tiers above are the ones that mean something; this one only
    has to be decisive, and two rows that agree on it are the same row.
    """
    return (
        _claim_rank(row),
        _row_sort_key(row),
        tuple(_str(row.get(field)) for field in _FILL_FIELDS),
        _str(row.get("source")),
        tuple(sorted((key, _str(val)) for key, val in row.items()
                     if isinstance(key, str))),
    )


def _canonical_group(group: list) -> list[dict]:
    """`group`'s dict rows, in the order `_row_rank` fixes. Never raises."""
    rows = [row for row in group if isinstance(row, dict)]
    try:
        rows.sort(key=_row_rank)
    except Exception:  # noqa: BLE001
        # A row holding something unorderable, or whose __str__ raises, where
        # an identity field belongs. Falling back to the order the caller gave
        # is a worse answer than the canonical one, not a wrong one — and a
        # merge that raises would cost the whole device list.
        pass
    return rows


def _alias_keys(row: dict) -> list[str]:
    """Identity aliases, most trusted first: mac, then ip, then did.

    The mac alias is `_mac_key`'s, not the raw field: a value that is not an
    address is not an identity, and a row left with no alias at all is dropped
    by merge() under the rule it already documents ("no ip, no mac, no did").
    """
    keys: list[str] = []
    mac = _mac_key(row.get("mac"))
    ip = _str(row.get("ip"))
    did = _str(row.get("did"))
    if mac:
        keys.append(f"mac:{mac}")
    if ip:
        keys.append(f"ip:{ip}")
    if did:
        keys.append(f"did:{did}")
    return keys


def _fill(target: dict, source: dict) -> None:
    for field in _FILL_FIELDS:
        if not _str(target.get(field)) and _str(source.get(field)):
            target[field] = source[field]
    # A placeholder mac counts as absent here too, or the merged row would keep
    # showing 00:00:00:00:00:00 in the column an operator reads while one of
    # the sources that just folded into it knew the real address. `not
    # _str(...)` above only treats a blank field as fillable.
    if not _mac_key(target.get("mac")) and _mac_key(source.get("mac")):
        target["mac"] = source["mac"]
    if source.get("online") and not target.get("online"):
        target["online"] = source.get("online")
    # Keep the stronger AP flag: isap=8 (WHC RE) must not be overwritten by
    # a later isap=1 row for the same box (192.168.1.206 on this sidecar).
    src_isap = _int(source.get("isap"), 0)
    tgt_isap = _int(target.get("isap"), 0)
    if src_isap > tgt_isap:
        target["isap"] = src_isap
    if source.get("onlines") and not target.get("onlines"):
        target["onlines"] = source.get("onlines")


def _conflicts(left: dict, right: dict) -> bool:
    """True when two rows disagree on an identity field they both carry.

    The dedup key is documented as "mac lower if present else ip else did",
    i.e. mac is the authority and ip is only consulted when there is no mac.
    The alias lookup did not honour that in the other direction: a candidate
    with mac B and address X matched a stored row with mac A and address X on
    the *address* alias, so two NICs that held one address — a stale topo row
    and a live devicelist row after a DHCP reassignment, the ordinary way this
    happens — collapsed into one row, and _fill() then folded one device's
    name and model onto the other's. That is the mirror image of the case the
    ip alias exists for ("one NIC seen twice must not split back into two
    rows"), and both follow from the same rule.

    Only mac and did: an address disagreement must not block a match, or a
    NIC with two addresses would split again. did is included because two
    rows carrying different device ids are two devices whatever else they
    share.

    The mac is compared through `_mac_key` for the same reason _alias_keys()
    builds its alias from it: a topo row's 00:00:00:00:00:00 is the absent
    field it stands for, and reading it as an address made it *disagree* with
    every real mac it met. So a row that topo had no mac for stopped merging
    into the row inventory.json or the CAP devicelist had the real one on, and
    one device was listed twice — the opposite failure to the one _mac_key's
    own docstring describes, out of the same unchecked field. Separator style
    is normalised away too, so `aa-bb-cc-dd-ee-01` no longer conflicts with
    `aa:bb:cc:dd:ee:01`.
    """
    left_mac = _mac_key(left.get("mac"))
    right_mac = _mac_key(right.get("mac"))
    if left_mac and right_mac and left_mac != right_mac:
        return True
    left_did = _str(left.get("did")).lower()
    right_did = _str(right.get("did")).lower()
    return bool(left_did and right_did and left_did != right_did)


def _absorb_source(target: dict, source: dict) -> None:
    """Record `source`'s origin on `target` as "topo+cap", without repeats."""
    first = _str(target.get("source"))
    for name in _str(source.get("source")).split("+"):
        if name and name not in first.split("+"):
            first = f"{first}+{name}" if first else name
    if first:
        target["source"] = first


def merge(parts: list[list[dict]]) -> list[dict]:
    """Dedup key: mac lower if present else ip else did.

    Later sources fill empty name/model/ip/mac. Sort by ip then name.
    Drop entries with no ip, no mac, and no did.

    A row can be the first to name two aliases that until then belonged to
    two different rows — the ordinary case being a CAP devicelist entry that
    carries both the mac topo reported and the address inventory.json listed.
    Only the first matching alias used to win, so the other row stayed in the
    output and one device was listed twice, once per half of its identity,
    with the second copy missing whatever the first had absorbed. Every row
    the new one's aliases reach is folded into a single survivor, and each of
    their aliases is repointed at it, so the merge is transitive.

    An alias hit alone does not make two rows one device: see `_conflicts`.

    `parts` that is not a sequence yields no devices. Every other reader in
    this module answers a shape it does not understand with an empty list, and
    this one used to raise TypeError from `for group in parts` — reachable
    through build() from a `data/local/device_list.json` or an inventory.json
    that has been hand-edited into a different shape.
    """
    if not isinstance(parts, (list, tuple)):
        return []
    # alias -> the rows that claimed it, in the order they did. A list rather
    # than one winner because the rows behind the winner are the ones a later
    # row may belong with; see `claimants`. Capped, because they can only be
    # rows that pairwise conflict, and a scan is allowed to be hostile.
    index: dict[str, list[dict]] = {}
    ordered: list[dict] = []
    # id(folded row) -> the row it was folded into. `ordered` holds a strong
    # reference to every row until the filter at the end, so no id here can
    # be reused by a different object while the walk is running. Chains never
    # cycle: a row that has been folded is never chosen as a survivor.
    folded_into: dict[int, dict] = {}

    def live(row: dict) -> dict:
        """The row that ended up carrying `row`'s identity."""
        while id(row) in folded_into:
            row = folded_into[id(row)]
        return row

    def remember(row: dict, aliases: list[str] | None = None) -> None:
        """Record `row` as a claimant of `aliases`, keeping the existing order.

        `index[alias] = row` kept exactly one row per alias, and a row that
        _conflicts() had just decided was a *different* device overwrote the
        entry — so the next row to follow that alias landed on the wrong device.
        Three rows on one address, which is what a DHCP lease that changed hands
        looks like with a stale source still in play:

            A  mac=AA  ip=.9            (topo: the live device)
            B  mac=BB  ip=.9  did=D2    (a stale row for the old lease holder)
            C          ip=.9  did=D1    (miio hello: A again, by did)

        A claims `ip:.9`. B collides with A there, disagrees with it on mac, and
        is correctly kept as its own row — but it took `ip:.9` anyway. C, which
        shares no field with B's mac and would have merged into A cleanly, then
        followed `ip:.9` to B, disagreed with it on did, and became a third row.
        One device was listed twice and its did was on neither half.

        Appending keeps A's claim first, so C still finds A, and it also keeps
        B — which is what the first claim alone could not do. See `claimants`
        for the case that needs the rows behind the first one.

        A row already in the list is not appended again: remember() is called
        several times per merge with overlapping alias sets, and a survivor must
        appear once so `claimants` does not walk the same row repeatedly.
        """
        for alias in aliases if aliases is not None else _alias_keys(row):
            held = index.setdefault(alias, [])
            if any(live(claim) is row for claim in held):
                continue
            if len(held) >= _MAX_ALIAS_CLAIMS:
                continue
            held.append(row)

    def claimants(alias: str):
        """Live rows that have claimed `alias`, in an order their contents fix.

        Only the first claim used to be reachable, and that made whether two
        rows merge depend on a third row neither of them shares a field with.
        Three rows on one address again, but this time the *first* is the one
        that conflicts:

            R  mac=A1  ip=.11                  (a stale row)
            B         ip=.11  did=D2  mac=ff:ff:ff:ff:ff:ff
            A  mac=A0  ip=.11

        R claims `ip:.11`. B disagrees with R on mac and becomes its own row.
        A disagrees with R on mac too, so it also became its own row — even
        though A and B contradict nothing (B's mac is the broadcast placeholder,
        so it has none, and A has no did) and, with R absent, merge them into
        one device. That is the same order-sensitivity the docstring above
        rejects: which row survives a merge may depend on arrival order,
        whether one happens must not.

        Sorted by `_claim_rank`, and that is the rest of the same invariant.
        Returning them in claim order left one case where the *count* still
        moved with arrival order, because claim order is arrival order:

            R0        ip=.9   did=111
            R1        ip=.9   did=222      (two devices on one address)
            R2  mac=A1        did=222
            R3  mac=A2  ip=.9              (no did: fits either)

        `ip:.9` is a *contested* alias — two rows that disagree hold it — so R3,
        which shares only that alias with both and contradicts neither, may
        attach to whichever of them claimed it first. Given R0 first it joined
        the did=111 row, R2 then joined did=222, and the answer was two devices.
        Given R1 first it joined did=222 instead and handed that row mac=A2 —
        after which R2, which carries *both* mac=A1 and did=222, disagreed with
        it and became a third row. One device (did=222) was listed twice, in the
        list `xh devices` prints and the shim's devicelist route renders, out of
        the same four rows in a different order. Nothing here is a hostile
        source: two rows on one address is a DHCP lease that changed hands,
        which is the case `remember` above is entirely about, and the order a
        gateway lists its devices in is not this module's to fix.

        `_claim_rank` is a function of a row's own identity fields, so the
        winner of a contested alias is the same row whichever order the four
        arrive in. The sort is stable, so nothing moves where the rank is equal,
        and it cannot reorder a *single* claimant — which is every alias that is
        not contested, i.e. all of them on a LAN where each address belongs to
        one device.

        Walking every claimant is bounded by _MAX_ALIAS_CLAIMS rather than by
        the number of rows, because the rows behind the first are exactly the
        ones that conflicted with it, and 4096 of them can share one address in
        a MAX_TOPO_NODES topo. That would be the O(n**2) scan that
        coalesce_ap_pairs() was already bucketed to avoid, on the same request
        path. An address claimed by more rows than that is not a lease that
        changed hands; it is a source this module does not understand, and
        keeping those rows apart is what it does with one.
        """
        seen: list[dict] = []
        for claim in index.get(alias, ()):
            row = live(claim)
            if any(row is other for other in seen):
                continue
            seen.append(row)
        if len(seen) > 1:
            seen.sort(key=_claim_rank)
        return seen

    for group in parts:
        if not isinstance(group, list):
            continue
        # In the order the rows' own contents fix, not the order the gateway
        # sent them in; see _row_rank(). The groups themselves keep build()'s
        # order, which is the field precedence.
        for row in _canonical_group(group):
            item = _drop_secrets(row)
            mac = _str(item.get("mac")).lower()
            if mac:
                item["mac"] = mac
            aliases = _alias_keys(item)
            if not aliases:
                continue
            # Every distinct row these aliases already name, in alias order,
            # so the most trusted alias (mac, then ip, then did) still picks
            # the survivor exactly as it did before.
            matches: list[dict] = []
            for alias in aliases:
                for found in claimants(alias):
                    if any(found is seen for seen in matches):
                        continue
                    # An alias hit is not enough: the two rows must not already
                    # disagree about which device they are, and neither must two
                    # rows this one is about to fold together.
                    if _conflicts(item, found):
                        continue
                    if any(_conflicts(found, seen) for seen in matches):
                        continue
                    matches.append(found)
            if not matches:
                ordered.append(item)
                remember(item, aliases)
                continue
            survivor = matches[0]
            for other in matches[1:]:
                _fill(survivor, other)
                _absorb_source(survivor, other)
                folded_into[id(other)] = survivor
                # The absorbed row's own aliases have to follow it, or a later
                # source naming only its address would split it back out.
                remember(survivor, _alias_keys(other))
            _fill(survivor, item)
            _absorb_source(survivor, item)
            # Point the merged row's own aliases at the survivor too: one NIC
            # seen twice (two IPs, same mac) must not split back into two rows
            # when a later source mentions only the second address.
            remember(survivor, aliases)
            remember(survivor)
    if folded_into:
        ordered = [r for r in ordered if id(r) not in folded_into]
    ordered.sort(key=_row_sort_key)
    return ordered


_SHORT_AP_HW = {"rd08", "rp03", "rn01"}


def _is_router_model(model: str) -> bool:
    return _str(model).lower().startswith("xiaomi.router.")


def _hw_token(row: dict) -> str:
    model = _str(row.get("model"))
    hardware = _str(row.get("hardware"))
    for token in (model, hardware):
        low = token.lower()
        if low.startswith("xiaomi.router."):
            return low.rsplit(".", 1)[-1]
    return (hardware or model).lower()


def _is_ap_like(row: dict) -> bool:
    if _int(row.get("isap"), 0):
        return True
    if _is_router_model(_str(row.get("model"))):
        return True
    return _hw_token(row) in _SHORT_AP_HW


def _unify_ap_pair(topo_row: dict, inv_row: dict) -> dict:
    """Keep topo ip/parent; prefer inventory name + full model; isap=1."""
    out = dict(topo_row)
    inv_name = _str(inv_row.get("name") or inv_row.get("hostname"))
    inv_model = _str(inv_row.get("model"))
    if inv_name:
        out["name"] = inv_name
        out["hostname"] = inv_name
    if _is_router_model(inv_model):
        out["model"] = inv_model
    elif inv_model and not _is_router_model(_str(out.get("model"))):
        out["model"] = inv_model
    if _str(inv_row.get("did")):
        out["did"] = _str(inv_row.get("did"))
    # `not _str(out.get("mac"))` let a topo 00:00:00:00:00:00 keep the slot
    # against the real address inventory.json had for the same AP; see
    # _mac_key().
    if _mac_key(inv_row.get("mac")) and not _mac_key(out.get("mac")):
        out["mac"] = _str(inv_row.get("mac")).lower()
    out["ip"] = _str(topo_row.get("ip")) or _str(inv_row.get("ip"))
    if _str(topo_row.get("parent")):
        out["parent"] = _str(topo_row.get("parent"))
    elif not _str(out.get("parent")):
        out["parent"] = _str(inv_row.get("parent"))
    # AP pair is at least isap=1; do not downgrade a WHC RE isap=8 row.
    out["isap"] = max(
        _int(topo_row.get("isap"), 0),
        _int(inv_row.get("isap"), 0),
        1,
    )
    out["onip"] = _str(out.get("onip") or out.get("ip"))
    first = _str(out.get("source"))
    second = _str(inv_row.get("source"))
    if second and second not in first.split("+"):
        out["source"] = f"{first}+{second}" if first else second
    for field in _FILL_FIELDS:
        if field in {"name", "model", "ip", "did", "parent"}:
            continue
        if not _str(out.get(field)) and _str(inv_row.get(field)):
            out[field] = inv_row[field]
    if inv_row.get("online") and not out.get("online"):
        out["online"] = inv_row.get("online")
    return _drop_secrets(out)


def _cap_pair_ip(host: Any = None) -> str:
    """The gateway address the last-resort pairing rule may key on, or "".

    `host` is the authority this run actually queried (`--host`, else
    production.host); with none given the key is read the way every other
    reader in this module reads it. The rule below used to compare against
    DEFAULT_HOST — the literal 192.168.1.202 — while the topo row it is trying
    to pair came from whatever `config_host()` resolved. So
    `production.host: 192.168.1.5` had this command query .5, receive that
    gateway's own topo row (address, no DID) and the inventory row for the same
    box (DID, no address), and then look for a leftover at .202: the two halves
    stayed apart and `xh devices` listed one gateway twice, once with no DID
    and once with no address. Moving the CAP is the ordinary case here — it is
    what `--host` and that key are for.

    Through `_safe_host()`, so the value is one this module would have dialled,
    and without the optional ":port" that grammar allows: a topo row carries an
    address, not an authority. A blank or unusable key answers "" and the rule
    simply does not fire, which is the same refusal `config_host()` gives it —
    pairing two rows on the strength of an address nobody wrote is the merge
    this is least entitled to make.
    """
    base, _port = _split_port(_safe_host(_str(host) or _production_host()))
    return base


def _cap_pair_token() -> str:
    """The gateway hardware the same rule keys on: production.model's token.

    The other literal in that rule was "rd08", and hub.yaml carries the CAP's
    model as `production.model` — a key nothing in this repo read. So a
    `production.model: xiaomi.router.rp03` gateway never paired even at the
    address hub.yaml named, for the same doubled row: the rule is written as
    "the CAP ↔ the CAP's model" and only one of the two was being read.

    Absent or blank is the documented default, which is what that file carries
    and what lan/mdns_advertise.py and lib/miio_info.py fall back to for this
    box's own model. Nothing here dials or publishes the value — it decides
    whether two rows describing one gateway are shown as one — so the
    report-only fallback is the right reading, and a value that is not a model
    yields a token no row matches, which leaves the rows apart rather than
    merging the wrong pair.
    """
    try:
        from hubconf import get

        raw = _str(get("production.model", DEFAULT_CAP_MODEL))
    except Exception:
        raw = DEFAULT_CAP_MODEL
    return _hw_token({"model": raw or DEFAULT_CAP_MODEL})


def coalesce_ap_pairs(rows: list[dict], *, cap_host: Any = None) -> list[dict]:
    """Join topo AP (ip, empty did) with inventory router (did, empty ip).

    Match on model suffix ↔ hardware (rd08↔RD08), then name, then a single
    leftover row at the configured gateway address ↔ a single row carrying the
    configured gateway model. Both come from hub.yaml — see `_cap_pair_ip()`
    and `_cap_pair_token()`; `cap_host` is the authority this run queried, when
    the caller knows it.
    """
    if not isinstance(rows, (list, tuple)):
        # `len(rows)` below was a TypeError for anything else; a shape this
        # function does not understand has no pairs in it.
        return []
    if len(rows) < 2:
        return rows
    a_idx: list[int] = []
    b_idx: list[int] = []
    for i, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        ip = _str(row.get("ip"))
        did = _str(row.get("did"))
        if ip and not did and _is_ap_like(row):
            a_idx.append(i)
        elif did and not ip and _is_router_model(_str(row.get("model"))):
            b_idx.append(i)
    if not a_idx or not b_idx:
        return rows

    used_a: set[int] = set()
    used_b: set[int] = set()
    pairs: list[tuple[int, int]] = []

    def _name_of(row: dict) -> str:
        return _str(row.get("name") or row.get("hostname"))

    # Bucket the inventory side once per criterion instead of rescanning it
    # for every AP: a big topo (up to MAX_TOPO_NODES rows) against a big
    # inventory used to cost O(A*B) equality tests.
    by_token: dict[str, list[int]] = {}
    by_name: dict[str, list[int]] = {}
    for bi in b_idx:
        token = _hw_token(rows[bi])
        if token:
            by_token.setdefault(token, []).append(bi)
        name = _name_of(rows[bi])
        if name:
            by_name.setdefault(name, []).append(bi)

    def take(index: dict[str, list[int]], key_of) -> None:
        for ai in a_idx:
            if ai in used_a:
                continue
            key = key_of(rows[ai])
            if not key:
                continue
            for bi in index.get(key, ()):
                if bi in used_b:
                    continue
                pairs.append((ai, bi))
                used_a.add(ai)
                used_b.add(bi)
                break

    take(by_token, _hw_token)
    take(by_name, _name_of)

    leftover_a = [i for i in a_idx if i not in used_a]
    leftover_b = [i for i in b_idx if i not in used_b]
    cap_ip = _cap_pair_ip(cap_host)
    cap_token = _cap_pair_token()
    cap_a = [i for i in leftover_a if cap_ip and _str(rows[i].get("ip")) == cap_ip]
    cap_b = [i for i in leftover_b if cap_token and _hw_token(rows[i]) == cap_token]
    if len(cap_a) == 1 and len(cap_b) == 1:
        pairs.append((cap_a[0], cap_b[0]))
        used_a.add(cap_a[0])
        used_b.add(cap_b[0])

    if not pairs:
        return rows

    drop = {bi for _ai, bi in pairs}
    out: list[dict] = []
    paired_a = {ai: bi for ai, bi in pairs}
    for i, row in enumerate(rows):
        if i in drop:
            continue
        if i in paired_a:
            out.append(_unify_ap_pair(row, rows[paired_a[i]]))
        else:
            out.append(row)
    out.sort(key=_row_sort_key)
    return out


def build(*, topo=None, cap_list=None, inventory=None, miio=None, cap_host=None) -> dict:
    """Return {ok:True, count:int, devices:[...], sources:[str]}.

    `cap_host` is the authority the topo came from, so the CAP pairing in
    coalesce_ap_pairs() keys on the gateway this run actually queried rather
    than on hub.yaml's copy of it. Absent, that key is read from hub.yaml.
    """
    parts: list[list[dict]] = []
    sources: list[str] = []
    if topo:
        parts.append(flatten_topo(topo if isinstance(topo, dict) else {}))
        sources.append("topo")
    if cap_list:
        parts.append(from_cap_devicelist(cap_list if isinstance(cap_list, dict) else {}))
        sources.append("cap")
    if inventory:
        parts.append(from_inventory(inventory if isinstance(inventory, dict) else {}))
        sources.append("inventory")
    if miio:
        parts.append(from_miio(miio if isinstance(miio, list) else []))
        sources.append("miio")
    devices = coalesce_ap_pairs(merge(parts), cap_host=cap_host)
    return {"ok": True, "count": len(devices), "devices": devices, "sources": sources}


_TMP_PREFIX = ".device_list."
# Same age lib/identity_store.py and lib/mesh_role.py sweep at: long enough
# that no live writer's temp file can be caught by it.
_STALE_TMP_AGE = 3600.0


def _sweep_stale_tmp(parent: Path, max_age: float = _STALE_TMP_AGE) -> None:
    """Remove temp files a writer that died mid-write left behind.

    save() runs on every refresh — including from the shim's devicelist route —
    so a SIGKILL or a power loss between mkstemp and os.replace leaves a temp
    file, forever, and a container crash-looping on that path grew data/local
    without bound. lib/identity_store.py carries the same sweep for the same
    reason, and the age bound is what makes it safe to run from a live writer.
    """
    now = time.time()
    try:
        entries = list(parent.iterdir())
    except OSError:
        return
    for entry in entries:
        if not entry.name.startswith(_TMP_PREFIX) or not entry.name.endswith(".tmp"):
            continue
        try:
            if entry.is_file() and now - entry.stat().st_mtime > max_age:
                entry.unlink()
        except OSError:
            pass


def _dump_snapshot(clean: dict) -> str:
    """The snapshot as a JSON document that is always encodable as utf-8.

    A device name is not this module's text. It comes out of inventory.json or
    out of a gateway HTTP body, and JSON can carry a lone surrogate: the escape
    `"\\ud800"` decodes to a one-character str holding U+D800, which utf-8
    cannot encode. `open(..., encoding="utf-8")` in save() then raised
    UnicodeEncodeError — and refresh() calls save() on every scan, including
    from the shim's devicelist route, so one such name in the inventory meant
    `xh devices` fetched the whole list and then died writing it down, every
    time, with the rows already printed to stderr.

    ensure_ascii=True as the fallback rather than a replace-errors handler,
    because load() reads this file back with a strict utf-8 decode: escaping
    the surrogate as `\\ud800` keeps the file pure ASCII and json.loads returns
    exactly the character it came from, where a `surrogatepass` write would
    have produced invalid utf-8 and load() would have read the whole snapshot
    as corrupt — an empty device list, which is what the shim would then serve.
    Only the fallback escapes non-ASCII, so an ordinary snapshot keeps its
    readable Chinese names. lib/identity_store.py _dump_json() and
    lib/jsonout.py _encode() are the same fallback for the same reason.
    """
    text = json.dumps(clean, ensure_ascii=False, indent=2, default=str) + "\n"
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(clean, ensure_ascii=True, indent=2, default=str) + "\n"
    return text


def _fsync_dir(path: Path) -> None:
    """Persist a rename so the new name cannot survive without its data.

    The fsync in save() below covers the temp file's *contents*; it says
    nothing about the directory entry that gives them their final name.
    os.replace does not order the two either, so a power loss just after the
    rename could leave device_list.json still pointing at the previous
    snapshot while the bytes for the new one sat on disk under the temp name —
    where _sweep_stale_tmp() removes them an hour later. The write was durable
    and lost at the same time.

    lib/identity_store.py _fsync_dir() is this function, for this reason; it is
    duplicated rather than imported because lib/ modules here are importable
    one at a time. Every failure is ignored: a directory we cannot fsync (a
    read-only mount, a filesystem that refuses it) has already taken the
    write, and refusing to return the path now would lose it for certain.
    """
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


def _read_json_file(src: Path, cap: int) -> Any:
    """The JSON in `src`, or None. At most `cap` bytes enter memory. Never raises.

    The cap goes on the read, not on what stat said before it. load() and
    _load_inventory() both checked `src.stat().st_size > cap` and then called
    read_text(), which reads whatever is there when it runs — so the bound was
    on a number rather than on what comes into the process. For a regular file
    that number is usually right, and in two cases it is not: a procfs entry is
    S_ISREG, reports st_size 0 and yields content, and a file being rewritten in
    place can be statted short and read long. inventory.json is exactly a file
    this repo does not write — docker-compose mounts it read-only off the host —
    so whether it is replaced atomically is not this module's choice.

    lib/identity_store.py read_json() and _read_capped() above already read
    cap + 1 bytes and refuse a longer document; this is the same bound, for the
    two readers that had expressed it as the other kind.

    Oversized reads as None rather than as a truncated parse: half a JSON
    document is not a shorter device list, it is a syntax error, and None is
    already what both callers answer for a file they cannot use.

    The os.fspath() guard is the question "is this a path at all", asked before
    open() gets to answer it differently: open() takes an int as a *file
    descriptor*, so `_read_json_file(1, cap)` read from this process's stdout
    and then closed it on the way out of the `with`. Both callers coerce to Path
    now, so nothing reaches here with a number; this is the same refusal at the
    bottom, so that a caller added later cannot bring the hazard back by
    forgetting to. It is the one lib/mesh_view.py _stat_key() documents at
    length, and this was the last reader in the repo still open to it.
    """
    try:
        target = os.fspath(src)
    except TypeError:
        return None
    try:
        with open(target, "rb") as handle:
            raw = handle.read(cap + 1)
    except (OSError, ValueError, UnicodeError):
        # NUL and a lone surrogate are the non-OSError spellings of a path
        # open() will not take; _load_inventory() catches the same three.
        return None
    if len(raw) > cap:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError, RecursionError):
        return None


def save(payload: dict, path: Path | None = None) -> Path:
    dest = path or STORE_PATH
    dest.parent.mkdir(parents=True, exist_ok=True)
    _sweep_stale_tmp(dest.parent)
    clean = _drop_secrets(dict(payload)) if isinstance(payload, dict) else {}
    if isinstance(clean.get("devices"), list):
        clean["devices"] = [_drop_secrets(d) for d in clean["devices"] if isinstance(d, dict)]
    # default=str keeps one odd value (Path, set, ...) from failing the whole
    # snapshot; tmp + os.replace means readers never see a truncated file.
    text = _dump_snapshot(clean)
    fd, tmp_name = tempfile.mkstemp(prefix=_TMP_PREFIX, suffix=".tmp", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            # Same reason lib/mesh_role.py save() fsyncs: os.replace makes the
            # swap atomic but does not order the data against the rename, so a
            # crash in that window leaves a zero-length device_list.json — and
            # the shim renders this file on its devicelist route, where an
            # empty snapshot reads as a LAN with nothing on it.
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, dest)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    # The other half of the ordering above: see _fsync_dir().
    _fsync_dir(dest.parent)
    return dest


def load(path: Path | None = None) -> dict:
    """The saved snapshot as a dict, or {} for anything unusable. Never raises.

    The Path() coercion and the three-arm catch are _load_inventory()'s, for
    the same reason: this is the other public reader of a path in this module
    and a `str` was an AttributeError off `.is_file()` here too.
    """
    try:
        src = path if isinstance(path, Path) else Path(path or STORE_PATH)
    except (TypeError, ValueError):
        return {}
    try:
        if not src.is_file():
            return {}
    except (OSError, ValueError, UnicodeError):
        return {}
    data = _read_json_file(src, MAX_STORE_BYTES)
    return data if isinstance(data, dict) else {}


def _tcp_port(raw: str) -> int | None:
    """A TCP port in ascii decimal digits, or None.

    `(?::\\d{1,5})?` was neither of the two things a port grammar has to be.

    `\\d` in a python str pattern is the whole Nd category, not 0-9, so a
    fullwidth or Arabic-Indic spelling matched it — and those are exactly the
    spellings int() folds onto a real number, which is why every other port
    reader in this repo pairs isdigit() with isascii(): lib.sh xh_port,
    luci/luci_shim.py _port(), scripts/peers.py _port(), scripts/status.sh,
    ot/mock_ot.py _parse_ports(), mesh/meshctl.py _numeric_port() and
    lan/miio_scan.py _port().

    And five digits is not a range. http.client int()s whatever follows the
    colon and hands it to getaddrinfo(), which takes the port modulo 65536:
    `--host 192.168.1.202:99999` opened the GET on port 34463 — a port nobody
    wrote, reported as production.host's device list. `:0` is not a port a
    client can connect to either.
    """
    text = raw.strip()
    if not (text.isascii() and text.isdigit()) or len(text) > MAX_PORT_DIGITS:
        return None
    port = int(text)
    return port if 1 <= port <= 65535 else None


def _split_port(text: str) -> tuple[str, str | None]:
    """(host part, port text or None). Never raises.

    A bracketed literal keeps its brackets so _HOST_RE still sees the form it
    matches; anything other than ":port" after the "]" is left attached and
    refused there. A bare host holds no colon in _HOST_RE's charset, so
    splitting on the last one cannot cut an IPv6 literal in half.
    """
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            return text, None
        rest = text[end + 1:]
        if rest.startswith(":"):
            return text[: end + 1], rest[1:]
        return text, None
    head, sep, tail = text.rpartition(":")
    if not sep:
        return text, None
    return head, tail


def _safe_host(host: Any) -> str:
    """Bare hostname/IP[:port] or ''. Blocks path//userinfo/query smuggling.

    The port form is deliberately still accepted — this is the only reader in
    the repo whose target is a full HTTP authority rather than a host it pairs
    with a port of its own — but it is canonical on the way out, so the URL we
    build, the Host header the gateway sees and the port the socket goes to are
    one spelling. `_response_host` compares two of those.
    """
    host = _str(host)
    base, port = _split_port(host)
    if not _HOST_RE.fullmatch(base):
        return ""
    if port is None:
        return base
    value = _tcp_port(port)
    return f"{base}:{value}" if value is not None else ""


def _clean_stok(value: Any) -> str:
    """Alnum session token or ''. A stok goes into a URL path segment."""
    value = _str(value)
    return value if _STOK_RE.fullmatch(value) else ""


def _read_bounded(handle: Any, cap: int, deadline: float, now) -> bytes | None:
    """At most `cap` + 1 bytes of `handle`, or None once `deadline` has passed.

    The twin of lib/miio_discover.py _read_bounded, which spells the whole
    reason out: a socket timeout bounds one recv and `read(cap + 1)` is many
    of them, so a gateway (or whatever holds that DHCP lease today) that
    answers with one byte per timeout held this GET for as many timeouts as it
    cared to send bytes. `read1()` returns as soon as any bytes are in hand,
    which is what makes checking the deadline in this loop a bound; a
    file-like object without one — the HTTPError-with-a-BytesIO path below, a
    test double — keeps the single capped read() this always did, where a
    short answer is the end of the body.

    One bytearray and not a list of chunks, for the reason the twin spells out:
    `cap` is meant to bound the memory this read costs, and a list made it bound
    the count of recvs instead. A gateway sending a byte per segment — fast
    enough to stay inside the deadline — cost a 34-byte object plus a list slot
    per body byte, i.e. 178 MB against a 2 MiB ceiling, on the request path the
    shim's devicelist route takes.
    """
    read = getattr(handle, "read1", None)
    incremental = callable(read)
    if not incremental:
        read = handle.read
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


def _read_capped(handle: Any, deadline: float, now=time.monotonic) -> str | None:
    """Read at most MAX_BODY_BYTES inside the request's budget.

    None when the body is oversized *or* when `deadline` is gone: both are
    bodies this module will not parse, and `_http_json` answers both the way
    it answers an unreachable gateway.
    """
    raw = _read_bounded(handle, MAX_BODY_BYTES, deadline, now)
    if raw is None or len(raw) > MAX_BODY_BYTES:
        return None
    return raw.decode("utf-8", errors="replace")


def _clamp_timeout(value: Any) -> float:
    """Seconds in (0, MAX_TIMEOUT]. A bad or absent value falls back.

    OverflowError for the same reason _int() catches it: float() raises it
    rather than returning inf for an int too large for a double, so a
    `timeout=10 ** 400` (an integer seconds value read out of a config and
    scaled) came out of refresh() instead of clamping to MAX_TIMEOUT.
    """
    try:
        seconds = float(value)
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_TIMEOUT
    if seconds != seconds or seconds <= 0:  # NaN or non-positive
        return DEFAULT_TIMEOUT
    return min(seconds, MAX_TIMEOUT)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every 3xx.

    A redirect from the gateway would take the request — stok and all, since
    the stok lives in the URL path — somewhere we never chose to talk to,
    which is exactly the cloud call this repo does not make. Returning None
    makes urllib surface the 3xx as an HTTPError instead of following it.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


class _DeadlineReader(io.RawIOBase):
    """The read side of one HTTP request, armed against a single deadline.

    The twin of lib/miio_discover.py _DeadlineReader, which spells the whole
    reason out: settimeout() bounds one recv and a request is many of them —
    the status line, up to a hundred header lines of up to 64 KiB each, then
    the body — so a peer answering a byte at a time held the request for as
    many timeouts as it cared to keep sending. Arming the socket here with what
    is left of one monotonic deadline is a bound and not a poll, because a recv
    armed with `left` cannot return after the deadline; past it this raises
    TimeoutError, which _http_json() already answers with (0, None).

    luci/luci_shim.py _RequestReader is this reader on the server side of the
    same problem. What is read from is the socket's own file object, because
    that is what holds the socket's io reference: urllib closes the socket as
    soon as the response exists, and the descriptor outlives that only while a
    makefile() object is outstanding.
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
    _DeadlineReader before a byte has been read, so the status line and the
    headers are inside the budget too — _read_capped() bounds the body of any
    response object, a mock's included, but it cannot bound bytes that arrive
    before it is reached.

    A stdlib whose response does not have this shape keeps the stock reader
    rather than costing us the gateway read: a per-recv bound is what this has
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


def _connect_bounded(address, timeout, source_address, *, deadline: float,
                     now=time.monotonic):
    """Connect to `address` inside what is left of the request's deadline.

    socket.create_connection() — what HTTPConnection dials with — resolves the
    name itself and then tries every address it got back with the full timeout
    apiece, and getaddrinfo takes no timeout at all: glibc's default is 5s per
    nameserver, tried twice, per entry in /etc/resolv.conf. So a
    `production.host` written as a name (the key accepts one, and so does
    --host) pointed at a resolver that drops queries sat for half a minute
    before the 2s this GET was asked for even started — on the path the shim's
    devicelist route walks, twice per refresh — and a name with several
    addresses could then spend that 2s once per address.

    lib/miio_discover.py resolve() is this fix on the UDP side, with the same
    reading: a lookup cannot be interrupted, so it is *charged*. The budget is
    checked before it and again before each connect, and what is left is what
    the connect gets. That module's HTTP GET needs none of this — _probe_target()
    has already reduced its target to one IPv4 literal, so there is no lookup
    and there is one address.

    A TimeoutError rather than a partial answer: _http_json() reads it as "the
    gateway did not answer", which is what a budget spent before the request
    means.
    """
    host, port = address[0], address[1]
    left = deadline - now()
    if left <= 0:
        raise TimeoutError("request budget spent before the connect")
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    failure = None
    for family, socktype, proto, _canon, sockaddr in infos:
        left = deadline - now()
        if left <= 0:
            raise TimeoutError("the name lookup spent the request budget")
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


class _DeadlineHTTPHandler(urllib.request.HTTPHandler):
    """The opener's http handler, dialling and reading under `req`'s deadline.

    The deadline rides on the Request rather than on the handler because this
    opener is a module-level singleton and the shim answers on a thread per
    connection, so handler state would be shared between requests. A Request
    without one is opened exactly as urllib opens it.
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


# Proxy handling is disabled on purpose: the target is always a LAN address,
# so an inherited http_proxy must not turn a local read into egress.
_NO_REDIRECT_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), _NoRedirect, _DeadlineHTTPHandler
)
# Identity of the stdlib helper at import time. RealLoopbackOpenerTests
# asserts this is still what `urllib.request.urlopen` is, so the production
# opener path runs. Do not use this for the mock/sitecustomize branch:
# PYTHONPATH sitecustomize replaces urlopen *before* this module is imported,
# so the snapshot would be the tripwire and we would skip it.
_STOCK_URLOPEN = urllib.request.urlopen


def _urlopen_is_stdlib() -> bool:
    """True only for the real urllib.request.urlopen, not a wrap or mock.

    A sitecustomize tripwire (scripts/test-shell.sh) and unittest patches
    both replace the attribute; those must observe every request. Matching
    on import-time identity would treat a pre-import wrap as stock and
    send the request through the opener, which never calls the wrap.
    """
    fn = urllib.request.urlopen
    return (
        getattr(fn, "__module__", None) == "urllib.request"
        and getattr(fn, "__name__", None) == "urlopen"
    )


def _urlopen(req: urllib.request.Request, timeout: float):
    """The one place this module opens a socket.

    Normally we go through the no-redirect, no-proxy opener. When
    `urllib.request.urlopen` is no longer the stdlib function we call it
    instead, so a mock or sitecustomize tripwire still sees the request.
    """
    if _urlopen_is_stdlib():
        return _NO_REDIRECT_OPENER.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


def _response_host(resp: Any) -> str:
    """Host the response actually came from, '' when unknowable (mocks)."""
    url = ""
    getter = getattr(resp, "geturl", None)
    if callable(getter):
        try:
            url = _str(getter())
        except Exception:
            url = ""
    if not url:
        url = _str(getattr(resp, "url", ""))
    if not url:
        return ""
    try:
        return urllib.parse.urlsplit(url).netloc.lower()
    except ValueError:
        return "?"


def _http_json(
    url: str, timeout: float = DEFAULT_TIMEOUT, *, now=time.monotonic
) -> tuple[int, dict | None]:
    """GET url -> (status, dict body or None). Never raises.

    Returns (0, None) without opening a socket while `offline_mode()` holds.

    `timeout` is the whole request rather than each recv in it: one monotonic
    deadline is taken before the connect, every recv the request costs is armed
    against what is left of it (_DeadlineReader, via the deadline the Request
    carries) and the body is read against it as well (_read_bounded, which
    bounds a response object that is not the stdlib's). A peer that trickles its
    answer is therefore dropped instead of holding this call — which the shim's
    devicelist route makes on a request path — for as long as it keeps sending.
    lib/miio_discover.py is the same three pieces for the same reason.
    """
    if offline_mode():
        return 0, None
    timeout = _clamp_timeout(timeout)
    deadline = now() + timeout
    try:
        want_host = urllib.parse.urlsplit(url).netloc.lower()
    except ValueError:
        return 0, None
    req = urllib.request.Request(url, method="GET")
    # Read by _DeadlineHTTPHandler; see it for why they are not handler state.
    req.xh_deadline = deadline
    req.xh_now = now
    try:
        with _urlopen(req, timeout) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            got_host = _response_host(resp)
            if got_host and got_host != want_host:
                # Belt to _NoRedirect's braces: whoever answered is not who
                # we asked, so the body is not ours to trust. No URL in the
                # log line — it may carry a stok.
                _note("device_list: response host mismatch, body dropped")
                return status, None
            raw = _read_capped(resp, deadline, now)
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        try:
            raw = _read_capped(exc, deadline, now) if exc.fp is not None else ""
        except Exception:
            raw = ""
        if status == 401:
            return 401, None
        if not raw:
            return status, None
    # HTTPException (BadStatusLine, LineTooLong, IncompleteRead, …) is neither
    # an OSError nor a ValueError, so it walked straight out of a function
    # whose contract is "never raises" — and out of refresh(), and out of
    # `xh devices`, as a traceback. It does not take a hostile peer to get
    # one: the default target is production.host, and anything answering
    # that address with a non-HTTP greeting produces it — an ssh or telnet
    # banner, a captive portal, a TLS listener, or simply a different device
    # holding that DHCP lease today. "The gateway said something that is not
    # HTTP" has to read the same as "the gateway did not answer".
    #
    # lib/miio_discover.py already carries this guard for the same reason; the
    # two are the repo's only HTTP GET paths onto the LAN and they should fail
    # the same way. Kept as its own clause so the comment stays attached.
    except HTTPException:
        return 0, None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return 0, None
    if 300 <= status < 400:
        # _NoRedirect turned a 3xx into an HTTPError; the redirect body is
        # not a device list, so never parse it.
        return status, None
    if raw is None:
        return status, None
    try:
        body = json.loads(raw) if raw else None
    except (ValueError, RecursionError):
        return status, None
    if not isinstance(body, dict):
        return status, None
    # Before any caller sees it: whatever this peer chose to quote back, it
    # does not get to hand us our own stok to store and serve. See _unstok().
    return status, _unstok(body, _stok_of(url), 0)


def fetch_topo(host: str, timeout: float = DEFAULT_TIMEOUT) -> dict | None:
    """GET http://{host}/cgi-bin/luci/api/misystem/topo_graph.

    Return parsed dict if code==0 else None. No stok. None (and no socket)
    while `offline_mode()` holds.
    """
    host = _safe_host(host)
    if not host:
        return None
    url = f"http://{host}/cgi-bin/luci/api/misystem/topo_graph"
    status, body = _http_json(url, timeout)
    if status == 401 or body is None:
        return None
    if _int(body.get("code"), -1) != 0:
        return None
    return body


def fetch_cap_devicelist(host: str, stok: str, timeout: float = DEFAULT_TIMEOUT) -> dict | None:
    """GET with stok. None if 401 / network / code!=0 / malformed host or stok.

    None (and no socket) while `offline_mode()` holds.
    """
    host = _safe_host(host)
    stok = _clean_stok(stok)
    if not host or not stok:
        return None
    url = f"http://{host}/cgi-bin/luci/;stok={stok}/api/misystem/devicelist"
    status, body = _http_json(url, timeout)
    if status == 401:
        _note("cap_devicelist=401")
        return None
    if body is None:
        return None
    if _int(body.get("code"), -1) == 401:
        _note("cap_devicelist=401")
        return None
    if _int(body.get("code"), -1) != 0:
        return None
    return body


def _production_host() -> str:
    """production.host as hub.yaml writes it; DEFAULT_HOST only if unwritten.

    hubconf.production_host() already draws that line — it passes DEFAULT_HOST
    to get() as the *absent-key* default, so `production.host:` written with no
    value comes back "". The `if host:` here then spent that answer: a key that
    named no host read exactly like a file that never mentioned one, and the
    default went to config_host(), which found 192.168.1.202 usable and let
    `xh devices` GET topo_graph off it.

    Every sibling reader of this key treats a blank as the refusal it is.
    scripts/peers.py _config_host() and mesh/meshctl.py _config_host() read it
    through the same absent-key default and exit 2 on the empty string;
    scripts/status.sh and scripts/lan-ip.sh print "skipped". The xh_prod_host /
    xh_hub_named fallbacks in scripts/lib.sh do substitute the documented name
    for a blank key, but those are report-only — a target is the other case,
    and nothing here reports.

    An unreadable hubconf (no lib/ on the path) is still the default: that is
    a broken install, not a hub.yaml that declined to name a gateway.
    """
    try:
        from hubconf import production_host

        return _str(production_host())
    except Exception:
        return DEFAULT_HOST


def config_host() -> tuple[str, str]:
    """(production.host as an authority this command will query, why not).

    Exactly one of the two is set. There is no safer default — querying
    192.168.1.202 because hub.yaml named something else is not one — so an
    unusable value is a refusal that names the key.

    `_safe_host()` has guarded this value at the socket all along, but on the
    default path it guarded by returning "": `fetch_topo` skipped the GET,
    `fetch_cap_devicelist` skipped its own, and the run came back as an empty
    list and exit 0 — which this module's epilog reads as "a device list was
    built (it may be empty when the LAN is unreachable)". Nothing was asked,
    so there is no gateway to report as empty.

    _host_arg() closed exactly this for the same value out of argv; the copy
    that comes from hub.yaml is the one it did not reach. Every other reader
    of production.host already answers for it by name — scripts/peers.py
    _config_host() (exit 2), mesh/meshctl.py _resolve_host() (exit 2),
    lib/mesh_role.py _cab_host(), lib/miio_discover.py production_target(),
    and the "skipped (production.host is not a hostname or IP address)" lines
    in scripts/status.sh and scripts/lan-ip.sh.
    """
    raw = _production_host()
    host = _safe_host(raw)
    if host:
        return host, ""
    # ascii() and bounded, for the reason _host_arg() gives: hub.yaml is
    # hand-edited and the values this branch exists for include the long ones.
    return "", (
        "production.host in hub.yaml is not a bare hostname, IP literal or "
        "host:port: " + ascii(raw[:80]) + ("..." if len(raw) > 80 else "")
    )


def _load_inventory(path: Path | None) -> dict | None:
    """inventory.json as a dict, or None. Never raises.

    MAX_INVENTORY_BYTES, not MAX_STORE_BYTES: see the constant. is_file() is the
    same question lib/mesh_view.py _stat_key() asks with S_ISREG — a FIFO where
    this file belongs would otherwise block the read with no timeout.

    The Path() coercion is what lib/miio_discover.py _inventory_file() does, and
    the reason is the third reader: lib/mesh_view.py _load_inventory() is typed
    `str | None` and luci_shim's mesh_snapshot() feeds it `str(inv)`. The same
    string reaching here was an AttributeError off `.is_file()` rather than the
    None this promises, so of the three readers of one file this was the only
    one whose answer depended on which type the caller happened to hold.

    Coercing before the read, not after: `open()` takes an int as a *file
    descriptor*, so a number arriving here would address whatever this process
    had open rather than name a file — the hazard _stat_key() documents at
    length. Path(0) is a TypeError, which is caught, so a number cannot reach
    _read_json_file() at all.
    """
    if path is None:
        src = DEFAULT_INVENTORY
    else:
        try:
            src = path if isinstance(path, Path) else Path(path)
        except (TypeError, ValueError):
            return None
    try:
        if not src.is_file():
            return None
    except (OSError, ValueError, UnicodeError):
        # NUL and a lone surrogate are the two non-OSError spellings of an
        # unstattable path; _stat_key() and _inventory_file() carry them too.
        return None
    data = _read_json_file(src, MAX_INVENTORY_BYTES)
    return data if isinstance(data, dict) else None


def _discover_miio() -> list[dict]:
    """miio_discover.discover() as a list of dicts. [] for anything else.

    The bridge refresh(scan=True) crosses to reach the UDP scan, and the only
    part of this module every test stubs out, because it is the part that puts a
    broadcast on the wire. So nothing ran it, and it had a retry that no longer
    meant what it was written to mean:

        try:    found = discover(timeout=0.6)
        except TypeError:
            try: found = discover()

    The fallback is for a discover() that does not take `timeout`. There is no
    such discover(): it declares `timeout` keyword-only, in this tree, and the
    two modules ship together -- inspect.signature().bind(timeout=...) says so,
    and a test asserts it so this cannot quietly stop being true. What the arm
    caught instead was a TypeError raised *inside* discover, and its answer to
    one was to call discover again with no timeout at all, which is discover's
    own 2.0s default. This function's whole job is to hold the scan to
    MIIO_SCAN_TIMEOUT; the one path that ever put a scan on the wire unbounded
    from here was its error handler.

    So the TypeError arm is gone and a TypeError is an exception like the
    others: `xh devices --scan` finds nothing, which is what every other failure
    here already reports. Now exactly one call is made, and it carries the
    bound.

    `except Exception` and not a named set: this is a best-effort enrichment of
    a list that is built from three other sources, and a scan that cannot run
    must not be the reason `xh devices` has no answer. discover() has its own
    offline floor, so the gate in refresh() is not the only one.

    The list/dict normalising below outlives all of that. discover() is typed
    `list[dict]`, and these shapes are what a caller of *this* function is
    promised regardless: every element a dict, so a row cannot reach build()
    as a bare string.
    """
    try:
        from miio_discover import discover
    except Exception:
        return []
    try:
        found = discover(timeout=MIIO_SCAN_TIMEOUT)
    except Exception:
        return []
    if isinstance(found, list):
        return [d if isinstance(d, dict) else {"did": str(d)} for d in found]
    if isinstance(found, dict):
        devices = found.get("devices") or found.get("list") or []
        return devices if isinstance(devices, list) else []
    return []


def resolve_stok(cli_stok: str | None = None) -> str:
    """First well-formed stok from CLI arg, XQ_STOK env, then the drop file.

    Malformed candidates (path separators, spaces, ...) are skipped, never
    interpolated into a URL.
    """
    for candidate in (cli_stok, os.environ.get("XQ_STOK")):
        value = _clean_stok(candidate)
        if value:
            return value
    try:
        if not STOK_FILE.is_file() or STOK_FILE.stat().st_size > MAX_STOK_FILE_BYTES:
            return ""
        with STOK_FILE.open("r", encoding="utf-8", errors="replace") as handle:
            first = handle.readline(MAX_STOK_FILE_BYTES)
    except OSError:
        return ""
    return _clean_stok(first)


def refresh(
    *,
    host: str | None = None,
    stok: str | None = None,
    miio_devices=None,
    inventory_path: Path | None = None,
    scan: bool = False,
    offline: bool | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict:
    """host default hubconf production.host 192.168.1.202.

    Online (the default, unchanged): fetch_topo is always attempted,
    fetch_cap_devicelist too when an stok resolves, inventory.json is read
    when it exists, and scan=True adds a miio broadcast bounded by
    MIIO_SCAN_TIMEOUT -- which `timeout` does not scale: that argument is the
    per-fetch HTTP budget for one gateway, and the scan is a UDP sweep of the
    segment. See _discover_miio().
    merge, save, return build() result.

    Offline (`offline=True`, or `XH_OFFLINE=1` / `XH_DEVICE_LIST_OFFLINE=1`
    in the environment): zero sockets. No topo, no devicelist, no discover,
    and no stok is even resolved — the list is built from inventory.json
    plus whatever `miio_devices` the caller handed in, and the payload
    carries `offline: True` so a reader knows why the CAP is missing. The
    env vars win over `offline=False`; see `offline_mode`.
    """
    offline = offline_mode(offline)
    timeout = _clamp_timeout(timeout)
    topo = None
    cap_list = None
    miio = miio_devices
    if not offline:
        host = _str(host) or _production_host()
        stok = _str(stok) or resolve_stok()
        topo = fetch_topo(host, timeout)
        cap_list = fetch_cap_devicelist(host, stok, timeout) if stok else None
        if miio is None and scan:
            miio = _discover_miio()
    inventory = _load_inventory(inventory_path)
    # `host` is the authority the topo above was fetched from, which is what
    # the CAP pairing has to key on: with --host it is not hub.yaml's copy of
    # production.host, and pairing against that copy is what left one gateway
    # on two rows. Offline it is the caller's value or None, and None reads
    # the key.
    payload = build(topo=topo, cap_list=cap_list, inventory=inventory, miio=miio,
                    cap_host=host)
    if offline:
        payload["offline"] = True
    try:
        save(payload)
    except (OSError, ValueError, TypeError, RecursionError):
        # Read-only or full disk must not fail the in-memory refresh.
        pass
    return payload


def as_luci_devicelist(devices) -> dict:
    """LuCI misystem/devicelist shape for the shim, at most MAX_SOURCE_ROWS rows.

    Anything that is not a sequence of rows renders as an empty list. The
    shim's own `_devices_of` already filters, but this function reads
    `data/local/device_list.json` through load() at one remove, and
    `{"devices": 5}` in that file was a TypeError from `for item in devices`
    rather than the empty devicelist an unreadable snapshot should be.

    The row cap is the read side of the one the source readers now apply. build()
    can no longer produce a snapshot longer than MAX_SOURCE_ROWS, but a file that
    already holds one is still read: load() takes anything up to
    MAX_STORE_BYTES, which is some 44000 rows, and this is what the shim's
    devicelist response is built from. Nothing would shrink it either — the
    refresh that would rewrite the file only runs when the stored list has no CAP
    row, and a list that long has one — so the shim served a ten-megabyte answer
    on every request, indefinitely, from a file written before the cap existed
    or by hand. The rows kept are the ones the snapshot lists first, which is the
    order save() wrote them in.
    """
    if not isinstance(devices, (list, tuple)):
        devices = ()
    rows: list[dict] = []
    for item in devices:
        if not isinstance(item, dict):
            continue
        if len(rows) >= MAX_SOURCE_ROWS:
            break
        ip = _str(item.get("ip") or item.get("onip"))
        mac = _str(item.get("mac")).lower()
        name = _str(item.get("name") or item.get("hostname") or item.get("did"))
        hostname = _str(item.get("hostname") or item.get("name"))
        online = _online_flag(item.get("online"))
        rows.append(
            {
                "mac": mac,
                "onip": ip,
                "name": name,
                "hostname": hostname,
                "online": online,
                "isap": _int(item.get("isap"), 0),
                "parent": _str(item.get("parent")),
                "type": _int(item.get("type"), 0),
                "ip": [{"ip": ip, "online": online, "downspeed": 0, "upspeed": 0}] if ip else [],
                "did": _str(item.get("did")),
                "model": _str(item.get("model") or item.get("hardware")),
            }
        )
    rows.sort(
        key=lambda r: (
            0 if _int(r.get("isap"), 0) else 1,
            _ip_sort_key(r.get("onip")),
            _str(r.get("name")),
        )
    )
    return {"code": 0, "list": rows}


class _Parser(argparse.ArgumentParser):
    """Usage errors exit 2 and point at --help instead of querying a host."""

    def error(self, message):
        # _print_message(..., sys.stderr) and not print_usage(sys.stderr),
        # which is the same call with one substitution in front of it:
        # `if file is None: file = _sys.stdout`. sys.stderr *is* None when fd 2
        # was closed before exec, so argparse handed the usage block to the
        # stream this module's whole point is to keep a JSON document on, and
        # `xh devices --nope 2>&-` printed usage on stdout at exit 2. The
        # substitution exists to make `print_usage()` default to stdout; it has
        # nothing to say about a stderr that is missing. See jsonout._usable().
        self._print_message(self.format_usage(), sys.stderr)
        _note(f"{self.prog}: error: {message}")
        _note(f"try: {self.prog} --help")
        raise SystemExit(2)

    def _print_message(self, message, file=None):
        """argparse's own writes, guarded the way _note() guards this CLI's.

        Every usage block, error line and --help page argparse produces goes
        through this one method, and its default is a bare `file.write(message)`.
        On a closed sink that raises out of argparse, so the exit 2 this class
        exists to produce was lost by the code printing the reason for it. Both
        streams, because argparse uses both: usage and errors on stderr, --help
        on stdout. See _note().
        """
        if not message:
            return
        if file is sys.stdout:
            jsonout.write(message)
            return
        jsonout.note_text(message)


_EPILOG = """\
Without --host this queries production.host from hub.yaml over HTTP. --stok
defaults to XQ_STOK, else identity/incoming/xq_stok. No cloud, no writes to
hub.yaml.

--offline builds from inventory.json only and never opens a socket.
XH_OFFLINE=1 or XH_DEVICE_LIST_OFFLINE=1 do the same and cannot be
overridden from the command line or by refresh(offline=False).

exit codes:
  0  a device list was built (it may be empty when the LAN is unreachable)
  2  usage error, or a production.host in hub.yaml this command will not
     query — nothing is queried either way
"""


def _host_arg(raw: str) -> str:
    """argparse type: the authority this run will query, or a usage error.

    _safe_host() has always guarded the value at the socket, but on this path
    it guarded by returning "" — so fetch_topo skipped the request and _cli
    printed an empty list and exited 0. That is the wrong claim out of the two
    numbers this file's epilog already distinguishes: `0` says a list was
    built and "may be empty when the LAN is unreachable", and nothing was
    asked. `xh devices --host http://192.168.1.202/` therefore read exactly
    like a gateway with no devices on it.

    scripts/peers.py and mesh/meshctl.py refuse the same shape of value from
    the same flag as a usage error before any lookup, and scripts/lan.sh
    already spends twenty lines making `--host` with no value one. This was
    the third reader of a host out of argv and the only one that answered
    quietly.

    host:port stays legal here, and only here: this is the one reader in the
    repo whose target is a full HTTP authority rather than a host it pairs
    with a port of its own. Canonicalized on the way through, so the URL, the
    Host header and the socket are one spelling.
    """
    host = _safe_host(raw)
    if host:
        return host
    shown = _str(raw)
    if not shown:
        raise argparse.ArgumentTypeError("must not be empty")
    # ascii() and bounded: the message goes to a terminal whose codec is the
    # locale's, and the values this branch exists for include the long ones.
    raise argparse.ArgumentTypeError(
        "must be a bare hostname, IP literal or host:port, got "
        + ascii(shown[:80])
        + ("..." if len(shown) > 80 else "")
    )


def _stok_arg(raw: str) -> str:
    """argparse type: the session token that becomes a URL path segment.

    _clean_stok() refused a malformed token by returning "", and resolve_stok
    then walked on to XQ_STOK and identity/incoming/xq_stok — so a token typed
    on the command line was replaced by a *different* one and the request went
    out under it. Overriding the stored token is the only reason to pass this
    flag, and this was the one input for which passing it could silently do
    the opposite.

    The value itself is not in the message, which is what separates this flag
    from --host and --timeout. A stok is a LuCI session credential, and the
    values that land here are the near misses — a real token with a stray
    space, a newline or a shell-mangled character on the end — so echoing the
    refused value put a live credential on stderr, into a CI log or into
    whatever collects it. `_secret_shape` says what is wrong with it without
    reproducing any of it; every other place in this repo that has to mention
    one redacts it the same way (luci_shim logs `;stok=<redacted>`).
    """
    stok = _clean_stok(raw)
    if stok:
        return stok
    raise argparse.ArgumentTypeError(
        "must be 1-128 alphanumeric characters (it becomes a URL path "
        "segment); " + _secret_shape(raw)
    )


def _secret_shape(raw: Any) -> str:
    """Why a credential was refused, without any of the credential in it."""
    value = _str(raw)
    if not value:
        return "the value given was empty"
    bad = sum(1 for ch in value if not (ch.isascii() and ch.isalnum()))
    parts = [f"the value given is {len(value)} characters"]
    if bad:
        parts.append(f"{bad} of them outside [A-Za-z0-9]")
    if len(value) > _STOK_MAX:
        parts.append(f"the limit is {_STOK_MAX}")
    return ", ".join(parts) + " (not shown: it is a session credential)"


def _timeout_arg(raw: str) -> float:
    """argparse type: seconds in (0, MAX_TIMEOUT], or a usage error.

    _clamp_timeout() is the right reading for a caller-supplied default and
    stays where it is, but it falls back for "abc", for 0 and for a negative,
    and lan/miio_scan.py _timeout() already spells out why argv is different:
    "the value was typed, so a silent substitution would scan for a length
    nobody asked for". float() is not the grammar either — "inf", "-inf",
    "nan" and any literal that overflows to one of them are all floats.
    """
    try:
        val = float(raw)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(
            f"must be a number of seconds, got {ascii(str(raw)[:32])}"
        ) from None
    if not math.isfinite(val):
        raise argparse.ArgumentTypeError(
            f"must be a finite number of seconds, got {ascii(str(raw)[:32])}"
        )
    if val <= 0:
        raise argparse.ArgumentTypeError(f"must be > 0, got {val:g}")
    if val > MAX_TIMEOUT:
        raise argparse.ArgumentTypeError(
            f"must be <= {MAX_TIMEOUT:g}s, got {val:g}"
        )
    return val


def _cli(argv: list[str] | None = None) -> int:
    ap = _Parser(
        prog="xh devices",
        description="局域网 LAN 设备清单: topo + inventory.json (+ optional CAP devicelist / miio).",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        # Only the documented spellings: an abbreviation is as likely a typo as
        # an intent, and a typo must not reach the default host.
        allow_abbrev=False,
    )
    ap.add_argument("--scan", action="store_true",
                    help="also run a miio broadcast discovery (LAN traffic)")
    ap.add_argument("--offline", action="store_true",
                    help="inventory.json only; never open a socket "
                         "(XH_OFFLINE=1 / XH_DEVICE_LIST_OFFLINE=1 do the same)")
    # Every one of these three lands in the request: two halves of the
    # authority and a path segment. A value this command will not use is a
    # usage error (exit 2, nothing queried) rather than a quieter run under a
    # substituted one — the rule scripts/peers.py, mesh/meshctl.py and
    # lan/miio_scan.py already apply to the same flags.
    ap.add_argument("--timeout", type=_timeout_arg, default=None, metavar="SECONDS",
                    help=f"HTTP timeout in seconds, up to {MAX_TIMEOUT:g} "
                         f"(default {DEFAULT_TIMEOUT})")
    ap.add_argument("--stok", type=_stok_arg, default=None,
                    help="CAP LuCI session token (default: XQ_STOK, else identity/incoming/xq_stok)")
    ap.add_argument("--host", type=_host_arg, default=None,
                    help="gateway to query: hostname, IP or host:port "
                         "(default: production.host from hub.yaml)")
    argv = list(sys.argv[1:] if argv is None else argv)
    # A leading bare "help" is how the rest of the CLI spells it (xh mesh help,
    # xh lan help). Only position 0 counts, so it can never swallow the value of
    # a preceding flag such as `--host help`.
    if argv and argv[0] == "help":
        ap.print_help()
        return 0
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:  # -h/--help exit 0, usage errors exit 2
        # jsonout.exit_status(), not int(exc.code or 0): that coercion is a
        # ValueError traceback for a SystemExit carrying a message, which is what
        # argparse raises for an internal failure and what any code added between
        # here and the parser would raise. The helper reads a message through the
        # guarded sink and answers 1, which is what the interpreter does.
        return jsonout.exit_status(exc)
    offline = offline_mode(args.offline)
    if offline:
        # Resolving an stok here would read the token file for nothing.
        _note("offline: inventory only, no request to the gateway")
    host = args.host
    if host is None and not offline:
        # Only on the path that would query it. --offline never resolves a
        # host at all (refresh() does not look at one), and an inventory-only
        # list is what that flag documents, so hub.yaml has no say there.
        host, why = config_host()
        if why:
            _note(f"xh devices: {why}")
            _note("nothing was queried; fix hub.yaml or pass --host explicitly")
            return 2
    timeout = DEFAULT_TIMEOUT if args.timeout is None else args.timeout
    payload = refresh(
        host=host,
        stok=None if offline else (resolve_stok(args.stok) or None),
        scan=args.scan,
        offline=offline,
        timeout=timeout,
    )
    devices = payload.get("devices") or []
    for row in devices:
        ip = _str(row.get("ip")) or "-"
        name = _str(row.get("name")) or "-"
        source = _str(row.get("source")) or "-"
        _note(f"{ip}  {name}  {source}")
    slim = []
    for row in devices:
        slim.append(
            {
                "ip": row.get("ip", ""),
                "name": row.get("name", ""),
                "mac": row.get("mac", ""),
                "did": row.get("did", ""),
                "model": row.get("model", ""),
                "source": row.get("source", ""),
                "isap": row.get("isap", 0),
                "online": row.get("online", 0),
            }
        )
    out = {"count": payload.get("count", len(slim)), "devices": slim}
    if payload.get("offline"):
        out["offline"] = True
    # Not print(): the names in this list come from inventory.json and are
    # routinely Chinese, and stdout's codec is the locale's. See
    # lib/jsonout.py — it also makes `xh devices | head` a quiet exit 1
    # instead of an "Exception ignored" from the interpreter's last flush.
    return jsonout.emit(out, indent=2)


def cli(argv: list[str] | None = None) -> int:
    """_cli()'s status, settled before the interpreter can substitute its own.

    _note() keeps a write from ending the run; this keeps a *deferred* write from
    ending it. stdout to a pipe is block-buffered, so a short document never
    reaches the fd and CPython's flush at shutdown is the first thing to fail —
    exit 120, for a run that produced its list. `xh devices | grep -q 192.168.`
    is that shape. See lib/jsonout.py settle().
    """
    try:
        try:
            return _cli(argv)
        except SystemExit as exc:
            return jsonout.exit_status(exc)
    finally:
        jsonout.settle()


if __name__ == "__main__":
    raise SystemExit(cli())
