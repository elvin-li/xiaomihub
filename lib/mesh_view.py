"""Read-only Mesh / LAN Xiaomi-router list for the LuCI shim.

Does not join WHC mesh. Does not call add_mesh_node. Discovery is a
cached LAN scan (timeout <= 0.6s); tests inject devices and never scan.

`live_devices` is the only function here that can reach the wire, via
`miio_discover.discover` (a UDP miio hello broadcast). `XH_OFFLINE=1` /
`XH_MESH_VIEW_OFFLINE=1` turn it off — see `offline_mode`. Every other
entry point works on the rows the caller passes in.

The discover cache is shared and the shim answers on a thread per
connection, so `live_devices` takes a scan lock: concurrent devicelist
GETs that miss the cache produce one UDP broadcast, not one each.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import threading
import time

_CACHE_TTL_S = 15.0
_INVENTORY_MAX_BYTES = 1 << 20  # refuse to parse inventory files above 1 MiB
# Most rows one inventory.json may contribute, which is not the same bound as
# the bytes above. lib/device_list.py MAX_SOURCE_ROWS is this number, on this
# file, for this reason, and its comment spells it out: "MAX_BODY_BYTES bounds
# the bytes a gateway body costs and MAX_STORE_BYTES the bytes a file on disk
# does; neither bounds what those bytes expand into, and a row is two orders of
# magnitude larger than the JSON object it came from."
#
# Measured on the same file: `{"id": "d0", "model": "xiaomi.router.rp03",
# "name": "n0"}` is 66 bytes, so a legal 1 MiB inventory.json holds 15981 of
# them. from_inventory() kept 4096 and this module kept all 15981 — one file,
# two readers, on the routes the LuCI shim answers with mesh_snapshot(). Every
# one of those rows is copied by _enrich(), sorted by mesh_rows() and expanded
# by as_devicelist() into an eleven-key dict with a nested list, which took 37
# seconds on the request path for a devicelist GET that needs no stok. The rows
# kept are the ones the file lists first, and truncation is silent the way
# device_list's is: a list this long is not a LAN.
MAX_INVENTORY_ROWS = 4096
_DISCOVER_TIMEOUT_S = 0.6
_cached_at: float = 0.0
_cached_devices: list[dict] = []
# One scan at a time. The shim answers on a thread per connection, so N
# concurrent devicelist GETs that miss the cache used to mean N simultaneous
# UDP broadcasts, each holding its socket for the full timeout, and N racing
# writes to the two module globals below. The waiters re-check the cache the
# holder just filled instead of scanning again.
_scan_lock = threading.Lock()
# Longer than one scan, short enough that a request never hangs on it: a
# thread that cannot get the lock in this long serves the last known list.
_SCAN_LOCK_WAIT_S = _DISCOVER_TIMEOUT_S * 3
# Guards the two globals above as a pair. Separate from _scan_lock and never
# held across a scan, so a cache hit does not queue behind one.
_cache_lock = threading.Lock()

# inventory.json indexed by did, keyed on a digest of the bytes the index was
# built from. snapshot() runs on every mesh and devicelist GET the shim answers
# and re-read and re-parsed the file each time; this keeps the parse.
#
# The key is the content and not the file's stat(), which is a change of kind.
# `(st_mtime_ns, st_size, st_ino)` cannot tell that inventory.json has been
# rewritten, and not as a corner case: a filesystem timestamp is as granular as
# the kernel's coarse clock, which on the container filesystem here is a
# millisecond or worse — 200 successive rewrites of one file produced *four*
# distinct st_mtime_ns values. So a generator that rewrites this file in place
# with a document of the same length went entirely unnoticed, and the shim's
# mesh and devicelist routes then served the previous index for as long as the
# process lived: a router listed under a name and model the file no longer
# gives it, or one that is no longer in the file at all.
#
# Two paths whose bytes are identical share the entry, which is not a collision:
# the index is a pure function of the bytes, so it is the same index either way.
_inventory_lock = threading.Lock()
_inventory_key: bytes | None = None
_inventory_val: dict[str, dict] = {}

# Env switches that pin this module offline. Same spelling as
# lib/device_list.py and lib/miio_discover.py: the repo-wide XH_OFFLINE, a
# view-scoped one, and miio_discover's own — a hello discover that is pinned
# off is a discover this module must not ask for either.
OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MESH_VIEW_OFFLINE", "XH_MIIO_DISCOVER_OFFLINE")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_FLAGS


def offline_mode(explicit: bool | None = None) -> bool:
    """True when this view must not put a miio hello on the wire.

    Any of `XH_OFFLINE=1`, `XH_MESH_VIEW_OFFLINE=1` or
    `XH_MIIO_DISCOVER_OFFLINE=1` sets it. They are a floor, not a default:
    `explicit=False` cannot re-enable discovery while one of them is set, so
    the LuCI shim asking for a live list (it does, on every devicelist GET
    that misses the CAP) cannot undo the operator's decision. With none set,
    the caller decides and the historical behaviour is unchanged.
    """
    if any(_env_flag(name) for name in OFFLINE_ENV_VARS):
        return True
    return bool(explicit)


# A DID this module can spell out in the low four octets of 02:00:xx:xx:xx:xx.
_DID_MAX = 1 << 32


def _decimal_did(text: str) -> int | None:
    """`text` as the DID the 02:00 form encodes, or None for every other DID.

    `int(str(did).strip())` accepted four kinds of value it then folded onto a
    number some *other* DID also folds onto, and this function's whole job is
    to be injective — see display_mac().

      * A DID at or above 2**32. `n &= 0xFFFFFFFF` is the fold: did 100 and
        did 4294967396 came out as one address. Ten-digit DIDs are ordinary
        (2**32 is only 4.29e9), so this is the case a real LAN reaches.
      * A negative. `-5` masks to 0xFFFFFFFB, which is did 4294967291.
      * A spelling int() normalises. "0012", "+12" and "1_2" are all 12 —
        underscores are legal in an int() string, and a leading zero or plus is
        simply dropped — while by_id in _index_inventory() keys on the exact
        text, so those are four distinct rows sharing one address.
      * A non-ASCII digit. str.isdigit() and int() both accept the fullwidth
        and Arabic-Indic forms, so "１２" is did 12 as well. Every other numeric
        reader in this repo pairs isdigit() with isascii() for exactly this —
        lib/device_list.py _tcp_port() lists them.

    Zero is excluded so 02:00:00:00:00:00 stays the answer for one input only:
    the absent DID. It is not a DID any source writes.
    """
    if not text or not text.isascii() or not text.isdigit():
        return None
    n = int(text)
    if not 0 < n < _DID_MAX:
        return None
    # int() normalised the text, so this is a different DID that happens to
    # denote the same number. Digest it instead of colliding with the canonical
    # spelling.
    if text != str(n):
        return None
    return n


def _derived_mac(text: str) -> str:
    """A stable locally-administered address for a DID the 02:00 form cannot hold.

    The second octet is never 00: that is the range _decimal_did()'s arithmetic
    owns, so a DID digested here can never land on one that is spelled out.
    blake2b and not hash(), which is salted per process — this address is the
    key the LuCI panel groups a node's rows by, so it has to be the same
    address on the next request and in the next container.
    """
    digest = hashlib.blake2b(
        text.encode("utf-8", "surrogatepass"), digest_size=5
    ).digest()
    return "02:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}".format(
        1 + digest[0] % 255, *digest[1:]
    )


def display_mac(did: str, fallback: str = "") -> str:
    """A stable locally-administered MAC that is this DID's and no other's.

    A decimal DID keeps the documented 02:00:xx:xx:xx:xx spelling, unchanged,
    so no address any device already answers to moves. Every other DID gets a
    digest-derived 02:<non-zero>:xx:xx:xx:xx one instead of sharing.

    Sharing is the bug. _node_mac() calls this precisely when a node has no
    real address, and the panel keys its rows on mac — so anything that
    answered the same for two DIDs rendered two mesh nodes as one, which is the
    collision _node_mac() was written to avoid, reached through the function it
    avoids it with. `int(str(did).strip())` raised for a DID that is not a
    decimal number and every one of those became the *same* 02:00:00:00:00:00:

        did rp03-0004, did rd08-bb17, did cr8809-xyz
            -> 02:00:00:00:00:00, three times

    and _real_mac() accepts that value (it is neither all-zero nor all-ff in
    the sense that matters — it is a legal locally-administered unicast
    address), so nothing downstream noticed. A string DID is not exotic:
    inventory.json is exported by whatever tool the host runs, and
    _rows_from() turns a non-dict discover element into `{"did": str(d)}`.
    _decimal_did() lists the four numeric spellings that collided the same way.

    `fallback` still wins over the digest whenever it is given: a caller that
    passes one is handing over an address it already knows, which beats
    anything derived. With no fallback and no DID at all there is nothing to
    derive from, so an absent DID keeps 02:00:00:00:00:00 — and it is now the
    only input that answers it.
    """
    text = "" if did is None else str(did).strip()
    n = _decimal_did(text)
    if n is not None:
        return "02:00:{:02x}:{:02x}:{:02x}:{:02x}".format(
            (n >> 24) & 0xFF,
            (n >> 16) & 0xFF,
            (n >> 8) & 0xFF,
            n & 0xFF,
        )
    if fallback:
        return fallback
    if text:
        return _derived_mac(text)
    return "02:00:00:00:00:00"


_MAC_SEPARATORS = str.maketrans({":": "", "-": "", ".": "", " ": ""})
# 00:00:00:00:00:00 is "unspecified" and ff:ff:ff:ff:ff:ff is broadcast.
# Neither addresses one node. See _real_mac().
_MAC_PLACEHOLDERS = {"0" * 12, "f" * 12}


def _real_mac(value) -> str:
    """`value`'s twelve hex digits when it is one NIC's address, else "".

    The same rule, for the same reasons, as lib/device_list.py _mac_key(): the
    LuCI panel reads this module's mesh list and that module's devicelist for
    one LAN, so the two have to agree about what a mac field means.
    test_mesh_view asserts they still do.

    Separators are dropped rather than required so `aa-bb-cc-dd-ee-01` and
    `aa:bb:cc:dd:ee:01` are one address. Only the comparison is canonicalised;
    every caller below keeps the mac its source wrote.
    """
    raw = str(value or "").strip().lower().translate(_MAC_SEPARATORS)
    if len(raw) != 12 or not all(c in "0123456789abcdef" for c in raw):
        return ""
    if raw in _MAC_PLACEHOLDERS:
        return ""
    return raw


def _node_mac(dev: dict, did: str) -> str:
    """The row's own mac when it is one, else the stable DID-derived address.

    `str(dev.get("mac") or "").strip() or display_mac(did)` only fell back for
    a *blank* field, so a value that is not an address kept the slot:

      * Topo fills the mac of a node it has no mac for with
        00:00:00:00:00:00, which is not one node's address — it is "no mac"
        written in the shape of one. Two such routers therefore came out of
        as_devicelist(), as_mesh_info() and as_scan_mesh_node() carrying the
        *same* mac, and the panel's device rows are keyed by it, so two mesh
        nodes rendered as one. display_mac() exists precisely to hand each
        node a distinct stable address when there is no real one, and this is
        the case it was not reached for.
      * ff:ff:ff:ff:ff:ff is the broadcast address, and `unknown` or `n/a` is
        not an address at all. Each went into the mac column as written.

    lib/device_list.py already reads all of those as the absent field they
    stand for, so before this the two views of one LAN disagreed about the
    same device out of the same inventory.json.
    """
    raw = str(dev.get("mac") or "").strip()
    if _real_mac(raw):
        return raw
    return display_mac(did)


# The key names an inventory.json row may use for each field this module reads.
#
# inventory.json is not this repo's file — docker-compose mounts it read-only
# off the host, so its key names are whatever the tool that exported it used.
# That is why every reader of it accepts aliases. They accepted *different*
# ones, and one file therefore described one router to three readers that
# disagreed about it:
#
#                        lib/device_list.py    this module    lib/miio_discover.py
#     did      did, device_id, id              id, did        id
#     model    model, spec_type, type          model          model
#     name     name, localName, local_name     name, hostname name
#     ip       ip, localIp, local_ip           ip             -
#     mac      mac, macAddress                 mac            -
#
# The consequences were not symmetric. A `did`- or `device_id`-keyed file was
# invisible to a reader that did not know the alias, and a `spec_type`- or
# `type`-keyed one produced no row here *at all* — mesh_rows() keeps a
# neighbour on `model.startswith("xiaomi.router.")`, so a model this module
# could not find dropped the router out of the LuCI mesh panel while
# `xh devices` listed it from the same file. The rest cost a blank column: a
# `localIp`-keyed address or a `macAddress`-keyed mac was one the devicelist
# route had and the mesh route did not, for one device on one LAN.
#
# Each list is the union of what the three accepted, ordered with the name this
# repo's own device rows use first — which is lib/device_list.py
# from_inventory()'s order, the reader that feeds both `xh devices` and the
# stored device_list.json snapshot. Duplicated rather than imported because
# lib/ modules here are importable one at a time, the way _fsync_dir() and
# _real_mac() already are across the same set of modules.
_INV_DID = ("did", "device_id", "id")
_INV_MODEL = ("model", "spec_type", "type")
_INV_NAME = ("name", "hostname", "localName", "local_name")
_INV_IP = ("ip", "localIp", "local_ip")
_INV_MAC = ("mac", "macAddress")


# Longest name/model and longest address a row keeps, and the characters none
# of them may carry. All three are lib/device_list.py's _MAX_LABEL, _MAX_ADDR
# and _LABEL_CTRL_RE, because these fields are that module's fields: name,
# model and ip off the same inventory.json, rendered into the JSON the LuCI
# shim serves beside the devicelist it builds with them.
#
# The charset is every character that ends a line for python, not only the C0
# block: str.splitlines() also splits on \x85 NEL, \u2028 and \u2029, and so
# does most of what reads a table or a container log. It is the set
# lib/miio_info.py _field() applies to what it publishes, lib/identity_store.py
# refuses on submit, luci/luci_shim.py _LOG_CTRL_RE strips from its own log
# lines, and lib/mesh_role.py _line() applies to the state it prints.
_MAX_LABEL = 128
_MAX_ADDR = 255
_FIELD_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _clean(value, limit: int) -> str:
    """`value` as one bounded line, or "" for a container. Never raises.

    `str(value).strip()` was every field reader in this module, and strip()
    removes outer whitespace only — so an interior newline, a carriage return
    or an ESC survived, and so did a value of any length.

    Both halves reach the wire. as_scan_mesh_node() renders `name` as the
    `ssid` of a mesh node and as_mesh_info() renders it as a master/slave
    `name`, on the two routes luci/luci_shim.py serves from this module, so a
    name in inventory.json — a file this repo does not write; docker-compose
    mounts it read-only off the host — chose those bytes. The devicelist route
    beside them reads the same field of the same file through
    lib/device_list.py _label(), which has stripped and bounded it since that
    module's own fix, so one inventory.json described one router two ways
    depending on which route asked. That divergence is the thing the
    _INV_* alias lists above already exist to close.

    The bound is not decoration either: MAX_SOURCE_ROWS caps how many rows a
    render carries but nothing capped how long one field of one row could be,
    and these routes need a stok but so does every other amplifier behind one.

    A dict or a list yields "" rather than being coerced, which is the reading
    _inv_field() below and _label() there already give a container: `str({})`
    is `"{}"`, and that is not a name anybody wrote.
    """
    if isinstance(value, (dict, list, tuple, set, frozenset)):
        return ""
    return _FIELD_CTRL_RE.sub("", str(value)).strip()[:limit]


def _label(value) -> str:
    """A name or model field: one line, at most _MAX_LABEL. Never raises."""
    return _clean(value, _MAX_LABEL)


def _addr(value) -> str:
    """An address field: one line, at most _MAX_ADDR. Never raises."""
    return _clean(value, _MAX_ADDR)


# Which bound each _INV_* alias list's value takes. A list that is absent takes
# outer whitespace only, which is what lib/device_list.py from_inventory()
# gives the same field.
_INV_LIMIT = {
    _INV_MODEL: _MAX_LABEL,
    _INV_NAME: _MAX_LABEL,
    _INV_IP: _MAX_ADDR,
}


def _inv_field(item, keys) -> str:
    """The first of `keys` that `item` gives a value for, as text. Never raises.

    First *truthy*, not first present, which is lib/device_list.py
    from_inventory()'s `a or b or c` reading of the same aliases: a key written
    with no value is the file saying nothing about that field, not saying it is
    blank, and treating it as blank would erase a name discovery had already
    found.

    `value is None or value == ""` was not that test. It is the first *set*
    key, and the four other things a json value can be that `or` skips —
    `0`, `false`, `[]` and `{}` — stopped the walk here while the `or` chain
    reading the same row in from_inventory() went on to the next alias. So one
    inventory.json described one router two ways on the two routes the LuCI shim
    serves from it, which is the divergence the alias lists above exist to
    close:

      * `{"model": [], "spec_type": "xiaomi.router.rp03"}` read as no model at
        all here, and snapshot() keeps an inventory neighbour on
        `model.startswith("xiaomi.router.")` — so the router was absent from the
        mesh panel while `xh devices` listed it off the same file, exactly as if
        the alias were unknown.
      * `{"name": [], "hostname": "kitchen"}` and `{"ip": [],
        "localIp": "10.0.0.5"}` cost the row a column the devicelist route had.
      * `{"name": false, "hostname": "kitchen"}` was worse than blank: `false`
        is not a name, and this returned the router's name as "False".
      * `{"did": 0, "id": "rp03-0004"}` keyed the index on "0" while
        from_inventory() and _did_of() both read past a falsy did.

    An empty container is the file saying nothing, like an empty string. A
    *non-empty* one still answers "" without consulting the later aliases,
    because `or` stops at it too — `_label()` there renders it as "" for the
    reason its docstring gives ("`str({})` is `"{}"`, which is not a name
    anybody wrote"), and the two readers agree.
    """
    if not isinstance(item, dict):
        return ""
    for key in keys:
        value = item.get(key)
        if not value:
            # Falsy exactly as `or` reads it: None, "", 0, false and the empty
            # containers. _did_of()/_name_of() below read a caller's row the
            # same way, so this is one reading of one field either side of the
            # file as well.
            continue
        if isinstance(value, (dict, list, tuple, set, frozenset)):
            return ""
        # Per field, and exactly as lib/device_list.py from_inventory() reads
        # the same row: _label() for name and model, _addr() for ip, and outer
        # whitespace only for did and mac. did is deliberately not cleaned
        # here -- from_inventory() reads it with _str(), and a field the two
        # readers disagreed about is the bug this alias list exists to close,
        # so tightening one side alone would only move the divergence.
        limit = _INV_LIMIT.get(keys)
        return str(value).strip() if limit is None else _clean(value, limit)
    return ""


def _inventory_did(item: dict) -> str:
    """The DID an inventory.json row is named by, or "". Never raises."""
    return _inv_field(item, _INV_DID)


def _did_of(dev: dict) -> str:
    return str(dev.get("did") or dev.get("id") or "").strip()


def _ip_of(dev: dict) -> str:
    return _addr(dev.get("ip") or dev.get("addr") or "")


def _model_of(dev: dict) -> str:
    return _label(dev.get("model") or "")


def _name_of(dev: dict) -> str:
    return _label(dev.get("name") or dev.get("hostname") or "")


def _ip_sort_key(value) -> tuple:
    """Sort key for the address column: numeric octet order, not text order.

    `sort(key=_ip_of)` is a text sort, so ".9" came after ".100" and the mesh
    list the shim serves disagreed with the devicelist it serves beside it —
    lib/device_list.py _ip_sort_key() and lib/miio_discover.py _ip_sort_key()
    both order the same rows numerically, and the LuCI panel reads all three.
    An operator scanning down the address column for a router saw one order on
    one page and another on the next, for one LAN.

    Same three groups as lib/device_list.py, for the same reason: this replaces
    a bare text key under which a blank address sorted first, so blank stays
    first, then dotted quads in numeric order, then anything else (a hostname,
    an IPv6 literal) in text order. No row moves except the misordered ones.
    """
    ip = str(value or "").strip()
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


def mesh_rows(devices, local_did: str) -> list[dict]:
    """Keep Xiaomi routers (or model-less neighbors). Drop the local sidecar DID.

    Anything that is not a list of dicts contributes nothing. `devices` comes
    from a discover result, an inventory file or a caller, and iterating a
    str/int or calling .get() on a list member was an AttributeError or a
    TypeError out of a read-only view the shim serves on an unauthenticated
    route.
    """
    if not isinstance(devices, (list, tuple)):
        return []
    local = str(local_did or "").strip()
    out: list[dict] = []
    for dev in devices:
        if not isinstance(dev, dict):
            continue
        did = _did_of(dev)
        if not did or did == local:
            continue
        model = _model_of(dev)
        if model.startswith("xiaomi.router.") or not model:
            out.append(dev)
    out.sort(key=lambda row: (_ip_sort_key(_ip_of(row)), _name_of(row), _did_of(row)))
    return out


def _row_item(dev: dict, *, isap: int) -> dict:
    did = _did_of(dev)
    ip = _ip_of(dev)
    mac = _node_mac(dev, did)
    name = _name_of(dev)
    model = _model_of(dev)
    return {
        "mac": mac,
        "onip": ip,
        "ip": [{"ip": ip, "online": 1, "downspeed": 0, "upspeed": 0}],
        "name": name,
        "hostname": name,
        "did": str(did),
        "model": model,
        "online": 1,
        "isap": isap,
        "parent": "",
        "type": 0,
    }


def _rows_only(rows) -> list[dict]:
    """The dict rows of `rows`. Anything else contributes nothing."""
    if not isinstance(rows, (list, tuple)):
        return []
    return [row for row in rows if isinstance(row, dict)]


def _local_row(local) -> dict:
    """The caller's local node as one row, read the way every other row is.

    The local node is the only row in this module that was built twice.
    as_devicelist() picked its five fields out of the caller's dict and handed
    them to _row_item(); as_mesh_info() spelled the same five out again by hand
    as `str(src.get(...) or "")`. Two spellings of one row, and they did not
    agree about any of it:

      * The mac. _row_item() resolves it through _node_mac(), so a local box
        whose mac is 00:00:00:00:00:00 (what topo writes for "no mac"),
        ff:ff:ff:ff:ff:ff, `unknown` or blank got the stable DID-derived
        address on the devicelist route and the placeholder verbatim on the
        mesh-info route. The LuCI panel keys its rows on mac and reads both
        routes for one LAN, so the CAP was one node on one page and another on
        the next — and with the placeholder kept, the master could collide with
        any other row still wearing one.
      * The whitespace. `local_mac=" aa:bb:cc:dd:ee:01 "` reached mesh_info's
        master with its spaces, where the accessors strip. A mac that differs
        by padding is a different key to the panel.
      * The field spellings. _did_of/_ip_of/_name_of also read `id`, `addr` and
        `hostname`; the hand-built master read none of them, so a caller
        passing the row shape this module documents got empty columns.

    One row, one reading. _row_item() re-applies the accessors to what this
    returns, which is why they have to be idempotent: strip() of a stripped
    value is itself, and _node_mac() of an address _real_mac() accepts —
    including the 02:00:xx:xx:xx:xx display_mac() synthesises — returns it
    unchanged.
    """
    src = local if isinstance(local, dict) else {}
    did = _did_of(src)
    return {
        "did": did,
        "ip": _ip_of(src),
        "mac": _node_mac(src, did),
        "name": _name_of(src),
        "model": _model_of(src),
    }


def as_devicelist(rows, local) -> dict:
    """{"code":0,"list":[local, ...rows]}."""
    local_item = _row_item(_local_row(local), isap=1)
    items = [local_item]
    for row in _rows_only(rows):
        model = _model_of(row)
        isap = 1 if model.startswith("xiaomi.router.") else 0
        items.append(_row_item(row, isap=isap))
    return {"code": 0, "list": items}


def as_scan_mesh_node(rows) -> dict:
    """Scan-style list of neighbor mesh nodes (no local sidecar)."""
    lst = []
    for row in _rows_only(rows):
        did = _did_of(row)
        name = _name_of(row)
        lst.append(
            {
                "mac": _node_mac(row, did),
                "ip": _ip_of(row),
                "model": _model_of(row),
                "ssid": name,
                "rssi": "-40",
                "location": "",
            }
        )
    return {"code": 0, "isSupportNewMesh": 1, "list": lst}


def as_mesh_info(rows, local) -> dict:
    """CAP + slave list. Local sidecar is master; neighbors are slaves."""
    # _local_row(), not five str(src.get(...)) of its own: this row and
    # as_devicelist()'s first item are the same node, and they disagreed.
    row = _local_row(local)
    master = {
        "ip": row["ip"],
        "did": row["did"],
        "mac": row["mac"],
        "model": row["model"],
        "name": row["name"],
        "isMaster": 1,
        "isLocal": 1,
        "status": 1,
    }
    slaves = []
    for row in _rows_only(rows):
        did = _did_of(row)
        slaves.append(
            {
                "ip": _ip_of(row),
                "did": did,
                "mac": _node_mac(row, did),
                "model": _model_of(row),
                "name": _name_of(row),
                "isMaster": 0,
                "isLocal": 0,
                "status": 1,
            }
        )
    return {
        "code": 0,
        "info": {
            "support": 1,
            "role": "cap",
            "ver": 4,
            "master": master,
            "slave": slaves,
        },
    }


def _stat_key(path: str) -> tuple | None:
    """What stat says about `path`, or None for one _load_inventory() refuses.

    Not the cache key any more — that is a digest of the bytes, for the reason
    the _inventory_key comment gives — but still the gate in front of the open:
    it refuses everything that is not a regular file, and it lets a file stat
    already calls oversized be skipped without opening it.

    ValueError and UnicodeError, not just OSError: os.stat() raises
    "ValueError: embedded null byte" for a path holding a NUL and
    UnicodeEncodeError for a lone surrogate (which is what a filename decoded
    from the environment with surrogateescape carries). Neither is an OSError,
    so both came out of _load_inventory() and out of snapshot() — the call the
    LuCI shim makes on every mesh and devicelist GET. A path we cannot even
    stat has to read the same as a missing inventory.json.

    os.fspath() first, because os.stat() takes more than paths. An int is a
    *file descriptor* to it, so an `inventory_path` that is a number did not
    fail — it addressed whatever this process happened to have open on that
    number, and _index_inventory() then `open()`ed the same int and let the
    `with` block close it. Both halves of that are real:

      * The read. fd 0 is stdin, so `_load_inventory(0)` blocked reading it,
        inside the call the shim makes on every mesh and devicelist GET.
      * The close. `_load_inventory(1)` closed *stdout*. Given any other
        number it closes whatever is there — and the shim is a threaded HTTP
        server, so the things it has open are its listening socket and the
        client sockets of the requests running beside this one. Closing a
        descriptor another thread is using is not an error this module can
        report; it is a descriptor that thread still believes it owns.

    bool is an int, so `True` meant fd 1 as well. That is why this is a
    positive check for the types os.stat() should be given here — str, bytes
    and anything with __fspath__ — rather than a test against int: os.fspath()
    accepts exactly those and raises TypeError for everything else, which is
    also what a float, a list or a dict got out of the bare os.stat() before
    (uncaught, straight out of snapshot(), on the same route).

    A path that stats is still not necessarily a file that can be read, which is
    why _read_inventory() re-asks on the descriptor; this is the check one
    instant early, and it is the one that saves the open. It was for a while the
    only reader of inventory.json in this repo that did not ask at all —
    lib/device_list.py _load_inventory() and load(), and lib/mesh_role.py load(),
    all go through Path.is_file() — and the two things that are not a regular
    file cost the shim the route rather than the row:

      * A FIFO. open() on one with no writer blocks, with no timeout and
        nothing to interrupt it, inside the call snapshot() makes on every mesh
        and devicelist GET. The handler thread never returns; the socket stays
        open; the next request starts another one. st_size is 0, so the size
        bound below never saw it.
      * A character device. /dev/zero stats as size 0 too, so the bound passed
        it as well, and json.load() then read from it until the process ran out
        of memory. That is a 1 MiB cap answering with a MemoryError.

    Neither needs a hostile writer to arrive: inventory.json is not this repo's
    file — docker-compose mounts it read-only off the host — so its type is
    whatever is at that path on the host, and `mkfifo` is a plausible accident
    for a file some other tool is supposed to be producing. lib/identity_store.py
    already refuses both for its own store files, for this reason, and the whole
    stat is already in hand here.

    S_ISREG follows symlinks, because os.stat() does: a symlink to a regular
    file is how a mounted path is often spelled and stays readable. Refusing is
    not a new failure mode either — the answer for a directory was already {},
    from the IsADirectoryError the reader used to catch; this reaches the same
    answer for the two shapes that never got as far as an error.
    """
    try:
        name = os.fspath(path)
        st = os.stat(name)
    except (OSError, TypeError, ValueError, UnicodeError):
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    if isinstance(name, bytes):
        name = os.fsdecode(name)
    return (name, st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)


def _key_size(key: tuple) -> int:
    """The st_size `_stat_key` recorded. Named, so the layout has one reader."""
    return key[_STAT_KEY_SIZE]


# Index of st_size in a _stat_key() tuple. Spelled out because _index_inventory()
# reads it positionally, and it used to be key[1] — the position st_dev took when
# the path and the device were added to the key.
_STAT_KEY_SIZE = 4


def _load_inventory(inventory_path: str | None) -> dict[str, dict]:
    """inventory.json indexed by did, parsed once per change of its contents.

    snapshot() runs on every mesh and devicelist GET the shim answers, and this
    read-and-parse ran on each of them. What the cache saves now is the parse and
    the index build; the read happens every time, because it is the only way to
    know whether the file still says what the index was built from — see the
    _inventory_key comment for the four distinct timestamps a stat key had to
    work with. The read is bounded at _INVENTORY_MAX_BYTES and this file is a
    handful of device rows in practice, so it is two syscalls against the
    json.loads it protects.

    The index is returned by reference: it is built here and every caller below
    only reads it.
    """
    if not inventory_path:
        return {}
    # Refuses a FIFO, a character device, a directory and an int-as-descriptor
    # before anything is opened, and skips opening a file stat already says is
    # too big. _read_inventory() asks again on the descriptor it actually got.
    key = _stat_key(inventory_path)
    if key is None or _key_size(key) > _INVENTORY_MAX_BYTES:
        return {}
    raw = _read_inventory(inventory_path)
    if raw is None:
        return {}
    digest = hashlib.blake2b(raw, digest_size=16).digest()
    with _inventory_lock:
        if digest == _inventory_key:
            return _inventory_val
    index = _index_inventory(raw)
    with _inventory_lock:
        _set_inventory_cache(digest, index)
    return index


def _set_inventory_cache(key: bytes, index: dict[str, dict]) -> None:
    global _inventory_key, _inventory_val
    _inventory_key, _inventory_val = key, index


def _read_inventory(inventory_path) -> bytes | None:
    """At most _INVENTORY_MAX_BYTES of a regular file, or None. Never raises.

    Opened first and checked afterwards, on the descriptor that came back rather
    than on the path. _stat_key() above answers the same question, but a path is
    not a file: between that stat and this open the name can come to hold
    something else, and inventory.json is not this repo's file — docker-compose
    mounts it read-only off the host — so what is at that path is whatever the
    host's generator last put there. O_NONBLOCK is what makes the order safe: it
    is a no-op on a regular file and it stops a FIFO from parking the opener
    until someone writes, which is the hazard _stat_key() documents and could
    only rule out one instant early. lib/identity_store.py _load_store_json()
    reads its own files this way, for this reason.

    Read in chunks to a hard cap rather than to what stat said, because st_size
    is not the length of every regular file: a procfs entry is S_ISREG, reports
    0 and yields content, and a file being rewritten in place can be statted
    short. Over the cap is None, not a truncated parse — half a JSON document is
    a syntax error, not a shorter inventory.
    """
    try:
        fd = os.open(inventory_path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except (OSError, TypeError, ValueError, UnicodeError):
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        raw = b""
        while len(raw) <= _INVENTORY_MAX_BYTES:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            raw += chunk
    except OSError:
        return None
    finally:
        os.close(fd)
    return None if len(raw) > _INVENTORY_MAX_BYTES else raw


def _index_inventory(raw: bytes) -> dict[str, dict]:
    """The devices in `raw` indexed by did, at most MAX_INVENTORY_ROWS of them.

    {} for anything unusable. The cap is on the rows and not on the bytes the
    caller already bounded — see MAX_INVENTORY_ROWS — and it is applied here so
    the cached index is bounded too, rather than at each of the three places
    that read it.
    """
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError, RecursionError):
        return {}
    items: list = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        raw = data.get("devices") or data.get("list") or data.get("inventory") or []
        items = raw if isinstance(raw, list) else []
    by_id: dict[str, dict] = {}
    for it in items:
        if len(by_id) >= MAX_INVENTORY_ROWS:
            break
        if not isinstance(it, dict):
            continue
        did = _inventory_did(it)
        if did:
            by_id[did] = it
    return by_id


def _enrich(dev: dict, inventory: dict[str, dict]) -> dict:
    did = _did_of(dev)
    inv = inventory.get(did) or {}
    out = dict(dev)
    # _inv_field, not inv.get(): see _INV_NAME above for why the alias lists
    # have to be the same ones lib/device_list.py reads off this file.
    if not _name_of(out) and inv:
        out["name"] = _inv_field(inv, _INV_NAME)
    if not _model_of(out) and inv:
        out["model"] = _inv_field(inv, _INV_MODEL)
    # `not str(out.get("mac") or "").strip()` let a topo 00:00:00:00:00:00 keep
    # the slot against the real address inventory.json had for the same router,
    # which is the mirror of lib/device_list.py _fill(). A placeholder in
    # inventory.json is not an answer either: leaving the field alone lets
    # _node_mac() derive a distinct address from the did instead.
    if not _real_mac(out.get("mac")):
        mac = _inv_field(inv, _INV_MAC)
        if _real_mac(mac):
            out["mac"] = mac
    return out


def snapshot(
    devices: list[dict] | None = None,
    *,
    local_did: str,
    local_ip: str,
    local_mac: str,
    local_name: str,
    local_model: str,
    inventory_path: str | None = None,
) -> dict:
    """Build local + neighbor rows. If devices is None, do not scan (tests pass a list).

    Rows that are not dicts are dropped here rather than at the first .get():
    `devices` is a discover result or a caller's list, and one junk element
    used to be an AttributeError out of the shim's every mesh GET.

    The local row goes through _local_row() like the other two routes do. It was
    the third hand-built spelling of that node — the five fields written out as
    `str(x or "")`, which is the spelling _local_row() exists to replace — and
    being the one the other two are *built from* did not make it agree with
    them:

      * The mac. A local mac of 00:00:00:00:00:00 (what topo writes for "no
        mac"), ff:ff:ff:ff:ff:ff, `unknown` or blank was kept verbatim here,
        while as_devicelist() and as_mesh_info() re-read the same row and
        resolved it through _node_mac() to the stable DID-derived address. The
        shim's third reader of this row, _mesh_rows_as_miio(), only strips — so
        one box was 00:00:00:00:00:00 on that route and 02:00:00:00:00:6f on
        the other two, which is the collision _node_mac() exists to avoid, on
        the node most likely to be wearing a placeholder.
      * The whitespace. `local_mac=" aa:bb:cc:dd:ee:01 "` was served with its
        spaces, and a mac that differs by padding is a different key to the
        LuCI panel.
      * The inventory fill-in. It looked the local node up by
        `str(local_did)` while the index is keyed by the stripped did, so a
        padded `local_did` missed its own inventory.json row and the local
        name and model came out blank — at the same time as the neighbour
        filter below, which does strip, correctly recognised that row as the
        local box and dropped it. The one row that described this device was
        excluded from the neighbour list and not used for the local row
        either.
    """
    src = [d for d in (devices or []) if isinstance(d, dict)] \
        if isinstance(devices, (list, tuple)) else []
    inventory = _load_inventory(inventory_path)
    have = {_did_of(d) for d in src}
    local_row = _local_row({
        "did": local_did,
        "ip": local_ip,
        "mac": local_mac,
        "name": local_name,
        "model": local_model,
    })
    # The canonical did, used for both the neighbour filter and the inventory
    # lookup below so the two cannot disagree about which row is this box.
    local = local_row["did"]
    for did, inv in inventory.items():
        if not isinstance(inv, dict):
            continue
        # _inv_field, not inv.get("model"): the filter just below decides
        # whether this router exists as far as the mesh panel is concerned, so a
        # model spelled `spec_type` or `type` — both of which
        # lib/device_list.py from_inventory() reads — dropped a row that
        # `xh devices` listed off the same file. See _INV_MODEL above.
        model = _inv_field(inv, _INV_MODEL)
        if not did or did == local:
            continue
        if not model.startswith("xiaomi.router."):
            continue
        if did in have:
            continue
        src.append({
            "did": did,
            "name": _inv_field(inv, _INV_NAME),
            "model": model,
            "ip": _inv_field(inv, _INV_IP),
        })
        have.add(did)
    enriched = [_enrich(d, inventory) for d in src]
    inv_local = inventory.get(local) if inventory else None
    if isinstance(inv_local, dict):
        if not local_row["name"]:
            local_row["name"] = _inv_field(inv_local, _INV_NAME)
        if not local_row["model"]:
            local_row["model"] = _inv_field(inv_local, _INV_MODEL)
    rows = mesh_rows(enriched, local)
    return {"local": local_row, "rows": rows}


def _last_rows() -> list[dict]:
    """A private copy of whatever is cached, fresh or not."""
    with _cache_lock:
        return [dict(row) for row in _cached_devices]


def _fresh_cache() -> list[dict] | None:
    """The cached rows while they are inside the TTL, else None."""
    with _cache_lock:
        if _cached_at and (time.monotonic() - _cached_at) < _CACHE_TTL_S:
            return [dict(row) for row in _cached_devices]
    return None


def _store(devices: list[dict] | None) -> list[dict]:
    """Publish a scan result (or just its timestamp) and return a copy."""
    global _cached_at, _cached_devices
    with _cache_lock:
        if devices is not None:
            _cached_devices = devices
        _cached_at = time.monotonic()
        return [dict(row) for row in _cached_devices]


def _rows_from(found) -> list[dict]:
    """Normalize whatever miio_discover.discover returned into rows."""
    if isinstance(found, list):
        return [d if isinstance(d, dict) else {"did": str(d)} for d in found]
    devices: list[dict] = []
    if isinstance(found, dict):
        for key, val in found.items():
            if isinstance(val, dict):
                row = dict(val)
                row.setdefault("did", str(val.get("did") or key))
                devices.append(row)
            else:
                devices.append({"did": str(key), "ip": str(val)})
    return devices


def _clamp_timeout(timeout) -> float:
    """`timeout` as seconds in [0, _DISCOVER_TIMEOUT_S]. Never raises, never NaN.

    `min(max(float(timeout), 0.0), _DISCOVER_TIMEOUT_S)` was neither of the
    last two:

      * OverflowError. `float()` raises it, not ValueError, for an int too
        large for a double — which is what a `timeout` read out of a JSON body
        or a query string can be. It came straight out of live_devices(), the
        call the shim makes on every devicelist GET that misses the CAP.
      * NaN. Every comparison against NaN is false, so max() and min() both
        return their NaN argument unchanged and it reached the discover socket
        — and `float("nan")` is what the *string* "nan" parses to, so this
        needed no float in the first place. lib/miio_discover.py _seconds()
        clamps it again at the socket, but a clamp documented as a bound has
        to be one.
    """
    try:
        t = float(timeout)
    except (TypeError, ValueError, OverflowError):
        return _DISCOVER_TIMEOUT_S
    if t != t:  # NaN
        return _DISCOVER_TIMEOUT_S
    return min(max(t, 0.0), _DISCOVER_TIMEOUT_S)


def live_devices(
    timeout: float = _DISCOVER_TIMEOUT_S,
    offline: bool | None = None,
) -> list[dict]:
    """Cached LAN discover. luci_shim uses this; tests inject devices instead.

    Returns [] while `offline_mode(offline)` holds: no discover call, so no
    UDP hello. The cache is left alone rather than filled with the empty
    result, so pinning the process offline never poisons a list a previous
    online scan built.

    One scan at a time, and a scan that fails leaves the previous list
    alone: this is a read-only view of the LAN, so the neighbours found a
    few seconds ago are a better answer to a transient ENETUNREACH than an
    empty list pinned in the cache for the rest of the TTL. A caller that
    cannot get the scan lock within `_SCAN_LOCK_WAIT_S` gets the last known
    list rather than queueing — an HTTP handler is on the other end.

    Rows are copied on the way out. Callers (the shim's snapshot path)
    treat them as their own, and a mutation used to land in the cache.
    """
    if offline_mode(offline):
        return []
    cached = _fresh_cache()
    if cached is not None:
        return cached
    t = _clamp_timeout(timeout)
    if not _scan_lock.acquire(timeout=_SCAN_LOCK_WAIT_S):
        return _last_rows()
    try:
        # Somebody else may have scanned while we waited for the lock.
        cached = _fresh_cache()
        if cached is not None:
            return cached
        try:
            from miio_discover import discover
            found = discover(timeout=t)
        except Exception:
            # Keep the last good list, but record the attempt so a LAN that
            # refuses every scan is not retried on every single request.
            return _store(None)
        return _store(_rows_from(found))
    finally:
        _scan_lock.release()
