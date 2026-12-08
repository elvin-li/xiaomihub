"""Read-only Mesh / LAN Xiaomi-router list for the LuCI shim.

Never joins WHC mesh or calls ``add_mesh_node``. Discovery is a cached LAN
scan (timeout <= 0.6s); tests inject devices and never scan.

``live_devices()`` is the only entry point that reaches the wire, via
``miio_discover.discover()``. ``XH_OFFLINE=1`` / ``XH_MESH_VIEW_OFFLINE=1`` /
``XH_MIIO_DISCOVER_OFFLINE=1`` suppress wire probes. Concurrent cache misses
coalesce under ``_scan_lock``.
"""

from __future__ import annotations

import hashlib
import json
import operator
import os
import re
import stat
import threading
import time

try:
    import safeio
except ImportError:
    from lib import safeio  # type: ignore[no-redef]

_CACHE_TTL_S = 15.0
_INVENTORY_MAX_BYTES = 1 << 20
MAX_INVENTORY_ROWS = 4096
_DISCOVER_TIMEOUT_S = 0.6
_cached_at: float = 0.0
_cached_devices: list[dict] = []
_scan_lock = threading.Lock()
_SCAN_LOCK_WAIT_S = _DISCOVER_TIMEOUT_S * 3
_cache_lock = threading.Lock()

# Digest-keyed cache for inventory.json so coarse mtime granularity does not
# serve stale parsed entries after in-place rewrites.
_inventory_lock = threading.Lock()
_inventory_key: bytes | None = None
_inventory_val: dict[str, dict] = {}
_inventory_routers: list[dict] = []

OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MESH_VIEW_OFFLINE", "XH_MIIO_DISCOVER_OFFLINE")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_FLAGS


def offline_mode(explicit: bool | None = None) -> bool:
    """Return True when env switches or ``explicit`` prohibit wire discovery."""
    if any(_env_flag(name) for name in OFFLINE_ENV_VARS):
        return True
    return bool(explicit)


_DID_MAX = 1 << 32


def _decimal_did(text: str) -> int | None:
    """Return ``text`` as a canonical decimal DID in ``(0, 2**32)``, or None."""
    if not text or not text.isascii() or not text.isdigit():
        return None
    n = int(text)
    if not 0 < n < _DID_MAX or text != str(n):
        return None
    return n


def _derived_mac(text: str) -> str:
    """Stable locally-administered ``02:<non-zero>:...`` MAC for non-32-bit DIDs."""
    digest = hashlib.blake2b(
        text.encode("utf-8", "surrogatepass"), digest_size=5
    ).digest()
    return "02:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}".format(
        1 + digest[0] % 255, *digest[1:]
    )


def display_mac(did: str, fallback: str = "") -> str:
    """Return an injective locally-administered MAC for ``did``.

    Decimal DIDs in ``(0, 2**32)`` encode as ``02:00:xx:xx:xx:xx``; other
    non-empty DIDs use ``fallback`` or a deterministic blake2b digest with a
    non-zero second octet. Missing DIDs return ``02:00:00:00:00:00``.
    """
    text = "" if did is None else str(did).strip()
    n = _decimal_did(text)
    if n is not None:
        return (
            f"02:00:{(n >> 24) & 0xFF:02x}:{(n >> 16) & 0xFF:02x}"
            f":{(n >> 8) & 0xFF:02x}:{n & 0xFF:02x}"
        )
    if fallback:
        return fallback
    if text:
        return _derived_mac(text)
    return "02:00:00:00:00:00"


_MAC_SEPARATORS = str.maketrans({":": "", "-": "", ".": "", " ": ""})
_MAC_PLACEHOLDERS = frozenset({"0" * 12, "f" * 12})
_HEX_CHARS = frozenset("0123456789abcdef")


def _real_mac(value) -> str:
    """Return 12 lowercase hex digits when ``value`` is a unicast/non-placeholder MAC, else ''."""
    raw = str(value or "").strip().lower().translate(_MAC_SEPARATORS)
    if len(raw) != 12 or not _HEX_CHARS.issuperset(raw) or raw in _MAC_PLACEHOLDERS:
        return ""
    return raw


def _node_mac(dev: dict, did: str) -> str:
    """Return the row's real MAC, or fall back to ``display_mac(did)``."""
    raw = str(dev.get("mac") or "").strip()
    if _real_mac(raw):
        return raw
    return display_mac(did)


# Canonical alias order matching lib/device_list.py for host-mounted inventory.json.
_INV_DID = ("did", "device_id", "id")
_INV_MODEL = ("model", "spec_type", "type")
_INV_NAME = ("name", "hostname", "localName", "local_name")
_INV_IP = ("ip", "localIp", "local_ip")
_INV_MAC = ("mac", "macAddress")

_MAX_LABEL = 128
_MAX_ADDR = 255
# Strip C0, DEL, C1 (including \x85 NEL), and Unicode line/paragraph separators.
_FIELD_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _clean(value, limit: int) -> str:
    """Normalize ``value`` as a single bounded line, returning '' for containers."""
    if isinstance(value, (dict, list, tuple, set, frozenset)):
        return ""
    s = str(value)
    s = s.strip() if s.isprintable() else _FIELD_CTRL_RE.sub("", s).strip()
    return s[:limit]


def _label(value) -> str:
    """Normalize a name or model field to one line of at most ``_MAX_LABEL`` chars."""
    return _clean(value, _MAX_LABEL)


def _addr(value) -> str:
    """Normalize an address field to one line of at most ``_MAX_ADDR`` chars."""
    return _clean(value, _MAX_ADDR)


_INV_LIMIT = {
    _INV_MODEL: _MAX_LABEL,
    _INV_NAME: _MAX_LABEL,
    _INV_IP: _MAX_ADDR,
}


def _inv_field(item, keys) -> str:
    """Return the first truthy alias value in ``keys`` as normalized text, else ''."""
    if not isinstance(item, dict):
        return ""
    for key in keys:
        value = item.get(key)
        if not value:
            continue
        if isinstance(value, (dict, list, tuple, set, frozenset)):
            return ""
        limit = _INV_LIMIT.get(keys)
        return str(value).strip() if limit is None else _clean(value, limit)
    return ""


def _inventory_did(item: dict) -> str:
    """Return the DID for an inventory.json row, or ''."""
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
    """Sort key for addresses: blank first, dotted quads numerically, then text."""
    ip = str(value or "").strip()
    if not ip:
        return (0, (), "")
    if ip.isascii():
        parts = ip.split(".")
        if len(parts) == 4:
            a, b, c, d = parts
            if (
                a.isdigit() and b.isdigit() and c.isdigit() and d.isdigit()
                and len(a) <= 3 and len(b) <= 3 and len(c) <= 3 and len(d) <= 3
            ):
                oa, ob, oc, od = int(a), int(b), int(c), int(d)
                if oa <= 255 and ob <= 255 and oc <= 255 and od <= 255:
                    return (1, (oa, ob, oc, od), ip)
    return (2, (), ip)


def mesh_rows(devices, local_did: str) -> list[dict]:
    """Keep Xiaomi routers or model-less neighbors, excluding ``local_did``."""
    if not isinstance(devices, (list, tuple)):
        return []
    local = str(local_did or "").strip()
    keyed: list[tuple[tuple, dict]] = []
    for dev in devices:
        if not isinstance(dev, dict):
            continue
        did = _did_of(dev)
        if not did or did == local:
            continue
        model = _model_of(dev)
        if model.startswith("xiaomi.router.") or not model:
            keyed.append(((_ip_sort_key(_ip_of(dev)), _name_of(dev), did), dev))
    keyed.sort(key=operator.itemgetter(0))
    return [dev for _, dev in keyed]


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
    """Filter ``rows`` to dict elements."""
    if not isinstance(rows, (list, tuple)):
        return []
    return [row for row in rows if isinstance(row, dict)]


def _local_row(local) -> dict:
    """Normalize the local node using the same accessors applied to neighbor rows."""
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
    """``{"code": 0, "list": [local, ...rows]}``."""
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
        lst.append(
            {
                "mac": _node_mac(row, did),
                "ip": _ip_of(row),
                "model": _model_of(row),
                "ssid": _name_of(row),
                "rssi": "-40",
                "location": "",
            }
        )
    return {"code": 0, "isSupportNewMesh": 1, "list": lst}


def _mesh_node(row: dict, *, is_master: int) -> dict:
    did = _did_of(row)
    return {
        "ip": _ip_of(row),
        "did": did,
        "mac": _node_mac(row, did),
        "model": _model_of(row),
        "name": _name_of(row),
        "isMaster": is_master,
        "isLocal": is_master,
        "status": 1,
    }


def as_mesh_info(rows, local) -> dict:
    """CAP + slave list. Local sidecar is master; neighbors are slaves."""
    master = _mesh_node(_local_row(local), is_master=1)
    slaves = [_mesh_node(row, is_master=0) for row in _rows_only(rows)]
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
    """Stat ``path`` via ``os.fspath()`` and accept regular files (following symlinks)."""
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


_STAT_KEY_SIZE = 4


def _key_size(key: tuple) -> int:
    """Return ``st_size`` from a ``_stat_key()`` tuple."""
    return key[_STAT_KEY_SIZE]


def _load_inventory(inventory_path: str | None) -> dict[str, dict]:
    """Return ``inventory.json`` indexed by DID, cached by content digest."""
    return _load_inventory_and_routers(inventory_path)[0]


def _extract_router_rows(index: dict[str, dict]) -> list[dict]:
    rows: list[dict] = []
    for did, inv in index.items():
        if not did or not isinstance(inv, dict):
            continue
        model = _inv_field(inv, _INV_MODEL)
        if not model.startswith("xiaomi.router."):
            continue
        rows.append({
            "did": did,
            "name": _inv_field(inv, _INV_NAME),
            "model": model,
            "ip": _inv_field(inv, _INV_IP),
        })
    return rows


def _load_inventory_and_routers(
    inventory_path: str | None,
) -> tuple[dict[str, dict], list[dict]]:
    """Return ``(did_index, router_rows)`` for ``inventory_path``, cached by digest."""
    if not inventory_path:
        return {}, []
    key = _stat_key(inventory_path)
    if key is None or _key_size(key) > _INVENTORY_MAX_BYTES:
        return {}, []
    raw = _read_inventory(inventory_path)
    if raw is None:
        return {}, []
    digest = hashlib.blake2b(raw, digest_size=16).digest()
    with _inventory_lock:
        if digest == _inventory_key:
            return _inventory_val, _inventory_routers
    index = _index_inventory(raw)
    routers = _extract_router_rows(index)
    with _inventory_lock:
        _set_inventory_cache(digest, index, routers)
    return index, routers


def _set_inventory_cache(
    key: bytes, index: dict[str, dict], routers: list[dict] | None = None
) -> None:
    global _inventory_key, _inventory_val, _inventory_routers
    _inventory_key = key
    _inventory_val = index
    _inventory_routers = _extract_router_rows(index) if routers is None else routers


def _read_inventory(inventory_path) -> bytes | None:
    """Read at most ``_INVENTORY_MAX_BYTES`` from a regular inventory file, or ``None``."""
    return safeio.read_bytes_capped(
        inventory_path, _INVENTORY_MAX_BYTES, follow_symlinks=True, nonblock=True
    )


def _index_inventory(raw: bytes) -> dict[str, dict]:
    """Index up to ``MAX_INVENTORY_ROWS`` valid device entries in ``raw`` by DID."""
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError, RecursionError):
        return {}
    items: list = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        seq = data.get("devices") or data.get("list") or data.get("inventory") or []
        items = seq if isinstance(seq, list) else []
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
    if not inventory:
        return dict(dev)
    did = _did_of(dev)
    inv = inventory.get(did)
    if not inv:
        return dict(dev)
    out = dict(dev)
    if not _name_of(out):
        out["name"] = _inv_field(inv, _INV_NAME)
    if not _model_of(out):
        out["model"] = _inv_field(inv, _INV_MODEL)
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
    """Build local + neighbor rows from ``devices`` and optional ``inventory_path``.

    Does not scan when ``devices`` is ``None``. Formats the local row through
    ``_local_row()`` and enriches both local and neighbor rows from inventory.
    """
    src = (
        [d for d in devices if isinstance(d, dict)]
        if isinstance(devices, (list, tuple))
        else []
    )
    inventory, router_rows = _load_inventory_and_routers(inventory_path)
    have = {_did_of(d) for d in src}
    local_row = _local_row({
        "did": local_did,
        "ip": local_ip,
        "mac": local_mac,
        "name": local_name,
        "model": local_model,
    })
    local = local_row["did"]
    for row in router_rows:
        did = row["did"]
        if did == local or did in have:
            continue
        src.append(dict(row))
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
    """Return a shallow copy of the cached device rows."""
    with _cache_lock:
        return [dict(row) for row in _cached_devices]


def _fresh_cache() -> list[dict] | None:
    """Return copied cached rows when within ``_CACHE_TTL_S``, else None."""
    with _cache_lock:
        if _cached_at and (time.monotonic() - _cached_at) < _CACHE_TTL_S:
            return [dict(row) for row in _cached_devices]
    return None


def _store(devices: list[dict] | None) -> list[dict]:
    """Publish a scan result (or refresh timestamp) and return a copy."""
    global _cached_at, _cached_devices
    with _cache_lock:
        if devices is not None:
            _cached_devices = devices
        _cached_at = time.monotonic()
        return [dict(row) for row in _cached_devices]


def _rows_from(found) -> list[dict]:
    """Normalize ``miio_discover.discover()`` output into a list of dicts."""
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
    """Clamp ``timeout`` to ``[0.0, _DISCOVER_TIMEOUT_S]``, defaulting on NaN/error."""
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
    """Cached LAN discover for ``luci_shim``.

    Returns ``[]`` without modifying the cache when ``offline_mode(offline)``
    holds. Coalesces concurrent misses under ``_scan_lock``, falling back to
    the last cached list on lock contention or scan error.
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
        cached = _fresh_cache()
        if cached is not None:
            return cached
        try:
            from miio_discover import discover
            found = discover(timeout=t)
        except Exception:
            return _store(None)
        return _store(_rows_from(found))
    finally:
        _scan_lock.release()
