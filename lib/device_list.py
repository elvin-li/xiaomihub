"""Local LAN device list (设备清单). Built from topo + inventory + optional CAP/miio.

No Xiaomi cloud calls. Outbound traffic is limited to read-only HTTP GETs
against the configured LAN gateway (default ``production.host`` from hub.yaml)
and optional LAN miio discovery; ``XH_OFFLINE=1`` and ``XH_DEVICE_LIST_OFFLINE=1``
disable all sockets (see ``offline_mode``).

CLI usage errors and invalid ``production.host`` configurations exit 2 before
any network request is made; ``-h``, ``--help``, and a leading ``help`` print
usage and exit 0.
"""

from __future__ import annotations

import functools
import http.client
import json
import math
import os
import re
import socket
import stat
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.client import HTTPException
from pathlib import Path
from typing import Any

try:
    from net import http_deadline
except ImportError:
    from lib.net import http_deadline  # type: ignore[no-redef]
import jsonout
import safeio


def _note(*parts) -> None:
    """Write one line to stderr via the closed-pipe-guarded jsonout sink."""
    jsonout.note(*parts)


_FILE_ROOT = Path(__file__).resolve().parent.parent
REPO = safeio.repo_root(_FILE_ROOT)
STORE_PATH = REPO / "data" / "local" / "device_list.json"
DEFAULT_HOST = "192.168.1.202"
DEFAULT_CAP_MODEL = "xiaomi.router.rd08"
DEFAULT_INVENTORY = REPO / "inventory.json"
STOK_FILE = REPO / "identity" / "incoming" / "xq_stok"
DEFAULT_TIMEOUT = 2.0
MAX_TIMEOUT = 30.0
MIIO_SCAN_TIMEOUT = 0.6

OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_DEVICE_LIST_OFFLINE")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})

MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_STORE_BYTES = 8 * 1024 * 1024
MAX_INVENTORY_BYTES = 1 << 20
MAX_STOK_FILE_BYTES = 4096
MAX_TOPO_NODES = 4096
MAX_TOPO_DEPTH = 64
MAX_IP_SCAN_NODES = 4096
MAX_SOURCE_ROWS = 4096

_STOK_MAX = 128
_STOK_RE = re.compile(r"^[A-Za-z0-9]{1,%d}$" % _STOK_MAX)
_HOST_RE = re.compile(r"^(?:[A-Za-z0-9._][A-Za-z0-9._\-]{0,252}|\[[0-9A-Fa-f:.]{2,45}\])$")
MAX_PORT_DIGITS = 5

_SECRET_KEYS = {"luci_password", "password", "token", "key", "bind_key", "ntoken"}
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
_UNIFY_EXTRA_FIELDS = tuple(
    f for f in _FILL_FIELDS if f not in {"name", "model", "ip", "did", "parent"}
)
_KNOWN_SAFE_KEYS = frozenset({
    "ip",
    "onip",
    "mac",
    "did",
    "name",
    "hostname",
    "model",
    "hardware",
    "locale",
    "link_type",
    "parent",
    "source",
    "online",
    "isap",
    "onlines",
    "type",
    "ok",
    "count",
    "devices",
    "sources",
    "offline",
})


def _str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    return (value if isinstance(value, str) else str(value)).strip()


_MAX_LABEL = 128
_LABEL_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_MAX_ADDR = 255
_HEX12_RE = re.compile(r"^[0-9a-f]{12}$")


def _bounded_line(value: Any, limit: int) -> str:
    """Coerce scalar ``value`` to a single printable line bounded by ``limit``."""
    if isinstance(value, (dict, list, tuple, set, frozenset)):
        return ""
    s = _str(value)
    if s and not s.isprintable():
        s = _LABEL_CTRL_RE.sub("", s).strip()
    return s[:limit]


def _label(value: Any) -> str:
    """Return ``value`` as a single-line name or model capped at ``_MAX_LABEL``."""
    return _bounded_line(value, _MAX_LABEL)


def _addr(value: Any) -> str:
    """Return ``value`` as a single-line address field capped at ``_MAX_ADDR``."""
    return _bounded_line(value, _MAX_ADDR)


def _int(value: Any, default: int = 0) -> int:
    """Convert ``value`` to ``int`` or return ``default`` (including on Inf/NaN)."""
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _online_flag(value: Any) -> int:
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, (int, float)):
        return 1 if value else 0
    return 1 if _str(value).lower() in {"1", "true", "online", "yes"} else 0


def _first_ip(value: Any) -> str:
    """Return first IP string from a str, an {ip|onip|ipv4} dict, or nested lists."""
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
    if type(key) is str and key in _KNOWN_SAFE_KEYS:
        return False
    low = str(key).strip().lower()
    if low in _SECRET_KEYS:
        return True
    if any(part in low for part in _SECRET_PARTS):
        return True
    return low.endswith("_key") or low.startswith("key_")


_MAX_SECRET_DEPTH = 200


def _scrub(value: Any, depth: int) -> Any:
    """Return an acyclic copy of ``value`` with secret-named keys removed and depth capped."""
    if depth >= _MAX_SECRET_DEPTH:
        return None
    next_depth = depth + 1
    if isinstance(value, dict):
        if next_depth < _MAX_SECRET_DEPTH:
            return {
                k: (_scrub(v, next_depth) if isinstance(v, (dict, list, tuple)) else v)
                for k, v in value.items()
                if not _is_secret_key(k)
            }
        return {
            k: _scrub(v, next_depth)
            for k, v in value.items()
            if not _is_secret_key(k)
        }
    if isinstance(value, (list, tuple)):
        if next_depth < _MAX_SECRET_DEPTH:
            return [
                (_scrub(item, next_depth) if isinstance(item, (dict, list, tuple)) else item)
                for item in value
            ]
        return [_scrub(item, next_depth) for item in value]
    return value


_URL_STOK_RE = re.compile(r"(?i)(?:;|%3b)stok=([^\s/&\"]+)")
_STOK_REDACTED = ";stok=<redacted>"
_MIN_STOK_ECHO = 6


def _stok_of(url: str) -> str:
    """Extract the session stok carried by ``url``, or ``""``."""
    match = _URL_STOK_RE.search(url)
    return match.group(1) if match else ""


def _unstok(value: Any, token: str, depth: int) -> Any:
    """Recursively redact echoed ``;stok=...`` patterns and ``token`` from values."""
    if depth >= _MAX_SECRET_DEPTH:
        return None
    if isinstance(value, str):
        text = _URL_STOK_RE.sub(_STOK_REDACTED, value)
        if len(token) >= _MIN_STOK_ECHO and token in text:
            text = text.replace(token, _STOK_REDACTED)
        return text
    next_depth = depth + 1
    if isinstance(value, dict):
        if next_depth < _MAX_SECRET_DEPTH:
            return {
                k: (_unstok(v, token, next_depth) if isinstance(v, (str, dict, list, tuple)) else v)
                for k, v in value.items()
            }
        return {k: _unstok(v, token, next_depth) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        if next_depth < _MAX_SECRET_DEPTH:
            return [
                (_unstok(item, token, next_depth) if isinstance(item, (str, dict, list, tuple)) else item)
                for item in value
            ]
        return [_unstok(item, token, next_depth) for item in value]
    return value


def _drop_secrets(row: Any) -> dict:
    """Strip credential fields recursively before saving or merging."""
    if not isinstance(row, dict):
        return {}
    return _scrub(row, 0)


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_FLAGS


def offline_mode(explicit: bool | None = None) -> bool:
    """Return True when network sockets are disabled by env floor or ``explicit``."""
    if any(_env_flag(name) for name in OFFLINE_ENV_VARS):
        return True
    return bool(explicit)


def flatten_topo(graph: dict) -> list[dict]:
    """Walk ``graph`` and ``graph.leafs`` iteratively up to ``MAX_TOPO_NODES``/``MAX_TOPO_DEPTH``."""
    if not isinstance(graph, dict):
        return []
    root = graph.get("graph") if isinstance(graph.get("graph"), dict) else graph
    out: list[dict] = []
    stack: list[tuple[Any, str, int]] = [(root, "", 0)]
    seen = 0
    while stack:
        node, parent_ip, depth = stack.pop()
        if not isinstance(node, dict) or depth > MAX_TOPO_DEPTH:
            continue
        seen += 1
        if seen > MAX_TOPO_NODES:
            break
        ip = _addr(node.get("ip") or node.get("onip"))
        if ip:
            raw_name = node.get("name")
            raw_host = node.get("hostname")
            locale = _label(node.get("locale"))
            hardware = _label(node.get("hardware") or node.get("model"))
            name = _label(raw_name or raw_host or locale)
            hostname = name if (not raw_host and raw_name) else _label(raw_host or raw_name)
            out.append(
                {
                    "ip": ip,
                    "name": name,
                    "locale": locale,
                    "hardware": hardware,
                    "link_type": _label(node.get("link_type")),
                    "onlines": _int(node.get("onlines")),
                    "isap": 1,
                    "source": "topo",
                    "parent": parent_ip,
                    "mac": _str(node.get("mac")).lower(),
                    "online": 1,
                    "model": hardware,
                    "did": _str(node.get("did") or node.get("device_id")),
                    "hostname": hostname,
                }
            )
        leafs = node.get("leafs") or node.get("leaf") or []
        if isinstance(leafs, dict):
            leafs = [leafs]
        if isinstance(leafs, list):
            next_parent = ip or parent_ip
            next_depth = depth + 1
            stack.extend((child, next_parent, next_depth) for child in reversed(leafs))
    return out


def from_cap_devicelist(body: dict) -> list[dict]:
    """Parse CAP ``misystem/devicelist`` JSON into at most ``MAX_SOURCE_ROWS`` rows."""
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
        raw_onip = item.get("onip")
        ip = _addr(_first_ip(raw_onip if raw_onip not in (None, "") else item.get("ip")))
        raw_name = item.get("name")
        raw_host = item.get("hostname")
        name = _label(raw_name or raw_host)
        hostname = name if not raw_host else _label(raw_host or raw_name)
        out.append(
            {
                "mac": _str(item.get("mac")).lower(),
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
    return out


def from_inventory(payload: dict) -> list[dict]:
    """Parse ``inventory.json`` ``devices[]`` into at most ``MAX_SOURCE_ROWS`` rows."""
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
        model = _label(item.get("model") or item.get("spec_type") or item.get("type"))
        out.append(
            {
                "did": _str(item.get("did") or item.get("device_id") or item.get("id")),
                "name": _label(
                    item.get("name")
                    or item.get("hostname")
                    or item.get("localName")
                    or item.get("local_name")
                ),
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
    return out


def from_miio(devices: list[dict]) -> list[dict]:
    """Normalize miio discovery rows into at most ``MAX_SOURCE_ROWS`` rows."""
    if not isinstance(devices, list):
        return []
    out: list[dict] = []
    for item in devices:
        if not isinstance(item, dict):
            continue
        if len(out) >= MAX_SOURCE_ROWS:
            break
        out.append(
            {
                "ip": _addr(item.get("ip") or item.get("addr")),
                "did": _str(item.get("did") or item.get("device_id") or item.get("id")),
                "name": _label(item.get("name")),
                "model": _label(item.get("model")),
                "mac": _str(item.get("mac")).lower(),
                "source": "miio",
                "online": 1,
            }
        )
    return out


def _ip_sort_key(value: Any) -> tuple:
    """Sort key: empty first, then IPv4 octets numerically, then host/IPv6 lexically."""
    ip = _str(value)
    if not ip:
        return (0, (), "")
    parts = ip.split(".")
    if len(parts) == 4:
        o0, o1, o2, o3 = parts
        if (
            1 <= len(o0) <= 3 and o0.isascii() and o0.isdigit()
            and 1 <= len(o1) <= 3 and o1.isascii() and o1.isdigit()
            and 1 <= len(o2) <= 3 and o2.isascii() and o2.isdigit()
            and 1 <= len(o3) <= 3 and o3.isascii() and o3.isdigit()
        ):
            octets = (int(o0), int(o1), int(o2), int(o3))
            if octets[0] <= 255 and octets[1] <= 255 and octets[2] <= 255 and octets[3] <= 255:
                return (1, octets, ip)
    return (2, (), ip)


def _row_sort_key(row: dict) -> tuple:
    """Sort rows by address, name, then did."""
    return (_ip_sort_key(row.get("ip")), _str(row.get("name")), _str(row.get("did")))


_MAX_ALIAS_CLAIMS = 8
_MAC_SEPARATORS = str.maketrans({":": "", "-": "", ".": "", " ": ""})
_MAC_PLACEHOLDERS = {"0" * 12, "f" * 12}


def _mac_key(value: Any) -> str:
    """Return 12 lowercase hex digits for a valid unicast/non-placeholder MAC, else ``""``."""
    s = _str(value)
    if not s:
        return ""
    raw = s.lower().translate(_MAC_SEPARATORS)
    if len(raw) != 12 or raw in _MAC_PLACEHOLDERS or not _HEX12_RE.fullmatch(raw):
        return ""
    return raw


def _claim_rank(row: dict) -> tuple:
    """Rank identity strength: more alias keys first, then sorted aliases."""
    keys = sorted(_alias_keys(row))
    return (-len(keys), tuple(keys))


def _row_rank(row: dict) -> tuple:
    """Deterministic total order on rows within a source group."""
    return (
        _claim_rank(row),
        _row_sort_key(row),
        tuple(_str(row.get(field)) for field in _FILL_FIELDS),
        _str(row.get("source")),
        tuple(sorted((key, _str(val)) for key, val in row.items() if isinstance(key, str))),
    )


def _canonical_group(group: list) -> list[dict]:
    """Return dict rows in ``group`` sorted by ``_row_rank``, falling back to arrival order."""
    rows = [row for row in group if isinstance(row, dict)]
    if len(rows) > 1:
        try:
            rows.sort(key=_row_rank)
        except Exception:
            pass
    return rows


def _alias_keys(row: dict) -> list[str]:
    """Return identity aliases in precedence order: mac, ip, did."""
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
    """Fill empty fields on ``target`` from ``source`` and keep the stronger ``isap``."""
    for field in _FILL_FIELDS:
        src_val = source.get(field)
        if src_val is None or src_val == "":
            continue
        if not _str(target.get(field)) and _str(src_val):
            target[field] = src_val
    src_mac = source.get("mac")
    if src_mac and _mac_key(src_mac) and not _mac_key(target.get("mac")):
        target["mac"] = src_mac
    if source.get("online") and not target.get("online"):
        target["online"] = source["online"]
    src_isap = _int(source.get("isap"), 0)
    if src_isap > _int(target.get("isap"), 0):
        target["isap"] = src_isap
    if source.get("onlines") and not target.get("onlines"):
        target["onlines"] = source["onlines"]


def _conflicts(left: dict, right: dict) -> bool:
    """Return True when two rows carry differing non-placeholder MACs or differing DIDs."""
    left_mac = _mac_key(left.get("mac"))
    right_mac = _mac_key(right.get("mac"))
    if left_mac and right_mac and left_mac != right_mac:
        return True
    left_did = _str(left.get("did")).lower()
    right_did = _str(right.get("did")).lower()
    return bool(left_did and right_did and left_did != right_did)


def _absorb_source(target: dict, source: dict) -> None:
    """Append distinct ``+``-delimited source tags from ``source`` onto ``target``."""
    src_str = _str(source.get("source"))
    if not src_str:
        return
    first = _str(target.get("source"))
    if not first:
        target["source"] = "+".join(dict.fromkeys(p for p in src_str.split("+") if p))
        return
    if src_str == first:
        return
    parts = first.split("+")
    if "+" not in src_str:
        if src_str not in parts:
            target["source"] = f"{first}+{src_str}"
        return
    changed = False
    for name in src_str.split("+"):
        if name and name not in parts:
            parts.append(name)
            changed = True
    if changed:
        target["source"] = "+".join(parts)


def merge(parts: list[list[dict]]) -> list[dict]:
    """Merge source row lists transitively by mac/ip/did while preserving non-conflicting devices.

    Earlier groups take field precedence; rows without any identity key are dropped.
    """
    if not isinstance(parts, (list, tuple)):
        return []
    index: dict[str, list[dict]] = {}
    ordered: list[dict] = []
    folded_into: dict[int, dict] = {}

    def live(row: dict) -> dict:
        nxt = folded_into.get(id(row))
        while nxt is not None:
            row = nxt
            nxt = folded_into.get(id(row))
        return row

    def remember(row: dict, aliases: list[str] | None = None) -> None:
        for alias in aliases if aliases is not None else _alias_keys(row):
            held = index.get(alias)
            if held is None:
                index[alias] = [row]
                continue
            if len(held) >= _MAX_ALIAS_CLAIMS:
                continue
            if len(held) == 1:
                if live(held[0]) is row:
                    continue
            elif any(live(claim) is row for claim in held):
                continue
            held.append(row)

    def claimants(alias: str):
        claims = index.get(alias)
        if not claims:
            return ()
        if len(claims) == 1:
            return (live(claims[0]),)
        seen: list[dict] = []
        for claim in claims:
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
        for row in _canonical_group(group):
            item = _drop_secrets(row)
            mac = _str(item.get("mac")).lower()
            if mac:
                item["mac"] = mac
            aliases = _alias_keys(item)
            if not aliases:
                continue
            matches: list[dict] = []
            for alias in aliases:
                for found in claimants(alias):
                    if any(found is seen for seen in matches):
                        continue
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
                remember(survivor, _alias_keys(other))
            _fill(survivor, item)
            _absorb_source(survivor, item)
            remember(survivor, aliases)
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
    """Combine a topo AP row and an inventory router row, keeping topo ip/parent and inventory name/model."""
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
    inv_did = _str(inv_row.get("did"))
    if inv_did:
        out["did"] = inv_did
    inv_mac = inv_row.get("mac")
    if inv_mac and _mac_key(inv_mac) and not _mac_key(out.get("mac")):
        out["mac"] = _str(inv_mac).lower()
    out["ip"] = _str(topo_row.get("ip")) or _str(inv_row.get("ip"))
    topo_parent = _str(topo_row.get("parent"))
    if topo_parent:
        out["parent"] = topo_parent
    elif not _str(out.get("parent")):
        out["parent"] = _str(inv_row.get("parent"))
    out["isap"] = max(_int(topo_row.get("isap"), 0), _int(inv_row.get("isap"), 0), 1)
    out["onip"] = _str(out.get("onip") or out.get("ip"))
    _absorb_source(out, inv_row)
    for field in _UNIFY_EXTRA_FIELDS:
        src_val = inv_row.get(field)
        if src_val is not None and src_val != "" and not _str(out.get(field)) and _str(src_val):
            out[field] = src_val
    if inv_row.get("online") and not out.get("online"):
        out["online"] = inv_row["online"]
    return _drop_secrets(out)


def _cap_pair_ip(host: Any = None) -> str:
    """Resolve gateway host/IP for pairing the leftover CAP AP row, or ``""``."""
    base, _port = _split_port(_safe_host(_str(host) or _production_host()))
    return base


def _cap_pair_token() -> str:
    """Return the hardware token for ``production.model`` in hub.yaml (default ``rd08``)."""
    try:
        from hubconf import get

        raw = _str(get("production.model", DEFAULT_CAP_MODEL))
    except Exception:
        raw = DEFAULT_CAP_MODEL
    return _hw_token({"model": raw or DEFAULT_CAP_MODEL})


def coalesce_ap_pairs(rows: list[dict], *, cap_host: Any = None) -> list[dict]:
    """Pair topo AP rows (ip, no did) with inventory router rows (did, no ip) by token, name, or CAP config."""
    if not isinstance(rows, (list, tuple)):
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

    by_token: dict[str, list[int]] = {}
    by_name: dict[str, list[int]] = {}
    for bi in b_idx:
        b_row = rows[bi]
        token = _hw_token(b_row)
        if token:
            by_token.setdefault(token, []).append(bi)
        name = _name_of(b_row)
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

    if len(used_a) < len(a_idx) and len(used_b) < len(b_idx):
        cap_ip = _cap_pair_ip(cap_host)
        if cap_ip:
            cap_a = [i for i in a_idx if i not in used_a and _str(rows[i].get("ip")) == cap_ip]
            if len(cap_a) == 1:
                cap_token = _cap_pair_token()
                if cap_token:
                    cap_b = [i for i in b_idx if i not in used_b and _hw_token(rows[i]) == cap_token]
                    if len(cap_b) == 1:
                        pairs.append((cap_a[0], cap_b[0]))

    if not pairs:
        return rows

    drop = {bi for _ai, bi in pairs}
    paired_a = dict(pairs)
    out = [
        _unify_ap_pair(row, rows[paired_a[i]]) if i in paired_a else row
        for i, row in enumerate(rows)
        if i not in drop
    ]
    out.sort(key=_row_sort_key)
    return out


def build(*, topo=None, cap_list=None, inventory=None, miio=None, cap_host=None) -> dict:
    """Build ``{ok: True, count: int, devices: [...], sources: [str]}`` from available sources."""
    parts: list[list[dict]] = []
    sources: list[str] = []
    if topo:
        parts.append(flatten_topo(topo))
        sources.append("topo")
    if cap_list:
        parts.append(from_cap_devicelist(cap_list))
        sources.append("cap")
    if inventory:
        parts.append(from_inventory(inventory))
        sources.append("inventory")
    if miio:
        parts.append(from_miio(miio))
        sources.append("miio")
    if not parts:
        return {"ok": True, "count": 0, "devices": [], "sources": sources}
    devices = coalesce_ap_pairs(merge(parts), cap_host=cap_host)
    return {"ok": True, "count": len(devices), "devices": devices, "sources": sources}


_TMP_PREFIX = ".device_list."
_STALE_TMP_AGE = 3600.0


def _sweep_stale_tmp(parent: Path, max_age: float = _STALE_TMP_AGE) -> None:
    """Remove leftover temporary writer files older than ``max_age`` seconds."""
    safeio.sweep_stale_tmp(parent, _TMP_PREFIX, suffix=".tmp", max_age_s=max_age)


def _dump_snapshot(clean: dict) -> str:
    """Serialize snapshot as UTF-8 JSON with ASCII fallback for lone surrogates."""
    return safeio.dump_json_utf8(clean, indent=2, default=str)


def _fsync_dir(path: Path) -> None:
    """Fsync parent directory after an atomic rename, ignoring unsupported filesystems."""
    safeio.fsync_dir(path)


def _read_json_file(src: Path, cap: int) -> Any:
    """Read and parse bounded JSON from a regular file, or return ``None``."""
    return safeio.read_json_capped(src, cap, expect_dict=False, follow_symlinks=True, nonblock=True)


_STORE_CACHE_LOCK = threading.Lock()
_STORE_CACHE: dict[str, tuple[str, tuple[int, int, int], dict]] = {}


def _reg_stat_sig(path: Path) -> tuple[int, int, int] | None:
    try:
        st = os.stat(path)
    except (OSError, ValueError, UnicodeError):
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    return (st.st_ino, st.st_mtime_ns, st.st_size)


def _clone_json(val: Any) -> Any:
    if isinstance(val, dict):
        return {k: _clone_json(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_clone_json(x) for x in val]
    return val


def _load_cached_dict(src: Path, cap: int, slot: str) -> dict | None:
    sig = _reg_stat_sig(src)
    if sig is None:
        return None
    key = str(src)
    with _STORE_CACHE_LOCK:
        cached = _STORE_CACHE.get(slot)
        if cached is not None and cached[0] == key and cached[1] == sig:
            return _clone_json(cached[2])
    data = _read_json_file(src, cap)
    if not isinstance(data, dict):
        return None
    if _reg_stat_sig(src) == sig:
        with _STORE_CACHE_LOCK:
            _STORE_CACHE[slot] = (key, sig, data)
    return _clone_json(data)


def save(payload: dict, path: Path | None = None, *, skip_unchanged: bool = False) -> Path:
    """Atomically scrub and persist ``payload`` as JSON to ``path`` (or ``STORE_PATH``)."""
    dest = path or STORE_PATH
    dest.parent.mkdir(parents=True, exist_ok=True)
    _sweep_stale_tmp(dest.parent)
    raw = dict(payload) if isinstance(payload, dict) else {}
    if isinstance(raw.get("devices"), list):
        raw["devices"] = [d for d in raw["devices"] if isinstance(d, dict)]
    clean = _drop_secrets(raw)
    encoded = _dump_snapshot(clean).encode("utf-8")
    if skip_unchanged:
        existing = safeio.read_bytes_capped(dest, MAX_STORE_BYTES, follow_symlinks=True, nonblock=True)
        if existing is not None and existing == encoded:
            return dest
    safeio.atomic_write_bytes(
        dest,
        encoded,
        sync=True,
        fsync_parent=True,
        refuse_symlink=False,
        tmp_prefix=_TMP_PREFIX,
        tmp_suffix=".tmp",
        skip_if_unchanged=skip_unchanged,
    )
    with _STORE_CACHE_LOCK:
        _STORE_CACHE.pop("store", None)
    return dest


def load(path: Path | None = None) -> dict:
    """Return the saved snapshot dict, or ``{}`` when missing or unreadable."""
    try:
        src = path if isinstance(path, Path) else Path(path or STORE_PATH)
    except (TypeError, ValueError):
        return {}
    data = _load_cached_dict(src, MAX_STORE_BYTES, "store")
    return data if data is not None else {}


def _tcp_port(raw: str) -> int | None:
    """Parse an ASCII decimal TCP port in 1..65535, or return ``None``."""
    text = raw.strip()
    if not (text.isascii() and text.isdigit()) or len(text) > MAX_PORT_DIGITS:
        return None
    port = int(text)
    return port if 1 <= port <= 65535 else None


def _split_port(text: str) -> tuple[str, str | None]:
    """Split ``host[:port]`` preserving bracketed IPv6 literals."""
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
    """Normalize ``host`` to ``hostname|IP[:port]`` or ``""`` if malformed."""
    host = _str(host)
    base, port = _split_port(host)
    if not _HOST_RE.fullmatch(base):
        return ""
    if port is None:
        return base
    value = _tcp_port(port)
    return f"{base}:{value}" if value is not None else ""


def _clean_stok(value: Any) -> str:
    """Return alphanumeric session token or ``""``."""
    value = _str(value)
    return value if _STOK_RE.fullmatch(value) else ""


def _read_bounded(handle: Any, cap: int, deadline: float, now) -> bytes | None:
    """Read at most ``cap + 1`` bytes from ``handle`` before ``deadline``, or return ``None``."""
    return http_deadline.read_bounded(handle, cap, deadline, now)


def _read_capped(handle: Any, deadline: float, now=time.monotonic) -> str | None:
    """Read and UTF-8-decode up to ``MAX_BODY_BYTES`` before ``deadline``, else ``None``."""
    raw = _read_bounded(handle, MAX_BODY_BYTES, deadline, now)
    if raw is None or len(raw) > MAX_BODY_BYTES:
        return None
    return raw.decode("utf-8", errors="replace")


def _clamp_timeout(value: Any) -> float:
    """Clamp ``value`` into ``(0, MAX_TIMEOUT]``, falling back to ``DEFAULT_TIMEOUT``."""
    try:
        seconds = float(value)
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_TIMEOUT
    if seconds != seconds or seconds <= 0:
        return DEFAULT_TIMEOUT
    return min(seconds, MAX_TIMEOUT)


_NoRedirect = http_deadline.NoRedirectHandler
_DeadlineReader = http_deadline.DeadlineReader
_DeadlineResponse = http_deadline.DeadlineResponse


def _connect_bounded(address, timeout, source_address, *, deadline: float,
                     now=time.monotonic):
    """Resolve and connect to ``address`` within the remaining request ``deadline``."""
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
    """HTTP handler enforcing per-request ``xh_deadline`` on connect and response reads."""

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


_NO_REDIRECT_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), _NoRedirect, _DeadlineHTTPHandler
)
_STOCK_URLOPEN = urllib.request.urlopen


def _urlopen_is_stdlib() -> bool:
    """Return True when ``urllib.request.urlopen`` is the unpatched stdlib function."""
    fn = urllib.request.urlopen
    return (
        getattr(fn, "__module__", None) == "urllib.request"
        and getattr(fn, "__name__", None) == "urlopen"
    )


def _urlopen(req: urllib.request.Request, timeout: float):
    """Open ``req`` via the no-redirect/no-proxy opener, or patched ``urllib.request.urlopen``."""
    if _urlopen_is_stdlib():
        return _NO_REDIRECT_OPENER.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


def _response_host(resp: Any) -> str:
    """Return lowercase netloc of ``resp``, ``""`` if unavailable, or ``"?"`` if unparseable."""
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
    """Perform a bounded, no-redirect, no-proxy GET returning ``(status, dict | None)``."""
    if offline_mode():
        return 0, None
    timeout = _clamp_timeout(timeout)
    deadline = now() + timeout
    try:
        want_host = urllib.parse.urlsplit(url).netloc.lower()
    except ValueError:
        return 0, None
    req = urllib.request.Request(url, method="GET")
    req.xh_deadline = deadline
    req.xh_now = now
    try:
        with _urlopen(req, timeout) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            got_host = _response_host(resp)
            if got_host and got_host != want_host:
                _note("device_list: response host mismatch, body dropped")
                return status, None
            raw = _read_capped(resp, deadline, now)
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        try:
            if status == 401 or 300 <= status < 400:
                return status, None
            try:
                raw = _read_capped(exc, deadline, now) if exc.fp is not None else ""
            except Exception:
                raw = ""
            if not raw:
                return status, None
        finally:
            try:
                exc.close()
            except Exception:
                pass
    except HTTPException:
        return 0, None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return 0, None
    if 300 <= status < 400 or raw is None:
        return status, None
    try:
        body = json.loads(raw) if raw else None
    except (ValueError, RecursionError):
        return status, None
    if not isinstance(body, dict):
        return status, None
    return status, _unstok(body, _stok_of(url), 0)


def fetch_topo(host: str, timeout: float = DEFAULT_TIMEOUT) -> dict | None:
    """GET ``topo_graph`` from ``host``; return parsed dict if ``code == 0``, else ``None``."""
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
    """GET authenticated ``misystem/devicelist`` from ``host``; return dict if ``code == 0``."""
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
    code = _int(body.get("code"), -1)
    if code == 401:
        _note("cap_devicelist=401")
        return None
    if code != 0:
        return None
    return body


def _production_host() -> str:
    """Read ``production.host`` from hubconf, falling back to ``DEFAULT_HOST`` if hubconf is absent."""
    try:
        from hubconf import production_host

        return _str(production_host())
    except Exception:
        return DEFAULT_HOST


def config_host() -> tuple[str, str]:
    """Return ``(safe_host, error_reason)`` for ``production.host`` in hub.yaml."""
    raw = _production_host()
    host = _safe_host(raw)
    if host:
        return host, ""
    return "", (
        "production.host in hub.yaml is not a bare hostname, IP literal or "
        "host:port: " + ascii(raw[:80]) + ("..." if len(raw) > 80 else "")
    )


def _load_inventory(path: Path | None) -> dict | None:
    """Load and cache ``inventory.json`` up to ``MAX_INVENTORY_BYTES``, or return ``None``."""
    if path is None:
        src = DEFAULT_INVENTORY
    else:
        try:
            src = path if isinstance(path, Path) else Path(path)
        except (TypeError, ValueError):
            return None
    return _load_cached_dict(src, MAX_INVENTORY_BYTES, "inv")


def _discover_miio() -> list[dict]:
    """Run bounded ``miio_discover.discover`` and normalize output to ``list[dict]``."""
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
    """Return the first valid stok from ``cli_stok``, ``XQ_STOK``, or ``STOK_FILE``."""
    for candidate in (cli_stok, os.environ.get("XQ_STOK")):
        value = _clean_stok(candidate)
        if value:
            return value
    raw = safeio.read_bytes_capped(
        STOK_FILE, MAX_STOK_FILE_BYTES, follow_symlinks=True, nonblock=True
    )
    if not raw:
        return ""
    first = raw.split(b"\n", 1)[0].split(b"\r", 1)[0].decode("utf-8", errors="replace")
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
    """Fetch LAN sources (unless offline), merge, persist to ``STORE_PATH``, and return payload."""
    offline = offline_mode(offline)
    timeout = _clamp_timeout(timeout)
    topo = None
    cap_list = None
    miio = miio_devices
    if not offline:
        host = _str(host) or _production_host()
        stok = _str(stok) or resolve_stok()
        need_scan = miio is None and scan
        if _urlopen_is_stdlib() and (stok or need_scan):
            cap_box: list = [None]
            miio_box: list = [miio]
            workers: list[threading.Thread] = []
            if stok:
                t_cap = threading.Thread(
                    target=lambda: cap_box.__setitem__(0, fetch_cap_devicelist(host, stok, timeout)),
                    daemon=True,
                )
                workers.append(t_cap)
                t_cap.start()
            if need_scan:
                t_scan = threading.Thread(
                    target=lambda: miio_box.__setitem__(0, _discover_miio()),
                    daemon=True,
                )
                workers.append(t_scan)
                t_scan.start()
            topo = fetch_topo(host, timeout)
            for wt in workers:
                wt.join(timeout=max(timeout, MIIO_SCAN_TIMEOUT) + 1.0)
            cap_list = cap_box[0]
            if need_scan:
                miio = miio_box[0]
        else:
            topo = fetch_topo(host, timeout)
            cap_list = fetch_cap_devicelist(host, stok, timeout) if stok else None
            if need_scan:
                miio = _discover_miio()
    inventory = _load_inventory(inventory_path)
    payload = build(topo=topo, cap_list=cap_list, inventory=inventory, miio=miio,
                    cap_host=host)
    if offline:
        payload["offline"] = True
    try:
        save(payload, skip_unchanged=True)
    except (OSError, ValueError, TypeError, RecursionError):
        pass
    return payload


def as_luci_devicelist(devices) -> dict:
    """Format up to ``MAX_SOURCE_ROWS`` device rows as a LuCI ``misystem/devicelist`` response."""
    if not isinstance(devices, (list, tuple)):
        return {"code": 0, "list": []}
    rows: list[dict] = []
    for item in devices:
        if not isinstance(item, dict):
            continue
        if len(rows) >= MAX_SOURCE_ROWS:
            break
        ip = _str(item.get("ip") or item.get("onip"))
        raw_name = item.get("name")
        raw_host = item.get("hostname")
        raw_did = item.get("did")
        name = _str(raw_name or raw_host or raw_did)
        hostname = _str(raw_host or raw_name)
        online = _online_flag(item.get("online"))
        isap = _int(item.get("isap"), 0)
        rows.append(
            {
                "mac": _str(item.get("mac")).lower(),
                "onip": ip,
                "name": name,
                "hostname": hostname,
                "online": online,
                "isap": isap,
                "parent": _str(item.get("parent")),
                "type": _int(item.get("type"), 0),
                "ip": [{"ip": ip, "online": online, "downspeed": 0, "upspeed": 0}] if ip else [],
                "did": _str(raw_did),
                "model": _str(item.get("model") or item.get("hardware")),
            }
        )
    if len(rows) > 1:
        rows.sort(key=lambda r: (0 if r["isap"] else 1, _ip_sort_key(r["onip"]), r["name"]))
    return {"code": 0, "list": rows}


def _build_parser():
    import argparse

    class _Parser(argparse.ArgumentParser):
        """Usage errors exit 2 and point at --help instead of querying a host."""

        def error(self, message):
            self._print_message(self.format_usage(), sys.stderr)
            _note(f"{self.prog}: error: {message}")
            _note(f"try: {self.prog} --help")
            raise SystemExit(2)

        def _print_message(self, message, file=None):
            if not message:
                return
            if file is sys.stdout:
                jsonout.write(message)
                return
            jsonout.note_text(message)

    return _Parser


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
    """Validate ``--host`` as a bare hostname, IP literal, or ``host:port``."""
    import argparse
    host = _safe_host(raw)
    if host:
        return host
    shown = _str(raw)
    if not shown:
        raise argparse.ArgumentTypeError("must not be empty")
    raise argparse.ArgumentTypeError(
        "must be a bare hostname, IP literal or host:port, got "
        + ascii(shown[:80])
        + ("..." if len(shown) > 80 else "")
    )


def _stok_arg(raw: str) -> str:
    import argparse
    stok = _clean_stok(raw)
    if stok:
        return stok
    raise argparse.ArgumentTypeError(
        "must be 1-128 alphanumeric characters (it becomes a URL path "
        "segment); " + _secret_shape(raw)
    )


def _secret_shape(raw: Any) -> str:
    """Describe why a credential failed validation without echoing its value."""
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
    import argparse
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
    import argparse
    ap = _build_parser()(
        prog="xh devices",
        description="局域网 LAN 设备清单: topo + inventory.json (+ optional CAP devicelist / miio).",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    ap.add_argument("--scan", action="store_true",
                    help="also run a miio broadcast discovery (LAN traffic)")
    ap.add_argument("--offline", action="store_true",
                    help="inventory.json only; never open a socket "
                         "(XH_OFFLINE=1 / XH_DEVICE_LIST_OFFLINE=1 do the same)")
    ap.add_argument("--timeout", type=_timeout_arg, default=None, metavar="SECONDS",
                    help=f"HTTP timeout in seconds, up to {MAX_TIMEOUT:g} "
                         f"(default {DEFAULT_TIMEOUT})")
    ap.add_argument("--stok", type=_stok_arg, default=None,
                    help="CAP LuCI session token (default: XQ_STOK, else identity/incoming/xq_stok)")
    ap.add_argument("--host", type=_host_arg, default=None,
                    help="gateway to query: hostname, IP or host:port "
                         "(default: production.host from hub.yaml)")
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "help":
        ap.print_help()
        return 0
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return jsonout.exit_status(exc)
    offline = offline_mode(args.offline)
    if offline:
        _note("offline: inventory only, no request to the gateway")
    host = args.host
    if host is None and not offline:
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
    slim: list[dict] = []
    for row in devices:
        ip = _str(row.get("ip")) or "-"
        name = _str(row.get("name")) or "-"
        source = _str(row.get("source")) or "-"
        _note(f"{ip}  {name}  {source}")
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
    return jsonout.emit(out, indent=2)


def cli(argv: list[str] | None = None) -> int:
    """Run ``_cli`` and flush stdout safely before exit."""
    try:
        try:
            return _cli(argv)
        except SystemExit as exc:
            return jsonout.exit_status(exc)
    finally:
        jsonout.settle()


if __name__ == "__main__":
    raise SystemExit(cli())
