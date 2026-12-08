"""Offline BLE / BLE Mesh key bundle & bt_service_rpc.db reader.

Stores and merges cloud-free local keys under ``<data_dir>/local/offline-keys.json``
(0600, symlink-refusing atomic writes, bounded O_NOFOLLOW reads) alongside
read-only snapshots from Xiaomi's ``bt_service_rpc.db`` so BLE MiBeacon
decryption, BLE Mesh 2.0 GATT Proxy control, and device discovery run without
cloud connectivity.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import stat
import sys
import threading
import time
from pathlib import Path

_FILE_ROOT = Path(__file__).resolve().parents[2]
_LIB = Path(__file__).resolve().parents[1]
for _p in (_FILE_ROOT, _LIB):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import safeio  # noqa: E402

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_HEX12_RE = re.compile(r"^[0-9a-fA-F]{12}$")
_HEX8_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{1,8}$")
_HEX24_32_RE = re.compile(r"^(?:[0-9a-fA-F]{24}|[0-9a-fA-F]{32})$")
_HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_MAC_SEP_RE = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")
_YAML_KV_RE = re.compile(r"^\s*-?\s*([A-Za-z_][A-Za-z0-9_ ]{0,24})\s*:\s*(.+?)\s*$")
_INT_RE = re.compile(r"^(?:0x[0-9a-fA-F]{1,8}|[0-9]{1,10})$")

_MAX_BUNDLE_BYTES = 2 * 1024 * 1024
_MAX_BLE_DEVS = 512
_MAX_BLE_PRODS = 256
_MAX_MESH_DEVS = 512
_MAX_MESH_RULES = 256
_MAX_CATALOG = 1024

_LOCK = threading.Lock()
_WRITE_LOCK = threading.RLock()
_FLOCK_TLS = threading.local()
_GROUP_COND = threading.Condition()
_ACTIVE_WRITERS: set[str] = set()
_PENDING_DELTAS: dict[str, list[tuple[int, dict]]] = {}
_NEXT_DELTA_GEN: int = 0
_DONE_DELTA_GEN: dict[str, int] = {}
_DELTA_CHANGED: dict[int, bool] = {}
_LAST_SWEEP_AT: float = -999.0
_BUNDLE_CACHE: tuple[str, tuple[int, int, int] | None, dict] | None = None
_DB_CACHE: tuple[str, tuple[tuple[int, int, int] | None, tuple[int, int, int] | None], dict] | None = None


@contextlib.contextmanager
def _flock_bundle(bpath: Path):
    """Cross-process advisory lock protecting read-modify-write on ``offline-keys.json``."""
    lock_path = bpath.parent / f".{bpath.name}.lock"
    lock_key = str(lock_path)
    held: set[str] | None = getattr(_FLOCK_TLS, "held", None)
    if held is None:
        held = set()
        _FLOCK_TLS.held = held
    if lock_key in held:
        yield
        return
    fd = -1
    try:
        bpath.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(lock_path, flags, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
    except OSError:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
            fd = -1
    held.add(lock_key)
    try:
        yield
    finally:
        held.discard(lock_key)
        if fd >= 0:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(fd)


def _repo_root() -> Path:
    raw = (os.environ.get("XIAOMIHUB_ROOT") or "").strip()
    return Path(raw) if raw else _FILE_ROOT


def data_dir() -> Path:
    raw = (os.environ.get("XH_DATA_DIR") or "").strip()
    if raw:
        return Path(raw)
    return _repo_root() / "data"


def bundle_path(override: Path | str | None = None) -> Path:
    if override is not None:
        return Path(override)
    return data_dir() / "local" / "offline-keys.json"


def bt_rpc_db_path(override: Path | str | None = None) -> Path | None:
    if override is not None:
        raw = str(override).strip()
        return Path(raw) if raw else None
    env_db = os.environ.get("XH_BT_RPC_DB_PATH")
    if env_db is not None:
        raw = env_db.strip()
        return Path(raw) if raw else None
    return data_dir() / "share" / "custom" / "bt_service" / "bt_service_rpc.db"


def _stat_sig(path: Path | None) -> tuple[int, int, int] | None:
    if path is None:
        return None
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return (-1, st.st_mode, 0)
    return (st.st_ino, st.st_mtime_ns, st.st_size)


def _db_stat_sig(path: Path | None) -> tuple[tuple[int, int, int] | None, tuple[int, int, int] | None] | None:
    sig = _stat_sig(path)
    if sig is None or sig[0] == -1:
        return None if sig is None else (sig, None)
    return (sig, _stat_sig(Path(f"{path}-wal")))


def bundle_stat_sig(path: Path | None = None) -> tuple[int, int, int] | None:
    """Return regular-file lstat signature for ``offline-keys.json``."""
    return _stat_sig(bundle_path(path))


def _clean_text(val: object, max_len: int = 128) -> str:
    if not isinstance(val, str):
        return ""
    return _CTRL_RE.sub("", val).strip()[:max_len]


def _normalize_mac(raw: object) -> str:
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    if _MAC_SEP_RE.fullmatch(s):
        return s.replace("-", ":").upper()
    if _HEX12_RE.fullmatch(s):
        up = s.upper()
        return ":".join(up[i : i + 2] for i in range(0, 12, 2))
    return ""


def _parse_int(val: object, *, default: int | None = None) -> int | None:
    if isinstance(val, bool):
        return default
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        if not _INT_RE.fullmatch(s):
            return default
        return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
    return default


def _normalize_iv_index(raw: object) -> str:
    if isinstance(raw, int) and not isinstance(raw, bool):
        if 0 <= raw <= 0xFFFFFFFF:
            return f"{raw:08x}"
        raise ValueError("invalid iv_index: uint32 out of range")
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return "00000000"
        if _HEX8_RE.fullmatch(s):
            val = int(s, 16)
            return f"{val:08x}"
    raise ValueError("invalid iv_index: expected 1-8 hex digits")


def _normalize_uni(raw: object, default: int = 1) -> int:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return default
    val = _parse_int(raw)
    if val is None or not (1 <= val <= 0x7FFF):
        raise ValueError("invalid uni_address: expected integer in 1..32767")
    return val


def _empty_bundle() -> dict:
    return {
        "mesh_ctl": {},
        "ble_devices": [],
        "ble_prods": [],
        "mesh_devices": [],
        "mesh_rules": [],
        "catalog": {},
    }


def _sanitize_ctl_info(raw: object) -> dict:
    if not isinstance(raw, dict):
        return {}
    pnet = raw.get("primary_netkey")
    capp = raw.get("ctl_appkey")
    if not isinstance(pnet, dict) or not isinstance(capp, dict):
        return {}
    nk = _clean_text(pnet.get("key"), 64).lower()
    ak = _clean_text(capp.get("key"), 64).lower()
    if not _HEX32_RE.fullmatch(nk) or not _HEX32_RE.fullmatch(ak):
        return {}
    try:
        iv = _normalize_iv_index(raw.get("iv_index", "00000000"))
    except ValueError:
        iv = "00000000"
    uni = _parse_int(raw.get("uni_address"), default=1)
    if uni is None or not (1 <= uni <= 0x7FFF):
        uni = 1
    grp = _parse_int(raw.get("ctl_group_address"), default=0)
    if grp is None or not (0 <= grp <= 0xFFFF):
        grp = 0
    return {
        "primary_netkey": {"id": _clean_text(str(pnet.get("id", "0")), 16) or "0", "key": nk},
        "ctl_appkey": {
            "id": _clean_text(str(capp.get("id", "0")), 16) or "0",
            "key": ak,
            "bind_id": _clean_text(str(capp.get("bind_id", pnet.get("id", "0"))), 16) or "0",
        },
        "iv_index": iv,
        "uni_address": uni,
        "ctl_group_address": grp,
    }


def _sanitize_ble_dev(raw: object) -> dict | None:
    if not isinstance(raw, dict):
        return None
    mac = _normalize_mac(raw.get("mac"))
    bkey = ""
    for k in ("beaconkey", "bindkey", "bind_key", "ble_key"):
        cand = _clean_text(raw.get(k), 64).lower()
        if _HEX24_32_RE.fullmatch(cand):
            bkey = cand
            break
    if not mac or not bkey:
        return None
    did = _clean_text(raw.get("did"), 64) or f"blt.off.{mac.replace(':', '').lower()}"
    pdid = _parse_int(raw.get("pdid"), default=0)
    if pdid is None or pdid < 0:
        pdid = 0
    spec = _parse_int(raw.get("spec_supported"), default=1)
    if spec is None or spec < 0:
        spec = 1
    return {
        "mac": mac,
        "did": did,
        "pdid": pdid,
        "beaconkey": bkey,
        "spec_supported": spec,
        "name": _clean_text(raw.get("name") or raw.get("dev_name"), 128),
        "room": _clean_text(raw.get("room") or raw.get("roomName") or raw.get("room_name"), 64),
        "model": _clean_text(raw.get("model"), 128),
    }


def _sanitize_ble_prod(raw: object) -> dict | None:
    if not isinstance(raw, dict):
        return None
    pdid = _parse_int(raw.get("pdid"), default=-1)
    if pdid is None or pdid <= 0:
        return None
    thr = _parse_int(raw.get("thr"), default=0)
    rules_out: list[dict] = []
    up_rule = raw.get("upRule")
    if isinstance(up_rule, list):
        for r in up_rule[:32]:
            if not isinstance(r, dict):
                continue
            eid = _parse_int(r.get("eid"), default=-1)
            intvl = _parse_int(r.get("intvl"), default=0)
            delta = _parse_int(r.get("delta"), default=0)
            if eid is not None and eid >= 0:
                rules_out.append({"eid": eid, "intvl": max(0, intvl or 0), "delta": delta or 0})
    return {"pdid": pdid, "thr": thr or 0, "upRule": rules_out}


def _sanitize_mesh_dev(raw: object) -> dict | None:
    if not isinstance(raw, dict):
        return None
    did = _clean_text(raw.get("did"), 64)
    pri = _parse_int(raw.get("pri_address") or raw.get("unicast") or raw.get("uni_address"), default=0)
    pdid = _parse_int(raw.get("pdid"), default=0)
    if not did or pri is None or not (1 <= pri <= 0x7FFF) or pdid is None or pdid <= 0:
        return None
    mac = _normalize_mac(raw.get("mac"))
    ele_num = _parse_int(raw.get("ele_num"), default=1)
    mesh_type = _parse_int(raw.get("mesh_type"), default=0)
    return {
        "did": did,
        "mac": mac,
        "pdid": pdid,
        "pri_address": pri,
        "ele_num": max(1, ele_num or 1),
        "mesh_type": max(0, mesh_type or 0),
        "name": _clean_text(raw.get("name") or raw.get("dev_name"), 128),
        "room": _clean_text(raw.get("room") or raw.get("roomName") or raw.get("room_name"), 64),
        "model": _clean_text(raw.get("model"), 128),
    }


def _sanitize_mesh_rule(raw: object) -> dict | None:
    if not isinstance(raw, dict):
        return None
    pdid = _parse_int(raw.get("pdid"), default=-1)
    if pdid is None or pdid <= 0:
        return None
    keys = raw.get("key")
    vals = raw.get("value")
    if not isinstance(keys, list) or not isinstance(vals, list):
        return None
    total = _parse_int(raw.get("total"), default=len(vals))
    return {
        "pdid": pdid,
        "total": max(0, total or 0),
        "key": keys[:64],
        "value": vals[:64],
    }


def _sanitize_catalog_entry(did: str, raw: object) -> dict | None:
    clean_did = _clean_text(did, 64)
    if not clean_did or not isinstance(raw, dict):
        return None
    pdid = _parse_int(raw.get("pdid"), default=0)
    return {
        "did": clean_did,
        "name": _clean_text(raw.get("name") or raw.get("dev_name"), 128),
        "room": _clean_text(raw.get("room") or raw.get("roomName") or raw.get("room_name"), 64),
        "model": _clean_text(raw.get("model"), 128),
        "pdid": max(0, pdid or 0),
        "mac": _normalize_mac(raw.get("mac")),
    }


def _normalize_bundle(raw: object) -> dict:
    out = _empty_bundle()
    if not isinstance(raw, dict):
        return out
    out["mesh_ctl"] = _sanitize_ctl_info(raw.get("mesh_ctl"))
    seen_mac: dict[str, dict] = {}
    for item in (raw.get("ble_devices") or []):
        d = _sanitize_ble_dev(item)
        if d is not None:
            seen_mac[d["mac"]] = d
    out["ble_devices"] = list(seen_mac.values())[:_MAX_BLE_DEVS]

    seen_prod: dict[int, dict] = {}
    for item in (raw.get("ble_prods") or []):
        p = _sanitize_ble_prod(item)
        if p is not None:
            seen_prod[p["pdid"]] = p
    out["ble_prods"] = list(seen_prod.values())[:_MAX_BLE_PRODS]

    seen_mesh: dict[str, dict] = {}
    for item in (raw.get("mesh_devices") or []):
        m = _sanitize_mesh_dev(item)
        if m is not None:
            seen_mesh[m["did"]] = m
    out["mesh_devices"] = list(seen_mesh.values())[:_MAX_MESH_DEVS]

    seen_rules: dict[int, dict] = {}
    for item in (raw.get("mesh_rules") or []):
        r = _sanitize_mesh_rule(item)
        if r is not None:
            seen_rules[r["pdid"]] = r
    out["mesh_rules"] = list(seen_rules.values())[:_MAX_MESH_RULES]

    cat_in = raw.get("catalog")
    if isinstance(cat_in, dict):
        for did, entry in cat_in.items():
            if len(out["catalog"]) >= _MAX_CATALOG:
                break
            if isinstance(did, str):
                clean = _sanitize_catalog_entry(did, entry)
                if clean is not None:
                    out["catalog"][clean["did"]] = clean
    return out


def _load_offline_bundle_ref(path: Path | None = None) -> dict:
    """Internal stat-cached bundle loader (do not mutate returned containers)."""
    global _BUNDLE_CACHE
    bpath = bundle_path(path)
    sig = _stat_sig(bpath)
    if sig is None or sig[0] == -1:
        return _empty_bundle()
    key = str(bpath)
    with _LOCK:
        cached = _BUNDLE_CACHE
        if cached is not None and cached[0] == key and cached[1] == sig:
            return cached[2]
    raw = safeio.read_json_capped(bpath, max_bytes=_MAX_BUNDLE_BYTES, expect_dict=True)
    norm = _normalize_bundle(raw)
    if _stat_sig(bpath) == sig:
        with _LOCK:
            _BUNDLE_CACHE = (key, sig, norm)
    return norm


def load_offline_bundle(path: Path | None = None) -> dict:
    """Load and validate ``offline-keys.json`` (stat-cached, bounded O_NOFOLLOW)."""
    return _copy_bundle(_load_offline_bundle_ref(path))


def _copy_bundle(b: dict) -> dict:
    return {
        "mesh_ctl": dict(b["mesh_ctl"]),
        "ble_devices": [dict(x) for x in b["ble_devices"]],
        "ble_prods": [dict(x) for x in b["ble_prods"]],
        "mesh_devices": [dict(x) for x in b["mesh_devices"]],
        "mesh_rules": [dict(x) for x in b["mesh_rules"]],
        "catalog": {k: dict(v) for k, v in b["catalog"].items()},
    }


def _sweep_stale_tmp(parent: Path, max_age: float = 3600.0) -> None:
    global _LAST_SWEEP_AT
    now = time.monotonic()
    if (now - _LAST_SWEEP_AT) < 300.0:
        return
    _LAST_SWEEP_AT = now
    safeio.sweep_stale_tmp(parent, ".offline-keys.", suffix=".tmp", max_age_s=max_age)


def save_offline_bundle(bundle: dict, *, path: Path | None = None, sync: bool = True) -> dict:
    """Persist ``offline-keys.json`` atomically with 0600 mode."""
    global _BUNDLE_CACHE
    bpath = bundle_path(path)
    clean = _normalize_bundle(bundle)
    with _WRITE_LOCK, _flock_bundle(bpath):
        safeio.atomic_write_json(bpath, clean, mode=0o600, sync=sync, refuse_symlink=True)
        _sweep_stale_tmp(bpath.parent)
        sig = _stat_sig(bpath)
        with _LOCK:
            _BUNDLE_CACHE = (str(bpath), sig, _copy_bundle(clean)) if sig is not None and sig[0] != -1 else None
    return clean


def clear_offline_bundle(*, path: Path | None = None) -> None:
    """Remove ``offline-keys.json`` if present (refuses symlink) and clear cache."""
    global _BUNDLE_CACHE
    bpath = bundle_path(path)
    with _WRITE_LOCK, _flock_bundle(bpath):
        try:
            if bpath.is_symlink():
                raise OSError("refusing to unlink symlink offline-keys.json")
            bpath.unlink(missing_ok=True)
        finally:
            with _LOCK:
                _BUNDLE_CACHE = None


_INLINE_KV_RE = re.compile(
    r"(?:mac(?:_address)?|bind_?key|ble[_ ]?key|beaconkey|did|name)\s*:\s*['\"]?([^\s,'\"]{4,64})['\"]?",
    re.I,
)


def _parse_text_key_blocks(text: str) -> list[dict]:
    """Parse ESPHome YAML (`mac_address` + `bindkey`) or token-extractor text blocks."""
    blocks: list[dict] = []
    cur: dict[str, object] = {}

    def _flush() -> None:
        if cur.get("mac") and cur.get("beaconkey"):
            blocks.append(dict(cur))
        cur.clear()

    for line in text.splitlines():
        m = _YAML_KV_RE.fullmatch(line)
        if not m:
            if not line.strip():
                _flush()
            continue
        k = m.group(1).strip().lower().replace(" ", "_")
        v = m.group(2).strip().strip("\"'")
        if k in ("mac", "mac_address"):
            if cur.get("mac"):
                _flush()
            norm = _normalize_mac(v)
            if norm:
                cur["mac"] = norm
        elif k in ("bindkey", "bind_key", "ble_key", "beaconkey"):
            if _HEX24_32_RE.fullmatch(v):
                cur["beaconkey"] = v.lower()
        elif k == "did":
            cur["did"] = v
        elif k == "name":
            cur["name"] = v
        elif k == "model":
            cur["model"] = v
        elif k == "room":
            cur["room"] = v
        elif k == "pdid":
            p = _parse_int(v, default=0)
            if p and p > 0:
                cur["pdid"] = p
    _flush()
    if blocks:
        return blocks

    # Fallback when newlines were collapsed (e.g., pasted into a single-line text input)
    flat_cur: dict[str, object] = {}
    for m in _INLINE_KV_RE.finditer(text):
        key = m.group(0).split(":", 1)[0].strip().lower().replace(" ", "_")
        val = m.group(1).strip().strip("\"'")
        if key in ("mac", "mac_address"):
            if flat_cur.get("mac") and flat_cur.get("beaconkey"):
                blocks.append(dict(flat_cur))
                flat_cur.clear()
            norm = _normalize_mac(val)
            if norm:
                flat_cur["mac"] = norm
        elif key in ("bindkey", "bind_key", "ble_key", "beaconkey"):
            if _HEX24_32_RE.fullmatch(val):
                flat_cur["beaconkey"] = val.lower()
                if flat_cur.get("mac"):
                    blocks.append(dict(flat_cur))
                    flat_cur.clear()
        elif key in ("did", "name"):
            flat_cur[key] = val
    if flat_cur.get("mac") and flat_cur.get("beaconkey"):
        blocks.append(dict(flat_cur))
    return blocks


def _merge_device_record(
    target: dict,
    item: dict,
    *,
    ble_by_mac: dict[str, dict] | None = None,
    mesh_by_did: dict[str, dict] | None = None,
) -> None:
    bdev = _sanitize_ble_dev(item)
    if bdev is not None:
        by_mac = ble_by_mac if ble_by_mac is not None else {x["mac"]: x for x in target["ble_devices"]}
        prev = by_mac.get(bdev["mac"])
        if prev is not None:
            for field in ("did", "name", "room", "model"):
                if not bdev[field] and prev.get(field):
                    bdev[field] = prev[field]
            if bdev["pdid"] <= 0 and prev.get("pdid", 0) > 0:
                bdev["pdid"] = prev["pdid"]
        by_mac[bdev["mac"]] = bdev
        if ble_by_mac is None:
            target["ble_devices"] = list(by_mac.values())[:_MAX_BLE_DEVS]

    mdev = _sanitize_mesh_dev(item)
    if mdev is not None:
        by_did = mesh_by_did if mesh_by_did is not None else {x["did"]: x for x in target["mesh_devices"]}
        prev_m = by_did.get(mdev["did"])
        if prev_m is not None:
            for field in ("mac", "name", "room", "model"):
                if not mdev[field] and prev_m.get(field):
                    mdev[field] = prev_m[field]
            if mdev["pdid"] <= 0 and prev_m.get("pdid", 0) > 0:
                mdev["pdid"] = prev_m["pdid"]
        by_did[mdev["did"]] = mdev
        if mesh_by_did is None:
            target["mesh_devices"] = list(by_did.values())[:_MAX_MESH_DEVS]

    did = _clean_text(item.get("did"), 64)
    if not did and bdev is not None:
        did = bdev["did"]
    if did:
        cat_entry = _sanitize_catalog_entry(did, item)
        if cat_entry is not None and any(cat_entry.get(k) for k in ("name", "room", "model", "mac")):
            prev_cat = target["catalog"].get(did, {})
            for k in ("name", "room", "model", "mac"):
                if not cat_entry[k] and prev_cat.get(k):
                    cat_entry[k] = prev_cat[k]
            if cat_entry["pdid"] <= 0 and prev_cat.get("pdid", 0) > 0:
                cat_entry["pdid"] = prev_cat["pdid"]
            target["catalog"][did] = cat_entry


def import_key_payload(
    payload: dict | list,
    *,
    path: Path | None = None,
    merge: bool = True,
) -> dict:
    """Import offline keys from UI fields, Xiaomi token-extractor JSON, native bundle, or ESPHome YAML."""
    bpath = bundle_path(path)
    with _WRITE_LOCK, _flock_bundle(bpath):
        return _import_key_payload_locked(payload, path=path, merge=merge)


def _import_key_payload_locked(
    payload: dict | list,
    *,
    path: Path | None = None,
    merge: bool = True,
) -> dict:
    base = load_offline_bundle(path) if merge else _empty_bundle()
    changed = False

    if isinstance(payload, list):
        ble_by_mac = {x["mac"]: x for x in base["ble_devices"]}
        mesh_by_did = {x["did"]: x for x in base["mesh_devices"]}
        for entry in payload:
            if isinstance(entry, dict):
                _merge_device_record(base, entry, ble_by_mac=ble_by_mac, mesh_by_did=mesh_by_did)
                changed = True
        if changed:
            base["ble_devices"] = list(ble_by_mac.values())[:_MAX_BLE_DEVS]
            base["mesh_devices"] = list(mesh_by_did.values())[:_MAX_MESH_DEVS]
    elif isinstance(payload, dict):
        # 1) Direct Mesh net_key / app_key fields from identity form
        net_key = _clean_text(payload.get("net_key"), 64).lower()
        app_key = _clean_text(payload.get("app_key"), 64).lower()
        if net_key or app_key:
            if not _HEX32_RE.fullmatch(net_key) or not _HEX32_RE.fullmatch(app_key):
                raise ValueError("net_key 和 app_key 必须同为 32 位十六进制密钥")
            iv_hex = _normalize_iv_index(payload.get("iv_index", "00000000"))
            uni = _normalize_uni(payload.get("uni_address"), default=1)
            base["mesh_ctl"] = {
                "primary_netkey": {"id": "0", "key": net_key},
                "ctl_appkey": {"id": "0", "key": app_key, "bind_id": "0"},
                "iv_index": iv_hex,
                "uni_address": uni,
                "ctl_group_address": 0,
            }
            changed = True

        # 2) Inline import_json field (JSON or ESPHome YAML / text extractor output)
        raw_text = payload.get("import_json")
        if isinstance(raw_text, str) and raw_text.strip():
            s = raw_text.strip()
            if s.startswith(("{", "[")):
                try:
                    parsed = json.loads(s)
                except ValueError as exc:
                    raise ValueError(f"import_json JSON 解析失败: {exc}") from exc
                merged = import_key_payload(parsed, path=path, merge=True) if changed else None
                if merged is not None:
                    base = merged
                else:
                    return _import_parsed_doc(base, parsed, path=path)
            else:
                blocks = _parse_text_key_blocks(s)
                if not blocks:
                    raise ValueError("未能识别 import_json 中的有效 JSON 或 ESPHome (mac_address + bindkey) 密钥块")
                for blk in blocks:
                    _merge_device_record(base, blk)
                    changed = True

        # 3) Structured bundle / extractor dict / _sync.ble_mesh_ctl_info
        return _import_parsed_doc(base, payload, path=path, already_changed=changed)
    else:
        raise ValueError("invalid key payload type")

    if changed:
        saved = save_offline_bundle(base, path=path)
        return _bundle_stats(saved)
    return _bundle_stats(base)


def _import_parsed_doc(
    base: dict,
    doc: object,
    *,
    path: Path | None = None,
    already_changed: bool = False,
) -> dict:
    changed = already_changed
    ble_by_mac = {x["mac"]: x for x in base["ble_devices"]}
    mesh_by_did = {x["did"]: x for x in base["mesh_devices"]}
    rec_changed = False
    if isinstance(doc, list):
        for entry in doc:
            if isinstance(entry, dict):
                _merge_device_record(base, entry, ble_by_mac=ble_by_mac, mesh_by_did=mesh_by_did)
                changed = True
                rec_changed = True
    elif isinstance(doc, dict):
        if "primary_netkey" in doc and "ctl_appkey" in doc:
            ctl = _sanitize_ctl_info(doc)
            if ctl:
                base["mesh_ctl"] = ctl
                changed = True
        if isinstance(doc.get("mesh_ctl"), dict):
            ctl = _sanitize_ctl_info(doc["mesh_ctl"])
            if ctl:
                base["mesh_ctl"] = ctl
                changed = True
        if isinstance(doc.get("devices"), list):
            for entry in doc["devices"]:
                if isinstance(entry, dict):
                    _merge_device_record(base, entry, ble_by_mac=ble_by_mac, mesh_by_did=mesh_by_did)
                    changed = True
                    rec_changed = True
        if isinstance(doc.get("result"), dict) and isinstance(doc["result"].get("list"), list):
            for entry in doc["result"]["list"]:
                if isinstance(entry, dict):
                    _merge_device_record(base, entry, ble_by_mac=ble_by_mac, mesh_by_did=mesh_by_did)
                    changed = True
                    rec_changed = True
        for item in (doc.get("ble_devices") or []):
            if isinstance(item, dict):
                _merge_device_record(base, item, ble_by_mac=ble_by_mac, mesh_by_did=mesh_by_did)
                changed = True
                rec_changed = True
        if isinstance(doc.get("ble_prods"), list):
            by_prod = {x["pdid"]: x for x in base["ble_prods"]}
            for item in doc["ble_prods"]:
                p = _sanitize_ble_prod(item)
                if p is not None:
                    by_prod[p["pdid"]] = p
                    changed = True
            base["ble_prods"] = list(by_prod.values())[:_MAX_BLE_PRODS]
        for item in (doc.get("mesh_devices") or []):
            if isinstance(item, dict):
                _merge_device_record(base, item, ble_by_mac=ble_by_mac, mesh_by_did=mesh_by_did)
                changed = True
                rec_changed = True
        if isinstance(doc.get("mesh_rules"), list):
            by_rule = {x["pdid"]: x for x in base["mesh_rules"]}
            for item in doc["mesh_rules"]:
                r = _sanitize_mesh_rule(item)
                if r is not None:
                    by_rule[r["pdid"]] = r
                    changed = True
            base["mesh_rules"] = list(by_rule.values())[:_MAX_MESH_RULES]
        if isinstance(doc.get("catalog"), dict):
            for did, item in doc["catalog"].items():
                if len(base["catalog"]) >= _MAX_CATALOG:
                    break
                if isinstance(did, str):
                    entry = _sanitize_catalog_entry(did, item)
                    if entry is not None:
                        base["catalog"][entry["did"]] = entry
                        changed = True
    if rec_changed:
        base["ble_devices"] = list(ble_by_mac.values())[:_MAX_BLE_DEVS]
        base["mesh_devices"] = list(mesh_by_did.values())[:_MAX_MESH_DEVS]
    if changed:
        saved = save_offline_bundle(base, path=path)
        return _bundle_stats(saved)
    return _bundle_stats(base)


def _bundle_stats(bundle: dict) -> dict:
    return {
        "has_mesh_keys": bool(_sanitize_ctl_info(bundle.get("mesh_ctl"))),
        "ble_key_count": len(bundle.get("ble_devices") or []),
        "mesh_dev_count": len(bundle.get("mesh_devices") or []),
        "mesh_rule_count": len(bundle.get("mesh_rules") or []),
        "catalog_count": len(bundle.get("catalog") or {}),
    }


def _empty_db_state() -> dict:
    return {
        "mesh_ctl": {},
        "ble_devices": [],
        "ble_prods": [],
        "mesh_devices": [],
        "mesh_rules": [],
        "db_present": False,
    }


def _load_bt_rpc_db_ref(db_path: Path | None = None) -> dict:
    """Internal stat-cached bt_service_rpc.db reader (do not mutate nested containers)."""
    global _DB_CACHE
    path = bt_rpc_db_path(db_path)
    sig = _db_stat_sig(path)
    if path is None or sig is None or sig[0] is None or sig[0][0] == -1:
        return _empty_db_state()
    key = str(path)
    with _LOCK:
        cached = _DB_CACHE
        if cached is not None and cached[0] == key and cached[1] == sig:
            return cached[2]
    try:
        import sqlite3
        import urllib.parse
    except ImportError:
        return _empty_db_state()

    uri = f"file:{urllib.parse.quote(str(path))}?mode=ro"
    out = _empty_db_state()
    out["db_present"] = True

    def _read_ack_docs(conn, table: str, limit: int = 512) -> list[dict]:
        docs: list[dict] = []
        try:
            cur = conn.execute(f"SELECT ack FROM {table} LIMIT ?", (limit,))
            for (raw,) in cur:
                if not isinstance(raw, (str, bytes)):
                    continue
                try:
                    doc = json.loads(raw)
                except (ValueError, UnicodeDecodeError):
                    continue
                if isinstance(doc, dict):
                    docs.append(doc)
        except sqlite3.Error:
            return docs
        return docs

    try:
        conn = sqlite3.connect(uri, uri=True, timeout=0.5)
        try:
            try:
                conn.execute("PRAGMA query_only = ON")
                conn.execute("PRAGMA temp_store = MEMORY")
                conn.execute("PRAGMA cache_size = -1024")
            except sqlite3.Error:
                pass
            # 1) mesh ctl_info (or netkey_get + appkey_get fallback)
            for doc in _read_ack_docs(conn, "_sync_ble_mesh_ctl_info", 8):
                ctl = _sanitize_ctl_info(doc.get("result"))
                if ctl:
                    out["mesh_ctl"] = ctl
                    break
            if not out["mesh_ctl"]:
                nk = None
                ak = None
                for doc in _read_ack_docs(conn, "_sync_ble_mesh_ctl_netkey_get", 4):
                    nlist = (doc.get("result") or {}).get("netkey_list") if isinstance(doc.get("result"), dict) else None
                    if isinstance(nlist, list) and nlist and isinstance(nlist[0], dict):
                        nk = nlist[0]
                        break
                for doc in _read_ack_docs(conn, "_sync_ble_mesh_ctl_appkey_get", 4):
                    alist = (doc.get("result") or {}).get("appkey_list") if isinstance(doc.get("result"), dict) else None
                    if isinstance(alist, list) and alist and isinstance(alist[0], dict):
                        ak = alist[0]
                        break
                if nk and ak:
                    out["mesh_ctl"] = _sanitize_ctl_info(
                        {"primary_netkey": nk, "ctl_appkey": ak, "iv_index": "00000000", "uni_address": 1}
                    )

            # 2) ble_query_dev_list (supports both direct row dict and {"result": {"authed_devs": [...]}})
            ble_devs: dict[str, dict] = {}
            for doc in _read_ack_docs(conn, "_sync_ble_query_dev_list", _MAX_BLE_DEVS):
                res = doc.get("result")
                if isinstance(res, dict) and isinstance(res.get("authed_devs"), list):
                    for entry in res["authed_devs"]:
                        d = _sanitize_ble_dev(entry)
                        if d is not None:
                            ble_devs[d["mac"]] = d
                else:
                    d = _sanitize_ble_dev(res if isinstance(res, dict) else doc)
                    if d is not None:
                        ble_devs[d["mac"]] = d
            out["ble_devices"] = list(ble_devs.values())[:_MAX_BLE_DEVS]

            # 3) ble_query_prod
            prods: dict[int, dict] = {}
            for doc in _read_ack_docs(conn, "_sync_ble_query_prod", _MAX_BLE_PRODS):
                p = _sanitize_ble_prod(doc.get("result"))
                if p is not None:
                    prods[p["pdid"]] = p
            out["ble_prods"] = list(prods.values())[:_MAX_BLE_PRODS]

            # 4) ble_mesh_query_dev
            mesh_devs: dict[str, dict] = {}
            for doc in _read_ack_docs(conn, "_sync_ble_mesh_query_dev", _MAX_MESH_DEVS):
                m = _sanitize_mesh_dev(doc.get("result"))
                if m is not None:
                    mesh_devs[m["did"]] = m
            out["mesh_devices"] = list(mesh_devs.values())[:_MAX_MESH_DEVS]

            # 5) ble_mesh_format_rules
            rules: dict[int, dict] = {}
            for doc in _read_ack_docs(conn, "_sync_ble_mesh_format_rules", _MAX_MESH_RULES):
                r = _sanitize_mesh_rule(doc.get("result"))
                if r is not None:
                    rules[r["pdid"]] = r
            out["mesh_rules"] = list(rules.values())[:_MAX_MESH_RULES]
        finally:
            conn.close()
    except sqlite3.Error:
        return _empty_db_state()

    if _db_stat_sig(path) == sig:
        with _LOCK:
            _DB_CACHE = (key, sig, out)
    return out


def load_bt_rpc_db_full(db_path: Path | None = None) -> dict:
    """Read all 5 BLE / Mesh cache tables from ``bt_service_rpc.db`` (read-only)."""
    return dict(_load_bt_rpc_db_ref(db_path))


def load_merged_offline_state(
    db_path: Path | None = None,
    bundle_path: Path | None = None,
) -> dict:
    """Merge ``bt_service_rpc.db`` + ``offline-keys.json`` (manual/QR bundle wins)."""
    db = _load_bt_rpc_db_ref(db_path)
    bnd = _load_offline_bundle_ref(bundle_path)

    mesh_ctl = {}
    mesh_src = ""
    if bnd["mesh_ctl"]:
        mesh_ctl = bnd["mesh_ctl"]
        mesh_src = "offline-keys"
    elif db["mesh_ctl"]:
        mesh_ctl = db["mesh_ctl"]
        mesh_src = "bt_service_rpc.db"

    ble_by_mac = {x["mac"]: x for x in db["ble_devices"]}
    for item in bnd["ble_devices"]:
        ble_by_mac[item["mac"]] = item

    prods_by_pdid = {x["pdid"]: x for x in db["ble_prods"]}
    for item in bnd["ble_prods"]:
        prods_by_pdid[item["pdid"]] = item

    mesh_by_did = {x["did"]: x for x in db["mesh_devices"]}
    for item in bnd["mesh_devices"]:
        mesh_by_did[item["did"]] = item

    rules_by_pdid = {x["pdid"]: x for x in db["mesh_rules"]}
    for item in bnd["mesh_rules"]:
        rules_by_pdid[item["pdid"]] = item

    return {
        "mesh_ctl": dict(mesh_ctl) if mesh_ctl else {},
        "mesh_keys_source": mesh_src,
        "ble_devices": list(ble_by_mac.values())[:_MAX_BLE_DEVS],
        "ble_prods": list(prods_by_pdid.values())[:_MAX_BLE_PRODS],
        "mesh_devices": list(mesh_by_did.values())[:_MAX_MESH_DEVS],
        "mesh_rules": list(rules_by_pdid.values())[:_MAX_MESH_RULES],
        "catalog": dict(bnd["catalog"]),
        "db_present": bool(db["db_present"]),
    }


def load_mesh_cache_only(
    db_path: Path | None = None,
    bundle_path: Path | None = None,
) -> dict:
    """Lightweight mesh-only merge from ``bt_service_rpc.db`` + ``offline-keys.json``."""
    db = _load_bt_rpc_db_ref(db_path)
    bnd = _load_offline_bundle_ref(bundle_path)
    mesh_ctl = bnd["mesh_ctl"] or db["mesh_ctl"]
    mesh_by_did = {x["did"]: x for x in db["mesh_devices"]}
    for item in bnd["mesh_devices"]:
        mesh_by_did[item["did"]] = item
    rules_by_pdid = {x["pdid"]: x for x in db["mesh_rules"]}
    for item in bnd["mesh_rules"]:
        rules_by_pdid[item["pdid"]] = item
    return {
        "mesh_ctl": dict(mesh_ctl) if mesh_ctl else {},
        "mesh_devices": list(mesh_by_did.values())[:_MAX_MESH_DEVS],
        "mesh_rules": list(rules_by_pdid.values())[:_MAX_MESH_RULES],
    }


def load_offline_catalog(path: Path | None = None) -> dict[str, dict[str, object]]:
    """Return non-secret catalog metadata from ``offline-keys.json``."""
    return {k: dict(v) for k, v in (_load_offline_bundle_ref(path).get("catalog") or {}).items()}


def _persist_allowed(explicit_path: Path | None) -> bool:
    if explicit_path is not None:
        return True
    if not ((os.environ.get("XH_DATA_DIR") or "").strip() or (os.environ.get("XIAOMIHUB_ROOT") or "").strip()):
        return False
    return (data_dir() / "local").is_dir()


def _merge_ble_dev_preserving(prev: dict | None, new_dev: dict) -> dict:
    if prev is None:
        return new_dev
    merged = dict(new_dev)
    for field in ("did", "name", "room", "model"):
        if not merged[field] and prev.get(field):
            merged[field] = prev[field]
    if merged["pdid"] <= 0 and prev.get("pdid", 0) > 0:
        merged["pdid"] = prev["pdid"]
    return merged


def _merge_mesh_dev_preserving(prev: dict | None, new_dev: dict) -> dict:
    if prev is None:
        return new_dev
    merged = dict(new_dev)
    for field in ("mac", "name", "room", "model"):
        if not merged[field] and prev.get(field):
            merged[field] = prev[field]
    if merged["pdid"] <= 0 and prev.get("pdid", 0) > 0:
        merged["pdid"] = prev["pdid"]
    return merged


def _apply_learned_delta_in_place(
    bundle: dict,
    delta: dict,
    *,
    by_mac: dict[str, dict],
    by_prod: dict[int, dict],
    by_did: dict[str, dict],
    by_rule: dict[int, dict],
) -> bool:
    changed = False
    mesh_ctl = delta.get("mesh_ctl")
    if mesh_ctl is not None:
        norm = _sanitize_ctl_info(mesh_ctl)
        if norm and bundle["mesh_ctl"] != norm:
            bundle["mesh_ctl"] = norm
            changed = True

    ble_devs = delta.get("ble_devs")
    if ble_devs:
        for raw in ble_devs:
            d = _sanitize_ble_dev(raw)
            if d is None:
                continue
            prev = by_mac.get(d["mac"])
            merged = _merge_ble_dev_preserving(prev, d)
            if prev != merged:
                by_mac[merged["mac"]] = merged
                changed = True

    ble_prods = delta.get("ble_prods")
    if ble_prods:
        for raw in ble_prods:
            p = _sanitize_ble_prod(raw)
            if p is not None and by_prod.get(p["pdid"]) != p:
                by_prod[p["pdid"]] = p
                changed = True

    mesh_devs = delta.get("mesh_devs")
    if mesh_devs:
        for raw in mesh_devs:
            m = _sanitize_mesh_dev(raw)
            if m is None:
                continue
            prev = by_did.get(m["did"])
            merged = _merge_mesh_dev_preserving(prev, m)
            if prev != merged:
                by_did[merged["did"]] = merged
                changed = True

    mesh_rules = delta.get("mesh_rules")
    if mesh_rules:
        items = [mesh_rules] if isinstance(mesh_rules, dict) else list(mesh_rules)
        for raw in items:
            r = _sanitize_mesh_rule(raw)
            if r is not None and by_rule.get(r["pdid"]) != r:
                by_rule[r["pdid"]] = r
                changed = True
    return changed


def persist_learned_batch(
    *,
    mesh_ctl: dict | None = None,
    ble_devs: list[dict] | None = None,
    ble_prods: list[dict] | None = None,
    mesh_devs: list[dict] | None = None,
    mesh_rules: list[dict] | dict | None = None,
    path: Path | None = None,
) -> bool:
    """Single-writer group-commit persist for learned BLE/Mesh keys (zero lost concurrent updates)."""
    global _NEXT_DELTA_GEN
    if not _persist_allowed(path):
        return False
    if not any((mesh_ctl, ble_devs, ble_prods, mesh_devs, mesh_rules)):
        return False
    bpath = bundle_path(path)
    key = str(bpath)
    delta = {
        "mesh_ctl": mesh_ctl,
        "ble_devs": ble_devs,
        "ble_prods": ble_prods,
        "mesh_devs": mesh_devs,
        "mesh_rules": mesh_rules,
    }
    with _GROUP_COND:
        _NEXT_DELTA_GEN += 1
        my_gen = _NEXT_DELTA_GEN
        _PENDING_DELTAS.setdefault(key, []).append((my_gen, delta))
        if key in _ACTIVE_WRITERS:
            while _DONE_DELTA_GEN.get(key, 0) < my_gen:
                _GROUP_COND.wait()
            return bool(_DELTA_CHANGED.pop(my_gen, False))
        _ACTIVE_WRITERS.add(key)

    try:
        while True:
            with _GROUP_COND:
                batch = _PENDING_DELTAS.get(key) or []
                if not batch:
                    break
                _PENDING_DELTAS[key] = []
            max_gen = batch[-1][0]
            with _WRITE_LOCK, _flock_bundle(bpath):
                bundle = _copy_bundle(_load_offline_bundle_ref(path))
                by_mac = {x["mac"]: x for x in bundle["ble_devices"]}
                by_prod = {x["pdid"]: x for x in bundle["ble_prods"]}
                by_did = {x["did"]: x for x in bundle["mesh_devices"]}
                by_rule = {x["pdid"]: x for x in bundle["mesh_rules"]}
                any_changed = False
                per_gen: list[tuple[int, bool]] = []
                for gen, d_item in batch:
                    c = _apply_learned_delta_in_place(
                        bundle,
                        d_item,
                        by_mac=by_mac,
                        by_prod=by_prod,
                        by_did=by_did,
                        by_rule=by_rule,
                    )
                    per_gen.append((gen, c))
                    any_changed = any_changed or c
                if any_changed:
                    bundle["ble_devices"] = list(by_mac.values())[:_MAX_BLE_DEVS]
                    bundle["ble_prods"] = list(by_prod.values())[:_MAX_BLE_PRODS]
                    bundle["mesh_devices"] = list(by_did.values())[:_MAX_MESH_DEVS]
                    bundle["mesh_rules"] = list(by_rule.values())[:_MAX_MESH_RULES]
                    save_offline_bundle(bundle, path=path, sync=False)
            with _GROUP_COND:
                for gen, c in per_gen:
                    _DELTA_CHANGED[gen] = c
                _DONE_DELTA_GEN[key] = max_gen
                _GROUP_COND.notify_all()
                if not _PENDING_DELTAS.get(key):
                    _ACTIVE_WRITERS.discard(key)
                    break
    except BaseException:
        with _GROUP_COND:
            _ACTIVE_WRITERS.discard(key)
            _DONE_DELTA_GEN[key] = max(_DONE_DELTA_GEN.get(key, 0), my_gen)
            _GROUP_COND.notify_all()
        raise
    with _GROUP_COND:
        return bool(_DELTA_CHANGED.pop(my_gen, False))


def persist_learned_mesh_ctl(ctl: dict, *, path: Path | None = None) -> bool:
    return persist_learned_batch(mesh_ctl=ctl, path=path)


def persist_learned_ble_devs(devs: list[dict], *, path: Path | None = None) -> bool:
    return persist_learned_batch(ble_devs=devs, path=path)


def persist_learned_ble_prod(prod: dict, *, path: Path | None = None) -> bool:
    return persist_learned_batch(ble_prods=[prod], path=path)


def persist_learned_mesh_devs(devs: list[dict], *, path: Path | None = None) -> bool:
    return persist_learned_batch(mesh_devs=devs, path=path)


def persist_learned_mesh_rules(rules: list[dict] | dict, *, path: Path | None = None) -> bool:
    return persist_learned_batch(mesh_rules=rules, path=path)


def public_offline_summary(
    *,
    db_path: Path | None = None,
    bundle_path: Path | None = None,
    geek_cached_count: int = 0,
) -> dict:
    """Return sanitized non-secret summary for `/api/offline-keys` and UI rendering."""
    import ble_config  # noqa: E402
    from offline import ota_helper  # noqa: E402

    cfg = ble_config.load_config()
    merged = load_merged_offline_state(db_path=db_path, bundle_path=bundle_path)
    return {
        "code": 0,
        "offline_mode": bool(cfg.get("offline_mode", False)),
        "offline_standalone_primary": bool(cfg.get("offline_standalone_primary", False)),
        "geek_auto_login": bool(cfg.get("geek_auto_login", False)),
        "has_mesh_keys": bool(merged["mesh_ctl"]),
        "mesh_keys_source": str(merged["mesh_keys_source"]),
        "ble_key_count": len(merged["ble_devices"]),
        "mesh_dev_count": len(merged["mesh_devices"]),
        "mesh_rule_count": len(merged["mesh_rules"]),
        "catalog_count": len(merged["catalog"]),
        "db_present": bool(merged["db_present"]),
        "geek_cached_count": max(0, int(geek_cached_count)),
        "pack_version": ota_helper.read_pack_version(),
        "ota_staged": ota_helper.find_staged_ota() is not None,
    }
