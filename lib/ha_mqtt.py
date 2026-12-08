"""Zero-dependency Home Assistant MQTT Auto-Discovery & local BLE/Mesh control bridge.

Delivers <5 ms pure-LAN sensor/button events from decrypted Xiaomi MiBeacon
frames and BLE Mesh 1.0/2.0 notifications directly to Home Assistant, and
accepts local BLE Mesh `set_properties` / `action` commands back from Home
Assistant without cloud round-trips.

Design & safety invariants:
  - Zero third-party packages (pure Python 3 stdlib MQTT v3.1.1 over TCP/TLS).
  - Zero idle threads or sockets while `enabled: false` (default).
  - Bounded `O_NOFOLLOW` file reads (`_read_json_capped`), atomic `0600` config
    writes (`save_config`), password never echoed in public state or logs.
  - Never logs passwords, tokens, raw MACs, or raw DIDs (uses `xh_<sha1(did)[:10]>`
    node identifiers).
  - Respects `XH_OFFLINE` and `XH_HA_MQTT_OFFLINE`.
"""
from __future__ import annotations

import collections
import hashlib
import json
import os
import re
import selectors
import socket
import stat
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Callable

_FILE_ROOT = Path(__file__).resolve().parents[1]
_LIB = Path(__file__).resolve().parent
for _p in (_FILE_ROOT, _LIB):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from loglimit import RateLimitedLog, flush_all, write_line  # noqa: E402
from wire import mqtt as mqtt_wire  # noqa: E402
import safeio  # noqa: E402
from net import tcp_splice, wake_loop  # noqa: E402

_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_FALSE_FLAGS = frozenset({"0", "false", "no", "off"})
_OFFLINE_ENVS = ("XH_OFFLINE", "XH_HA_MQTT_OFFLINE")
_CTRL_RE = re.compile(r'[\x00-\x1f\x7f-\x9f\u2028\u2029]')
_TOPIC_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_HOST_RE = re.compile(r"^(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9._-]{1,253})$")
_INT_RE = re.compile(r"^[0-9]{1,5}$")

_MAX_FILE_BYTES = 16 * 1024
_MAX_PACKET_BYTES = 64 * 1024
_MAX_ERR_LEN = 160
_MAX_USER_LEN = 128
_MAX_PASS_LEN = 256
_KEEPALIVE_S = 30
_PING_INTERVAL_S = 20.0
_RECONNECT_S = 5.0

DEFAULT_ENABLED = False
DEFAULT_PORT = 1883
DEFAULT_TLS = False
DEFAULT_DISCOVERY_PREFIX = "homeassistant"
DEFAULT_TOPIC_PREFIX = "xiaomihub"


def log(msg: str) -> None:
    write_line(sys.stderr, f"[ha-mqtt] {msg}\n")


_bridge_log = RateLimitedLog(log, burst=12, window=60.0)


def _is_offline() -> bool:
    for name in _OFFLINE_ENVS:
        if (os.environ.get(name) or "").strip().lower() in _TRUE_FLAGS:
            return True
    return False


def repo_root() -> Path:
    raw = (os.environ.get("XIAOMIHUB_ROOT") or "").strip()
    return Path(raw) if raw else _FILE_ROOT


def config_path() -> Path:
    return safeio.local_config_path("XH_HA_MQTT_CONFIG_PATH", "ha-mqtt.json", repo_root())


_DEVINFO_CACHE_LOCK = threading.Lock()
_DEVINFO_CACHE_KEY: tuple | None = None
_DEVINFO_CACHE_DATA: dict[str, dict[str, object]] = {}
_DEVINFO_LAST_STAT_AT: float = 0.0
_DEVINFO_STAT_TTL_S = 5.0
_BT_CACHE_LOCK = threading.Lock()
_BT_CACHE_KEY: tuple | None = None
_BT_CACHE_DATA: tuple[list[dict[str, object]], list[dict[str, object]]] = ([], [])
_SHARED_TLS_CTX = None


def devinfo_db_path(override: str | Path | None = None) -> Path | None:
    if override is not None:
        raw = str(override).strip()
        return Path(raw) if raw else None
    env_db = os.environ.get("XH_DEVINFO_DB_PATH")
    if env_db is not None:
        raw = env_db.strip()
        return Path(raw) if raw else None
    data_dir = (os.environ.get("XH_DATA_DIR") or "").strip()
    if data_dir:
        return Path(data_dir) / "share" / "custom" / "devInfo" / "devInfo.db"
    return repo_root() / "data" / "share" / "custom" / "devInfo" / "devInfo.db"


def bt_service_rpc_db_path(override: str | Path | None = None) -> Path | None:
    if override is not None:
        raw = str(override).strip()
        return Path(raw) if raw else None
    env_db = os.environ.get("XH_BT_RPC_DB_PATH")
    if env_db is not None:
        raw = env_db.strip()
        return Path(raw) if raw else None
    data_dir = (os.environ.get("XH_DATA_DIR") or "").strip()
    if data_dir:
        return Path(data_dir) / "share" / "custom" / "bt_service" / "bt_service_rpc.db"
    return repo_root() / "data" / "share" / "custom" / "bt_service" / "bt_service_rpc.db"


def _shared_tls_context():
    global _SHARED_TLS_CTX
    import ssl
    ctx = _SHARED_TLS_CTX
    if ctx is None:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        _SHARED_TLS_CTX = ctx
    return ctx


def load_bt_mesh_cache(
    db_path: Path | None = None,
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """Read cached BLE Mesh nodes and format rules from bt_service_rpc.db (read-only)."""
    global _BT_CACHE_KEY, _BT_CACHE_DATA
    path = db_path if db_path is not None else bt_service_rpc_db_path()
    if path is None:
        return [], []
    try:
        st = os.lstat(path)
    except OSError:
        return [], []
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return [], []
    try:
        wst = os.lstat(f"{path}-wal")
        wal_sig = (int(wst.st_mtime_ns), int(wst.st_size)) if stat.S_ISREG(wst.st_mode) else None
    except OSError:
        wal_sig = None
    ckey = (str(path), int(st.st_ino), int(st.st_mtime_ns), int(st.st_size), wal_sig)
    with _BT_CACHE_LOCK:
        if _BT_CACHE_KEY == ckey:
            return list(_BT_CACHE_DATA[0]), list(_BT_CACHE_DATA[1])
    try:
        import sqlite3
        import urllib.parse
    except ImportError:
        return [], []

    def _parse_rows(rows: list[tuple[object]]) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        for (raw,) in rows:
            if not isinstance(raw, (str, bytes)):
                continue
            try:
                doc = json.loads(raw)
            except (ValueError, UnicodeDecodeError):
                continue
            res = doc.get("result") if isinstance(doc, dict) else None
            if isinstance(res, dict):
                out.append(res)
        return out

    uri = f"file:{urllib.parse.quote(str(path))}?mode=ro"
    mesh_devs: list[dict[str, object]] = []
    fmt_rules: list[dict[str, object]] = []
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=0.5)
        try:
            for tbl, dst in (
                ("_sync_ble_mesh_query_dev", mesh_devs),
                ("_sync_ble_mesh_format_rules", fmt_rules),
            ):
                try:
                    rows = conn.execute(f"SELECT ack FROM {tbl} LIMIT 512").fetchall()
                except sqlite3.Error:
                    continue
                dst.extend(_parse_rows(rows))
        finally:
            conn.close()
    except sqlite3.Error:
        return [], []
    with _BT_CACHE_LOCK:
        _BT_CACHE_KEY = ckey
        _BT_CACHE_DATA = (mesh_devs, fmt_rules)
    return list(mesh_devs), list(fmt_rules)


def _unquote_devinfo(val: object, max_len: int = 128) -> str:
    if not isinstance(val, str):
        return ""
    s = val.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            parsed = json.loads(s)
            if isinstance(parsed, str):
                s = parsed.strip()
        except ValueError:
            pass
    return _CTRL_RE.sub("", s).strip()[:max_len]


def _load_devinfo_catalog_ref(
    db_path: Path | None = None,
    *,
    use_stat_ttl: bool = False,
    sqlite_timeout: float = 0.5,
) -> tuple[tuple[int, int] | None, dict[str, dict[str, object]]]:
    global _DEVINFO_CACHE_KEY, _DEVINFO_CACHE_DATA, _DEVINFO_LAST_STAT_AT
    from offline import store as offline_store  # noqa: E402

    path = db_path if db_path is not None else devinfo_db_path()
    path_str = str(path or "")
    now = time.monotonic()
    if use_stat_ttl and db_path is None:
        with _DEVINFO_CACHE_LOCK:
            if (
                _DEVINFO_CACHE_KEY is not None
                and _DEVINFO_CACHE_KEY[0] == path_str
                and (now - _DEVINFO_LAST_STAT_AT) < _DEVINFO_STAT_TTL_S
            ):
                cached_db_sig = _DEVINFO_CACHE_KEY[1]
                cached_off_sig = _DEVINFO_CACHE_KEY[2]
                eff = (
                    cached_db_sig
                    if cached_db_sig is not None
                    else ((cached_off_sig[1], cached_off_sig[2]) if cached_off_sig is not None else None)
                )
                return eff, _DEVINFO_CACHE_DATA

    off_sig = offline_store.bundle_stat_sig()
    db_sig: tuple[int, int] | None = None
    if path is not None:
        try:
            st = os.lstat(path)
            if not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode):
                db_sig = (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            db_sig = None

    cache_key = (path_str, db_sig, off_sig)
    eff_sig = db_sig if db_sig is not None else ((off_sig[1], off_sig[2]) if off_sig is not None else None)
    with _DEVINFO_CACHE_LOCK:
        if _DEVINFO_CACHE_KEY == cache_key:
            _DEVINFO_LAST_STAT_AT = now
            return eff_sig, _DEVINFO_CACHE_DATA

    out: dict[str, dict[str, object]] = {}
    db_locked = False
    if path is not None and db_sig is not None:
        try:
            import sqlite3
            import urllib.parse
        except ImportError:
            sqlite3 = None  # type: ignore[assignment]
        if sqlite3 is not None:
            uri = f"file:{urllib.parse.quote(str(path))}?mode=ro"
            try:
                conn = sqlite3.connect(uri, uri=True, timeout=max(0.01, float(sqlite_timeout)))
                try:
                    rows = conn.execute(
                        "SELECT did, dev_name, room_name, model, pdid, urn, connect_type, online "
                        "FROM device_v4 LIMIT 2048"
                    ).fetchall()
                finally:
                    conn.close()
            except sqlite3.OperationalError as exc:
                rows = []
                msg = str(exc).lower()
                if "locked" in msg or "busy" in msg:
                    db_locked = True
            except sqlite3.Error:
                rows = []
            for row in rows:
                did = _unquote_devinfo(row[0], 64)
                if not did:
                    continue
                pdid_s = _unquote_devinfo(row[4], 16)
                ct_s = _unquote_devinfo(row[6], 8)
                onl_s = _unquote_devinfo(row[7], 8).lower()
                online: bool | None = True if onl_s in _TRUE_FLAGS else (False if onl_s in _FALSE_FLAGS else None)
                out[did] = {
                    "did": did,
                    "name": _unquote_devinfo(row[1], 128),
                    "room": _unquote_devinfo(row[2], 64),
                    "model": _unquote_devinfo(row[3], 128),
                    "pdid": int(pdid_s) if pdid_s.isdigit() else 0,
                    "urn": _unquote_devinfo(row[5], 128),
                    "connect_type": int(ct_s) if ct_s.isdigit() else -1,
                    "online": online,
                }

    off_cat = offline_store.load_offline_catalog()
    for did, meta in off_cat.items():
        if did in out:
            continue
        out[did] = {
            "did": did,
            "name": _clean_text(meta.get("name"), 128),
            "room": _clean_text(meta.get("room"), 64),
            "model": _clean_text(meta.get("model"), 128),
            "pdid": int(meta.get("pdid") or 0) if isinstance(meta.get("pdid"), int) else 0,
            "urn": "",
            "connect_type": -1,
            "online": True,
        }

    if db_locked:
        with _DEVINFO_CACHE_LOCK:
            if _DEVINFO_CACHE_DATA:
                return None, _DEVINFO_CACHE_DATA
        return None, out

    with _DEVINFO_CACHE_LOCK:
        _DEVINFO_CACHE_KEY = cache_key
        _DEVINFO_CACHE_DATA = out
        _DEVINFO_LAST_STAT_AT = now
    return eff_sig, out


def load_devinfo_catalog(
    db_path: Path | None = None,
) -> tuple[tuple[int, int] | None, dict[str, dict[str, object]]]:
    """Read non-secret device metadata (name, room, model, pdid, urn, connect_type, online)."""
    eff_sig, data = _load_devinfo_catalog_ref(db_path, use_stat_ttl=False)
    return eff_sig, dict(data)


def get_devinfo_entry(did: str) -> dict[str, object] | None:
    if not did:
        return None
    _st, cat = _load_devinfo_catalog_ref(None, use_stat_ttl=True)
    entry = cat.get(did)
    return dict(entry) if entry is not None else None


def _clean_text(val: object, max_len: int) -> str:
    if not isinstance(val, str):
        return ""
    return _CTRL_RE.sub("", val).strip()[:max_len]


def _parse_bool(val: object) -> bool | None:
    return safeio.parse_bool(val, true_flags=_TRUE_FLAGS, false_flags=_FALSE_FLAGS)


def _read_json_capped(path: Path, max_bytes: int = _MAX_FILE_BYTES) -> dict | None:
    return safeio.read_json_capped(path, max_bytes=max_bytes)


def _atomic_write_0600(path: Path, payload: dict) -> None:
    safeio.atomic_write_json(path, payload, mode=0o600, sync=True)


def default_config() -> dict:
    return {
        "enabled": DEFAULT_ENABLED,
        "host": "",
        "port": DEFAULT_PORT,
        "tls": DEFAULT_TLS,
        "username": "",
        "password": "",
        "discovery_prefix": DEFAULT_DISCOVERY_PREFIX,
        "topic_prefix": DEFAULT_TOPIC_PREFIX,
    }


_RAW_CFG_LOCK = threading.Lock()
_RAW_CFG_CACHE: tuple[str, tuple[int, int, int] | None, dict] | None = None


def _cfg_lstat_sig(path: Path) -> tuple[int, int, int] | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return (st.st_ino, st.st_mtime_ns, st.st_size)


def load_raw_config() -> dict:
    global _RAW_CFG_CACHE
    cpath = config_path()
    ckey = str(cpath)
    sig = _cfg_lstat_sig(cpath)
    with _RAW_CFG_LOCK:
        if _RAW_CFG_CACHE is not None and _RAW_CFG_CACHE[0] == ckey and _RAW_CFG_CACHE[1] == sig:
            return dict(_RAW_CFG_CACHE[2])
    base = default_config()
    raw = _read_json_capped(cpath)
    if raw is None:
        with _RAW_CFG_LOCK:
            _RAW_CFG_CACHE = (ckey, sig, base)
        return dict(base)
    en = _parse_bool(raw.get("enabled"))
    tls = _parse_bool(raw.get("tls"))
    host = _clean_text(raw.get("host", ""), 253)
    if host and not _HOST_RE.fullmatch(host):
        host = ""
    port_raw = raw.get("port")
    port = DEFAULT_PORT
    if isinstance(port_raw, int) and not isinstance(port_raw, bool) and 1 <= port_raw <= 65535:
        port = port_raw
    elif isinstance(port_raw, str) and _INT_RE.fullmatch(port_raw.strip()):
        pv = int(port_raw.strip())
        if 1 <= pv <= 65535:
            port = pv
    user = _clean_text(raw.get("username", ""), _MAX_USER_LEN)
    pwd = raw.get("password") if isinstance(raw.get("password"), str) else ""
    pwd = _CTRL_RE.sub("", pwd)[:_MAX_PASS_LEN]
    disc = _clean_text(raw.get("discovery_prefix", DEFAULT_DISCOVERY_PREFIX), 64)
    if not _TOPIC_TOKEN_RE.fullmatch(disc):
        disc = DEFAULT_DISCOVERY_PREFIX
    tpref = _clean_text(raw.get("topic_prefix", DEFAULT_TOPIC_PREFIX), 64)
    if not _TOPIC_TOKEN_RE.fullmatch(tpref):
        tpref = DEFAULT_TOPIC_PREFIX
    parsed = {
        "enabled": bool(en) if en is not None else False,
        "host": host,
        "port": port,
        "tls": bool(tls) if tls is not None else False,
        "username": user,
        "password": pwd,
        "discovery_prefix": disc,
        "topic_prefix": tpref,
    }
    with _RAW_CFG_LOCK:
        _RAW_CFG_CACHE = (ckey, sig, parsed)
    return dict(parsed)


def validate_and_merge(body: dict, *, cur: dict | None = None) -> dict:
    if not isinstance(body, dict):
        raise ValueError("invalid payload: expected JSON object")
    out = dict(cur if cur is not None else load_raw_config())
    if "enabled" in body:
        en = _parse_bool(body["enabled"])
        if en is None:
            raise ValueError("invalid enabled: expected boolean")
        out["enabled"] = en
    if "tls" in body:
        tls = _parse_bool(body["tls"])
        if tls is None:
            raise ValueError("invalid tls: expected boolean")
        out["tls"] = tls
    if "host" in body:
        val = body["host"]
        if not isinstance(val, str):
            raise ValueError("invalid host: expected string")
        h = _CTRL_RE.sub("", val).strip()
        if h:
            bare = h[1:-1] if (h.startswith("[") and h.endswith("]")) else h
            if (
                h.startswith("-")
                or not _HOST_RE.fullmatch(h)
                or ".." in bare
                or bare.startswith(".")
                or bare.endswith(".")
                or any(len(lbl) > 63 for lbl in bare.split("."))
            ):
                raise ValueError("invalid host: expected bare hostname or IP literal")
        out["host"] = h
    if "port" in body:
        pval = body["port"]
        if isinstance(pval, bool):
            raise ValueError("invalid port")
        if isinstance(pval, int):
            pnum = pval
        elif isinstance(pval, str) and _INT_RE.fullmatch(pval.strip()):
            pnum = int(pval.strip())
        else:
            raise ValueError("invalid port: expected 1..65535")
        if not (1 <= pnum <= 65535):
            raise ValueError("invalid port: expected 1..65535")
        out["port"] = pnum
    if "username" in body:
        uval = body["username"]
        if not isinstance(uval, str):
            raise ValueError("invalid username: expected string")
        u = _CTRL_RE.sub("", uval).strip()
        if len(u) > _MAX_USER_LEN:
            raise ValueError(f"invalid username: max {_MAX_USER_LEN} chars")
        out["username"] = u
    if body.get("clear_password") in (True, "true", "1", 1):
        out["password"] = ""
    elif "password" in body:
        pwval = body["password"]
        if not isinstance(pwval, str):
            raise ValueError("invalid password: expected string")
        pw = _CTRL_RE.sub("", pwval)
        if len(pw) > _MAX_PASS_LEN:
            raise ValueError(f"invalid password: max {_MAX_PASS_LEN} chars")
        # Empty string preserves existing stored password (matches /identity UX).
        if pw:
            out["password"] = pw
    for field_name, default_val in (
        ("discovery_prefix", DEFAULT_DISCOVERY_PREFIX),
        ("topic_prefix", DEFAULT_TOPIC_PREFIX),
    ):
        if field_name in body:
            tval = body[field_name]
            if not isinstance(tval, str):
                raise ValueError(f"invalid {field_name}: expected string")
            tok = _CTRL_RE.sub("", tval).strip() or default_val
            if not _TOPIC_TOKEN_RE.fullmatch(tok):
                raise ValueError(f"invalid {field_name}: use 1..64 of A-Z, a-z, 0-9, _ or -")
            out[field_name] = tok
    if out["enabled"] and not out["host"]:
        raise ValueError("MQTT Broker 地址不能为空（启用前请填写 Home Assistant MQTT 地址）")
    return out


_DID_NODE_LOCK = threading.Lock()
_DID_NODE_CACHE: dict[str, str] = {}


def node_id_for_did(did: str) -> str:
    """Deterministic anonymized Home Assistant node ID (`xh_<10-hex>`) from DID."""
    cleaned = did.strip()
    cached = _DID_NODE_CACHE.get(cleaned)
    if cached is not None:
        return cached
    digest = hashlib.sha1(cleaned.encode("utf-8")).hexdigest()[:10]
    nid = f"xh_{digest}"
    with _DID_NODE_LOCK:
        if len(_DID_NODE_CACHE) >= 512:
            _DID_NODE_CACHE.pop(next(iter(_DID_NODE_CACHE)), None)
        _DID_NODE_CACHE[cleaned] = nid
    return nid


# Standard Xiaomi MiBeacon v2-v5 + MIoT BLE Object EID decoder
# Returns list of `(key, value, component, discovery_meta)` tuples.
_BUTTON_NAMES = {0: "single", 1: "double", 2: "long", 3: "triple"}
_STRUCT_I16 = struct.Struct("<h")
_STRUCT_U16 = struct.Struct("<H")
_STRUCT_F32 = struct.Struct("<f")
_STRUCT_I16_U16 = struct.Struct("<hH")
_STRUCT_U32 = struct.Struct("<I")
_META_TEMP = {"device_class": "temperature", "unit_of_measurement": "°C", "state_class": "measurement"}
_META_HUM = {"device_class": "humidity", "unit_of_measurement": "%", "state_class": "measurement"}
_META_BAT = {"device_class": "battery", "unit_of_measurement": "%", "state_class": "measurement"}
_META_LUX = {"device_class": "illuminance", "unit_of_measurement": "lx", "state_class": "measurement"}
_META_DOOR = {"device_class": "door"}
_META_OCC = {"device_class": "occupancy"}
_META_IDLE = {"unit_of_measurement": "s"}
_META_MOIST = {"device_class": "moisture"}
_META_SMOKE = {"device_class": "smoke"}
_META_ACTION = {"icon": "mdi:gesture-tap-button"}
_META_RSSI = {"device_class": "signal_strength", "unit_of_measurement": "dBm", "state_class": "measurement"}
_META_SWITCH = {"payload_on": "ON", "payload_off": "OFF"}
_META_EVENT = {"icon": "mdi:bell-ring-outline"}


def decode_mibeacon_eid(eid: int, edata: bytes) -> list[tuple[str, object, str, dict]]:
    """Decode raw Xiaomi `(eid, edata)` into Home Assistant entity state + discovery meta."""
    out: list[tuple[str, object, str, dict]] = []
    n = len(edata)
    if eid == 0x1004 and n >= 2:
        temp = round(_STRUCT_I16.unpack_from(edata, 0)[0] / 10.0, 1)
        out.append(("temperature", temp, "sensor", _META_TEMP))
    elif eid == 0x4C01 and n >= 4:
        temp = round(_STRUCT_F32.unpack_from(edata, 0)[0], 1)
        if -60.0 <= temp <= 125.0:
            out.append(("temperature", temp, "sensor", _META_TEMP))
    elif eid == 0x1006 and n >= 2:
        hum = round(_STRUCT_U16.unpack_from(edata, 0)[0] / 10.0, 1)
        out.append(("humidity", hum, "sensor", _META_HUM))
    elif eid == 0x4C02 and n in (1, 4):
        hum = float(edata[0]) if n == 1 else round(_STRUCT_F32.unpack_from(edata, 0)[0], 1)
        if 0.0 <= hum <= 100.0:
            out.append(("humidity", hum, "sensor", _META_HUM))
    elif eid == 0x100D and n >= 4:
        temp, hum_raw = _STRUCT_I16_U16.unpack_from(edata, 0)
        out.append(("temperature", round(temp / 10.0, 1), "sensor", _META_TEMP))
        out.append(("humidity", round(hum_raw / 10.0, 1), "sensor", _META_HUM))
    elif eid in (0x100A, 0x4803) and n >= 1:
        bat = min(100, max(0, int(edata[0])))
        out.append(("battery", bat, "sensor", _META_BAT))
    elif eid == 0x1007 and n >= 3:
        lux = int.from_bytes(edata[:3], "little")
        out.append(("illuminance", lux, "sensor", _META_LUX))
    elif eid == 0x4807 and n >= 4:
        lux_f = round(_STRUCT_F32.unpack_from(edata, 0)[0], 1)
        if 0.0 <= lux_f <= 200000.0:
            out.append(("illuminance", lux_f, "sensor", _META_LUX))
    elif eid == 0x1019 and n >= 1:
        # 0 = open, 1 = closed, 2 = timeout-open
        is_open = edata[0] != 1
        out.append(("opening", "ON" if is_open else "OFF", "binary_sensor", _META_DOOR))
    elif eid in (0x000F, 0x100F, 0x4A01, 0x4A08) and n >= 1:
        occ = edata[0] != 0
        out.append(("occupancy", "ON" if occ else "OFF", "binary_sensor", _META_OCC))
        if eid in (0x000F, 0x100F) and n >= 3:
            lux = int.from_bytes(edata[:3], "little") if eid == 0x000F else int.from_bytes(edata[1:4], "little") if n >= 4 else None
            if lux is not None:
                out.append(("illuminance", lux, "sensor", _META_LUX))
    elif eid == 0x1017 and n >= 4:
        idle_s = _STRUCT_U32.unpack_from(edata, 0)[0]
        out.append(("no_motion_seconds", idle_s, "sensor", _META_IDLE))
        if idle_s > 0:
            out.append(("occupancy", "OFF", "binary_sensor", _META_OCC))
    elif eid in (0x1014, 0x4A12) and n >= 1:
        out.append(("moisture", "ON" if edata[0] != 0 else "OFF", "binary_sensor", _META_MOIST))
    elif eid == 0x1015 and n >= 1:
        out.append(("smoke", "ON" if edata[0] != 0 else "OFF", "binary_sensor", _META_SMOKE))
    elif eid == 0x1001 and n >= 3:
        btn_idx = edata[0]
        btn_type = _BUTTON_NAMES.get(edata[2], f"type_{edata[2]}")
        act = f"button_{btn_idx}_{btn_type}" if btn_idx > 0 else btn_type
        out.append(("action", act, "sensor", _META_ACTION))
    elif eid in _EID_4E_KINDS:
        suffix = f"_{edata[0]}" if n >= 1 and edata[0] not in (0, 1) else ""
        out.append(("action", f"{_EID_4E_KINDS[eid]}{suffix}", "sensor", _META_ACTION))
    return out


_EID_4E_KINDS: dict[int, str] = {
    0x4E01: "single",
    0x4E02: "double",
    0x4E0C: "single",
    0x4E0D: "double",
    0x4E0E: "long",
}


# Minimal MQTT v3.1.1 wire helpers (QoS 0, clean session, LWT, Subscribe)
def build_mqtt_connect(
    client_id: str,
    *,
    username: str = "",
    password: str = "",
    will_topic: str = "",
    will_payload: bytes = b"offline",
    keepalive: int = _KEEPALIVE_S,
) -> bytes:
    return mqtt_wire.build_connect(
        client_id,
        username=username,
        password=password,
        will_topic=will_topic,
        will_payload=will_payload,
        keepalive=keepalive,
    )


def build_mqtt_publish(topic: str, payload: bytes, *, retain: bool = False) -> bytes:
    return mqtt_wire.build_publish(topic, payload, retain=retain)


def build_mqtt_subscribe(packet_id: int, topic_filter: str) -> bytes:
    return mqtt_wire.build_subscribe(packet_id, topic_filter, qos=0)


def _parse_mqtt_packets(buf: bytearray) -> list[tuple[int, int, bytes]]:
    """Extract complete ``(pkt_type, flags, body)`` frames from ``buf`` in-place."""
    return mqtt_wire.drain_packets(buf, max_packet=_MAX_PACKET_BYTES, clear_on_error=True)


class HaMqttBridge:
    """Lazy single-thread Home Assistant MQTT Discovery publisher + Mesh command sink."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cfg = load_raw_config()
        self._fast_enabled = bool(self._cfg["enabled"] and self._cfg["host"])
        self._queue: collections.deque[tuple[str, bytes, bool]] = collections.deque(maxlen=1024)
        self._discovered: dict[tuple[str, str], None] = {}
        self._node_to_did: dict[str, str] = {}
        self._mesh_cmd_handler: Callable[[dict], bool] | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._wake_pipe: wake_loop.WakePipe | None = None
        self._sock: socket.socket | None = None
        self._connected = False
        self._tx_count = 0
        self._rx_cmds = 0
        self._last_error = ""
        self._worker_gen = 0

    def set_mesh_command_handler(self, handler: Callable[[dict], bool] | None) -> None:
        with self._lock:
            self._mesh_cmd_handler = handler

    def _remember_node_did_locked(self, nid: str, did: str) -> None:
        if nid in self._node_to_did:
            self._node_to_did.pop(nid, None)
        elif len(self._node_to_did) >= 1024:
            self._node_to_did.pop(next(iter(self._node_to_did)), None)
        self._node_to_did[nid] = did

    def register_node_dids(self, dids: list[str] | tuple[str, ...]) -> None:
        """Seed `node_id -> did` mappings so retained HA discovery commands work after restart."""
        if not dids:
            return
        with self._lock:
            for raw in dids:
                did = str(raw or "").strip()
                if not did or not did.isascii() or len(did) > 64:
                    continue
                self._remember_node_did_locked(node_id_for_did(did), did)

    def reload_config(self) -> dict:
        cfg = load_raw_config()
        with self._lock:
            prev = self._cfg
            self._cfg = cfg
            self._fast_enabled = bool(cfg["enabled"] and cfg["host"])
            want = bool(self._fast_enabled and not _is_offline())
            running = self._thread is not None and self._thread.is_alive()
            changed = (
                cfg["host"] != prev["host"]
                or cfg["port"] != prev["port"]
                or cfg["tls"] != prev["tls"]
                or cfg["username"] != prev["username"]
                or cfg["password"] != prev["password"]
                or cfg["discovery_prefix"] != prev["discovery_prefix"]
                or cfg["topic_prefix"] != prev["topic_prefix"]
            )
        if not want and running:
            self.stop_worker()
        elif want and running and changed:
            self.stop_worker()
            self._ensure_worker()
        elif want and not running:
            self._ensure_worker()
        return self.public_state()

    def _ensure_worker(self) -> None:
        with self._lock:
            if not (self._cfg["enabled"] and self._cfg["host"]) or _is_offline():
                return
            if self._thread is not None and self._thread.is_alive():
                return
            self._worker_gen += 1
            gen = self._worker_gen
            self._stop = threading.Event()
            wake = wake_loop.WakePipe()
            self._wake_pipe = wake
            self._discovered.clear()
            t = threading.Thread(target=self._worker_loop, args=(self._stop, wake, gen), daemon=True, name="ha-mqtt")
            self._thread = t
            t.start()

    def _wake(self) -> None:
        with self._lock:
            wake = self._wake_pipe
        if wake is not None:
            wake.poke()

    def stop_worker(self) -> None:
        with self._lock:
            self._worker_gen += 1
            self._stop.set()
            t = self._thread
            wake = self._wake_pipe
            sock = self._sock
            self._thread = None
            self._wake_pipe = None
            self._sock = None
            self._connected = False
        if wake is not None:
            wake.poke()
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        if t is not None and t is not threading.current_thread():
            t.join(timeout=2.5)

    def _enqueue(self, topic: str, payload: dict | str, *, retain: bool = False, wake: bool = True) -> None:
        raw = (
            payload.encode("utf-8")
            if isinstance(payload, str)
            else json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        )
        with self._lock:
            was_empty = not self._queue
            self._queue.append((topic, raw, retain))
            wake_pipe = self._wake_pipe if (wake and was_empty) else None
        if wake_pipe is not None:
            wake_pipe.poke()

    def _ensure_discovery(
        self,
        *,
        cfg: dict,
        node_id: str,
        pdid: int,
        key: str,
        component: str,
        meta: dict,
        cmd_topic: str = "",
        did: str = "",
        wake: bool = True,
    ) -> bool:
        pair = (node_id, key)
        with self._lock:
            if pair in self._discovered:
                return False
            if len(self._discovered) >= 4096:
                self._discovered.pop(next(iter(self._discovered)), None)
            self._discovered[pair] = None

        disc_prefix = cfg["discovery_prefix"]
        top_prefix = cfg["topic_prefix"]
        avail_topic = f"{top_prefix}/bridge/availability"
        state_topic = f"{top_prefix}/{node_id}/state"
        uid = f"{node_id}_{key}"
        disc_topic = f"{disc_prefix}/{component}/{node_id}/{key}/config"
        info = get_devinfo_entry(did) if did else None
        dev_model = (
            str(info.get("model") or "")
            if info
            else ""
        ) or (f"MIoT BLE/Mesh (PDID {pdid})" if pdid else "MIoT Subdevice")
        dev_name = (
            str(info.get("name") or "")
            if info
            else ""
        ) or f"Xiaomi {pdid or node_id[-4:]} ({node_id[-4:]})"
        dev_doc: dict[str, object] = {
            "identifiers": [node_id],
            "manufacturer": "Xiaomi",
            "model": dev_model,
            "name": dev_name,
            "via_device": "xiaomihub_bridge",
        }
        if pdid:
            dev_doc["hw_version"] = f"PDID {pdid}"
        if info and info.get("room"):
            dev_doc["suggested_area"] = str(info["room"])
        doc: dict[str, object] = {
            "name": key.replace("_", " ").title(),
            "unique_id": uid,
            "state_topic": state_topic,
            "value_template": f"{{{{ value_json.{key} }}}}",
            "availability_topic": avail_topic,
            "device": dev_doc,
        }
        if cmd_topic:
            doc["command_topic"] = cmd_topic
        doc.update(meta)
        self._enqueue(disc_topic, doc, retain=True, wake=wake)
        return True

    def publish_mibeacon(
        self,
        *,
        did: str,
        pdid: int,
        rssi: int,
        objs: list[tuple[int, bytes]],
    ) -> None:
        """Decode and immediately push decrypted MiBeacon sensor/button objects to HA."""
        if not self._fast_enabled or not did or not objs or _is_offline():
            return
        with self._lock:
            cfg = self._cfg
            enabled = bool(cfg["enabled"] and cfg["host"])
        if not enabled:
            return
        self._ensure_worker()
        nid = node_id_for_did(did)
        with self._lock:
            self._remember_node_did_locked(nid, did)

        state_doc: dict[str, object] = {"rssi": int(rssi)}
        for eid, edata in objs:
            state_doc[f"eid_{eid:04x}"] = edata.hex()
            for key, val, comp, meta in decode_mibeacon_eid(eid, edata):
                state_doc[key] = val
                self._ensure_discovery(
                    cfg=cfg, node_id=nid, pdid=pdid, key=key, component=comp, meta=meta, did=did, wake=False
                )

        self._ensure_discovery(
            cfg=cfg,
            node_id=nid,
            pdid=pdid,
            key="rssi",
            component="sensor",
            meta=_META_RSSI,
            did=did,
            wake=False,
        )
        self._enqueue(f"{cfg['topic_prefix']}/{nid}/state", state_doc, retain=False, wake=False)
        self._wake()

    def publish_mesh_props(
        self,
        *,
        did: str,
        pdid: int,
        rssi: int,
        props: list[dict],
        events: list[dict] | None = None,
    ) -> None:
        """Push decoded BLE Mesh 1.0/2.0 `properties_changed` / `event_occured` to HA."""
        if not self._fast_enabled or not did or _is_offline():
            return
        with self._lock:
            cfg = self._cfg
            enabled = bool(cfg["enabled"] and cfg["host"])
        if not enabled:
            return
        self._ensure_worker()
        nid = node_id_for_did(did)
        with self._lock:
            self._remember_node_did_locked(nid, did)

        top_prefix = cfg["topic_prefix"]
        cmd_topic = f"{top_prefix}/mesh/{nid}/set"
        state_doc: dict[str, object] = {"rssi": int(rssi)}
        dirty = False
        for p in props:
            siid = p.get("siid")
            piid = p.get("piid")
            val = p.get("value")
            if isinstance(siid, int) and not isinstance(siid, bool) and isinstance(piid, int) and not isinstance(piid, bool):
                key = f"s{siid}_p{piid}"
                if isinstance(val, bool) and siid == 2 and piid == 1:
                    state_doc["switch"] = "ON" if val else "OFF"
                    dirty = (
                        self._ensure_discovery(
                            cfg=cfg,
                            node_id=nid,
                            pdid=pdid,
                            key="switch",
                            component="switch",
                            meta=_META_SWITCH,
                            cmd_topic=cmd_topic,
                            did=did,
                            wake=False,
                        )
                        or dirty
                    )
                state_doc[key] = val
                dirty = (
                    self._ensure_discovery(
                        cfg=cfg, node_id=nid, pdid=pdid, key=key, component="sensor", meta={}, did=did, wake=False
                    )
                    or dirty
                )
        parsed_events: list[dict[str, object]] = []
        for ev in events or ():
            siid = ev.get("siid")
            eiid = ev.get("eiid")
            if isinstance(siid, int) and not isinstance(siid, bool) and isinstance(eiid, int) and not isinstance(eiid, bool):
                raw_args = ev.get("arguments")
                ev_args = [a for a in raw_args if isinstance(a, dict)][:32] if isinstance(raw_args, list) else []
                state_doc["event"] = f"s{siid}_e{eiid}"
                if ev_args:
                    state_doc["event_args"] = ev_args
                else:
                    state_doc.pop("event_args", None)
                parsed_events.append({"siid": siid, "eiid": eiid, "arguments": ev_args})
                dirty = (
                    self._ensure_discovery(
                        cfg=cfg,
                        node_id=nid,
                        pdid=pdid,
                        key="event",
                        component="sensor",
                        meta=_META_EVENT,
                        did=did,
                        wake=False,
                    )
                    or dirty
                )
        if parsed_events:
            state_doc["events"] = parsed_events
        if props or parsed_events:
            dirty = (
                self._ensure_discovery(
                    cfg=cfg,
                    node_id=nid,
                    pdid=pdid,
                    key="rssi",
                    component="sensor",
                    meta=_META_RSSI,
                    did=did,
                    wake=False,
                )
                or dirty
            )
        if len(state_doc) > 1:
            self._enqueue(f"{top_prefix}/{nid}/state", state_doc, retain=False, wake=False)
            dirty = True
        if dirty:
            self._wake()

    def dispatch_mesh_command(self, cmd: dict) -> tuple[bool, str]:
        """Dispatch a local Home Assistant BLE Mesh control request (`set_properties` / `action`)."""
        if not isinstance(cmd, dict):
            return False, "invalid command object"
        did = str(cmd.get("did") or "").strip()
        node_id = str(cmd.get("node_id") or "").strip()
        with self._lock:
            handler = self._mesh_cmd_handler
            if not did and node_id:
                did = self._node_to_did.get(node_id, "")
        if handler is None:
            return False, "BLE Mesh gateway worker is not active"
        if not did or not did.isascii() or len(did) > 64:
            return False, "unknown or missing target did / node_id"

        method = str(cmd.get("method") or "set_properties").strip()
        siid = cmd.get("siid", 2)
        piid = cmd.get("piid", 1)
        if method == "action":
            aiid = cmd.get("aiid", 1)
            args = cmd.get("in", [])
            if (
                isinstance(siid, bool)
                or not isinstance(siid, int)
                or isinstance(aiid, bool)
                or not isinstance(aiid, int)
                or not isinstance(args, list)
            ):
                return False, "invalid action siid/aiid/in"
            rpc = {"id": int(time.monotonic() * 1000) % 900000 + 100000, "method": "action", "params": {"did": did, "siid": siid, "aiid": aiid, "in": args[:16]}}
        elif method == "set_properties":
            if (
                "value" not in cmd
                or isinstance(siid, bool)
                or not isinstance(siid, int)
                or isinstance(piid, bool)
                or not isinstance(piid, int)
            ):
                return False, "invalid set_properties siid/piid/value"
            rpc = {
                "id": int(time.monotonic() * 1000) % 900000 + 100000,
                "method": "set_properties",
                "params": [{"did": did, "siid": siid, "piid": piid, "value": cmd["value"]}],
            }
        else:
            return False, "unsupported method"
        ok = bool(handler(rpc))
        if ok:
            with self._lock:
                self._rx_cmds += 1
            return True, "queued"
        return False, "BLE Mesh 2.0 proxy is disabled or keys not ready"

    def _handle_incoming_publish(self, topic: str, payload: bytes, top_prefix: str) -> None:
        prefix = f"{top_prefix}/mesh/"
        if not (topic.startswith(prefix) and topic.endswith("/set")):
            return
        node_id = topic[len(prefix) : -len("/set")].strip("/")
        text = payload.decode("utf-8", "replace").strip()
        if text in ("ON", "OFF", "on", "off", "true", "false", "1", "0"):
            on_val = text.lower() in _TRUE_FLAGS
            ok, why = self.dispatch_mesh_command({"node_id": node_id, "siid": 2, "piid": 1, "value": on_val})
            if not ok:
                _bridge_log(f"ignored MQTT command ({why})")
            return
        try:
            obj = json.loads(text)
        except (ValueError, RecursionError):  # JSONDecodeError, and deeply nested input (RecursionError)
            return
        if isinstance(obj, dict):
            obj.setdefault("node_id", node_id)
            ok, why = self.dispatch_mesh_command(obj)
            if not ok:
                _bridge_log(f"ignored MQTT command ({why})")

    def _worker_loop(
        self,
        stop: threading.Event,
        wake: wake_loop.WakePipe,
        gen: int,
    ) -> None:
        def _active() -> bool:
            return not stop.is_set() and self._worker_gen == gen

        try:
            backoff = _RECONNECT_S
            while _active():
                if _is_offline():
                    backoff = _RECONNECT_S
                    stop.wait(_RECONNECT_S)
                    continue
                with self._lock:
                    if not _active():
                        return
                    cfg = dict(self._cfg)
                if not (cfg["enabled"] and cfg["host"]):
                    return

                sock: socket.socket | None = None
                sel: selectors.BaseSelector | None = None
                tls_want_exc: tuple[type[BaseException], ...] = ()
                ssl_sock_type: type | None = None
                try:
                    raw_sock = socket.create_connection((cfg["host"].strip("[]"), cfg["port"]), timeout=6.0)
                    sock = raw_sock
                    if not _active():
                        return
                    tcp_splice.tune_socket(raw_sock, keepalive=True, nodelay=True)
                    with self._lock:
                        if self._worker_gen == gen:
                            self._sock = sock
                    if cfg["tls"]:
                        import ssl as _ssl
                        tls_want_exc = (_ssl.SSLWantReadError, _ssl.SSLWantWriteError)
                        ssl_sock_type = _ssl.SSLSocket
                        ctx = _shared_tls_context()
                        server_hn = cfg["host"].strip("[]")
                        sock = ctx.wrap_socket(raw_sock, server_hostname=server_hn)
                        if not _active():
                            return
                        with self._lock:
                            if self._worker_gen == gen:
                                self._sock = sock

                    avail_topic = f"{cfg['topic_prefix']}/bridge/availability"
                    cid = f"xiaomihub_{os.getpid() & 0xFFFF:04x}"
                    sock.settimeout(5.0)
                    sock.sendall(
                        build_mqtt_connect(
                            cid,
                            username=cfg["username"],
                            password=cfg["password"],
                            will_topic=avail_topic,
                            will_payload=b"offline",
                        )
                    )
                    rbuf = bytearray()
                    pkts: list[tuple[int, int, bytes]] = []
                    conn_deadline = time.monotonic() + 5.0
                    while not pkts:
                        if time.monotonic() > conn_deadline or not _active():
                            raise OSError("MQTT CONNACK timeout")
                        head = sock.recv(512)
                        if not head:
                            raise OSError("broker closed during CONNACK")
                        rbuf.extend(head)
                        if len(rbuf) > _MAX_PACKET_BYTES:
                            raise OSError("MQTT CONNACK too large")
                        pkts = _parse_mqtt_packets(rbuf)
                    if pkts[0][0] != 2 or len(pkts[0][2]) < 2 or pkts[0][2][1] != 0:
                        rc = pkts[0][2][1] if pkts and len(pkts[0][2]) >= 2 else -1
                        raise OSError(f"MQTT CONNACK refused (code={rc})")

                    init_wire = build_mqtt_publish(avail_topic, b"online", retain=True) + build_mqtt_subscribe(
                        1, f"{cfg['topic_prefix']}/mesh/+/set"
                    )
                    sock.sendall(init_wire)
                    sock.setblocking(False)
                    sel = selectors.DefaultSelector()
                    sel.register(sock, selectors.EVENT_READ, data="mqtt")
                    if wake.r is not None:
                        sel.register(wake.r, selectors.EVENT_READ, data="wake")

                    with self._lock:
                        if self._worker_gen != gen:
                            return
                        self._connected = True
                        self._last_error = ""
                        self._discovered.clear()
                    log(f"connected Home Assistant MQTT broker {cfg['host']}:{cfg['port']} (tls={int(cfg['tls'])})")
                    backoff = _RECONNECT_S

                    for ptype, _pflags, pbody in pkts[1:]:
                        if ptype == 3 and len(pbody) >= 2:
                            tlen = struct.unpack_from(">H", pbody, 0)[0]
                            if 2 + tlen <= len(pbody):
                                in_topic = pbody[2 : 2 + tlen].decode("utf-8", "replace")
                                in_data = pbody[2 + tlen :]
                                try:
                                    self._handle_incoming_publish(in_topic, in_data, cfg["topic_prefix"])
                                except Exception:
                                    pass

                    last_ping = time.monotonic()
                    last_rx = last_ping
                    while _active():
                        # Drain all queued outbound publishes in one syscall batch
                        batch_items: list[tuple[str, bytes, bool]] = []
                        with self._lock:
                            while self._queue:
                                batch_items.append(self._queue.popleft())
                        if batch_items:
                            wire = b"".join(build_mqtt_publish(t_str, p_bytes, retain=ret) for t_str, p_bytes, ret in batch_items)
                            sock.setblocking(True)
                            sock.settimeout(5.0)
                            sock.sendall(wire)
                            sock.setblocking(False)
                            with self._lock:
                                self._tx_count += len(batch_items)

                        wait_s = max(1.0, _PING_INTERVAL_S - (time.monotonic() - last_ping))
                        events = sel.select(timeout=wait_s)
                        for key, _ in events:
                            if key.data == "wake":
                                wake.drain()
                            elif key.data == "mqtt":
                                while True:
                                    try:
                                        chunk = sock.recv(8192)
                                    except BlockingIOError:
                                        break
                                    except tls_want_exc:
                                        break
                                    if not chunk:
                                        raise OSError("broker closed connection")
                                    last_rx = time.monotonic()
                                    rbuf.extend(chunk)
                                    if len(rbuf) > _MAX_PACKET_BYTES * 2:
                                        rbuf.clear()
                                        break
                                    if not (ssl_sock_type is not None and isinstance(sock, ssl_sock_type) and sock.pending() > 0):
                                        break
                                for ptype, _pflags, pbody in _parse_mqtt_packets(rbuf):
                                    if ptype == 3 and len(pbody) >= 2:  # PUBLISH (QoS 0)
                                        tlen = struct.unpack_from(">H", pbody, 0)[0]
                                        if 2 + tlen <= len(pbody):
                                            in_topic = pbody[2 : 2 + tlen].decode("utf-8", "replace")
                                            in_data = pbody[2 + tlen :]
                                            try:
                                                self._handle_incoming_publish(in_topic, in_data, cfg["topic_prefix"])
                                            except Exception as exc:  # one bad command must not end the bridge thread
                                                _bridge_log(f"dropped one incoming MQTT command ({type(exc).__name__})")

                        now = time.monotonic()
                        if (now - last_rx) > (_KEEPALIVE_S * 1.5):
                            raise OSError("MQTT keepalive timeout")
                        if now - last_ping >= _PING_INTERVAL_S:
                            sock.setblocking(True)
                            sock.settimeout(5.0)
                            sock.sendall(b"\xc0\x00")  # PINGREQ
                            sock.setblocking(False)
                            last_ping = now
                except (OSError, UnicodeError) as exc:
                    err = _clean_text(f"{type(exc).__name__}: {exc}", _MAX_ERR_LEN)
                    with self._lock:
                        if self._worker_gen == gen:
                            self._connected = False
                            self._last_error = err
                    if _active():
                        _bridge_log(f"MQTT session ended ({err}); retrying in {backoff:.0f}s")
                finally:
                    with self._lock:
                        if self._worker_gen == gen:
                            self._connected = False
                        if self._sock is sock:
                            self._sock = None
                    if sel is not None:
                        try:
                            sel.close()
                        except Exception:
                            pass
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError:
                            pass
                if _active():
                    stop.wait(backoff)
                    backoff = min(60.0, backoff * 2.0) if backoff >= 1.0 else _RECONNECT_S
        finally:
            wake.close()
            flush_all()

    def public_state(self) -> dict:
        cfg = load_raw_config()
        with self._lock:
            conn = self._connected
            tx = self._tx_count
            rx = self._rx_cmds
            disc = len(self._discovered)
            err = self._last_error
        return {
            "enabled": cfg["enabled"],
            "host": cfg["host"],
            "port": cfg["port"],
            "tls": cfg["tls"],
            "username": cfg["username"],
            "has_password": bool(cfg["password"]),
            "discovery_prefix": cfg["discovery_prefix"],
            "topic_prefix": cfg["topic_prefix"],
            "status": {
                "connected": conn,
                "published": tx,
                "commands_rx": rx,
                "entities_discovered": disc,
                "error": err,
            },
        }


_BRIDGE_LOCK = threading.Lock()
_GLOBAL_BRIDGE: HaMqttBridge | None = None


def bridge() -> HaMqttBridge:
    global _GLOBAL_BRIDGE
    b = _GLOBAL_BRIDGE
    if b is not None:
        return b
    with _BRIDGE_LOCK:
        if _GLOBAL_BRIDGE is None:
            _GLOBAL_BRIDGE = HaMqttBridge()
        return _GLOBAL_BRIDGE


def save_config(body: dict) -> dict:
    clean = validate_and_merge(body)
    _atomic_write_0600(config_path(), clean)
    return bridge().reload_config()


def public_payload() -> dict:
    return bridge().public_state()


def close() -> None:
    with _BRIDGE_LOCK:
        b = _GLOBAL_BRIDGE
    if b is not None:
        b.stop_worker()
